use crate::error::{ACTPError, ACTPResult};
use crate::ifc::{constant_time_eq, IFCLabel};
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

type HmacSha256 = Hmac<Sha256>;

/// Per-session SQLite CAS spillover backend with composite PK `(session_id, cid)`.
pub struct SQLiteCASBackend {
    conn: Mutex<Connection>,
    pub db_path: PathBuf,
}

impl SQLiteCASBackend {
    pub fn open(path: impl AsRef<Path>) -> ACTPResult<Self> {
        let db_path = path.as_ref().to_path_buf();
        let conn = Connection::open(&db_path)
            .map_err(|e| ACTPError::new("STORAGE_ERROR", format!("SQLite open failed: {e}")))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS cas_objects (
                 session_id TEXT NOT NULL,
                 cid TEXT NOT NULL,
                 payload_json TEXT NOT NULL,
                 label_json TEXT NOT NULL,
                 sha256_hex TEXT NOT NULL,
                 byte_len INTEGER NOT NULL,
                 PRIMARY KEY (session_id, cid)
             );",
        )
        .map_err(|e| ACTPError::new("STORAGE_ERROR", format!("SQLite schema init failed: {e}")))?;
        Ok(Self {
            conn: Mutex::new(conn),
            db_path,
        })
    }

    pub fn put(
        &self,
        session_id: &str,
        cid: &str,
        payload_json: &str,
        label_json: &str,
        sha256_hex: &str,
        byte_len: usize,
    ) -> ACTPResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO cas_objects (session_id, cid, payload_json, label_json, sha256_hex, byte_len)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![session_id, cid, payload_json, label_json, sha256_hex, byte_len as i64],
        )
        .map_err(|e| ACTPError::new("STORAGE_ERROR", format!("SQLite put failed: {e}")))?;
        Ok(())
    }

    pub fn get(&self, session_id: &str, cid: &str) -> ACTPResult<Option<(String, String, String)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT payload_json, label_json, sha256_hex FROM cas_objects WHERE session_id = ?1 AND cid = ?2",
            )
            .map_err(|e| ACTPError::new("STORAGE_ERROR", format!("SQLite prepare failed: {e}")))?;
        let mut rows = stmt
            .query(params![session_id, cid])
            .map_err(|e| ACTPError::new("STORAGE_ERROR", format!("SQLite query failed: {e}")))?;
        if let Some(row) = rows
            .next()
            .map_err(|e| ACTPError::new("STORAGE_ERROR", format!("SQLite row failed: {e}")))?
        {
            let payload: String = row.get(0).unwrap();
            let label: String = row.get(1).unwrap();
            let digest: String = row.get(2).unwrap();
            Ok(Some((payload, label, digest)))
        } else {
            Ok(None)
        }
    }

    /// Directly tamper with stored payload in tests to verify tamper detection.
    pub fn raw_execute_for_test(&self, sql: &str) -> ACTPResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(sql)
            .map_err(|e| ACTPError::new("STORAGE_ERROR", format!("SQLite exec failed: {e}")))?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct RamEntry {
    value: Value,
    label: IFCLabel,
    byte_len: usize,
}

pub struct CASHeap {
    pub session_id: String,
    session_secret: Vec<u8>,
    pub max_ram_bytes: usize,
    pub max_object_bytes: usize,
    ram: HashMap<String, RamEntry>,
    lru: VecDeque<String>,
    pinned: HashSet<String>,
    current_ram_bytes: usize,
    pub spill_events: usize,
    pub dedup_hits: usize,
    sqlite: Option<Arc<SQLiteCASBackend>>,
    pub eager_persist: bool,
}

impl CASHeap {
    pub fn new(
        session_id: impl Into<String>,
        session_secret: Vec<u8>,
        max_ram_bytes: usize,
        max_object_bytes: usize,
        sqlite: Option<Arc<SQLiteCASBackend>>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            session_secret,
            max_ram_bytes,
            max_object_bytes,
            ram: HashMap::new(),
            lru: VecDeque::new(),
            pinned: HashSet::new(),
            current_ram_bytes: 0,
            spill_events: 0,
            dedup_hits: 0,
            sqlite,
            eager_persist: false,
        }
    }

    pub fn current_ram_bytes(&self) -> usize {
        self.current_ram_bytes
    }

    fn compute_mac(&self, cid: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.session_secret).expect("HMAC key");
        mac.update(b"ACTP-CAP-V1|");
        mac.update(self.session_id.as_bytes());
        mac.update(b"|");
        mac.update(cid.as_bytes());
        let out = mac.finalize().into_bytes();
        // 128-bit MAC (32 hex chars)
        hex::encode(&out[..16])
    }

    fn make_handle(&self, cid: &str) -> String {
        format!("cap://{}.{}", cid, self.compute_mac(cid))
    }

    pub fn verify_handle(&self, handle: &str) -> ACTPResult<String> {
        let rest = handle
            .strip_prefix("cap://")
            .ok_or_else(|| ACTPError::new("HANDLE_AUTH_FAILED", "Invalid handle prefix."))?;
        let (cid, given_mac) = rest
            .split_once('.')
            .ok_or_else(|| ACTPError::new("HANDLE_AUTH_FAILED", "Malformed capability handle."))?;
        if cid.len() != 32 || given_mac.len() != 32 {
            return Err(ACTPError::new("HANDLE_AUTH_FAILED", "Invalid handle length."));
        }
        let expected = self.compute_mac(cid);
        if !constant_time_eq(given_mac.as_bytes(), expected.as_bytes()) {
            return Err(ACTPError::new("HANDLE_AUTH_FAILED", "Capability handle HMAC verification failed."));
        }
        Ok(cid.to_string())
    }

    pub fn pin(&mut self, handle: &str) -> ACTPResult<()> {
        let cid = self.verify_handle(handle)?;
        self.pinned.insert(cid);
        Ok(())
    }

    pub fn unpin_all(&mut self) {
        self.pinned.clear();
    }

    pub fn put(&mut self, value: Value, label: IFCLabel, pin: bool) -> ACTPResult<String> {
        let payload_json = serde_json::to_string(&value)
            .map_err(|e| ACTPError::new("SERIALIZE_ERROR", format!("JSON serialize failed: {e}")))?;
        let label_json = serde_json::to_string(&label)
            .map_err(|e| ACTPError::new("SERIALIZE_ERROR", format!("Label serialize failed: {e}")))?;
        let byte_len = payload_json.len();

        if byte_len > self.max_object_bytes {
            return Err(ACTPError::new(
                "OBJECT_TOO_LARGE",
                format!("Object size {} exceeds max_object_bytes {}.", byte_len, self.max_object_bytes),
            ));
        }

        let mut hasher = Sha256::new();
        hasher.update(payload_json.as_bytes());
        hasher.update(b"|");
        hasher.update(label_json.as_bytes());
        let full_digest = hex::encode(hasher.finalize());
        let cid = full_digest[..32].to_string();

        if self.ram.contains_key(&cid) {
            self.dedup_hits += 1;
            if pin {
                self.pinned.insert(cid.clone());
            }
            return Ok(self.make_handle(&cid));
        }

        // Eagerly persist to SQLite only when crash-safe eager_persist is enabled
        if self.eager_persist {
            if let Some(ref db) = self.sqlite {
                db.put(&self.session_id, &cid, &payload_json, &label_json, &full_digest, byte_len)?;
            }
        }

        // Enforce strict max_ram_bytes hard cap (spill evicted/oversized entries to SQLite on demand)
        while self.current_ram_bytes + byte_len > self.max_ram_bytes {
            if let Some(evict_cid) = self.find_evictable() {
                if let Some(removed) = self.ram.remove(&evict_cid) {
                    self.current_ram_bytes = self.current_ram_bytes.saturating_sub(removed.byte_len);
                    if !self.eager_persist {
                        if let Some(ref db) = self.sqlite {
                            let pj = serde_json::to_string(&removed.value).unwrap_or_default();
                            let lj = serde_json::to_string(&removed.label).unwrap_or_default();
                            let mut h = Sha256::new();
                            h.update(pj.as_bytes());
                            h.update(b"|");
                            h.update(lj.as_bytes());
                            let dig = hex::encode(h.finalize());
                            db.put(&self.session_id, &evict_cid, &pj, &lj, &dig, removed.byte_len)?;
                        }
                    }
                    self.spill_events += 1;
                }
            } else {
                // No unpinned objects can be evicted
                if let Some(ref db) = self.sqlite {
                    if !pin {
                        if !self.eager_persist {
                            db.put(&self.session_id, &cid, &payload_json, &label_json, &full_digest, byte_len)?;
                        }
                        self.spill_events += 1;
                        return Ok(self.make_handle(&cid));
                    }
                }
                return Err(ACTPError::new(
                    "BUDGET_EXCEEDED",
                    format!(
                        "Hard RAM cap ({} bytes) exceeded: current {} + new {} bytes (pinned objects cannot be evicted).",
                        self.max_ram_bytes, self.current_ram_bytes, byte_len
                    ),
                ));
            }
        }

        self.current_ram_bytes += byte_len;
        self.ram.insert(
            cid.clone(),
            RamEntry {
                value,
                label,
                byte_len,
            },
        );
        self.lru.push_back(cid.clone());
        if pin {
            self.pinned.insert(cid.clone());
        }
        Ok(self.make_handle(&cid))
    }

    fn find_evictable(&mut self) -> Option<String> {
        let len = self.lru.len();
        for _ in 0..len {
            if let Some(front) = self.lru.pop_front() {
                if !self.ram.contains_key(&front) {
                    continue;
                }
                if self.pinned.contains(&front) {
                    self.lru.push_back(front);
                } else {
                    return Some(front);
                }
            }
        }
        None
    }

    pub fn get(&mut self, handle: &str) -> ACTPResult<(Value, IFCLabel)> {
        let cid = self.verify_handle(handle)?;
        if let Some(entry) = self.ram.get(&cid) {
            return Ok((entry.value.clone(), entry.label.clone()));
        }
        if let Some(ref db) = self.sqlite {
            if let Some((payload_json, label_json, stored_digest)) = db.get(&self.session_id, &cid)? {
                let mut hasher = Sha256::new();
                hasher.update(payload_json.as_bytes());
                hasher.update(b"|");
                hasher.update(label_json.as_bytes());
                let actual_digest = hex::encode(hasher.finalize());
                if !constant_time_eq(actual_digest.as_bytes(), stored_digest.as_bytes())
                    || !constant_time_eq(&actual_digest.as_bytes()[..32], cid.as_bytes())
                {
                    return Err(ACTPError::new(
                        "STORAGE_TAMPER_DETECTED",
                        "SQLite CAS payload SHA-256 / CID verification failed (tampered data).",
                    ));
                }
                let val: Value = serde_json::from_str(&payload_json)
                    .map_err(|e| ACTPError::new("STORAGE_ERROR", format!("Corrupt payload JSON: {e}")))?;
                let lbl: IFCLabel = serde_json::from_str(&label_json)
                    .map_err(|e| ACTPError::new("STORAGE_ERROR", format!("Corrupt label JSON: {e}")))?;
                return Ok((val, lbl));
            }
        }
        Err(ACTPError::new("HANDLE_NOT_FOUND", format!("Handle not found: {handle}")))
    }
}

/// Recursively scrub vault secrets from both JSON values and object keys.
pub fn scrub_secrets(val: &Value, secrets: &[String]) -> Value {
    if secrets.is_empty() {
        return val.clone();
    }
    match val {
        Value::String(s) => {
            let mut out = s.clone();
            for sec in secrets {
                if !sec.is_empty() && out.contains(sec.as_str()) {
                    out = out.replace(sec.as_str(), "[REDACTED_SECRET]");
                }
            }
            Value::String(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|v| scrub_secrets(v, secrets)).collect()),
        Value::Object(map) => {
            let mut new_map = serde_json::Map::new();
            for (k, v) in map {
                let mut nk = k.clone();
                for sec in secrets {
                    if !sec.is_empty() && nk.contains(sec.as_str()) {
                        nk = nk.replace(sec.as_str(), "[REDACTED_SECRET]");
                    }
                }
                new_map.insert(nk, scrub_secrets(v, secrets));
            }
            Value::Object(new_map)
        }
        other => other.clone(),
    }
}


/// Zero-copy collection view for pipe chains (`filter`, `sort`, `slice`, `limit`, `first`, `count`).
/// Avoids cloning 20,000+ JSON `Value` rows across intermediate pipeline steps.
#[derive(Debug, Clone)]
pub enum CasCollection {
    Materialized(Arc<Vec<Value>>),
    IndexedView {
        parent_cid: String,
        base: Arc<Vec<Value>>,
        indices: Vec<u32>,
    },
}

impl CasCollection {
    pub fn from_vec(rows: Vec<Value>) -> Self {
        Self::Materialized(Arc::new(rows))
    }

    pub fn len(&self) -> usize {
        match self {
            Self::Materialized(v) => v.len(),
            Self::IndexedView { indices, .. } => indices.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get_row(&self, pos: usize) -> Option<&Value> {
        match self {
            Self::Materialized(v) => v.get(pos),
            Self::IndexedView { base, indices, .. } => indices.get(pos).and_then(|&i| base.get(i as usize)),
        }
    }

    pub fn base_and_indices(&self, fallback_cid: &str) -> (String, Arc<Vec<Value>>, Vec<u32>) {
        match self {
            Self::Materialized(v) => {
                let idxs = (0..v.len() as u32).collect();
                (fallback_cid.to_string(), v.clone(), idxs)
            }
            Self::IndexedView { parent_cid, base, indices } => {
                (parent_cid.clone(), base.clone(), indices.clone())
            }
        }
    }

    pub fn materialize(&self) -> Vec<Value> {
        match self {
            Self::Materialized(v) => (**v).clone(),
            Self::IndexedView { base, indices, .. } => {
                indices.iter().filter_map(|&i| base.get(i as usize).cloned()).collect()
            }
        }
    }

    /// Compute compact CID for an IndexedView from (parent_cid || op_tag || indices bytes) in O(|indices|).
    pub fn view_cid(parent_cid: &str, op_tag: &str, indices: &[u32]) -> String {
        let mut h = Sha256::new();
        h.update(parent_cid.as_bytes());
        h.update(b"|");
        h.update(op_tag.as_bytes());
        h.update(b"|");
        for &idx in indices {
            h.update(idx.to_le_bytes());
        }
        hex::encode(h.finalize())[..32].to_string()
    }
}
