//! ACTP-RS Gateway vNext - Dual-Era MCP Server (2026-07-28 + Legacy),
//! RFC 5869 HKDF-SHA256 KeyRing, Per-Harness Bearer Auth, Host/Origin Guards,
//! Persistent SQLite Registry, Revision Delta Discovery, and Atomic Approval Queue.

use crate::ACTPBroker;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

type HmacSha256 = Hmac<Sha256>;

pub const MODERN_MCP_VERSION: &str = "2026-07-28";
pub const LEGACY_MCP_VERSION: &str = "2025-11-25";
pub const SUPPORTED_MCP_VERSIONS: &[&str] = &[
    MODERN_MCP_VERSION,
    LEGACY_MCP_VERSION,
    "2025-06-18",
    "2025-03-26",
];
const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn rand_hex(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn ensure_secure_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn atomic_write_secret(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_secure_dir(parent)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", rand_hex(6)));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    #[cfg(unix)]
    {
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

// --- RFC 5869 HKDF-SHA256 ---

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let s = if salt.is_empty() { &zero_salt[..] } else { salt };
    let mut mac = HmacSha256::new_from_slice(s).expect("HMAC accepts any key size");
    mac.update(ikm);
    let out = mac.finalize().into_bytes();
    let mut prk = [0u8; 32];
    prk.copy_from_slice(&out);
    prk
}

pub fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, String> {
    if length == 0 || length > 255 * 32 {
        return Err(format!("Invalid HKDF output length: {length}"));
    }
    let mut okm = Vec::with_capacity(length);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < length {
        let mut mac = HmacSha256::new_from_slice(prk).expect("HMAC accepts any key size");
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(length);
    Ok(okm)
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Result<Vec<u8>, String> {
    let prk = hkdf_extract(salt, ikm);
    hkdf_expand(&prk, info, length)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MasterKeyFile {
    active_key_id: String,
    keys: BTreeMap<String, String>,
}

pub struct KeyRing {
    pub home_dir: PathBuf,
    pub key_path: PathBuf,
    active_key_id: String,
    keys: BTreeMap<String, Vec<u8>>,
}

impl KeyRing {
    pub fn load_or_init(home_dir: &Path) -> Result<Self, String> {
        ensure_secure_dir(home_dir).map_err(|e| e.to_string())?;
        let key_path = home_dir.join("master.key");
        if !key_path.exists() {
            let mut raw = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut raw);
            let mut keys_hex = BTreeMap::new();
            keys_hex.insert("k1".to_string(), hex::encode(raw));
            let file = MasterKeyFile {
                active_key_id: "k1".to_string(),
                keys: keys_hex,
            };
            let bytes = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
            atomic_write_secret(&key_path, &bytes).map_err(|e| e.to_string())?;
            let mut keys = BTreeMap::new();
            keys.insert("k1".to_string(), raw.to_vec());
            return Ok(Self {
                home_dir: home_dir.to_path_buf(),
                key_path,
                active_key_id: "k1".to_string(),
                keys,
            });
        }

        #[cfg(unix)]
        {
            let mode = fs::metadata(&key_path)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "Refusing to load master key {:?}: insecure mode {:o} (expected 600)",
                    key_path, mode
                ));
            }
        }
        let text = fs::read_to_string(&key_path).map_err(|e| e.to_string())?;
        let parsed: MasterKeyFile = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        if !parsed.keys.contains_key(&parsed.active_key_id) {
            return Err("Corrupted master.key: missing active_key_id".to_string());
        }
        let mut keys = BTreeMap::new();
        for (k, v) in parsed.keys {
            let decoded = hex::decode(v).map_err(|e| e.to_string())?;
            keys.insert(k, decoded);
        }
        Ok(Self {
            home_dir: home_dir.to_path_buf(),
            key_path,
            active_key_id: parsed.active_key_id,
            keys,
        })
    }

    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    pub fn rotate_key(&mut self) -> Result<String, String> {
        let mut idx = self.keys.len() + 1;
        while self.keys.contains_key(&format!("k{idx}")) {
            idx += 1;
        }
        let new_id = format!("k{idx}");
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        self.keys.insert(new_id.clone(), raw.to_vec());
        self.active_key_id = new_id.clone();

        let keys_hex = self
            .keys
            .iter()
            .map(|(k, v)| (k.clone(), hex::encode(v)))
            .collect();
        let file = MasterKeyFile {
            active_key_id: self.active_key_id.clone(),
            keys: keys_hex,
        };
        let bytes = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
        atomic_write_secret(&self.key_path, &bytes).map_err(|e| e.to_string())?;
        Ok(new_id)
    }

    /// Byte-for-byte compatible with Python `KeyRing.derive_secret()`.
    pub fn derive_secret(
        &self,
        gateway_id: &str,
        principal_id: &str,
        session_id: &str,
        purpose: &str,
        key_id: Option<&str>,
        length: usize,
    ) -> Result<(String, Vec<u8>), String> {
        let kid = key_id.unwrap_or(&self.active_key_id);
        let ikm = self
            .keys
            .get(kid)
            .ok_or_else(|| format!("Unknown master key_id: {kid}"))?;
        let salt_input = format!("actp-salt-v1|{kid}|{gateway_id}");
        let salt = Sha256::digest(salt_input.as_bytes());
        let info = format!("actp-hkdf-v1|{purpose}|{gateway_id}|{principal_id}|{session_id}");
        let derived = hkdf_sha256(ikm, &salt, info.as_bytes(), length)?;
        Ok((kid.to_string(), derived))
    }
}

// --- Auth, Principal Mapping & HTTP Guards ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRecord {
    pub token_id: String,
    pub harness_name: String,
    pub principal_id: String,
    pub token_hash: String,
    pub scopes: Vec<String>,
    pub created_at: f64,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
pub struct PrincipalContext {
    pub token_id: String,
    pub harness_name: String,
    pub principal_id: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenStoreFile {
    version: u32,
    tokens: BTreeMap<String, TokenRecord>,
}

fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

type FileSig = (u64, u128, u64);

struct TokenCache {
    sig: Option<FileSig>,
    records: BTreeMap<String, TokenRecord>,
}

pub struct TokenManager {
    pub token_path: PathBuf,
    cache: Mutex<TokenCache>,
}

impl TokenManager {
    fn stat_sig(path: &Path) -> Option<FileSig> {
        let meta = fs::metadata(path).ok()?;
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        #[cfg(unix)]
        let ino = meta.ino();
        #[cfg(not(unix))]
        let ino = 0u64;
        Some((ino, mtime_ns, meta.len()))
    }

    fn read_store_from_disk(path: &Path) -> Result<(FileSig, BTreeMap<String, TokenRecord>), String> {
        let meta = fs::metadata(path).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(format!(
                    "Refusing to load token store {:?}: insecure mode {:o} (expected 600)",
                    path, mode
                ));
            }
        }
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        #[cfg(unix)]
        let ino = meta.ino();
        #[cfg(not(unix))]
        let ino = 0u64;
        let sig = (ino, mtime_ns, meta.len());
        let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let store: TokenStoreFile = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        Ok((sig, store.tokens))
    }

    fn reload_if_changed_locked(&self, guard: &mut TokenCache, fail_closed: bool) -> Result<(), String> {
        let cur_sig = Self::stat_sig(&self.token_path);
        if cur_sig.is_none() {
            guard.records.clear();
            guard.sig = None;
            return Ok(());
        }
        if cur_sig == guard.sig {
            return Ok(());
        }
        match Self::read_store_from_disk(&self.token_path) {
            Ok((sig, tokens)) => {
                guard.records = tokens;
                guard.sig = Some(sig);
                Ok(())
            }
            Err(e) => {
                if fail_closed {
                    guard.records.clear();
                    guard.sig = None;
                    Ok(())
                } else {
                    Err(e)
                }
            }
        }
    }

    pub fn load_or_init(home_dir: &Path) -> Result<Self, String> {
        ensure_secure_dir(home_dir).map_err(|e| e.to_string())?;
        let token_path = home_dir.join("tokens.json");
        if !token_path.exists() {
            let store = TokenStoreFile {
                version: 1,
                tokens: BTreeMap::new(),
            };
            let bytes = serde_json::to_vec_pretty(&store).map_err(|e| e.to_string())?;
            atomic_write_secret(&token_path, &bytes).map_err(|e| e.to_string())?;
            let sig = Self::stat_sig(&token_path);
            return Ok(Self {
                token_path,
                cache: Mutex::new(TokenCache {
                    sig,
                    records: BTreeMap::new(),
                }),
            });
        }
        let (sig, tokens) = Self::read_store_from_disk(&token_path)?;
        Ok(Self {
            token_path,
            cache: Mutex::new(TokenCache {
                sig: Some(sig),
                records: tokens,
            }),
        })
    }

    fn save_locked(&self, guard: &mut TokenCache) -> Result<(), String> {
        let store = TokenStoreFile {
            version: 1,
            tokens: guard.records.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&store).map_err(|e| e.to_string())?;
        atomic_write_secret(&self.token_path, &bytes).map_err(|e| e.to_string())?;
        guard.sig = Self::stat_sig(&self.token_path);
        Ok(())
    }

    pub fn create_token(
        &mut self,
        harness_name: &str,
        principal_id: &str,
        scopes: Vec<String>,
    ) -> Result<(String, String), String> {
        if harness_name.trim().is_empty() || principal_id.trim().is_empty() {
            return Err("harness_name and principal_id must be non-empty".to_string());
        }
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_if_changed_locked(&mut guard, false)?;
        let token_id = format!("tok_{}", rand_hex(6));
        let raw_token = format!("actp_gw_{}", rand_hex(24));
        let rec = TokenRecord {
            token_id: token_id.clone(),
            harness_name: harness_name.trim().to_string(),
            principal_id: principal_id.trim().to_string(),
            token_hash: sha256_hex(&raw_token),
            scopes: if scopes.is_empty() {
                vec!["mcp:native".to_string(), "mcp:compat".to_string()]
            } else {
                scopes
            },
            created_at: now_secs(),
            revoked: false,
        };
        guard.records.insert(token_id.clone(), rec);
        self.save_locked(&mut guard)?;
        Ok((token_id, raw_token))
    }

    pub fn revoke_token(&mut self, token_id: &str) -> Result<bool, String> {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_if_changed_locked(&mut guard, false)?;
        if let Some(rec) = guard.records.get_mut(token_id) {
            rec.revoked = true;
            self.save_locked(&mut guard)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn list_tokens(&self) -> Vec<Value> {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.reload_if_changed_locked(&mut guard, true);
        guard
            .records
            .values()
            .map(|r| {
                json!({
                    "token_id": r.token_id,
                    "harness_name": r.harness_name,
                    "principal_id": r.principal_id,
                    "scopes": r.scopes,
                    "created_at": r.created_at,
                    "revoked": r.revoked,
                })
            })
            .collect()
    }

    pub fn authenticate_bearer(&self, header: Option<&str>) -> Option<PrincipalContext> {
        let h = header?.trim();
        let (scheme, raw) = h.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("bearer") || raw.trim().is_empty() {
            return None;
        }
        let cand_hash = sha256_hex(raw.trim());
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.reload_if_changed_locked(&mut guard, true);
        let mut matched: Option<&TokenRecord> = None;
        for rec in guard.records.values() {
            if ct_eq(&cand_hash, &rec.token_hash) {
                matched = Some(rec);
            }
        }
        let rec = matched?;
        if rec.revoked {
            return None;
        }
        Some(PrincipalContext {
            token_id: rec.token_id.clone(),
            harness_name: rec.harness_name.clone(),
            principal_id: rec.principal_id.clone(),
            scopes: rec.scopes.clone(),
        })
    }
}

pub fn validate_host_header(host: Option<&str>) -> bool {
    let Some(raw) = host else { return false };
    let h = raw.trim().to_ascii_lowercase();
    if h.is_empty() || h.contains('@') || h.contains('/') || h.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    let (hostname, port_opt) = if h.starts_with('[') {
        let Some(end) = h.find(']') else { return false };
        let host_part = &h[..=end];
        let rest = &h[end + 1..];
        if rest.is_empty() {
            (host_part, None)
        } else if let Some(p) = rest.strip_prefix(':') {
            (host_part, Some(p))
        } else {
            return false;
        }
    } else if let Some((host_part, p)) = h.split_once(':') {
        (host_part, Some(p))
    } else {
        (h.as_str(), None)
    };
    if let Some(p) = port_opt {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(port_num) = p.parse::<u16>() else { return false };
        if port_num == 0 {
            return false;
        }
    }
    matches!(hostname, "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

pub fn validate_origin_header(origin: Option<&str>) -> bool {
    let Some(raw) = origin else { return true };
    let o = raw.trim();
    if o.is_empty() {
        return true;
    }
    if o == "*" || o.eq_ignore_ascii_case("null") || o.contains('@') || o.contains('?') || o.contains('#') {
        return false;
    }
    let rest = if let Some(r) = o.strip_prefix("http://") {
        r
    } else if let Some(r) = o.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    let host_port = rest.strip_suffix('/').unwrap_or(rest);
    if host_port.contains('/') {
        return false;
    }
    validate_host_header(Some(host_port))
}

// --- Persistent SQLite Registry & Atomic Approval Queue ---

pub struct GatewayRegistry {
    conn: Connection,
}

impl GatewayRegistry {
    pub fn open(home_dir: &Path) -> Result<Self, String> {
        ensure_secure_dir(home_dir).map_err(|e| e.to_string())?;
        let db_path = home_dir.join("registry.db");
        let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            if db_path.exists() {
                let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
            }
        }
        conn.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS sources (
                source_id TEXT PRIMARY KEY,
                name TEXT UNIQUE NOT NULL,
                transport TEXT NOT NULL,
                endpoint_url TEXT,
                command_json TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                last_sync_rev INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS tools (
                tool_name TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                namespace TEXT NOT NULL,
                raw_name TEXT NOT NULL,
                summary TEXT NOT NULL,
                input_schema_json TEXT NOT NULL,
                schema_fingerprint TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                integrity_level TEXT NOT NULL,
                untrusted_metadata INTEGER NOT NULL DEFAULT 1,
                added_rev INTEGER NOT NULL,
                updated_rev INTEGER NOT NULL,
                deleted INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS revisions (
                rev INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                change_type TEXT NOT NULL,
                summary_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                principal_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                canonical_args_hash TEXT NOT NULL,
                canonical_args_json TEXT NOT NULL,
                schema_fingerprint TEXT NOT NULL,
                policy_revision TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                decided_at REAL,
                decided_by TEXT,
                result_json TEXT,
                error_text TEXT
            );
            CREATE TABLE IF NOT EXISTS execution_journal (
                journal_id TEXT PRIMARY KEY,
                approval_id TEXT,
                principal_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                canonical_args_hash TEXT NOT NULL,
                state TEXT NOT NULL,
                started_at REAL NOT NULL,
                finished_at REAL,
                note TEXT
            );
            "#,
        )
        .map_err(|e| e.to_string())?;
        Ok(Self { conn })
    }

    pub fn current_revision(&self) -> i64 {
        self.conn
            .query_row("SELECT COALESCE(MAX(rev), 0) FROM revisions", [], |r| r.get(0))
            .unwrap_or(0)
    }

    pub fn create_approval(
        &self,
        principal_id: &str,
        session_id: &str,
        source_id: &str,
        tool_name: &str,
        canonical_args_json: &str,
        schema_fingerprint: &str,
        policy_revision: &str,
        ttl_sec: f64,
    ) -> Result<String, String> {
        if !ttl_sec.is_finite() || ttl_sec <= 0.0 {
            return Err(format!("Invalid approval ttl_sec: {ttl_sec}"));
        }
        let now = now_secs();
        let args_hash = sha256_hex(canonical_args_json);
        let approval_id = format!("apr_{}", rand_hex(6));
        self.conn
            .execute(
                r#"INSERT INTO approvals(
                    approval_id, principal_id, session_id, source_id, tool_name,
                    canonical_args_hash, canonical_args_json, schema_fingerprint,
                    policy_revision, status, created_at, expires_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'PENDING', ?10, ?11)"#,
                params![
                    approval_id,
                    principal_id,
                    session_id,
                    source_id,
                    tool_name,
                    args_hash,
                    canonical_args_json,
                    schema_fingerprint,
                    policy_revision,
                    now,
                    now + ttl_sec
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(approval_id)
    }

    pub fn approve(&self, approval_id: &str) -> Result<bool, String> {
        let now = now_secs();
        let changed = self
            .conn
            .execute(
                "UPDATE approvals SET status='APPROVED', decided_at=?1, decided_by='local_user' WHERE approval_id=?2 AND status='PENDING' AND expires_at > ?1",
                params![now, approval_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(changed > 0)
    }

    pub fn reject(&self, approval_id: &str) -> Result<bool, String> {
        let now = now_secs();
        let changed = self
            .conn
            .execute(
                "UPDATE approvals SET status='REJECTED', decided_at=?1, decided_by='local_user' WHERE approval_id=?2 AND status='PENDING'",
                params![now, approval_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(changed > 0)
    }

    pub fn claim_approved(
        &self,
        principal_id: &str,
        session_id: &str,
        source_id: &str,
        tool_name: &str,
        canonical_args_json: &str,
        schema_fingerprint: &str,
        policy_revision: &str,
    ) -> Result<Option<(String, String)>, String> {
        let now = now_secs();
        let args_hash = sha256_hex(canonical_args_json);
        self.conn
            .execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| e.to_string())?;
        let found: Option<String> = self
            .conn
            .query_row(
                r#"SELECT approval_id FROM approvals
                   WHERE principal_id=?1 AND session_id=?2 AND source_id=?3 AND tool_name=?4
                     AND canonical_args_hash=?5 AND schema_fingerprint=?6 AND policy_revision=?7
                     AND status='APPROVED' AND expires_at > ?8
                   ORDER BY decided_at ASC LIMIT 1"#,
                params![
                    principal_id,
                    session_id,
                    source_id,
                    tool_name,
                    args_hash,
                    schema_fingerprint,
                    policy_revision,
                    now
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let Some(aid) = found else {
            let _ = self.conn.execute_batch("ROLLBACK;");
            return Ok(None);
        };
        let jid = format!("jrn_{}", rand_hex(6));
        self.conn
            .execute(
                "UPDATE approvals SET status='EXECUTING' WHERE approval_id=?1 AND status='APPROVED'",
                params![aid],
            )
            .map_err(|e| e.to_string())?;
        self.conn
            .execute(
                r#"INSERT INTO execution_journal(journal_id, approval_id, principal_id, session_id, tool_name, canonical_args_hash, state, started_at)
                   VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'EXECUTING', ?7)"#,
                params![jid, aid, principal_id, session_id, tool_name, args_hash, now],
            )
            .map_err(|e| e.to_string())?;
        self.conn
            .execute_batch("COMMIT;")
            .map_err(|e| e.to_string())?;
        Ok(Some((aid, jid)))
    }

    pub fn complete_execution(
        &self,
        approval_id: &str,
        journal_id: &str,
        final_status: &str,
        note: Option<&str>,
    ) -> Result<(), String> {
        if !matches!(final_status, "CONSUMED" | "FAILED" | "UNKNOWN") {
            return Err(format!("Invalid final approval state: {final_status}"));
        }
        let now = now_secs();
        self.conn
            .execute(
                "UPDATE approvals SET status=?1, error_text=?2 WHERE approval_id=?3",
                params![final_status, note, approval_id],
            )
            .map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "UPDATE execution_journal SET state=?1, finished_at=?2, note=?3 WHERE journal_id=?4",
                params![final_status, now, note, journal_id],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn approval_status(&self, approval_id: &str) -> Option<String> {
        self.conn
            .query_row(
                "SELECT status FROM approvals WHERE approval_id=?1",
                params![approval_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn list_approvals(&self) -> Vec<Value> {
        let mut stmt = match self.conn.prepare(
            "SELECT approval_id, principal_id, tool_name, status, created_at, expires_at FROM approvals ORDER BY created_at DESC",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let rows = stmt
            .query_map([], |r| {
                Ok(json!({
                    "approval_id": r.get::<_, String>(0)?,
                    "principal_id": r.get::<_, String>(1)?,
                    "tool_name": r.get::<_, String>(2)?,
                    "status": r.get::<_, String>(3)?,
                    "created_at": r.get::<_, f64>(4)?,
                    "expires_at": r.get::<_, f64>(5)?,
                }))
            })
            .ok();
        rows.map(|iter| iter.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    pub fn integrity_check(&self) -> String {
        self.conn
            .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .unwrap_or_else(|e| format!("error: {e}"))
    }
}

// --- Dual-Era MCP JSON-RPC Engine & Loopback HTTP Server ---

type NativeSession = (String, String, String);

fn native_key(principal: &PrincipalContext) -> NativeSession {
    (principal.principal_id.clone(), principal.harness_name.clone(), principal.token_id.clone())
}

pub struct GatewayState {
    native: Mutex<BTreeMap<NativeSession, Arc<ACTPBroker>>>,
    pub home_dir: PathBuf,
    pub keyring: KeyRing,
    pub tokens: TokenManager,
    pub registry: GatewayRegistry,
}

impl GatewayState {
    pub fn open(home_dir: &Path) -> Result<Self, String> {
        Ok(Self {
            home_dir: home_dir.to_path_buf(),
            keyring: KeyRing::load_or_init(home_dir)?,
            tokens: TokenManager::load_or_init(home_dir)?,
            registry: GatewayRegistry::open(home_dir)?,
            native: Mutex::new(BTreeMap::new()),
        })
    }

    /// Install a host-configured tool set for one native client. Replacing the broker
    /// starts a new session, so handles from the old one do not carry over.
    pub fn install_native_broker(
        &mut self, principal: &PrincipalContext, broker: ACTPBroker,
    ) -> Result<(), String> {
        if broker.caller_principal != principal.principal_id {
            return Err("Native broker principal mismatch".into());
        }
        self.native.get_mut().unwrap().insert(native_key(principal), Arc::new(broker));
        Ok(())
    }

    pub fn close_native_session(&mut self, principal: &PrincipalContext) {
        self.native.get_mut().unwrap().remove(&native_key(principal));
    }

    fn native_broker(&self, principal: &PrincipalContext) -> Option<Arc<ACTPBroker>> {
        let mut sessions = self.native.lock().unwrap();
        let key = native_key(principal);
        if let Some(broker) = sessions.get(&key) {
            return Some(Arc::clone(broker));
        }
        // Do not evict a live session or lose references silently.
        if sessions.len() >= 128 {
            return None;
        }
        let broker = Arc::new(ACTPBroker::new(&principal.principal_id));
        sessions.insert(key, Arc::clone(&broker));
        Some(broker)
    }

    pub fn handle_jsonrpc(
        &self,
        mode: &str,
        principal: &PrincipalContext,
        req: &Value,
        header_proto_ver: Option<&str>,
        header_method: Option<&str>,
        header_name: Option<&str>,
    ) -> (u16, Option<Value>) {
        let Some(obj) = req.as_object() else {
            return (400, Some(jsonrpc_err(Value::Null, -32600, "Invalid JSON-RPC request")));
        };
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return (400, Some(jsonrpc_err(Value::Null, -32600, "Invalid JSON-RPC version")));
        }
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return (400, Some(jsonrpc_err(Value::Null, -32600, "Missing method")));
        };
        let req_id = obj.get("id").cloned();
        let params = obj.get("params").and_then(Value::as_object);
        let meta = params
            .and_then(|p| p.get("_meta"))
            .and_then(Value::as_object);
        let meta_ver = meta
            .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
            .and_then(Value::as_str);

        if let Some(hv) = header_proto_ver {
            if !SUPPORTED_MCP_VERSIONS.contains(&hv) {
                return (
                    400,
                    Some(jsonrpc_err_data(
                        req_id.unwrap_or(Value::Null),
                        -32022,
                        "Unsupported protocol version",
                        json!({"supported": SUPPORTED_MCP_VERSIONS, "requested": hv}),
                    )),
                );
            }
            if let Some(mv) = meta_ver {
                if mv != hv {
                    return (
                        400,
                        Some(jsonrpc_err(
                            req_id.unwrap_or(Value::Null),
                            -32023,
                            "HeaderMismatch: MCP-Protocol-Version does not match _meta",
                        )),
                    );
                }
            }
        }
        if let Some(hm) = header_method {
            if hm != method {
                return (
                    400,
                    Some(jsonrpc_err(
                        req_id.unwrap_or(Value::Null),
                        -32023,
                        "HeaderMismatch: Mcp-Method does not match JSON-RPC method",
                    )),
                );
            }
        }
        if let Some(hn) = header_name {
            if method == "tools/call" {
                let pname = params.and_then(|p| p.get("name")).and_then(Value::as_str).unwrap_or("");
                if pname != hn {
                    return (
                        400,
                        Some(jsonrpc_err(
                            req_id.unwrap_or(Value::Null),
                            -32023,
                            "HeaderMismatch: Mcp-Name does not match params.name",
                        )),
                    );
                }
            }
        }

        let Some(id) = req_id else {
            return (202, None);
        };

        let proto = meta_ver.or(header_proto_ver).unwrap_or(MODERN_MCP_VERSION);

        match method {
            "server/discover" => (
                200,
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "supportedVersions": SUPPORTED_MCP_VERSIONS,
                        "protocolVersion": MODERN_MCP_VERSION,
                        "serverInfo": {"name": "actp-rs-gateway", "version": env!("CARGO_PKG_VERSION")},
                        "capabilities": {"tools": {"listChanged": false}},
                        "mode": mode
                    }
                })),
            ),
            "initialize" => {
                let req_v = params
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str)
                    .unwrap_or(LEGACY_MCP_VERSION);
                let negotiated = if SUPPORTED_MCP_VERSIONS.contains(&req_v) {
                    req_v
                } else {
                    LEGACY_MCP_VERSION
                };
                (
                    200,
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": negotiated,
                            "capabilities": {"tools": {"listChanged": false}},
                            "serverInfo": {"name": "actp-rs-gateway", "version": env!("CARGO_PKG_VERSION")}
                        }
                    })),
                )
            }
            "tools/list" => {
                if mode == "native" {
                    if !principal.scopes.iter().any(|s| s == "mcp:native") {
                        return (403, Some(jsonrpc_err(id, -32001, "Token lacks mcp:native scope")));
                    }
                    (
                        200,
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "_meta": {"io.modelcontextprotocol/protocolVersion": proto},
                                "tools": [
                                    {"name": "actp.find", "description": "Discover tools in the current broker", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "detail": {"enum":["catalog","compact","full"]}, "k": {"type":"integer","minimum":1,"maximum":100}}}},
                                    {"name": "actp.run", "description": "Execute ACTP-IR plan with Dual-Lattice IFC and CAS", "inputSchema": {"type": "object", "properties": {"plan": {"type": "string"}}, "required": ["plan"]}}
                                ]
                            }
                        })),
                    )
                } else {
                    if !principal.scopes.iter().any(|s| s == "mcp:compat") {
                        return (403, Some(jsonrpc_err(id, -32001, "Token lacks mcp:compat scope")));
                    }
                    (
                        200,
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "_meta": {"io.modelcontextprotocol/protocolVersion": proto},
                                "tools": []
                            }
                        })),
                    )
                }
            }
            "tools/call" => {
                let tname = params.and_then(|p| p.get("name")).and_then(Value::as_str).unwrap_or("");
                let targs = params.and_then(|p| p.get("arguments")).cloned().unwrap_or_else(|| json!({}));
                if mode == "native" && matches!(tname, "actp.run" | "actp.find") {
                    if !principal.scopes.iter().any(|s| s == "mcp:native") {
                        return (403, Some(jsonrpc_err(id, -32001, "Native scope required.")));
                    }
                    let Some(broker) = self.native_broker(principal) else {
                        return (503, Some(jsonrpc_err(id, -32000, "Native session limit reached.")));
                    };
                    let (payload, is_error) = if tname == "actp.run" {
                        let Some(plan) = targs.get("plan").and_then(Value::as_str) else {
                            return (400, Some(jsonrpc_err(id, -32602, "Expected a string plan.")));
                        };
                        let out = broker.run(plan);
                        (json!(&out), !out.ok)
                    } else {
                        let query = targs.get("query").map_or(Some("*"), Value::as_str);
                        let detail = targs.get("detail").map_or(Some("compact"), Value::as_str);
                        let k = targs.get("k").map_or(Some(10), Value::as_u64);
                        let (Some(q), Some(d @ ("compact" | "catalog" | "full")), Some(limit @ 1..=100)) = (query, detail, k) else {
                            return (400, Some(jsonrpc_err(id, -32602, "Invalid discovery arguments.")));
                        };
                        if targs.get("since_rev").is_some() || !targs.is_object() {
                            return (400, Some(jsonrpc_err(id, -32602, "Expected a discovery query.")));
                        }
                        (broker.find(q, d, limit as usize), false)
                    };
                    return (200, Some(json!({
                        "jsonrpc": "2.0", "id": id,
                        "result": {
                            "content": [{"type": "text", "text": payload.to_string()}],
                            "structuredContent": payload,
                            "isError": is_error
                        }
                    })));
                }
                (400, Some(jsonrpc_err(id, -32602, &format!("Unknown tool: {tname}"))))
            }
            _ => (404, Some(jsonrpc_err(id, -32601, &format!("Method not found: {method}")))),
        }
    }
}

fn jsonrpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn jsonrpc_err_data(id: Value, code: i64, message: &str, data: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message, "data": data}})
}

fn write_http_response(stream: &mut TcpStream, status: u16, body: Option<&Value>, extra_hdrs: &[(&str, &str)]) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let payload = body.map(|v| v.to_string()).unwrap_or_default();
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in extra_hdrs {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !payload.is_empty() {
        let _ = stream.write_all(payload.as_bytes());
    }
    let _ = stream.flush();
}

fn handle_http_client(mut stream: TcpStream, state: Arc<Mutex<GatewayState>>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(15)));
    let Ok(cloned) = stream.try_clone() else { return };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        write_http_response(&mut stream, 400, Some(&jsonrpc_err(Value::Null, -32600, "Malformed request line")), &[]);
        return;
    }
    let method = parts[0];
    let path = parts[1];

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let t = line.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if !validate_host_header(headers.get("host").map(String::as_str)) {
        write_http_response(&mut stream, 403, Some(&jsonrpc_err(Value::Null, -32000, "Forbidden: invalid Host header")), &[]);
        return;
    }
    if !validate_origin_header(headers.get("origin").map(String::as_str)) {
        write_http_response(&mut stream, 403, Some(&jsonrpc_err(Value::Null, -32000, "Forbidden: invalid Origin header")), &[]);
        return;
    }

    if method == "GET" && path == "/health" {
        write_http_response(
            &mut stream,
            200,
            Some(&json!({"status": "ok", "service": "actp-rs-gateway", "version": env!("CARGO_PKG_VERSION"), "mcp_version": MODERN_MCP_VERSION})),
            &[],
        );
        return;
    }
    if matches!(method, "GET" | "DELETE" | "OPTIONS") && matches!(path, "/mcp" | "/mcp/compat") {
        write_http_response(&mut stream, 405, None, &[("Allow", "POST")]);
        return;
    }
    if method != "POST" || !matches!(path, "/mcp" | "/mcp/compat") {
        write_http_response(&mut stream, 404, Some(&json!({"error": "Not found"})), &[]);
        return;
    }

    let mode = if path == "/mcp" { "native" } else { "compat" };
    let guard = state.lock().unwrap_or_else(|e| e.into_inner());
    let Some(principal) = guard.tokens.authenticate_bearer(headers.get("authorization").map(String::as_str)) else {
        write_http_response(
            &mut stream,
            401,
            Some(&jsonrpc_err(Value::Null, -32001, "Unauthorized: valid Bearer token required")),
            &[("WWW-Authenticate", "Bearer realm=\"actp-rs-gateway\"")],
        );
        return;
    };

    let Some(proto_hdr) = headers.get("mcp-protocol-version").map(String::as_str) else {
        write_http_response(
            &mut stream,
            400,
            Some(&jsonrpc_err(Value::Null, -32600, "Missing required MCP-Protocol-Version header")),
            &[],
        );
        return;
    };

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if content_len == 0 || content_len > MAX_HTTP_BODY_BYTES {
        let st = if content_len > MAX_HTTP_BODY_BYTES { 413 } else { 400 };
        write_http_response(&mut stream, st, Some(&jsonrpc_err(Value::Null, -32700, "Invalid Content-Length")), &[]);
        return;
    }
    let mut body_buf = vec![0u8; content_len];
    if reader.read_exact(&mut body_buf).is_err() {
        write_http_response(&mut stream, 400, Some(&jsonrpc_err(Value::Null, -32700, "Truncated body")), &[]);
        return;
    }
    let Ok(req_val) = serde_json::from_slice::<Value>(&body_buf) else {
        write_http_response(&mut stream, 400, Some(&jsonrpc_err(Value::Null, -32700, "Invalid JSON")), &[]);
        return;
    };

    let (status, resp) = guard.handle_jsonrpc(
        mode,
        &principal,
        &req_val,
        Some(proto_hdr),
        headers.get("mcp-method").map(String::as_str),
        headers.get("mcp-name").map(String::as_str),
    );
    write_http_response(&mut stream, status, resp.as_ref(), &[]);
}

pub fn serve_http_loopback(state: Arc<Mutex<GatewayState>>, host: &str, port: u16) -> std::io::Result<()> {
    let listener = TcpListener::bind((host, port))?;
    eprintln!("[actp-rs-gateway] Listening on http://{host}:{port} (/mcp, /mcp/compat)");
    for conn in listener.incoming().flatten() {
        let st = Arc::clone(&state);
        thread::spawn(move || handle_http_client(conn, st));
    }
    Ok(())
}

/// Bind to an ephemeral loopback port and return `(port, JoinHandle)` for tests.
pub fn spawn_http_for_test(state: Arc<Mutex<GatewayState>>) -> std::io::Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let st = Arc::clone(&state);
            thread::spawn(move || handle_http_client(conn, st));
        }
    });
    Ok(port)
}

pub fn run_doctor(home_dir: &Path) -> Value {
    let kr_ok = KeyRing::load_or_init(home_dir).is_ok();
    let tm_ok = TokenManager::load_or_init(home_dir).is_ok();
    let reg_res = GatewayRegistry::open(home_dir);
    let integ = reg_res.as_ref().map(|r| r.integrity_check()).unwrap_or_else(|e| e.clone());
    let ok = kr_ok && tm_ok && integ.eq_ignore_ascii_case("ok");
    json!({
        "ok": ok,
        "home_dir": home_dir.to_string_lossy(),
        "checks": [
            {"check": "keyring_0600", "ok": kr_ok},
            {"check": "tokens_0600", "ok": tm_ok},
            {"check": "registry_integrity", "ok": integ.eq_ignore_ascii_case("ok"), "detail": integ}
        ]
    })
}
