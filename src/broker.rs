mod discovery;
use crate::cas::{scrub_secrets, CASHeap, CasCollection, SQLiteCASBackend};
use crate::error::{ACTPError, ACTPResult};
use crate::ifc::{now_unix_secs, ApprovalToken, IFCLabel, IntegrityLevel, ReaderSet, RiskLevel};
use crate::ir::{
    compile_plan, safe_template_render, validate_safe_regex, CmpOp, Expr, PipeOp, Plan, Pred, Stmt,
    MAX_REGEX_INPUT_CHARS,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type ToolHandler = Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueGuardOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    StartsWith,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValueGuard {
    pub arg: String,
    pub op: ValueGuardOp,
    pub value: Option<Value>,
    pub ref_handle: Option<String>,
    pub ref_key: Option<String>,
}

impl ValueGuard {
    pub fn static_guard(arg: impl Into<String>, op: ValueGuardOp, value: Value) -> Self {
        Self {
            arg: arg.into(),
            op,
            value: Some(value),
            ref_handle: None,
            ref_key: None,
        }
    }

    pub fn ref_guard(
        arg: impl Into<String>,
        op: ValueGuardOp,
        ref_handle: impl Into<String>,
        ref_key: Option<String>,
    ) -> Self {
        Self {
            arg: arg.into(),
            op,
            value: None,
            ref_handle: Some(ref_handle.into()),
            ref_key,
        }
    }
}

#[derive(Clone)]
pub struct ToolSpec {
    pub name: String,
    pub namespace: String,
    pub description: String,
    pub required_args: Vec<String>,
    pub arg_types: HashMap<String, String>,
    pub output_integrity: IntegrityLevel,
    pub output_readers: ReaderSet,
    pub risk: RiskLevel,
    pub egress_principal: String,
    pub handler: ToolHandler,
    pub compensation: Option<ToolHandler>,
    pub value_guards: Vec<ValueGuard>,
}

impl ToolSpec {
    pub fn read_only(
        name: impl Into<String>,
        integrity: IntegrityLevel,
        readers: ReaderSet,
        handler: impl Fn(Value) -> Result<Value, String> + Send + Sync + 'static,
    ) -> Self {
        let full = name.into();
        let ns = full.split('.').next().unwrap_or("default").to_string();
        Self {
            name: full,
            namespace: ns,
            description: String::new(),
            required_args: Vec::new(),
            arg_types: HashMap::new(),
            output_integrity: integrity,
            output_readers: readers,
            risk: RiskLevel::ReadOnly,
            egress_principal: "internal_ops".to_string(),
            handler: Arc::new(handler),
            compensation: None,
            value_guards: Vec::new(),
        }
    }

    pub fn with_value_guards(mut self, guards: Vec<ValueGuard>) -> Self {
        self.value_guards = guards;
        self
    }

    pub fn with_risk(mut self, risk: RiskLevel) -> Self {
        self.risk = risk;
        self
    }

    pub fn with_egress(mut self, principal: impl Into<String>) -> Self {
        self.egress_principal = principal.into();
        self
    }

    pub fn with_arg_schema(mut self, required: Vec<&str>, types: Vec<(&str, &str)>) -> Self {
        self.required_args = required.into_iter().map(String::from).collect();
        self.arg_types = types
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        self
    }

    pub fn with_compensation(
        mut self,
        comp: impl Fn(Value) -> Result<Value, String> + Send + Sync + 'static,
    ) -> Self {
        self.compensation = Some(Arc::new(comp));
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOptions {
    pub approval_tokens: Vec<ApprovalToken>,
    pub idempotency_scope: Option<String>,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            approval_tokens: Vec::new(),
            idempotency_scope: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunOutcome {
    pub ok: bool,
    pub cap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub val: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fp: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_caps: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side_effects: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane_taint: Option<String>,

    pub code: Option<String>,
    pub error: Option<String>,
    pub failed_step_index: Option<usize>,
    pub rolled_back: Vec<String>,
    #[serde(default)]
    pub content_withheld: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reg: Option<String>,
}

struct IdemEntry {
    handle: String,
    value: Value,
    label: IFCLabel,
    expires_at: u64,
}

struct IdemStore {
    entries: HashMap<String, IdemEntry>,
    order: VecDeque<String>,
    key_locks: HashMap<String, Arc<Mutex<()>>>,
}

impl IdemStore {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            key_locks: HashMap::new(),
        }
    }
}

pub struct ACTPBroker {
    pub session_id: String,
    session_secret: Vec<u8>,
    pub caller_principal: String,
    pub max_rows: usize,
    pub max_join_rows: usize,
    pub max_q_entropy_per_call: f64,
    pub max_q_entropy_per_plan: f64,
    pub max_q_entropy_per_session: f64,
    pub plan_timeout: Duration,
    pub max_regex_scan_chars: usize,
    pub max_idempotency_entries: usize,
    pub idempotency_ttl_secs: u64,
    /// When true, idempotency deduplication only runs if `RunOptions::idempotency_scope` is Some.
    /// Useful for interactive GUI/desktop brokers where repeated clicks or keystrokes without an
    /// explicit scope must execute every time. Default: false (strict session-wide dedup).
    pub idempotency_require_scope: bool,
    /// When true, Biba integrity permits Untrusted observation outputs (e.g. AT-SPI trees) to flow
    /// into LowWrite interactive tools while still blocking Untrusted -> HighRisk sinks.
    /// Default: false (strict Biba blocking both LowWrite and HighRisk).
    pub allow_untrusted_low_write: bool,
    /// Raw untrusted output requires an explicit opt-in and taints the session.
    pub withhold_untrusted_output: bool,
    control_tainted: AtomicBool,
    tools: HashMap<String, ToolSpec>,
    heap: Mutex<CASHeap>,
    idem: Mutex<IdemStore>,
    used_nonces: Mutex<HashSet<String>>,
    session_q_bits: Mutex<f64>,
    vault_secrets: Vec<String>,
    pub max_registers: usize,
    pub strict_registers: bool,
    registers: Mutex<RegisterTable>,
}

struct RegisterTable {
    reg_to_handle: Vec<String>,
    handle_to_reg: HashMap<String, String>,
}

impl RegisterTable {
    fn new() -> Self {
        Self {
            reg_to_handle: Vec::new(),
            handle_to_reg: HashMap::new(),
        }
    }
}

impl ACTPBroker {
    pub fn new(caller_principal: impl Into<String>) -> Self {
        let mut secret = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        let mut sid_bytes = [0u8; 6];
        rand::thread_rng().fill_bytes(&mut sid_bytes);
        let session_id = format!("sess_{}", hex::encode(sid_bytes));
        Self::with_config(session_id, secret, caller_principal, 16 * 1024 * 1024, 4 * 1024 * 1024, None)
    }

    pub fn with_config(
        session_id: impl Into<String>,
        session_secret: Vec<u8>,
        caller_principal: impl Into<String>,
        max_ram_bytes: usize,
        max_object_bytes: usize,
        sqlite: Option<Arc<SQLiteCASBackend>>,
    ) -> Self {
        let sid = session_id.into();
        let heap = CASHeap::new(
            sid.clone(),
            session_secret.clone(),
            max_ram_bytes,
            max_object_bytes,
            sqlite,
        );
        Self {
            session_id: sid,
            session_secret,
            caller_principal: caller_principal.into(),
            max_rows: 100_000,
            max_join_rows: 50_000,
            max_q_entropy_per_call: 8.0,
            max_q_entropy_per_plan: 16.0,
            max_q_entropy_per_session: 64.0,
            plan_timeout: Duration::from_secs(5),
            max_regex_scan_chars: 65_536,
            max_idempotency_entries: 1024,
            idempotency_ttl_secs: 3600,
            idempotency_require_scope: false,
            allow_untrusted_low_write: false,
            withhold_untrusted_output: true,
            control_tainted: AtomicBool::new(false),
            tools: HashMap::new(),
            heap: Mutex::new(heap),
            idem: Mutex::new(IdemStore::new()),
            used_nonces: Mutex::new(HashSet::new()),
            session_q_bits: Mutex::new(0.0),
            vault_secrets: Vec::new(),
            max_registers: 256,
            strict_registers: false,
            registers: Mutex::new(RegisterTable::new()),
        }
    }

    pub fn allocate_register(&self, handle: &str) -> ACTPResult<String> {
        self.heap.lock().unwrap().verify_handle(handle)?;
        let mut tbl = self.registers.lock().unwrap();
        if let Some(existing) = tbl.handle_to_reg.get(handle) {
            return Ok(existing.clone());
        }
        if tbl.reg_to_handle.len() >= self.max_registers {
            return Err(ACTPError::new(
                "REGISTER_LIMIT_EXCEEDED",
                format!(
                    "Session register limit ({}) exhausted; silent eviction is disallowed.",
                    self.max_registers
                ),
            ));
        }
        let idx = tbl.reg_to_handle.len();
        let reg = format!("${idx}");
        tbl.reg_to_handle.push(handle.to_string());
        tbl.handle_to_reg.insert(handle.to_string(), reg.clone());
        Ok(reg)
    }

    fn bind_register_for_response(&self, handle: &str) -> ACTPResult<Option<String>> {
        let mut tbl = self.registers.lock().unwrap();
        if let Some(existing) = tbl.handle_to_reg.get(handle) {
            return Ok(Some(existing.clone()));
        }
        if tbl.reg_to_handle.len() >= self.max_registers {
            if self.strict_registers {
                return Err(ACTPError::new(
                    "REGISTER_LIMIT_EXCEEDED",
                    format!(
                        "Session register limit ({}) exhausted; silent eviction is disallowed.",
                        self.max_registers
                    ),
                ));
            }
            return Ok(None);
        }
        let idx = tbl.reg_to_handle.len();
        let reg = format!("${idx}");
        tbl.reg_to_handle.push(handle.to_string());
        tbl.handle_to_reg.insert(handle.to_string(), reg.clone());
        Ok(Some(reg))
    }

    pub fn resolve_handle(&self, reference: &str) -> ACTPResult<String> {
        if let Some(rest) = reference.strip_prefix('$') {
            if rest.is_empty()
                || (rest.len() > 1 && rest.starts_with('0'))
                || !rest.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(ACTPError::preflight(
                    "CAP_FORGERY_DETECTED",
                    format!("Malformed session register alias '{reference}'."),
                ));
            }
            let idx: usize = rest.parse().map_err(|_| {
                ACTPError::preflight(
                    "CAP_FORGERY_DETECTED",
                    format!("Invalid session register alias '{reference}'."),
                )
            })?;
            let handle = {
                let tbl = self.registers.lock().unwrap();
                if idx >= self.max_registers || idx >= tbl.reg_to_handle.len() {
                    return Err(ACTPError::preflight(
                        "CAP_FORGERY_DETECTED",
                        format!("Session register '{reference}' is unallocated or out of bounds."),
                    ));
                }
                tbl.reg_to_handle[idx].clone()
            };
            self.heap.lock().unwrap().verify_handle(&handle)?;
            return Ok(handle);
        }
        self.heap.lock().unwrap().verify_handle(reference)?;
        Ok(reference.to_string())
    }

    fn evaluate_value_guards(&self, spec: &ToolSpec, args_val: &Value) -> ACTPResult<()> {
        let obj = args_val
            .as_object()
            .ok_or_else(|| ACTPError::new("VALUE_GUARD_VIOLATION", "Tool args must be JSON object."))?;
        for guard in &spec.value_guards {
            let lhs = obj.get(&guard.arg).ok_or_else(|| {
                ACTPError::new(
                    "VALUE_GUARD_VIOLATION",
                    format!("ValueGuard target arg '{}' missing in call to '{}'.", guard.arg, spec.name),
                )
            })?;
            let rhs: Value = if let Some(ref rh) = guard.ref_handle {
                let resolved = self.resolve_handle(rh)?;
                let (val, lbl) = self.heap.lock().unwrap().get(&resolved)?;
                if lbl.integrity != IntegrityLevel::Trusted {
                    return Err(ACTPError::new(
                        "GUARD_UNTRUSTED_REF",
                        format!(
                            "ValueGuard RHS reference '{}' on '{}' must be Trusted (got {:?}).",
                            rh, spec.name, lbl.integrity
                        ),
                    ));
                }
                if !lbl.readers.allows(&spec.egress_principal) || !lbl.readers.allows(&self.caller_principal) {
                    return Err(ACTPError::new(
                        "IFC_CONFIDENTIALITY_BLOCK",
                        format!(
                            "ValueGuard RHS reference '{}' on '{}' blocked to prevent readers oracle leak.",
                            rh, spec.name
                        ),
                    ));
                }
                if let Some(ref rk) = guard.ref_key {
                    match &val {
                        Value::Object(m) => m.get(rk).cloned().ok_or_else(|| {
                            ACTPError::new(
                                "VALUE_GUARD_VIOLATION",
                                format!("ValueGuard ref_key '{rk}' not found in Trusted reference '{rh}'."),
                            )
                        })?,
                        Value::Array(rows) if rows.iter().all(|r| r.is_object()) => {
                            let projected: Vec<Value> = rows
                                .iter()
                                .filter_map(|r| r.as_object().and_then(|m| m.get(rk)).cloned())
                                .collect();
                            Value::Array(projected)
                        }
                        _ => {
                            return Err(ACTPError::new(
                                "VALUE_GUARD_VIOLATION",
                                format!("ValueGuard ref_key '{rk}' requires a Trusted object or table (array of objects)."),
                            ));
                        }
                    }
                } else {
                    val
                }
            } else {
                guard.value.clone().unwrap_or(Value::Null)
            };
            if !eval_value_guard_pred(guard, lhs, &rhs)? {
                return Err(ACTPError::new(
                    "VALUE_GUARD_VIOLATION",
                    format!("ValueGuard failed on '{}.{}' ({:?}).", spec.name, guard.arg, guard.op),
                ));
            }
        }
        Ok(())
    }

    pub fn is_valid_tool_name(name: &str) -> bool {
        let Some((ns, tool)) = name.split_once('.') else {
            return false;
        };
        if tool.contains('.') {
            return false;
        }
        let valid_ident = |s: &str| {
            let mut chars = s.chars();
            match chars.next() {
                Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
                }
                _ => false,
            }
        };
        !ns.eq_ignore_ascii_case("actp") && valid_ident(ns) && valid_ident(tool)
    }

    pub fn try_register_tool(&mut self, spec: ToolSpec, allow_overwrite: bool) -> Result<(), ACTPError> {
        if !Self::is_valid_tool_name(&spec.name) {
            return Err(ACTPError::new(
                "INVALID_TOOL_NAME",
                format!("Invalid tool name '{}': must match 'namespace.tool' using valid identifiers.", spec.name),
            ));
        }
        if self.tools.contains_key(&spec.name) && !allow_overwrite {
            return Err(ACTPError::new(
                "TOOL_COLLISION",
                format!("Tool '{}' is already registered. Pass allow_overwrite=true to replace it.", spec.name),
            ));
        }
        self.tools.insert(spec.name.clone(), spec);
        Ok(())
    }

    pub fn register_tool(&mut self, spec: ToolSpec) {
        self.tools.insert(spec.name.clone(), spec);
    }

    pub fn register_vault_secret(&mut self, secret: impl Into<String>) {
        let s = secret.into();
        if !s.is_empty() {
            self.vault_secrets.push(s);
        }
    }

    pub fn set_eager_persist(&self, enabled: bool) {
        self.heap.lock().unwrap().eager_persist = enabled;
    }

    pub fn cas_stats(&self) -> (usize, usize, usize) {
        let h = self.heap.lock().unwrap();
        (h.current_ram_bytes(), h.spill_events, h.dedup_hits)
    }

    pub fn idem_len(&self) -> usize {
        self.idem.lock().unwrap().entries.len()
    }

    pub fn mint_approval(&self, tool_name: &str, plan_src: &str, nonce: &str, ttl_secs: u64) -> ApprovalToken {
        let ph = plan_hash(plan_src);
        ApprovalToken::mint(&self.session_secret, &self.session_id, tool_name, &ph, nonce, ttl_secs)
    }

    pub fn put_handle(&self, value: Value, label: IFCLabel, pin: bool) -> ACTPResult<String> {
        self.heap.lock().unwrap().put(value, label, pin)
    }

    pub fn get_handle(&self, handle: &str) -> ACTPResult<(Value, IFCLabel)> {
        self.heap.lock().unwrap().get(handle)
    }

    pub fn run(&self, plan_src: &str) -> RunOutcome {
        self.run_with_options(plan_src, RunOptions::default())
    }

    pub fn run_with_options(&self, plan_src: &str, opts: RunOptions) -> RunOutcome {
        let start = Instant::now();
        let plan = match compile_plan(plan_src) {
            Ok(p) => p,
            Err(e) => {
                return RunOutcome {
                    ok: false,
                    cap: None,
                    val: None,
                    code: Some(e.code),
                    error: Some(e.message),
                    failed_step_index: None,
                    stage: Some("preflight".into()),
                    side_effects: Some(0),
                    ..Default::default()
                }
            }
        };

        let p_hash = plan_hash(plan_src);

        // Static pre-flight Dual-Lattice IFC + approval check
        if let Err(e) = self.preflight_plan(&plan, &p_hash, &opts.approval_tokens) {
            return RunOutcome {
                ok: false,
                cap: None,
                val: None,
                code: Some(e.code),
                error: Some(e.message),
                failed_step_index: None,
                stage: Some("preflight".into()),
                side_effects: Some(0),
                ..Default::default()
            };
        }

        let mut env_vals: HashMap<String, (String, Value, IFCLabel)> = HashMap::new();
        let mut saga_log: Vec<(String, Value, ToolHandler)> = Vec::new();
        let mut regex_chars_scanned = 0usize;
        let mut plan_q_bits = 0.0f64;

        for (step_idx, stmt) in plan.steps.iter().enumerate() {
            if start.elapsed() > self.plan_timeout {
                let rb = self.rollback_saga(&mut saga_log);
                return RunOutcome {
                    ok: false,
                    cap: None,
                    val: None,
                    code: Some("EXECUTION_TIMEOUT".to_string()),
                    error: Some(format!("Plan execution exceeded {:?} timeout.", self.plan_timeout)),
                    failed_step_index: Some(step_idx),
                    rolled_back: rb,
                    stage: Some("runtime".into()),
                    ..Default::default()
                };
            }

            let pc_label = IFCLabel::trusted_public();
            match stmt {
                Stmt::Assign { name, expr } => {
                    match self.eval_expr(
                        expr,
                        &env_vals,
                        &pc_label,
                        &opts,
                        &mut saga_log,
                        &mut regex_chars_scanned,
                        &mut plan_q_bits,
                        start,
                    ) {
                        Ok((cap, val, lbl)) => {
                            env_vals.insert(name.clone(), (cap, val, lbl));
                        }
                        Err(e) => {
                            let rb = self.rollback_saga(&mut saga_log);
                            if e.code == "IFC_REDACTED_RUNTIME_ERROR" {
                                return RunOutcome {
                                    ok: false,
                                    cap: None,
                                    val: None,
                                    code: Some(e.code),
                                    error: Some(e.message),
                                    failed_step_index: None, // Redacted to prevent error-oracle leakage
                                    rolled_back: rb,
                                    stage: Some("runtime".into()),
                                    ..Default::default()
                                };
                            }
                            return RunOutcome {
                                ok: false,
                                cap: None,
                                val: None,
                                code: Some(e.code),
                                error: Some(e.message),
                                failed_step_index: Some(step_idx),
                                rolled_back: rb,
                                stage: Some("runtime".into()),
                                ..Default::default()
                            };
                        }
                    }
                }
                Stmt::Return(expr) => {
                    match self.eval_expr(
                        expr,
                        &env_vals,
                        &pc_label,
                        &opts,
                        &mut saga_log,
                        &mut regex_chars_scanned,
                        &mut plan_q_bits,
                        start,
                    ) {
                        Ok((cap, val, lbl)) => {
                            // Output confidentiality gate: caller_principal must be in readers
                            if !lbl.readers.allows(&self.caller_principal) {
                                let rb = self.rollback_saga(&mut saga_log);
                                return RunOutcome {
                                    ok: false,
                                    cap: None,
                                    val: None,
                                    code: Some("IFC_TERMINAL_CONFIDENTIALITY_BLOCK".to_string()),
                                    error: Some(format!(
                                        "Caller '{}' is not authorized to read restricted output.",
                                        self.caller_principal
                                    )),
                                    failed_step_index: Some(step_idx),
                                    rolled_back: rb,
                                    stage: Some("runtime".into()),
                                    ..Default::default()
                                };
                            }
                            // Enforce max_rows even on direct return without pipe
                            if let Value::Array(ref arr) = val {
                                if arr.len() > self.max_rows {
                                    let rb = self.rollback_saga(&mut saga_log);
                                    return RunOutcome {
                                        ok: false,
                                        cap: None,
                                        val: None,
                                        code: Some("BUDGET_EXCEEDED".to_string()),
                                        error: Some(format!(
                                            "Returned row count {} exceeds max_rows {}.",
                                            arr.len(),
                                            self.max_rows
                                        )),
                                        failed_step_index: Some(step_idx),
                                        rolled_back: rb,
                                        stage: Some("runtime".into()),
                                        ..Default::default()
                                    };
                                }
                            }
                            let reg_alias = match self.bind_register_for_response(&cap) {
                                Ok(r) => r,
                                Err(e) => {
                                    let rb = self.rollback_saga(&mut saga_log);
                                    return RunOutcome {
                                        ok: false,
                                        cap: None,
                                        val: None,
                                        code: Some(e.code),
                                        error: Some(e.message),
                                        failed_step_index: Some(step_idx),
                                        rolled_back: rb,
                                        stage: Some("runtime".into()),
                                        ..Default::default()
                                    };
                                }
                            };
                            let untrusted = lbl.integrity == IntegrityLevel::Untrusted;
                            if untrusted && self.withhold_untrusted_output {
                                let fp = withheld_fingerprint(&cap, &val, &lbl.readers);
                                return RunOutcome {
                                    ok: true, cap: Some(cap), content_withheld: true,
                                    mode: Some("ref".into()), fp: Some(fp), reg: reg_alias,
                                    ..Default::default()
                                };
                            }
                            if untrusted {
                                self.control_tainted.store(true, Ordering::SeqCst);
                            }
                            return RunOutcome {
                                ok: true, cap: Some(cap), reg: reg_alias,
                                val: Some(scrub_secrets(&val, &self.vault_secrets)),
                                mode: untrusted.then(|| "raw_tainted_return".into()),
                                control_plane_taint: untrusted.then(|| "UNTRUSTED".into()),
                                ..Default::default()
                            };
                        }
                        Err(e) => {
                            let rb = self.rollback_saga(&mut saga_log);
                            if e.code == "IFC_REDACTED_RUNTIME_ERROR" {
                                return RunOutcome {
                                    ok: false,
                                    cap: None,
                                    val: None,
                                    code: Some(e.code),
                                    error: Some(e.message),
                                    failed_step_index: None,
                                    rolled_back: rb,
                                    stage: Some("runtime".into()),
                                    ..Default::default()
                                };
                            }
                            return RunOutcome {
                                ok: false,
                                cap: None,
                                val: None,
                                code: Some(e.code),
                                error: Some(e.message),
                                failed_step_index: Some(step_idx),
                                rolled_back: rb,
                                stage: Some("runtime".into()),
                                ..Default::default()
                            };
                        }
                    }
                }
            }
        }

        // A named final assignment publishes only readable capabilities.
        let completed_caps = env_vals.into_iter()
            .filter(|(_, (_, _, label))| label.readers.allows(&self.caller_principal))
            .map(|(name, (handle, _, _))| (name, handle))
            .collect();
        RunOutcome { ok: true, completed_caps: Some(completed_caps), ..Default::default() }
    }

    fn rollback_saga(&self, saga_log: &mut Vec<(String, Value, ToolHandler)>) -> Vec<String> {
        let mut rolled = Vec::new();
        while let Some((tool_name, args, comp)) = saga_log.pop() {
            let _ = comp(args);
            rolled.push(tool_name);
        }
        rolled
    }

    fn preflight_plan(&self, plan: &Plan, p_hash: &str, tokens: &[ApprovalToken]) -> ACTPResult<()> {
        let mut env_labels: HashMap<String, IFCLabel> = HashMap::new();
        let mut pending_nonces: Vec<String> = Vec::new();
        let pc = IFCLabel::trusted_public();
        for stmt in &plan.steps {
            match stmt {
                Stmt::Assign { name, expr } => {
                    let lbl = self.preflight_expr(expr, &env_labels, &pc, p_hash, tokens, &mut pending_nonces)?;
                    env_labels.insert(name.clone(), lbl);
                }
                Stmt::Return(expr) => {
                    let _ = self.preflight_expr(expr, &env_labels, &pc, p_hash, tokens, &mut pending_nonces)?;
                }
            }
        }
        if !pending_nonces.is_empty() {
            let mut used = self.used_nonces.lock().unwrap();
            for n in &pending_nonces {
                if used.contains(n) {
                    return Err(ACTPError::preflight("APPROVAL_REQUIRED", "Approval token nonce already consumed."));
                }
            }
            for n in pending_nonces {
                used.insert(n);
            }
        }
        Ok(())
    }

    fn preflight_expr(
        &self,
        expr: &Expr,
        env: &HashMap<String, IFCLabel>,
        pc: &IFCLabel,
        p_hash: &str,
        tokens: &[ApprovalToken],
        pending_nonces: &mut Vec<String>,
    ) -> ACTPResult<IFCLabel> {
        match expr {
            Expr::Literal(_) => Ok(pc.clone()),
            Expr::Var(name) => env
                .get(name)
                .map(|l| l.join(pc))
                .ok_or_else(|| ACTPError::preflight("UNDEFINED_VAR", format!("Undefined variable '{name}'."))),
            Expr::ToolCall { namespace, tool, kwargs } => {
                let full = format!("{namespace}.{tool}");
                let spec = self
                    .tools
                    .get(&full)
                    .ok_or_else(|| ACTPError::preflight("UNKNOWN_TOOL", format!("Unknown tool '{full}'.")))?;
                let mut combined = pc.clone();
                for (_, v_expr) in kwargs {
                    let vl = self.preflight_expr(v_expr, env, pc, p_hash, tokens, pending_nonces)?;
                    combined = combined.join(&vl);
                }
                // 3-Tier Biba Integrity (preserving desktop allow_untrusted_low_write policy):
                // - LowWrite allows Trusted & SanitizedStructural (blocks Untrusted unless allow_untrusted_low_write)
                // - HighRisk requires Trusted (blocks Untrusted AND SanitizedStructural to stop Within-Schema Value Poisoning)
                let guard_eligible = spec.risk == RiskLevel::HighRisk
                    && !spec.value_guards.is_empty()
                    && !self.control_tainted.load(Ordering::SeqCst)
                    && pc.integrity == IntegrityLevel::Trusted
                    && combined.integrity == IntegrityLevel::SanitizedStructural;
                let integrity_violation = match spec.risk {
                    RiskLevel::HighRisk => combined.integrity != IntegrityLevel::Trusted && !guard_eligible,
                    RiskLevel::LowWrite => !self.allow_untrusted_low_write && combined.integrity == IntegrityLevel::Untrusted,
                    RiskLevel::ReadOnly => false,
                };
                if integrity_violation {
                    return Err(ACTPError::preflight(
                        "IFC_INTEGRITY_BLOCK",
                        format!(
                            "{:?} data/PC cannot invoke {:?} tool '{full}'.",
                            combined.integrity, spec.risk
                        ),
                    ));
                }
                // Confidentiality: Restricted data or Restricted PC cannot egress to unauthorized principal
                if !combined.readers.allows(&spec.egress_principal) {
                    return Err(ACTPError::preflight(
                        "IFC_CONFIDENTIALITY_BLOCK",
                        format!(
                            "Restricted data/PC cannot egress to tool '{full}' (principal '{}').",
                            spec.egress_principal
                        ),
                    ));
                }
                // HighRisk tools require valid single-use cryptographic ApprovalToken unless authorized by broker-side ValueGuards
                if spec.risk == RiskLevel::HighRisk && (self.control_tainted.load(Ordering::SeqCst)
                    || spec.value_guards.is_empty() || pc.integrity != IntegrityLevel::Trusted
                    || combined.integrity == IntegrityLevel::Untrusted) {
                    let used = self.used_nonces.lock().unwrap();
                    let found = tokens.iter().find(|t| {
                        !used.contains(&t.nonce)
                            && !pending_nonces.contains(&t.nonce)
                            && t.verify(&self.session_secret, &self.session_id, &full, p_hash)
                    });
                    if let Some(tok) = found {
                        pending_nonces.push(tok.nonce.clone());
                    } else {
                        return Err(ACTPError::preflight(
                            "APPROVAL_REQUIRED",
                            format!("High-risk tool '{full}' requires a valid, unused approval token."),
                        ));
                    }
                }
                let out_lbl = IFCLabel {
                    integrity: spec.output_integrity,
                    readers: spec.output_readers.clone(),
                };
                Ok(out_lbl.join(&combined))
            }
            Expr::Pipe { input, op } => {
                let mut lbl = self.preflight_expr(input, env, pc, p_hash, tokens, pending_nonces)?;
                if let PipeOp::Join { right_var, .. } = op {
                    let rlbl = env.get(right_var).ok_or_else(|| {
                        ACTPError::preflight("UNDEFINED_VAR", format!("Undefined join variable '{right_var}'."))
                    })?;
                    lbl = lbl.join(rlbl);
                }
                Ok(lbl)
            }
            Expr::Branch {
                cond,
                then_expr,
                else_expr,
            } => {
                let cond_lbl = self.preflight_expr(cond, env, pc, p_hash, tokens, pending_nonces)?;
                let branch_pc = pc.join(&cond_lbl);
                let l_then = self.preflight_expr(then_expr, env, &branch_pc, p_hash, tokens, pending_nonces)?;
                let l_else = self.preflight_expr(else_expr, env, &branch_pc, p_hash, tokens, pending_nonces)?;
                Ok(l_then.join(&l_else))
            }
            Expr::Converge {
                init,
                tool_ns,
                tool_name,
                ..
            } => {
                let init_lbl = self.preflight_expr(init, env, pc, p_hash, tokens, pending_nonces)?;
                let full = format!("{tool_ns}.{tool_name}");
                let spec = self
                    .tools
                    .get(&full)
                    .ok_or_else(|| ACTPError::preflight("UNKNOWN_TOOL", format!("Unknown converge tool '{full}'.")))?;
                let loop_pc = pc.join(&init_lbl).join(&IFCLabel {
                    integrity: spec.output_integrity,
                    readers: spec.output_readers.clone(),
                });
                // Termination-channel protection: restricted loop_pc cannot egress to unauthorized principal
                if !loop_pc.readers.allows(&spec.egress_principal) {
                    return Err(ACTPError::preflight(
                        "IFC_CONFIDENTIALITY_BLOCK",
                        format!("converge() termination channel blocked for '{full}'."),
                    ));
                }
                let biba_blocked_conv = match spec.risk {
                    RiskLevel::HighRisk => loop_pc.integrity != IntegrityLevel::Trusted,
                    RiskLevel::LowWrite => !self.allow_untrusted_low_write && loop_pc.integrity == IntegrityLevel::Untrusted,
                    RiskLevel::ReadOnly => false,
                };
                if biba_blocked_conv {
                    return Err(ACTPError::preflight(
                        "IFC_INTEGRITY_BLOCK",
                        format!("Untrusted converge() cannot invoke write tool '{full}'."),
                    ));
                }
                if spec.risk == RiskLevel::HighRisk {
                    let used = self.used_nonces.lock().unwrap();
                    let found = tokens.iter().find(|t| {
                        !used.contains(&t.nonce)
                            && !pending_nonces.contains(&t.nonce)
                            && t.verify(&self.session_secret, &self.session_id, &full, p_hash)
                    });
                    if let Some(tok) = found {
                        pending_nonces.push(tok.nonce.clone());
                    } else {
                        return Err(ACTPError::preflight(
                            "APPROVAL_REQUIRED",
                            format!("High-risk converge tool '{full}' requires a valid, unused approval token."),
                        ));
                    }
                }
                Ok(loop_pc)
            }
            Expr::QExtract { target, schema } => {
                let tlbl = self.preflight_expr(target, env, pc, p_hash, tokens, pending_nonces)?;
                // Check entropy budget statically
                let bits = compute_schema_entropy_bits(schema)?;
                if !(self.max_q_entropy_per_call.is_finite() && bits <= self.max_q_entropy_per_call) {
                    return Err(ACTPError::preflight(
                        "BUDGET_EXCEEDED",
                        format!("q_extract schema entropy {bits:.2} bits exceeds per-call cap {:.2}.", self.max_q_entropy_per_call),
                    ));
                }
                // Declassifies Integrity (Untrusted -> SanitizedStructural) via bounded entropy, preserves Readers!
                Ok(IFCLabel {
                    integrity: if tlbl.integrity == IntegrityLevel::Trusted && pc.integrity == IntegrityLevel::Trusted {
                        IntegrityLevel::Trusted
                    } else {
                        IntegrityLevel::SanitizedStructural
                    },
                    readers: tlbl.readers.join(&pc.readers),
                })
            }
            Expr::Template { kwargs, .. } => {
                let mut combined = pc.clone();
                for (_, v) in kwargs {
                    combined = combined.join(&self.preflight_expr(v, env, pc, p_hash, tokens, pending_nonces)?);
                }
                Ok(combined)
            }
            Expr::GetField { target, .. } => self.preflight_expr(target, env, pc, p_hash, tokens, pending_nonces),
            Expr::Cap(handle_ref) => {
                let resolved = self.resolve_handle(handle_ref)?;
                let (_, lbl) = self.heap.lock().unwrap().get(&resolved)?;
                Ok(lbl.join(pc))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_expr(
        &self,
        expr: &Expr,
        env: &HashMap<String, (String, Value, IFCLabel)>,
        pc: &IFCLabel,
        opts: &RunOptions,
        saga_log: &mut Vec<(String, Value, ToolHandler)>,
        regex_chars_scanned: &mut usize,
        plan_q_bits: &mut f64,
        start: Instant,
    ) -> ACTPResult<(String, Value, IFCLabel)> {
        if start.elapsed() > self.plan_timeout {
            return Err(ACTPError::new(
                "EXECUTION_TIMEOUT",
                format!("Plan execution exceeded {:?} timeout.", self.plan_timeout),
            ));
        }

        match expr {
            Expr::Literal(v) => {
                let lbl = pc.clone();
                let cap = self.heap.lock().unwrap().put(v.clone(), lbl.clone(), false)?;
                Ok((cap, v.clone(), lbl))
            }
            Expr::Var(name) => {
                let (cap, val, lbl) = env
                    .get(name)
                    .ok_or_else(|| ACTPError::new("UNDEFINED_VAR", format!("Undefined variable '{name}'.")))?;
                Ok((cap.clone(), val.clone(), lbl.join(pc)))
            }
            Expr::ToolCall { namespace, tool, kwargs } => {
                let full = format!("{namespace}.{tool}");
                let spec = self
                    .tools
                    .get(&full)
                    .ok_or_else(|| ACTPError::new("UNKNOWN_TOOL", format!("Unknown tool '{full}'.")))?;
                let mut args_map = Map::new();
                let mut combined_arg_lbl = pc.clone();
                let mut sensitive_arg_or_untrusted = false;
                for (k, v_expr) in kwargs {
                    let (_, val, arg_lbl) = self.eval_expr(
                        v_expr,
                        env,
                        pc,
                        opts,
                        saga_log,
                        regex_chars_scanned,
                        plan_q_bits,
                        start,
                    )?;
                    combined_arg_lbl = combined_arg_lbl.join(&arg_lbl);
                    if !arg_lbl.readers.allows(&self.caller_principal)
                        || arg_lbl.integrity == IntegrityLevel::Untrusted
                    {
                        sensitive_arg_or_untrusted = true;
                    }
                    args_map.insert(k.clone(), val);
                }
                let args_val = Value::Object(args_map);
                validate_tool_args(spec, &args_val)?;
                if !spec.value_guards.is_empty() {
                    self.evaluate_value_guards(spec, &args_val)?;
                }

                // Atomic per-key idempotency for LowWrite & HighRisk tools
                let use_idempotency = matches!(spec.risk, RiskLevel::LowWrite | RiskLevel::HighRisk)
                    && (!self.idempotency_require_scope || opts.idempotency_scope.is_some());
                if use_idempotency {
                    let idem_key = compute_idem_key(&self.session_id, &full, &args_val, opts.idempotency_scope.as_deref());
                    let key_lock = {
                        let mut store = self.idem.lock().unwrap();
                        store
                            .key_locks
                            .entry(idem_key.clone())
                            .or_insert_with(|| Arc::new(Mutex::new(())))
                            .clone()
                    };
                    let _guard = key_lock.lock().unwrap();
                    let now = now_unix_secs();
                    {
                        let mut store = self.idem.lock().unwrap();
                        if let Some(hit) = store.entries.get(&idem_key) {
                            if now <= hit.expires_at {
                                return Ok((hit.handle.clone(), hit.value.clone(), hit.label.join(&combined_arg_lbl)));
                            }
                        }
                        store.entries.remove(&idem_key);
                    }

                    let raw_res = (spec.handler)(args_val.clone()).map_err(|msg| {
                        if pc.readers.is_restricted() && !pc.readers.allows(&self.caller_principal) {
                            ACTPError::new("IFC_REDACTED_RUNTIME_ERROR", "Runtime error inside restricted branch (redacted).")
                        } else if sensitive_arg_or_untrusted
                            || (spec.output_readers.is_restricted() && !spec.output_readers.allows(&self.caller_principal))
                        {
                            ACTPError::new("RUNTIME_ERROR", format!("Tool '{full}' failed (details redacted)."))
                        } else {
                            let scrubbed = match scrub_secrets(&Value::String(msg), &self.vault_secrets) {
                                Value::String(s) => s,
                                _ => "Tool error (redacted).".to_string(),
                            };
                            ACTPError::new("RUNTIME_ERROR", scrubbed)
                        }
                    })?;

                    if let Some(ref comp) = spec.compensation {
                        saga_log.push((full.clone(), args_val.clone(), comp.clone()));
                    }

                    let out_lbl = IFCLabel {
                        integrity: spec.output_integrity,
                        readers: spec.output_readers.clone(),
                    }
                    .join(&combined_arg_lbl);

                    // If CAS put fails (e.g. OBJECT_TOO_LARGE), saga_log already recorded compensation!
                    let cap = self.heap.lock().unwrap().put(raw_res.clone(), out_lbl.clone(), false)?;

                    // Store in bounded LRU + TTL idempotency journal
                    {
                        let mut store = self.idem.lock().unwrap();
                        while store.entries.len() >= self.max_idempotency_entries {
                            if let Some(old_k) = store.order.pop_front() {
                                store.entries.remove(&old_k);
                                if let Some(lk) = store.key_locks.get(&old_k) {
                                    if Arc::strong_count(lk) == 1 {
                                        store.key_locks.remove(&old_k);
                                    }
                                }
                            } else {
                                break;
                            }
                        }
                        if store.key_locks.len() > self.max_idempotency_entries {
                            store.key_locks.retain(|_, lk| Arc::strong_count(lk) > 1);
                        }
                        store.order.push_back(idem_key.clone());
                        store.entries.insert(
                            idem_key,
                            IdemEntry {
                                handle: cap.clone(),
                                value: raw_res.clone(),
                                label: out_lbl.clone(),
                                expires_at: now.saturating_add(self.idempotency_ttl_secs),
                            },
                        );
                    }
                    return Ok((cap, raw_res, out_lbl));
                }

                // ReadOnly tool execution
                let raw_res = (spec.handler)(args_val).map_err(|msg| {
                    if pc.readers.is_restricted() && !pc.readers.allows(&self.caller_principal) {
                        ACTPError::new("IFC_REDACTED_RUNTIME_ERROR", "Runtime error inside restricted branch (redacted).")
                    } else if sensitive_arg_or_untrusted
                        || (spec.output_readers.is_restricted() && !spec.output_readers.allows(&self.caller_principal))
                    {
                        ACTPError::new("RUNTIME_ERROR", format!("Tool '{full}' failed (details redacted)."))
                    } else {
                        let scrubbed = match scrub_secrets(&Value::String(msg), &self.vault_secrets) {
                            Value::String(s) => s,
                            _ => "Tool error (redacted).".to_string(),
                        };
                        ACTPError::new("RUNTIME_ERROR", scrubbed)
                    }
                })?;

                let out_lbl = IFCLabel {
                    integrity: spec.output_integrity,
                    readers: spec.output_readers.clone(),
                }
                .join(&combined_arg_lbl);
                let cap = self.heap.lock().unwrap().put(raw_res.clone(), out_lbl.clone(), false)?;
                Ok((cap, raw_res, out_lbl))
            }
            Expr::Pipe { .. } => {
                let (_, out_val, out_lbl, _) = self.eval_pipe_chain_indexed(
                    expr,
                    env,
                    pc,
                    opts,
                    saga_log,
                    regex_chars_scanned,
                    plan_q_bits,
                    start,
                )?;
                let cap = self.heap.lock().unwrap().put(out_val.clone(), out_lbl.clone(), false)?;
                Ok((cap, out_val, out_lbl))
            }
            Expr::Branch {
                cond,
                then_expr,
                else_expr,
            } => {
                let (_, cond_val, cond_lbl) = self.eval_expr(
                    cond,
                    env,
                    pc,
                    opts,
                    saga_log,
                    regex_chars_scanned,
                    plan_q_bits,
                    start,
                )?;
                let branch_pc = pc.join(&cond_lbl);
                let truthy = match cond_val {
                    Value::Bool(b) => b,
                    Value::Null => false,
                    Value::Number(ref n) => n.as_f64().unwrap_or(0.0) != 0.0,
                    Value::String(ref s) => !s.is_empty(),
                    Value::Array(ref a) => !a.is_empty(),
                    Value::Object(ref m) => !m.is_empty(),
                };
                if truthy {
                    self.eval_expr(
                        then_expr,
                        env,
                        &branch_pc,
                        opts,
                        saga_log,
                        regex_chars_scanned,
                        plan_q_bits,
                        start,
                    )
                } else {
                    self.eval_expr(
                        else_expr,
                        env,
                        &branch_pc,
                        opts,
                        saga_log,
                        regex_chars_scanned,
                        plan_q_bits,
                        start,
                    )
                }
            }
            Expr::Converge {
                init,
                max_steps,
                tool_ns,
                tool_name,
            } => {
                let (_, mut state_val, mut state_lbl) = self.eval_expr(
                    init,
                    env,
                    pc,
                    opts,
                    saga_log,
                    regex_chars_scanned,
                    plan_q_bits,
                    start,
                )?;
                let full = format!("{tool_ns}.{tool_name}");
                let spec = self
                    .tools
                    .get(&full)
                    .ok_or_else(|| ACTPError::new("UNKNOWN_TOOL", format!("Unknown converge tool '{full}'.")))?;
                for _ in 0..*max_steps {
                    if start.elapsed() > self.plan_timeout {
                        return Err(ACTPError::new("EXECUTION_TIMEOUT", "converge() timed out."));
                    }
                    let mut arg = Map::new();
                    arg.insert("state".to_string(), state_val.clone());
                    let next_val = (spec.handler)(Value::Object(arg))
                        .map_err(|m| ACTPError::new("RUNTIME_ERROR", m))?;
                    state_lbl = state_lbl.join(&IFCLabel {
                        integrity: spec.output_integrity,
                        readers: spec.output_readers.clone(),
                    });
                    if next_val.get("done").and_then(Value::as_bool).unwrap_or(false) {
                        let final_v = next_val.get("value").cloned().unwrap_or(next_val);
                        let cap = self.heap.lock().unwrap().put(final_v.clone(), state_lbl.clone(), false)?;
                        return Ok((cap, final_v, state_lbl));
                    }
                    state_val = next_val.get("next").cloned().unwrap_or(next_val);
                }
                Err(ACTPError::new(
                    "FUEL_EXHAUSTED",
                    format!("converge() exhausted fuel budget of {max_steps} steps."),
                ))
            }
            Expr::QExtract { target, schema } => {
                let (_, tval, tlbl) = self.eval_expr(
                    target,
                    env,
                    pc,
                    opts,
                    saga_log,
                    regex_chars_scanned,
                    plan_q_bits,
                    start,
                )?;
                let bits = compute_schema_entropy_bits(schema)?;
                if !(self.max_q_entropy_per_call.is_finite() && bits <= self.max_q_entropy_per_call) {
                    return Err(ACTPError::new("BUDGET_EXCEEDED", "q_extract per-call entropy exceeded."));
                }
                if !(self.max_q_entropy_per_plan.is_finite() && (*plan_q_bits + bits) <= self.max_q_entropy_per_plan) {
                    return Err(ACTPError::new("BUDGET_EXCEEDED", "q_extract per-plan cumulative entropy exceeded."));
                }
                {
                    let mut sess_bits = self.session_q_bits.lock().unwrap();
                    if !(self.max_q_entropy_per_session.is_finite() && (*sess_bits + bits) <= self.max_q_entropy_per_session) {
                        return Err(ACTPError::new("BUDGET_EXCEEDED", "q_extract per-session entropy exceeded."));
                    }
                    *sess_bits += bits;
                }
                *plan_q_bits += bits;
                let extracted = deterministic_q_extract(&tval, schema)?;
                let out_lbl = IFCLabel {
                    integrity: if tlbl.integrity == IntegrityLevel::Trusted && pc.integrity == IntegrityLevel::Trusted {
                        IntegrityLevel::Trusted
                    } else {
                        IntegrityLevel::SanitizedStructural
                    },
                    readers: tlbl.readers.join(&pc.readers),
                };
                let cap = self.heap.lock().unwrap().put(extracted.clone(), out_lbl.clone(), false)?;
                Ok((cap, extracted, out_lbl))
            }
            Expr::Template { fmt, kwargs } => {
                let mut kv_str = HashMap::new();
                let mut combined = pc.clone();
                for (k, v_expr) in kwargs {
                    let (_, val, lbl) = self.eval_expr(
                        v_expr,
                        env,
                        pc,
                        opts,
                        saga_log,
                        regex_chars_scanned,
                        plan_q_bits,
                        start,
                    )?;
                    combined = combined.join(&lbl);
                    let s = match val {
                        Value::String(s) => s,
                        other => other.to_string(),
                    };
                    kv_str.insert(k.clone(), s);
                }
                let rendered = safe_template_render(fmt, &kv_str)?;
                let v = Value::String(rendered);
                let cap = self.heap.lock().unwrap().put(v.clone(), combined.clone(), false)?;
                Ok((cap, v, combined))
            }
            Expr::GetField { target, key } => {
                let (_, tval, tlbl) = self.eval_expr(
                    target,
                    env,
                    pc,
                    opts,
                    saga_log,
                    regex_chars_scanned,
                    plan_q_bits,
                    start,
                )?;
                let obj = tval
                    .as_object()
                    .ok_or_else(|| ACTPError::new("TYPE_ERROR", "get(obj, 'key') expects a JSON object."))?;
                let field_val = obj.get(key).cloned().ok_or_else(|| {
                    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
                    keys.sort_unstable();
                    let preview: Vec<&str> = keys.into_iter().take(16).collect();
                    ACTPError::new(
                        "KEY_ERROR",
                        format!("Key '{key}' not found in object. Available keys: {:?}", preview),
                    )
                })?;
                let cap = self.heap.lock().unwrap().put(field_val.clone(), tlbl.clone(), false)?;
                Ok((cap, field_val, tlbl))
            }
            Expr::Cap(handle_ref) => {
                let resolved = self.resolve_handle(handle_ref)?;
                let (val, lbl) = self.heap.lock().unwrap().get(&resolved)?;
                Ok((resolved, val, lbl.join(pc)))
            }
        }
    }


    fn eval_pipe_chain_indexed(
        &self,
        expr: &Expr,
        env: &HashMap<String, (String, Value, IFCLabel)>,
        pc: &IFCLabel,
        opts: &RunOptions,
        saga_log: &mut Vec<(String, Value, ToolHandler)>,
        regex_chars_scanned: &mut usize,
        plan_q_bits: &mut f64,
        start: Instant,
    ) -> ACTPResult<(Option<CasCollection>, Value, IFCLabel, String)> {
        let mut ops: Vec<&PipeOp> = Vec::new();
        let mut cur = expr;
        while let Expr::Pipe { input, op } = cur {
            ops.push(op);
            cur = input;
        }
        ops.reverse();

        let (base_cap, base_val, mut lbl) = self.eval_expr(
            cur,
            env,
            pc,
            opts,
            saga_log,
            regex_chars_scanned,
            plan_q_bits,
            start,
        )?;
        let mut cur_cid = base_cap.clone();
        let mut view: Option<CasCollection> = match base_val {
            Value::Array(arr) => {
                if arr.len() > self.max_rows {
                    return Err(ACTPError::new(
                        "BUDGET_EXCEEDED",
                        format!("Input row count {} exceeds max_rows {}.", arr.len(), self.max_rows),
                    ));
                }
                Some(CasCollection::from_vec(arr))
            }
            other => {
                let mut v = other;
                for op in ops {
                    let (nv, nl) = self.exec_pipe_op(op, v, lbl, env, regex_chars_scanned, start)?;
                    v = nv;
                    lbl = nl;
                }
                return Ok((None, v, lbl, cur_cid));
            }
        };

        for op in ops {
            if start.elapsed() > self.plan_timeout {
                return Err(ACTPError::new("EXECUTION_TIMEOUT", "Pipe chain exceeded plan timeout."));
            }
            match op {
                PipeOp::Filter(pred) => {
                    let col = view.take().unwrap();
                    let mut compiled_regexes: HashMap<String, regex::Regex> = HashMap::new();
                    collect_pred_regexes(pred, &mut compiled_regexes)?;
                    let (parent_cid, base, prev_indices) = col.base_and_indices(&cur_cid);
                    let mut next_indices = Vec::with_capacity(prev_indices.len() / 2 + 1);
                    for idx in prev_indices {
                        if start.elapsed() > self.plan_timeout {
                            return Err(ACTPError::new("EXECUTION_TIMEOUT", "filter() exceeded plan timeout."));
                        }
                        if let Some(row) = base.get(idx as usize) {
                            if eval_pred(pred, row, &compiled_regexes, regex_chars_scanned, self.max_regex_scan_chars)? {
                                next_indices.push(idx);
                            }
                        }
                    }
                    cur_cid = CasCollection::view_cid(&parent_cid, "filter", &next_indices);
                    view = Some(CasCollection::IndexedView {
                        parent_cid,
                        base,
                        indices: next_indices,
                    });
                }
                PipeOp::Sort { field, descending } => {
                    let col = view.take().unwrap();
                    let (parent_cid, base, mut indices) = col.base_and_indices(&cur_cid);
                    indices.sort_by(|&a, &b| {
                        let ord = cmp_json_opt(
                            base.get(a as usize).and_then(|r| r.get(field)),
                            base.get(b as usize).and_then(|r| r.get(field)),
                        );
                        if *descending { ord.reverse() } else { ord }
                    });
                    cur_cid = CasCollection::view_cid(&parent_cid, "sort", &indices);
                    view = Some(CasCollection::IndexedView {
                        parent_cid,
                        base,
                        indices,
                    });
                }
                PipeOp::Limit(n) => {
                    let col = view.take().unwrap();
                    let (parent_cid, base, mut indices) = col.base_and_indices(&cur_cid);
                    indices.truncate(*n);
                    cur_cid = CasCollection::view_cid(&parent_cid, "limit", &indices);
                    view = Some(CasCollection::IndexedView {
                        parent_cid,
                        base,
                        indices,
                    });
                }
                PipeOp::Slice { start: s_idx, end: e_idx } => {
                    let col = view.take().unwrap();
                    let (parent_cid, base, indices) = col.base_and_indices(&cur_cid);
                    let len = indices.len();
                    let s = (*s_idx).min(len);
                    let e = e_idx.unwrap_or(len).min(len);
                    let sliced = if s < e { indices[s..e].to_vec() } else { Vec::new() };
                    cur_cid = CasCollection::view_cid(&parent_cid, "slice", &sliced);
                    view = Some(CasCollection::IndexedView {
                        parent_cid,
                        base,
                        indices: sliced,
                    });
                }
                PipeOp::Count => {
                    let col = view.take().unwrap();
                    return Ok((None, Value::Number((col.len() as u64).into()), lbl, cur_cid));
                }
                PipeOp::First => {
                    let col = view.take().unwrap();
                    let first = col.get_row(0).cloned().unwrap_or(Value::Null);
                    return Ok((None, first, lbl, cur_cid));
                }
                other_op => {
                    let mat = view.take().unwrap().materialize();
                    let (nv, nl) = self.exec_pipe_op(other_op, Value::Array(mat), lbl, env, regex_chars_scanned, start)?;
                    lbl = nl;
                    match nv {
                        Value::Array(arr) => {
                            view = Some(CasCollection::from_vec(arr));
                        }
                        scalar => {
                            return Ok((None, scalar, lbl, cur_cid));
                        }
                    }
                }
            }
        }

        let final_col = view.unwrap();
        let materialized = Value::Array(final_col.materialize());
        Ok((Some(final_col), materialized, lbl, cur_cid))
    }

    fn exec_pipe_op(
        &self,
        op: &PipeOp,
        in_val: Value,
        in_lbl: IFCLabel,
        env: &HashMap<String, (String, Value, IFCLabel)>,
        regex_chars_scanned: &mut usize,
        start: Instant,
    ) -> ACTPResult<(Value, IFCLabel)> {
        if matches!(op, PipeOp::Count) {
            match &in_val {
                Value::Object(m) => return Ok((json!(m.len()), in_lbl)),
                Value::String(text) => return Ok((json!(line_count(text)), in_lbl)),
                _ => {}
            }
        }
        if let PipeOp::Select(fields) = op {
            if let Value::Object(map) = in_val {
                let mut nm = Map::new();
                for f in fields {
                    if let Some(v) = map.get(f) {
                        nm.insert(f.clone(), v.clone());
                    }
                }
                return Ok((Value::Object(nm), in_lbl));
            }
        }
        let rows = match in_val {
            Value::Array(a) => a,
            _ => return Err(ACTPError::new("TYPE_ERROR", "Pipe operator expects a list of records.")),
        };
        if rows.len() > self.max_rows {
            return Err(ACTPError::new(
                "BUDGET_EXCEEDED",
                format!("Input row count {} exceeds max_rows {}.", rows.len(), self.max_rows),
            ));
        }

        match op {
            PipeOp::Filter(pred) => {
                let mut compiled_regexes: HashMap<String, regex::Regex> = HashMap::new();
                collect_pred_regexes(pred, &mut compiled_regexes)?;
                let mut out = Vec::new();
                for row in rows {
                    if start.elapsed() > self.plan_timeout {
                        return Err(ACTPError::new("EXECUTION_TIMEOUT", "filter() exceeded plan timeout."));
                    }
                    if eval_pred(
                        pred,
                        &row,
                        &compiled_regexes,
                        regex_chars_scanned,
                        self.max_regex_scan_chars,
                    )? {
                        out.push(row);
                    }
                }
                Ok((Value::Array(out), in_lbl))
            }
            PipeOp::Select(fields) => {
                let mut out = Vec::with_capacity(rows.len());
                for row in rows {
                    if let Value::Object(map) = row {
                        let mut nm = Map::new();
                        for f in fields {
                            if let Some(v) = map.get(f) {
                                nm.insert(f.clone(), v.clone());
                            }
                        }
                        out.push(Value::Object(nm));
                    }
                }
                Ok((Value::Array(out), in_lbl))
            }
            PipeOp::Count => Ok((Value::Number((rows.len() as u64).into()), in_lbl)),
            PipeOp::GroupCount(field) => {
                let mut counts: BTreeMap<String, u64> = BTreeMap::new();
                for row in rows {
                    let key = row
                        .get(field)
                        .map(|v| match v {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        })
                        .unwrap_or_else(|| "null".to_string());
                    *counts.entry(key).or_insert(0) += 1;
                }
                let mut map = Map::new();
                for (k, c) in counts {
                    map.insert(k, Value::Number(c.into()));
                }
                Ok((Value::Object(map), in_lbl))
            }
            PipeOp::Sort { field, descending } => {
                let mut out = rows;
                out.sort_by(|a, b| {
                    let ord = cmp_json_opt(a.get(field), b.get(field));
                    if *descending {
                        ord.reverse()
                    } else {
                        ord
                    }
                });
                Ok((Value::Array(out), in_lbl))
            }
            PipeOp::Limit(n) => Ok((Value::Array(rows.into_iter().take(*n).collect()), in_lbl)),
            PipeOp::Slice { start, end } => {
                let len = rows.len();
                let s = (*start).min(len);
                let e = end.unwrap_or(len).min(len);
                let sliced = if s < e { rows[s..e].to_vec() } else { Vec::new() };
                Ok((Value::Array(sliced), in_lbl))
            }
            PipeOp::First => Ok((rows.into_iter().next().unwrap_or(Value::Null), in_lbl)),
            PipeOp::Join { right_var, on_field } => {
                let (_, rval, rlbl) = env
                    .get(right_var)
                    .ok_or_else(|| ACTPError::new("UNDEFINED_VAR", format!("Unknown join var '{right_var}'.")))?;
                let r_rows = match rval {
                    Value::Array(a) => a,
                    _ => return Err(ACTPError::new("TYPE_ERROR", "join() right operand must be a list.")),
                };
                let mut r_index: HashMap<String, Vec<&Map<String, Value>>> = HashMap::new();
                for r in r_rows {
                    if let Value::Object(rm) = r {
                        if let Some(kv) = rm.get(on_field) {
                            let k = match kv {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            };
                            r_index.entry(k).or_default().push(rm);
                        }
                    }
                }
                let mut out = Vec::new();
                for l in rows {
                    if let Value::Object(lm) = l {
                        if let Some(kv) = lm.get(on_field) {
                            let k = match kv {
                                Value::String(s) => s.clone(),
                                other => other.to_string(),
                            };
                            if let Some(matches) = r_index.get(&k) {
                                for rm in matches {
                                    if out.len() >= self.max_join_rows {
                                        return Err(ACTPError::new(
                                            "BUDGET_EXCEEDED",
                                            format!("join() exceeded max_join_rows ({}).", self.max_join_rows),
                                        ));
                                    }
                                    let mut merged = lm.clone();
                                    for (rk, rv) in *rm {
                                        merged.entry(rk.clone()).or_insert_with(|| rv.clone());
                                    }
                                    out.push(Value::Object(merged));
                                }
                            }
                        }
                    }
                }
                Ok((Value::Array(out), in_lbl.join(rlbl)))
            }
            PipeOp::MapTemplate(fmt) => {
                let mut out = Vec::with_capacity(rows.len());
                for row in rows {
                    let mut kv = HashMap::new();
                    if let Value::Object(map) = row {
                        for (k, v) in map {
                            let s = match v {
                                Value::String(s) => s,
                                other => other.to_string(),
                            };
                            kv.insert(k, s);
                        }
                    }
                    out.push(Value::String(safe_template_render(fmt, &kv)?));
                }
                Ok((Value::Array(out), in_lbl))
            }
        }
    }
}

fn plan_hash(src: &str) -> String {
    let mut h = Sha256::new();
    h.update(src.as_bytes());
    hex::encode(h.finalize())
}

fn compute_idem_key(session_id: &str, tool_name: &str, args: &Value, scope: Option<&str>) -> String {
    let mut h = Sha256::new();
    h.update(session_id.as_bytes());
    h.update(b"|");
    h.update(tool_name.as_bytes());
    h.update(b"|");
    if let Some(sc) = scope {
        h.update(sc.as_bytes());
    }
    h.update(b"|");
    h.update(serde_json::to_string(args).unwrap_or_default().as_bytes());
    hex::encode(h.finalize())
}

fn validate_tool_args(spec: &ToolSpec, args: &Value) -> ACTPResult<()> {
    let map = args
        .as_object()
        .ok_or_else(|| ACTPError::new("SCHEMA_VIOLATION", "Tool args must be an object."))?;
    for req in &spec.required_args {
        if !map.contains_key(req) {
            return Err(ACTPError::new(
                "SCHEMA_VIOLATION",
                format!("Missing required argument '{req}' for tool '{}'.", spec.name),
            ));
        }
    }
    for (k, expected_t) in &spec.arg_types {
        if let Some(v) = map.get(k) {
            let ok = match expected_t.as_str() {
                "string" => v.is_string(),
                "integer" => v.is_i64() || v.is_u64(),
                "number" => v.is_number(),
                "boolean" => v.is_boolean(),
                "array" => v.is_array(),
                "object" => v.is_object(),
                _ => true,
            };
            if !ok {
                return Err(ACTPError::new(
                    "SCHEMA_VIOLATION",
                    format!("Argument '{k}' for tool '{}' must be of type '{expected_t}'.", spec.name),
                ));
            }
        }
    }
    Ok(())
}

fn compute_schema_entropy_bits(schema: &Value) -> ACTPResult<f64> {
    let props = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or_else(|| ACTPError::compile("SCHEMA_VIOLATION", "q_extract schema must define 'properties'."))?;
    let mut total_bits = 0.0;
    for (field, spec) in props {
        if let Some(en) = spec.get("enum").and_then(Value::as_array) {
            if en.is_empty() {
                return Err(ACTPError::compile("SCHEMA_VIOLATION", format!("Empty enum for '{field}'.")));
            }
            total_bits += (en.len() as f64).log2().max(1.0);
        } else {
            let ty = spec.get("type").and_then(Value::as_str).unwrap_or("");
            match ty {
                "boolean" => total_bits += 1.0,
                "integer" => {
                    let min = spec.get("minimum").and_then(Value::as_i64);
                    let max = spec.get("maximum").and_then(Value::as_i64);
                    match (min, max) {
                        (Some(lo), Some(hi)) if hi >= lo => {
                            let span = (hi as i128 - lo as i128 + 1) as f64;
                            total_bits += span.log2().max(1.0);
                        }
                        _ => {
                            return Err(ACTPError::compile(
                                "SCHEMA_VIOLATION",
                                format!("Unbounded integer field '{field}' disallowed in q_extract (require minimum & maximum)."),
                            ));
                        }
                    }
                }
                _ => {
                    return Err(ACTPError::compile(
                        "SCHEMA_VIOLATION",
                        format!("Unbounded type '{ty}' for '{field}' disallowed in q_extract (use enum, boolean, or bounded integer)."),
                    ));
                }
            }
        }
    }
    Ok(total_bits)
}

fn deterministic_q_extract(val: &Value, schema: &Value) -> ACTPResult<Value> {
    let text = match val {
        Value::String(s) => s.to_lowercase(),
        other => other.to_string().to_lowercase(),
    };
    let props = schema.get("properties").and_then(Value::as_object).unwrap();
    let mut out = Map::new();
    for (field, spec) in props {
        if let Some(en) = spec.get("enum").and_then(Value::as_array) {
            let mut chosen = en[0].clone();
            for cand in en {
                if let Some(cs) = cand.as_str() {
                    if text.contains(&cs.to_lowercase()) {
                        chosen = cand.clone();
                        break;
                    }
                }
            }
            out.insert(field.clone(), chosen);
        } else if spec.get("type").and_then(Value::as_str) == Some("boolean") {
            out.insert(field.clone(), Value::Bool(text.contains("true") || text.contains("yes")));
        } else if spec.get("type").and_then(Value::as_str) == Some("integer") {
            let lo = spec.get("minimum").and_then(Value::as_i64).unwrap_or(0);
            let hi = spec.get("maximum").and_then(Value::as_i64).unwrap_or(lo);
            let found = text
                .split(|c: char| !c.is_ascii_digit())
                .filter_map(|s| s.parse::<i64>().ok())
                .find(|&n| n >= lo && n <= hi)
                .unwrap_or(lo);
            out.insert(field.clone(), Value::Number(found.into()));
        }
    }
    Ok(Value::Object(out))
}

fn collect_pred_regexes(pred: &Pred, cache: &mut HashMap<String, regex::Regex>) -> ACTPResult<()> {
    match pred {
        Pred::And(a, b) | Pred::Or(a, b) => {
            collect_pred_regexes(a, cache)?;
            collect_pred_regexes(b, cache)
        }
        Pred::Not(inner) => collect_pred_regexes(inner, cache),
        Pred::Compare { .. } => Ok(()),
        Pred::Regex { pattern, .. } => {
            if !cache.contains_key(pattern) {
                let re = validate_safe_regex(pattern)?;
                cache.insert(pattern.clone(), re);
            }
            Ok(())
        }
    }
}

fn eval_pred(
    pred: &Pred,
    row: &Value,
    regexes: &HashMap<String, regex::Regex>,
    scanned: &mut usize,
    max_scan: usize,
) -> ACTPResult<bool> {
    match pred {
        Pred::And(a, b) => Ok(eval_pred(a, row, regexes, scanned, max_scan)?
            && eval_pred(b, row, regexes, scanned, max_scan)?),
        Pred::Or(a, b) => Ok(eval_pred(a, row, regexes, scanned, max_scan)?
            || eval_pred(b, row, regexes, scanned, max_scan)?),
        Pred::Not(inner) => Ok(!eval_pred(inner, row, regexes, scanned, max_scan)?),
        Pred::Regex { field, pattern } => {
            let s = match row.get(field) {
                Some(Value::String(s)) => s.as_str(),
                _ => return Ok(false),
            };
            if s.len() > MAX_REGEX_INPUT_CHARS {
                return Err(ACTPError::new(
                    "BUDGET_EXCEEDED",
                    format!("Regex input exceeds {MAX_REGEX_INPUT_CHARS} chars."),
                ));
            }
            *scanned += s.len();
            if *scanned > max_scan {
                return Err(ACTPError::new(
                    "BUDGET_EXCEEDED",
                    format!("Per-plan regex scan budget ({max_scan} chars) exceeded."),
                ));
            }
            Ok(regexes.get(pattern).map(|re| re.is_match(s)).unwrap_or(false))
        }
        Pred::Compare { field, op, value } => {
            let lhs = match row.get(field) {
                Some(v) => v,
                None => return Ok(matches!(op, CmpOp::Ne | CmpOp::NotIn)),
            };
            match op {
                CmpOp::Eq => Ok(filter_equal(lhs, value)),
                CmpOp::Ne => Ok(!filter_equal(lhs, value)),
                CmpOp::In => {
                    if let Value::Array(arr) = value {
                        Ok(arr.iter().any(|item| filter_equal(lhs, item)))
                    } else if let (Value::String(a), Value::String(b)) = (lhs, value) {
                        Ok(b.contains(a.as_str()))
                    } else {
                        Ok(false)
                    }
                }
                CmpOp::NotIn => {
                    if let Value::Array(arr) = value {
                        Ok(!arr.iter().any(|item| filter_equal(lhs, item)))
                    } else if let (Value::String(a), Value::String(b)) = (lhs, value) {
                        Ok(!b.contains(a.as_str()))
                    } else {
                        Ok(true)
                    }
                }
                // Strict typed ordering: no silent cross-type float <-> str coercion!
                CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
                    let ord = match (lhs, value) {
                        (Value::Number(a), Value::Number(b)) => cmp_numbers(a, b),
                        (Value::String(a), Value::String(b)) => a.cmp(b),
                        _ => return Ok(false),
                    };
                    Ok(match op {
                        CmpOp::Lt => ord.is_lt(),
                        CmpOp::Le => ord.is_le(),
                        CmpOp::Gt => ord.is_gt(),
                        CmpOp::Ge => ord.is_ge(),
                        _ => unreachable!(),
                    })
                }
            }
        }
    }
}

/// Compare stored JSON numbers without rounding 64-bit integers through f64.
// Python str.splitlines() handles CRLF as a single boundary and omits a trailing empty row.
fn line_count(text: &str) -> usize {
    let mut lines = 0;
    let mut chars = text.chars().peekable();
    let mut trailing = false;
    while let Some(c) = chars.next() {
        trailing = matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if trailing {
            if c == '\r' && chars.peek() == Some(&'\n') { chars.next(); }
            lines += 1;
        }
    }
    lines + usize::from(!text.is_empty() && !trailing)
}

fn withheld_fingerprint(cap: &str, value: &Value, readers: &ReaderSet) -> Value {
    let (kind, meta) = match value {
        Value::Array(a) if a.first().is_some_and(Value::is_object) =>
            ("table", json!({"rows": a.len(), "col_count": a[0].as_object().unwrap().len()})),
        Value::Array(a) => ("list", json!({"length": a.len()})),
        Value::Object(m) => ("dict", json!({"key_count": m.len()})),
        Value::String(s) => ("text", json!({"lines": line_count(s)})),
        _ => ("scalar", json!({})),
    };
    let readers = match readers {
        ReaderSet::Public => json!(["*"]),
        ReaderSet::Restricted(ids) => json!(ids),
    };
    json!({"cap": cap, "type": kind, "meta": meta, "integrity": "UNTRUSTED",
           "readers": readers, "content_withheld": true})
}

fn filter_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => cmp_numbers(x, y).is_eq(),
        _ => a == b,
    }
}

fn cmp_numbers(a: &serde_json::Number, b: &serde_json::Number) -> std::cmp::Ordering {
    fn integer(n: &serde_json::Number) -> Option<i128> {
        n.as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))
    }

    fn mixed(i: i128, f: f64) -> std::cmp::Ordering {
        // Float casts truncate toward zero and saturate outside i128, well
        // beyond every possible i64/u64. Only ties need a fractional check.
        i.cmp(&(f as i128))
            .then_with(|| 0.0_f64.partial_cmp(&f.fract()).expect("finite JSON float"))
    }

    match (integer(a), integer(b)) {
        (Some(x), Some(y)) => x.cmp(&y),
        (Some(x), None) => mixed(x, b.as_f64().unwrap()),
        (None, Some(y)) => mixed(y, a.as_f64().unwrap()).reverse(),
        (None, None) => a
            .as_f64()
            .unwrap()
            .partial_cmp(&b.as_f64().unwrap())
            .unwrap(),
    }
}

fn cmp_json_opt(a: Option<&Value>, b: Option<&Value>) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (Some(Value::Number(x)), Some(Value::Number(y))) => cmp_numbers(x, y),
        (Some(Value::String(x)), Some(Value::String(y))) => x.cmp(y),
        (Some(x), Some(y)) => x.to_string().cmp(&y.to_string()),
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
    }
}


fn reject_float_json(v: &Value, ctx: &str) -> ACTPResult<()> {
    if let Value::Number(n) = v {
        if n.is_f64() && n.as_i64().is_none() && n.as_u64().is_none() {
            return Err(ACTPError::new(
                "GUARD_TYPE_MISMATCH",
                format!("Float values are disallowed in ValueGuard ({ctx}); use exact integers per JCS discipline."),
            ));
        }
    }
    Ok(())
}

fn json_type_tag(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn strict_json_eq(a: &Value, b: &Value) -> ACTPResult<bool> {
    reject_float_json(a, "lhs")?;
    reject_float_json(b, "rhs")?;
    if json_type_tag(a) != json_type_tag(b) {
        return Err(ACTPError::new(
            "GUARD_TYPE_MISMATCH",
            format!("ValueGuard strict type mismatch: {} vs {}.", json_type_tag(a), json_type_tag(b)),
        ));
    }
    Ok(a == b)
}

fn eval_value_guard_pred(guard: &ValueGuard, lhs: &Value, rhs: &Value) -> ACTPResult<bool> {
    reject_float_json(lhs, &guard.arg)?;
    match guard.op {
        ValueGuardOp::Eq => strict_json_eq(lhs, rhs),
        ValueGuardOp::Ne => Ok(!strict_json_eq(lhs, rhs)?),
        ValueGuardOp::Lt | ValueGuardOp::Le | ValueGuardOp::Gt | ValueGuardOp::Ge => {
            reject_float_json(rhs, "rhs")?;
            let li = lhs.as_i64().ok_or_else(|| {
                ACTPError::new(
                    "GUARD_TYPE_MISMATCH",
                    format!("ValueGuard '{}' requires exact i64 LHS (got {}).", guard.arg, json_type_tag(lhs)),
                )
            })?;
            let ri = rhs.as_i64().ok_or_else(|| {
                ACTPError::new(
                    "GUARD_TYPE_MISMATCH",
                    format!("ValueGuard '{}' requires exact i64 RHS (got {}).", guard.arg, json_type_tag(rhs)),
                )
            })?;
            Ok(match guard.op {
                ValueGuardOp::Lt => li < ri,
                ValueGuardOp::Le => li <= ri,
                ValueGuardOp::Gt => li > ri,
                ValueGuardOp::Ge => li >= ri,
                _ => unreachable!(),
            })
        }
        ValueGuardOp::StartsWith => {
            let ls = lhs.as_str().ok_or_else(|| {
                ACTPError::new("GUARD_TYPE_MISMATCH", format!("ValueGuard '{}' startswith requires str LHS.", guard.arg))
            })?;
            let rs = rhs.as_str().ok_or_else(|| {
                ACTPError::new("GUARD_TYPE_MISMATCH", format!("ValueGuard '{}' startswith requires str RHS.", guard.arg))
            })?;
            Ok(ls.starts_with(rs))
        }
        ValueGuardOp::In => {
            let arr = rhs.as_array().ok_or_else(|| {
                ACTPError::new("GUARD_TYPE_MISMATCH", format!("ValueGuard '{}' in requires array RHS.", guard.arg))
            })?;
            let lt = json_type_tag(lhs);
            for item in arr {
                reject_float_json(item, "rhs_element")?;
                if json_type_tag(item) == lt && item == lhs {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}
