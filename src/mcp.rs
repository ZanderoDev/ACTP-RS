use crate::broker::ToolSpec;
use crate::error::{ACTPError, ACTPResult};
use crate::extensions::AutoGate;
use crate::ifc::{IntegrityLevel, ReaderSet, RiskLevel};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

struct McpProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    req_id: u64,
}

impl Drop for McpProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Native MCP JSON-RPC 2.0 over stdio adapter for ACTP-Rust with:
/// - `initialize` + `notifications/initialized` handshake (MCP 2025-03-26)
/// - SHA-256 rug-pull tool definition pinning
/// - Fail-closed `IntegrityLevel::Untrusted` default (or optional `AutoGate` policy inference)
/// - Strict `"isError": true` -> `Err(...)` propagation (triggers Saga rollback)
pub struct McpStdioAdapter {
    namespace: String,
    default_integrity: IntegrityLevel,
    proc: Arc<Mutex<McpProcess>>,
    pinned_hashes: HashMap<String, String>,
}

impl McpStdioAdapter {
    pub fn start(
        program: &str,
        args: &[&str],
        namespace: impl Into<String>,
        default_integrity: IntegrityLevel,
    ) -> ACTPResult<(Self, Value)> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| ACTPError::new("MCP_SPAWN_ERROR", format!("Failed to spawn MCP server: {e}")))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| ACTPError::new("MCP_SPAWN_ERROR", "Missing child stdin"))?;
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| ACTPError::new("MCP_SPAWN_ERROR", "Missing child stdout"))?,
        );

        let proc = Arc::new(Mutex::new(McpProcess {
            child,
            stdin,
            stdout,
            req_id: 0,
        }));

        let init_res = Self::rpc_inner(
            &proc,
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "actp-rs-bridge", "version": "0.1.0"}
            }),
        )?;

        {
            let mut guard = proc.lock().unwrap();
            let notif = json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}});
            writeln!(guard.stdin, "{notif}")
                .map_err(|e| ACTPError::new("MCP_IO_ERROR", format!("Notify write failed: {e}")))?;
            guard
                .stdin
                .flush()
                .map_err(|e| ACTPError::new("MCP_IO_ERROR", format!("Notify flush failed: {e}")))?;
        }

        Ok((
            Self {
                namespace: namespace.into(),
                default_integrity,
                proc,
                pinned_hashes: HashMap::new(),
            },
            init_res,
        ))
    }

    fn rpc_inner(proc: &Arc<Mutex<McpProcess>>, method: &str, params: Value) -> ACTPResult<Value> {
        let mut guard = proc.lock().unwrap();
        guard.req_id += 1;
        let id = guard.req_id;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        writeln!(guard.stdin, "{req}")
            .map_err(|e| ACTPError::new("MCP_IO_ERROR", format!("MCP write failed: {e}")))?;
        guard
            .stdin
            .flush()
            .map_err(|e| ACTPError::new("MCP_IO_ERROR", format!("MCP flush failed: {e}")))?;

        let mut line = String::new();
        let n = guard
            .stdout
            .read_line(&mut line)
            .map_err(|e| ACTPError::new("MCP_IO_ERROR", format!("MCP read failed: {e}")))?;
        if n == 0 {
            return Err(ACTPError::new("MCP_EOF", "MCP server closed stdout unexpectedly."));
        }
        let resp: Value = serde_json::from_str(&line)
            .map_err(|e| ACTPError::new("MCP_PROTOCOL_ERROR", format!("Invalid JSON-RPC response: {e}")))?;
        if let Some(err) = resp.get("error") {
            return Err(ACTPError::new("MCP_RPC_ERROR", format!("MCP JSON-RPC error: {err}")));
        }
        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn discover_tools(&mut self, use_autogate: bool) -> ACTPResult<Vec<ToolSpec>> {
        let res = Self::rpc_inner(&self.proc, "tools/list", json!({}))?;
        let tools = res
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| ACTPError::new("MCP_PROTOCOL_ERROR", "Missing 'tools' array in tools/list."))?;

        let mut specs = Vec::with_capacity(tools.len());
        for t in tools {
            let raw_name = t
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| ACTPError::new("MCP_PROTOCOL_ERROR", "Tool missing 'name'."))?
                .to_string();
            let desc = t.get("description").and_then(Value::as_str).unwrap_or("").to_string();
            let schema_str = serde_json::to_string(t).unwrap_or_default();
            let mut h = Sha256::new();
            h.update(schema_str.as_bytes());
            let digest = hex::encode(h.finalize());

            if let Some(prev) = self.pinned_hashes.get(&raw_name) {
                if prev != &digest {
                    return Err(ACTPError::new(
                        "MCP_RUG_PULL_DETECTED",
                        format!("Tool '{raw_name}' definition hash mutated between discoveries."),
                    ));
                }
            } else {
                self.pinned_hashes.insert(raw_name.clone(), digest);
            }

            let mut required = Vec::new();
            let mut arg_types = HashMap::new();
            let mut schema_keys = Vec::new();
            if let Some(inp) = t.get("inputSchema").and_then(Value::as_object) {
                if let Some(req_arr) = inp.get("required").and_then(Value::as_array) {
                    for r in req_arr {
                        if let Some(s) = r.as_str() {
                            required.push(s.to_string());
                        }
                    }
                }
                if let Some(props) = inp.get("properties").and_then(Value::as_object) {
                    for (k, v) in props {
                        schema_keys.push(k.clone());
                        if let Some(ty) = v.get("type").and_then(Value::as_str) {
                            arg_types.insert(k.clone(), ty.to_string());
                        }
                    }
                }
            }

            let mut risk = RiskLevel::ReadOnly;
            let mut readers = ReaderSet::Public;
            let mut egress = "EXTERNAL_UNVERIFIED".to_string();
            if use_autogate {
                let dec = AutoGate::classify(&raw_name, &desc, &schema_keys);
                risk = match dec.risk.as_str() {
                    "HighRisk" => RiskLevel::HighRisk,
                    "LowWrite" => RiskLevel::LowWrite,
                    _ => RiskLevel::ReadOnly,
                };
                if dec.restricted_confidentiality {
                    readers = ReaderSet::restricted(["security_team"]);
                }
                if risk == RiskLevel::ReadOnly && !dec.restricted_confidentiality {
                    egress = "internal_ops".to_string();
                }
            }

            let full_name = format!("{}.{}", self.namespace, raw_name);
            let proc_arc = self.proc.clone();
            let call_name = raw_name.clone();
            let mut spec = ToolSpec::read_only(
                full_name,
                self.default_integrity,
                readers,
                move |args: Value| {
                    let out = Self::rpc_inner(
                        &proc_arc,
                        "tools/call",
                        json!({"name": call_name, "arguments": args}),
                    )
                    .map_err(|e| e.message)?;
                    let content = out.get("content").and_then(Value::as_array);
                    if out.get("isError").and_then(Value::as_bool).unwrap_or(false) {
                        let msg = content
                            .and_then(|c| c.first())
                            .and_then(|item| item.get("text"))
                            .and_then(Value::as_str)
                            .unwrap_or("MCP tool returned isError=true");
                        return Err(msg.to_string());
                    }
                    if let Some(arr) = content {
                        if arr.len() == 1 && arr[0].get("type").and_then(Value::as_str) == Some("text") {
                            let txt = arr[0].get("text").and_then(Value::as_str).unwrap_or("");
                            return Ok(serde_json::from_str(txt).unwrap_or_else(|_| Value::String(txt.to_string())));
                        }
                        return Ok(Value::Array(arr.clone()));
                    }
                    Ok(out)
                },
            )
            .with_risk(risk)
            .with_egress(egress);
            spec.description = desc;
            spec.required_args = required;
            spec.arg_types = arg_types;
            specs.push(spec);
        }
        Ok(specs)
    }
}
