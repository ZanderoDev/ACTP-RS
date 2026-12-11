use actp_rs::gateway::{
    run_doctor, spawn_http_for_test, GatewayRegistry, GatewayState, KeyRing,
    LEGACY_MCP_VERSION, MODERN_MCP_VERSION,
};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

fn temp_home(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("actp_rs_gw_test_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    p
}

fn http_raw(port: u16, req: &str) -> (u16, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.write_all(req.as_bytes()).expect("write");
    s.flush().expect("flush");
    let mut buf = String::new();
    s.read_to_string(&mut buf).expect("read");
    let status = buf
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = buf.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

#[test]
fn gw01_hkdf_domain_separation_and_rotation() {
    let home = temp_home("hkdf");
    let mut kr = KeyRing::load_or_init(&home).expect("keyring");
    assert_eq!(kr.active_key_id(), "k1");
    let (_, s1) = kr.derive_secret("local", "hermes", "s1", "cas-session", None, 32).unwrap();
    let (_, s2) = kr.derive_secret("local", "claude", "s1", "cas-session", None, 32).unwrap();
    assert_ne!(s1, s2);

    let k2 = kr.rotate_key().unwrap();
    assert_eq!(k2, "k2");
    let (_, s1_old) = kr.derive_secret("local", "hermes", "s1", "cas-session", Some("k1"), 32).unwrap();
    assert_eq!(s1, s1_old);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn gw02_http_security_auth_and_dual_era_mcp() {
    let home = temp_home("http");
    let mut state = GatewayState::open(&home).expect("state");
    let (_, tok) = state.tokens.create_token("hermes", "principal_hermes", vec![]).unwrap();
    let shared = Arc::new(Mutex::new(state));
    let port = spawn_http_for_test(Arc::clone(&shared)).expect("spawn");

    // 1. Missing token -> 401
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string();
    let (st, _) = http_raw(
        port,
        &format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nMCP-Protocol-Version: {MODERN_MCP_VERSION}\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
    );
    assert_eq!(st, 401);

    // 2. DNS rebinding Host -> 403
    let (st, _) = http_raw(
        port,
        &format!("POST /mcp HTTP/1.1\r\nHost: evil.example.com\r\nAuthorization: Bearer {tok}\r\nMCP-Protocol-Version: {MODERN_MCP_VERSION}\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
    );
    assert_eq!(st, 403);

    // 3. Invalid Origin -> 403
    let (st, _) = http_raw(
        port,
        &format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://evil.com\r\nAuthorization: Bearer {tok}\r\nMCP-Protocol-Version: {MODERN_MCP_VERSION}\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
    );
    assert_eq!(st, 403);

    // 4. GET /mcp -> 405 Method Not Allowed
    let (st, _) = http_raw(port, &format!("GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"));
    assert_eq!(st, 405);

    // 5. Modern server/discover -> 200
    let disc = json!({"jsonrpc":"2.0","id":2,"method":"server/discover"}).to_string();
    let (st, resp) = http_raw(
        port,
        &format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nMCP-Protocol-Version: {MODERN_MCP_VERSION}\r\nMcp-Method: server/discover\r\nContent-Length: {}\r\n\r\n{disc}", disc.len()),
    );
    assert_eq!(st, 200);
    let parsed: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(parsed["result"]["protocolVersion"], MODERN_MCP_VERSION);

    // 6. Legacy initialize -> 200
    let init = json!({"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":LEGACY_MCP_VERSION}}).to_string();
    let (st, resp) = http_raw(
        port,
        &format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nMCP-Protocol-Version: {LEGACY_MCP_VERSION}\r\nContent-Length: {}\r\n\r\n{init}", init.len()),
    );
    assert_eq!(st, 200);
    let parsed: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(parsed["result"]["protocolVersion"], LEGACY_MCP_VERSION);

    // 7. Unknown RPC method -> 404 + JSON-RPC -32601
    let unk = json!({"jsonrpc":"2.0","id":4,"method":"does/not/exist"}).to_string();
    let (st, resp) = http_raw(
        port,
        &format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nMCP-Protocol-Version: {MODERN_MCP_VERSION}\r\nContent-Length: {}\r\n\r\n{unk}", unk.len()),
    );
    assert_eq!(st, 404);
    let parsed: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(parsed["error"]["code"], -32601);

    // 8. Native tools/list -> ONLY actp.find and actp.run
    let (st, resp) = http_raw(
        port,
        &format!("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {tok}\r\nMCP-Protocol-Version: {MODERN_MCP_VERSION}\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
    );
    assert_eq!(st, 200);
    let parsed: Value = serde_json::from_str(&resp).unwrap();
    let names: Vec<&str> = parsed["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["actp.find", "actp.run"]);

    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn gw03_atomic_approval_retry_match_and_unknown_state() {
    let home = temp_home("apr");
    let reg = GatewayRegistry::open(&home).unwrap();
    let aid = reg.create_approval("hermes", "hermes:default", "src_1", "computer.delete", r#"{"path":"/x"}"#, "fp1", "pol1", 300.0).unwrap();
    assert_eq!(reg.approval_status(&aid).as_deref(), Some("PENDING"));
    assert!(reg.approve(&aid).unwrap());
    assert_eq!(reg.approval_status(&aid).as_deref(), Some("APPROVED"));

    // Wrong principal cannot claim
    assert!(reg.claim_approved("claude", "claude:default", "src_1", "computer.delete", r#"{"path":"/x"}"#, "fp1", "pol1").unwrap().is_none());
    // Wrong args cannot claim
    assert!(reg.claim_approved("hermes", "hermes:default", "src_1", "computer.delete", r#"{"path":"/y"}"#, "fp1", "pol1").unwrap().is_none());

    // Exact match atomically transitions APPROVED -> EXECUTING
    let (claimed_aid, jid) = reg.claim_approved("hermes", "hermes:default", "src_1", "computer.delete", r#"{"path":"/x"}"#, "fp1", "pol1").unwrap().unwrap();
    assert_eq!(claimed_aid, aid);
    assert_eq!(reg.approval_status(&aid).as_deref(), Some("EXECUTING"));

    // Mark UNKNOWN on transport drop
    reg.complete_execution(&aid, &jid, "UNKNOWN", Some("tcp reset")).unwrap();
    assert_eq!(reg.approval_status(&aid).as_deref(), Some("UNKNOWN"));

    // Doctor passes
    let doc = run_doctor(&home);
    assert_eq!(doc["ok"], true);
    let _ = std::fs::remove_dir_all(&home);
}


#[test]
fn test_live_token_revoke_hot_reload() {
    let dir = std::env::temp_dir().join(format!("actp_rs_revoke_hot_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut tm_daemon = actp_rs::gateway::TokenManager::load_or_init(&dir).expect("init daemon tm");
    let (tid, raw) = tm_daemon
        .create_token("hermes", "principal_a", vec!["mcp:native".to_string()])
        .expect("create token");
    let hdr = format!("Bearer {}", raw);
    assert!(tm_daemon.authenticate_bearer(Some(&hdr)).is_some());

    // Simulate separate CLI process revoking token while daemon stays running
    let mut tm_cli = actp_rs::gateway::TokenManager::load_or_init(&dir).expect("init cli tm");
    assert!(tm_cli.revoke_token(&tid).expect("revoke"));

    // Running daemon TokenManager MUST reject immediately without restart
    assert!(tm_daemon.authenticate_bearer(Some(&hdr)).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}
