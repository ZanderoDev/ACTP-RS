use actp_rs::gateway::{run_doctor, serve_http_loopback, GatewayRegistry, GatewayState, TokenManager};
use actp_rs::{ACTPBroker, IntegrityLevel, ReaderSet, RiskLevel, ToolSpec};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn default_home() -> PathBuf {
    std::env::var("ACTP_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let h = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(h).join(".actp")
        })
}

fn build_demo_broker(caller: &str) -> ACTPBroker {
    let mut broker = ACTPBroker::new(caller);
    broker.register_tool(ToolSpec::read_only(
        "logs.query",
        IntegrityLevel::Trusted,
        ReaderSet::Public,
        |_args| {
            Ok(json!([
                {"id": 1, "svc": "auth", "level": "INFO", "latency_ms": 12},
                {"id": 2, "svc": "pay", "level": "ERROR", "latency_ms": 840},
                {"id": 3, "svc": "pay", "level": "ERROR", "latency_ms": 620},
                {"id": 4, "svc": "api", "level": "WARN", "latency_ms": 210}
            ]))
        },
    ));
    broker.register_tool(
        ToolSpec::read_only(
            "tickets.create",
            IntegrityLevel::Trusted,
            ReaderSet::Public,
            |args| {
                Ok(json!({
                    "ticket_id": "TCK-1001",
                    "summary": args.get("summary").cloned().unwrap_or(Value::Null)
                }))
            },
        )
        .with_risk(RiskLevel::LowWrite)
        .with_arg_schema(vec!["summary"], vec![("summary", "string")]),
    );
    broker
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 2 && (args[1] == "--help" || args[1] == "-h") {
        println!("actp-cli - Pure Rust ACTP Broker & Gateway vNext CLI");
        println!("Usage:");
        println!("  actp-cli --plan '<ACTP-IR plan>' [--caller <principal>]");
        println!("  echo '{{\"plan\":\"...\"}}' | actp-cli --stdio");
        println!("  actp-cli serve [--host 127.0.0.1] [--port 1400]");
        println!("  actp-cli tokens create <harness> <principal> | list | revoke <id>");
        println!("  actp-cli approvals list | approve <id> | reject <id>");
        println!("  actp-cli doctor");
        return;
    }

    let home = default_home();

    if args.len() >= 2 {
        match args[1].as_str() {
            "doctor" => {
                println!("{}", serde_json::to_string_pretty(&run_doctor(&home)).unwrap());
                return;
            }
            "serve" => {
                let mut host = "127.0.0.1".to_string();
                let mut port: u16 = 1400;
                let mut i = 2;
                while i < args.len() {
                    match args[i].as_str() {
                        "--host" if i + 1 < args.len() => {
                            host = args[i + 1].clone();
                            i += 2;
                        }
                        "--port" if i + 1 < args.len() => {
                            port = args[i + 1].parse().unwrap_or(1400);
                            i += 2;
                        }
                        _ => i += 1,
                    }
                }
                let state = Arc::new(Mutex::new(GatewayState::open(&home).expect("open gateway state")));
                serve_http_loopback(state, &host, port).expect("serve loopback");
                return;
            }
            "tokens" => {
                let mut tm = TokenManager::load_or_init(&home).expect("load tokens");
                match args.get(2).map(String::as_str) {
                    Some("create") if args.len() >= 5 => {
                        let (tid, raw) = tm.create_token(&args[3], &args[4], vec![]).expect("create token");
                        println!("{}", serde_json::to_string_pretty(&json!({"token_id": tid, "bearer_token": raw})).unwrap());
                    }
                    Some("list") => {
                        println!("{}", serde_json::to_string_pretty(&json!({"tokens": tm.list_tokens()})).unwrap());
                    }
                    Some("revoke") if args.len() >= 4 => {
                        let ok = tm.revoke_token(&args[3]).expect("revoke");
                        println!("{}", serde_json::to_string_pretty(&json!({"ok": ok})).unwrap());
                    }
                    _ => eprintln!("Usage: actp-cli tokens create <harness> <principal> | list | revoke <id>"),
                }
                return;
            }
            "approvals" => {
                let reg = GatewayRegistry::open(&home).expect("open registry");
                println!("{}", serde_json::to_string_pretty(&json!({"approvals": reg.list_approvals()})).unwrap());
                return;
            }
            "approve" if args.len() >= 3 => {
                let reg = GatewayRegistry::open(&home).expect("open registry");
                let ok = reg.approve(&args[2]).expect("approve");
                println!("{}", serde_json::to_string_pretty(&json!({"ok": ok, "approval_id": args[2]})).unwrap());
                return;
            }
            "reject" if args.len() >= 3 => {
                let reg = GatewayRegistry::open(&home).expect("open registry");
                let ok = reg.reject(&args[2]).expect("reject");
                println!("{}", serde_json::to_string_pretty(&json!({"ok": ok, "approval_id": args[2]})).unwrap());
                return;
            }
            _ => {}
        }
    }

    let mut caller = "internal_ops".to_string();
    let mut plan_arg: Option<String> = None;
    let mut stdio_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--caller" if i + 1 < args.len() => {
                caller = args[i + 1].clone();
                i += 2;
            }
            "--plan" if i + 1 < args.len() => {
                plan_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--stdio" => {
                stdio_mode = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let broker = build_demo_broker(&caller);

    if let Some(plan) = plan_arg {
        let out = broker.run(&plan);
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return;
    }

    if stdio_mode {
        let stdin = io::stdin();
        let mut stdout = io::stdout();
        for line in stdin.lock().lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let req: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let _ = writeln!(stdout, "{}", json!({"ok": false, "code": "INVALID_JSON", "error": e.to_string()}));
                    let _ = stdout.flush();
                    continue;
                }
            };
            let Some(plan) = req.as_object().and_then(|m| m.get("plan")).and_then(Value::as_str) else {
                let _ = writeln!(stdout, "{}", json!({"ok": false, "code": "INVALID_REQUEST", "error": "Expected JSON object with string 'plan' field."}));
                let _ = stdout.flush();
                continue;
            };
            let out = broker.run(plan);
            let _ = writeln!(stdout, "{}", serde_json::to_string(&out).unwrap());
            let _ = stdout.flush();
        }
        return;
    }

    let default_plan = r#"t = logs.query(); f = t | filter(level == "ERROR" and latency_ms > 500); return f | count()"#;
    let out = broker.run(default_plan);
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
