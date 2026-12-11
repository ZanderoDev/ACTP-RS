use actp_rs::gateway::{run_doctor, serve_http_loopback, GatewayRegistry, GatewayState, TokenManager};
use actp_rs::{ACTPBroker, IntegrityLevel, ReaderSet, RiskLevel, ToolSpec};
use serde_json::{json, Value};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const CYAN: &str = "\x1b[36m";
const BRIGHT_GREEN: &str = "\x1b[92m";
const BRIGHT_CYAN: &str = "\x1b[96m";

fn color_enabled(no_color_flag: bool) -> bool {
    if no_color_flag {
        return false;
    }
    if let Ok(v) = std::env::var("NO_COLOR") {
        if !v.is_empty() {
            return false;
        }
    }
    if let Ok(v) = std::env::var("FORCE_COLOR") {
        if !v.is_empty() && v != "0" {
            return true;
        }
    }
    if let Ok(t) = std::env::var("TERM") {
        if t.eq_ignore_ascii_case("dumb") {
            return false;
        }
    }
    io::stdout().is_terminal()
}

fn format_colored_json(val: &Value, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    let inner = "  ".repeat(indent + 1);
    match val {
        Value::Null => {
            out.push_str(DIM);
            out.push_str("null");
            out.push_str(RESET);
        }
        Value::Bool(b) => {
            out.push_str(if *b { BRIGHT_GREEN } else { RED });
            out.push_str(if *b { "true" } else { "false" });
            out.push_str(RESET);
        }
        Value::Number(n) => {
            out.push_str(YELLOW);
            out.push_str(&n.to_string());
            out.push_str(RESET);
        }
        Value::String(_) => {
            out.push_str(GREEN);
            out.push_str(&serde_json::to_string(val).unwrap_or_else(|_| "\"\"".to_string()));
            out.push_str(RESET);
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (idx, item) in arr.iter().enumerate() {
                out.push_str(&inner);
                format_colored_json(item, indent + 1, out);
                if idx + 1 < arr.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&pad);
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let len = map.len();
            for (idx, (k, v)) in map.iter().enumerate() {
                out.push_str(&inner);
                out.push_str(CYAN);
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
                out.push_str(RESET);
                out.push_str(": ");
                format_colored_json(v, indent + 1, out);
                if idx + 1 < len {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&pad);
            out.push('}');
        }
    }
}

fn print_json<T: serde::Serialize>(val: &T, no_color_flag: bool) {
    if color_enabled(no_color_flag) {
        if let Ok(v) = serde_json::to_value(val) {
            let mut buf = String::new();
            format_colored_json(&v, 0, &mut buf);
            println!("{}", buf);
            return;
        }
    }
    if let Ok(s) = serde_json::to_string_pretty(val) {
        println!("{}", s);
    }
}

fn print_help(no_color_flag: bool) {
    let c = color_enabled(no_color_flag);
    let paint = |s: &str, code: &str| -> String {
        if c {
            format!("{}{}{}", code, s, RESET)
        } else {
            s.to_string()
        }
    };
    println!(
        "{}",
        paint(
            &format!("actp-cli v{} - Pure Rust ACTP Broker & Gateway vNext CLI", env!("CARGO_PKG_VERSION")),
            &format!("{}{}", BOLD, BRIGHT_CYAN)
        )
    );
    println!("{}", paint("Usage:", &format!("{}{}", BOLD, YELLOW)));
    println!("  {} {} {}", paint("actp-cli", &format!("{}{}", BOLD, CYAN)), paint("--plan", GREEN), paint("'<ACTP-IR plan>' [--caller <principal>] [--no-color]", DIM));
    println!("  {} | {} {}", paint("echo '{\"plan\":\"...\"}'", DIM), paint("actp-cli", &format!("{}{}", BOLD, CYAN)), paint("--stdio", GREEN));
    println!("  {} {} {}", paint("actp-cli", &format!("{}{}", BOLD, CYAN)), paint("serve", &format!("{}{}", BOLD, GREEN)), paint("[--host 127.0.0.1] [--port 1400]", DIM));
    println!("  {} {} {}", paint("actp-cli", &format!("{}{}", BOLD, CYAN)), paint("tokens", &format!("{}{}", BOLD, GREEN)), paint("create <harness> <principal> | list | revoke <id>", DIM));
    println!("  {} {} {}", paint("actp-cli", &format!("{}{}", BOLD, CYAN)), paint("approvals", &format!("{}{}", BOLD, GREEN)), paint("list | approve <id> | reject <id>", DIM));
    println!("  {} {}", paint("actp-cli", &format!("{}{}", BOLD, CYAN)), paint("doctor", &format!("{}{}", BOLD, GREEN)));
}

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
    let raw_args: Vec<String> = std::env::args().collect();
    let no_color = raw_args.iter().any(|a| a == "--no-color");
    let args: Vec<String> = raw_args.into_iter().filter(|a| a != "--no-color").collect();

    if args.len() >= 2 && (args[1] == "--help" || args[1] == "-h") {
        print_help(no_color);
        return;
    }

    let home = default_home();

    if args.len() >= 2 {
        match args[1].as_str() {
            "doctor" => {
                print_json(&run_doctor(&home), no_color);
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
                        print_json(&json!({"token_id": tid, "bearer_token": raw}), no_color);
                    }
                    Some("list") => {
                        print_json(&json!({"tokens": tm.list_tokens()}), no_color);
                    }
                    Some("revoke") if args.len() >= 4 => {
                        let ok = tm.revoke_token(&args[3]).expect("revoke");
                        print_json(&json!({"ok": ok}), no_color);
                    }
                    _ => eprintln!("Usage: actp-cli tokens create <harness> <principal> | list | revoke <id>"),
                }
                return;
            }
            "approvals" => {
                let reg = GatewayRegistry::open(&home).expect("open registry");
                print_json(&json!({"approvals": reg.list_approvals()}), no_color);
                return;
            }
            "approve" if args.len() >= 3 => {
                let reg = GatewayRegistry::open(&home).expect("open registry");
                let ok = reg.approve(&args[2]).expect("approve");
                print_json(&json!({"ok": ok, "approval_id": args[2]}), no_color);
                return;
            }
            "reject" if args.len() >= 3 => {
                let reg = GatewayRegistry::open(&home).expect("open registry");
                let ok = reg.reject(&args[2]).expect("reject");
                print_json(&json!({"ok": ok, "approval_id": args[2]}), no_color);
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
        print_json(&out, no_color);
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
            if let Ok(s) = serde_json::to_string(&out) {
                let _ = writeln!(stdout, "{}", s);
            }
            let _ = stdout.flush();
        }
        return;
    }

    let default_plan = r#"t = logs.query(); f = t | filter(level == "ERROR" and latency_ms > 500); return f | count()"#;
    let out = broker.run(default_plan);
    print_json(&out, no_color);
}
