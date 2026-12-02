use actp_rs::{ACTPBroker, IntegrityLevel, McpStdioAdapter};
use std::time::Instant;

fn main() {
    let (mut adapter, init) = McpStdioAdapter::start(
        "python3",
        &["-m", "mcp_server_time", "--local-timezone", "Asia/Jakarta"],
        "time",
        IntegrityLevel::Trusted,
    )
    .expect("start McpStdioAdapter");
    println!("Rust McpStdioAdapter connected: {}", init["serverInfo"]);

    let specs = adapter.discover_tools(true).expect("discover_tools");
    println!(
        "Discovered {} tools via native McpStdioAdapter: {:?}",
        specs.len(),
        specs.iter().map(|s| s.name.as_str()).collect::<Vec<_>>()
    );

    let mut broker = ACTPBroker::new("internal_ops");
    for s in specs {
        broker.register_tool(s);
    }

    // 1. Live single call
    let r1 = broker.run(r#"return time.get_current_time(timezone="Asia/Jakarta")"#);
    assert!(r1.ok, "r1 failed: {:?}", r1);
    println!("  [PASS] live get_current_time -> tz={}", r1.val.as_ref().unwrap()["timezone"]);

    // 2. Live multi-hop object field chaining using get(t, "timezone") -> convert_time!
    let r2 = broker.run(
        r#"t = time.get_current_time(timezone="Asia/Jakarta"); tz = get(t, "timezone"); return time.convert_time(source_timezone=tz, time="14:00", target_timezone="UTC")"#,
    );
    assert!(r2.ok, "r2 failed: {:?}", r2);
    println!("  [PASS] live multi-hop get(t, 'timezone') -> convert_time: {}", r2.val.as_ref().unwrap()["target"]["datetime"]);

    // 3. Single-dict select() parity
    let r3 = broker.run(r#"t = time.get_current_time(timezone="Asia/Jakarta"); return t | select("timezone", "datetime")"#);
    assert!(r3.ok, "r3 failed: {:?}", r3);
    println!("  [PASS] live single-dict select(): {}", r3.val.as_ref().unwrap());

    // 4. Live isError propagation
    let r4 = broker.run(r#"return time.get_current_time(timezone="Mars/Olympus")"#);
    assert!(!r4.ok && r4.code.as_deref() == Some("RUNTIME_ERROR"), "r4 should fail: {:?}", r4);
    println!("  [PASS] live MCP isError=true properly failed: {:?}", r4.error);

    // 5. Dunder key blocked in get()
    let r5 = broker.run(r#"t = time.get_current_time(timezone="Asia/Jakarta"); return get(t, "__class__")"#);
    assert!(!r5.ok && r5.code.as_deref() == Some("AST_SANDBOX_VIOLATION"));
    println!("  [PASS] get(t, '__class__') blocked: {:?}", r5.code);

    // 6. 50x live latency
    let mut lats = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        assert!(broker.run(r#"return time.get_current_time(timezone="Asia/Jakarta")"#).ok);
        lats.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    lats.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!("  [BENCH] ACTP-Rust native McpStdioAdapter 50x p50={:.3} ms, p95={:.3} ms", lats[25], lats[47]);
}
