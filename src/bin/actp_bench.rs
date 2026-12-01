use actp_rs::{
    validate_safe_regex, ACTPBroker, IntegrityLevel, ReaderSet, RiskLevel, SGIEIndex,
    SQLiteCASBackend, ToolDoc, ToolSpec,
};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn main() {
    println!("=== ACTP-rs Native Release Benchmark ===");

    // 1. Broker latency: 500 plans x 200 rows (matches Python bench_head_to_head.py)
    let rows_200: Value = Value::Array(
        (0..200)
            .map(|i| {
                json!({
                    "id": i,
                    "svc": if i % 2 == 0 { "pay" } else { "auth" },
                    "level": if i % 5 == 0 { "ERROR" } else { "INFO" },
                    "latency_ms": (i * 17) % 1000
                })
            })
            .collect(),
    );
    let mut b_lat = ACTPBroker::new("internal_ops");
    let r200_arc = Arc::new(rows_200);
    b_lat.register_tool(ToolSpec::read_only(
        "logs.query",
        IntegrityLevel::Trusted,
        ReaderSet::Public,
        move |_| Ok((*r200_arc).clone()),
    ));
    let plan_lat = r#"t = logs.query(); f = t | filter(level == "ERROR" and latency_ms > 300); return f | count()"#;

    // Warmup
    for _ in 0..20 {
        let o = b_lat.run(plan_lat);
        assert!(o.ok);
    }

    let mut times_ms = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        let o = b_lat.run(plan_lat);
        assert!(o.ok);
        times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    times_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = percentile(&times_ms, 0.50);
    let p95 = percentile(&times_ms, 0.95);
    let p99 = percentile(&times_ms, 0.99);
    println!("[1/5] Broker 500 plans (200 rows): p50={p50:.4} ms | p95={p95:.4} ms | p99={p99:.4} ms");

    // 2. 20,000-row filter + join + sort + SQLite spillover under 256 KB RAM cap
    let tmp_db = PathBuf::from(format!("/tmp/actp_rs_bench_{}.db", std::process::id()));
    let _ = fs::remove_file(&tmp_db);
    let sqlite = Arc::new(SQLiteCASBackend::open(&tmp_db).unwrap());
    let mut b_20k = ACTPBroker::with_config(
        "bench_20k",
        vec![7u8; 32],
        "internal_ops",
        256 * 1024, // 256 KB RAM cap
        32 * 1024 * 1024,
        Some(sqlite),
    );
    let left_20k: Value = Value::Array(
        (0..20_000)
            .map(|i| {
                json!({
                    "id": i,
                    "svc_id": i % 50,
                    "level": if i % 4 == 0 { "ERROR" } else { "INFO" },
                    "latency_ms": (i * 31) % 2000
                })
            })
            .collect(),
    );
    let right_50: Value = Value::Array(
        (0..50)
            .map(|s| json!({"svc_id": s, "owner": format!("team_{}", s % 5)}))
            .collect(),
    );
    let l_arc = Arc::new(left_20k);
    let r_arc = Arc::new(right_50);
    b_20k.register_tool(ToolSpec::read_only(
        "logs.bulk",
        IntegrityLevel::Trusted,
        ReaderSet::Public,
        move |_| Ok((*l_arc).clone()),
    ));
    b_20k.register_tool(ToolSpec::read_only(
        "svc.meta",
        IntegrityLevel::Trusted,
        ReaderSet::Public,
        move |_| Ok((*r_arc).clone()),
    ));
    let plan_20k = r#"
        a = logs.bulk()
        b = svc.meta()
        f = a | filter(level == "ERROR")
        j = f | join(b, on="svc_id")
        s = j | sort("latency_ms", desc=True)
        return s | limit(10)
    "#;
    let t0 = Instant::now();
    let out_20k = b_20k.run(plan_20k);
    let ms_20k = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(out_20k.ok, "20k pipeline failed: {:?}", out_20k.error);
    let (_, spills, _) = b_20k.cas_stats();
    let _ = fs::remove_file(&tmp_db);
    println!("[2/5] 20,000-row filter+join+sort+spillover (256 KB cap): {ms_20k:.3} ms (spills={spills})");

    // 3. Linear-time regex torture test on 4,096 chars (native Rust DFA/NFA)
    let evil_patterns = [r"(a+)+$", r"\w*\w?\w?x", r".*a?a?a?a?a?a?a?a?x"];
    let input_2k = "a".repeat(2048);
    let input_4k = "a".repeat(4096);
    let mut regex_results = Vec::new();
    for pat in evil_patterns {
        let re = validate_safe_regex(pat).unwrap();
        let t0 = Instant::now();
        let _ = re.is_match(&input_2k);
        let us_2k = t0.elapsed().as_secs_f64() * 1_000_000.0;
        let t0 = Instant::now();
        let matched = re.is_match(&input_4k);
        let us_4k = t0.elapsed().as_secs_f64() * 1_000_000.0;
        regex_results.push(json!({
            "pattern": pat,
            "us_2048": (us_2k * 100.0).round() / 100.0,
            "us_4096": (us_4k * 100.0).round() / 100.0,
            "matched": matched
        }));
    }
    println!("[3/5] Linear-time Regex 4,096c torture: {}", serde_json::to_string(&regex_results).unwrap());

    // 4. 1,000-tool ACTP-SGIE discovery benchmark
    let mut docs = vec![
        ToolDoc { name: "tickets.create".into(), namespace: "tickets".into(), description: "Create a bug issue ticket in Jira tracker".into(), schema_fields: vec!["title".into(), "severity".into()] },
        ToolDoc { name: "k8s.rollout_restart".into(), namespace: "k8s".into(), description: "Restart container pod deployment rollout".into(), schema_fields: vec!["namespace".into(), "deployment".into()] },
        ToolDoc { name: "billing.get_invoice".into(), namespace: "billing".into(), description: "Fetch customer payment receipt invoice".into(), schema_fields: vec!["invoice_id".into()] },
        ToolDoc { name: "pagerduty.page_oncall".into(), namespace: "pagerduty".into(), description: "Escalate alert and page oncall engineer".into(), schema_fields: vec!["incident_id".into()] },
    ];
    for i in 0..996 {
        docs.push(ToolDoc {
            name: format!("svc{}.op_{:03}", i % 20, i),
            namespace: format!("svc{}", i % 20),
            description: format!("Generic enterprise telemetry export operation item {i}"),
            schema_fields: vec!["id".into(), "cursor".into()],
        });
    }
    let sgie = SGIEIndex::build(docs);
    let queries = [
        ("create bug report", "tickets.create"),
        ("bounce crashed container pods", "k8s.rollout_restart"),
        ("stripe customer receipt", "billing.get_invoice"),
        ("escalate urgent incident alert", "pagerduty.page_oncall"),
    ];
    let mut sgie_times = Vec::new();
    let mut hits = 0usize;
    for _ in 0..50 {
        for (q, expected) in &queries {
            let t0 = Instant::now();
            let res = sgie.search(q, 5);
            sgie_times.push(t0.elapsed().as_secs_f64() * 1000.0);
            if res.iter().any(|(name, _)| name == expected) {
                hits += 1;
            }
        }
    }
    sgie_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let sgie_p50 = percentile(&sgie_times, 0.50);
    let sgie_r5 = (hits as f64 / (50.0 * queries.len() as f64)) * 100.0;
    println!("[4/5] ACTP-SGIE 1,000 tools: median={sgie_p50:.4} ms | Recall@5={sgie_r5:.1}%");

    // 5. 20-thread synchronized TOCTOU idempotency race
    let calls = Arc::new(AtomicUsize::new(0));
    let mut b_race = ACTPBroker::new("internal_ops");
    let c_clone = calls.clone();
    b_race.register_tool(
        ToolSpec::read_only("pay.charge", IntegrityLevel::Trusted, ReaderSet::Public, move |_| {
            c_clone.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"charged": true}))
        })
        .with_risk(RiskLevel::LowWrite),
    );
    let b_arc = Arc::new(b_race);
    let barrier = Arc::new(Barrier::new(20));
    let mut handles = Vec::new();
    for _ in 0..20 {
        let ba = b_arc.clone();
        let bar = barrier.clone();
        handles.push(thread::spawn(move || {
            bar.wait();
            let out = ba.run(r#"return pay.charge(amount=100)"#);
            assert!(out.ok);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let wins = calls.load(Ordering::SeqCst);
    assert_eq!(wins, 1, "TOCTOU race allowed {wins} executions!");
    println!("[5/5] 20-thread TOCTOU idempotency race: WINS={wins} (100% atomic)");

    let report = json!({
        "broker_500_plans_200_rows_ms": {
            "p50": (p50 * 10000.0).round() / 10000.0,
            "p95": (p95 * 10000.0).round() / 10000.0,
            "p99": (p99 * 10000.0).round() / 10000.0
        },
        "pipeline_20k_join_sort_spillover_ms": (ms_20k * 1000.0).round() / 1000.0,
        "cas_spill_events": spills,
        "linear_regex_4096_torture": regex_results,
        "sgie_1000_tools": {
            "median_ms": (sgie_p50 * 10000.0).round() / 10000.0,
            "recall_at_5_pct": sgie_r5
        },
        "toctou_20_thread_wins": wins
    });
    fs::create_dir_all("results").unwrap();
    fs::write("results/rust_benchmark_results.json", serde_json::to_string_pretty(&report).unwrap()).unwrap();
    println!("Saved raw evidence to results/rust_benchmark_results.json");
}
