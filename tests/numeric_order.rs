use actp_rs::{ACTPBroker, IntegrityLevel, ReaderSet, ToolSpec};
use serde_json::json;

#[test]
fn exact_integer_filter_and_sort() {
    let mut broker = ACTPBroker::new("internal_ops");
    let n = 1_i64 << 53;
    broker.register_tool(ToolSpec::read_only(
        "data.read",
        IntegrityLevel::Trusted,
        ReaderSet::Public,
        move |_| Ok(json!([{"n": n + 1}, {"n": n}])),
    ));
    for (op, expected) in [(">", 1), ("<=", 1), ("<", 0), (">=", 2)] {
        for cutoff in ["9007199254740992", "9007199254740992.0"] {
            let plan = format!("return data.read() | filter(n {op} {cutoff}) | count()");
            assert_eq!(broker.run(&plan).val, Some(json!(expected)), "{plan}");
        }
    }
    assert_eq!(
        broker.run(r#"return data.read() | sort("n")"#).val,
        Some(json!([{"n": n}, {"n": n + 1}]))
    );
}

#[test]
fn mixed_signed_unsigned_and_fractional_order() {
    let mut broker = ACTPBroker::new("internal_ops");
    let mut values = vec![
        json!(i64::MIN),
        json!(i64::MIN + 1),
        json!(-0.5),
        json!(0),
        json!(0.5),
        json!(i64::MAX),
        json!(1_u64 << 63),
        json!(u64::MAX),
        json!(18446744073709551616.0_f64),
        json!(1e100),
    ];
    let rows: Vec<_> = values.drain(..).map(|n| json!({"n": n})).collect();
    let reversed = rows.iter().rev().cloned().collect::<Vec<_>>();
    broker.register_tool(ToolSpec::read_only(
        "data.read",
        IntegrityLevel::Trusted,
        ReaderSet::Public,
        move |_| Ok(json!(reversed)),
    ));
    assert_eq!(
        broker.run(r#"return data.read() | sort("n")"#).val,
        Some(json!(rows))
    );
}
