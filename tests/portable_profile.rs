use actp_rs::{ACTPBroker, GatewayState, IntegrityLevel, PrincipalContext, ReaderSet, ToolSpec};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

fn broker() -> ACTPBroker {
    let mut b = ACTPBroker::new("ops");
    b.register_tool(ToolSpec::read_only(
        "logs.query",
        IntegrityLevel::Trusted,
        ReaderSet::Public,
        |_| Ok(json!([{"ms":500},{"ms":9007199254740993_i64}])),
    ));
    b
}

#[test]
fn exact_numeric_equality_and_membership() {
    let b = broker();
    for (test, n) in [
        ("== 500.0", 1),
        ("!= 500.0", 1),
        ("in [500.0]", 1),
        ("not in [500.0]", 1),
        ("== 9007199254740992.0", 0),
        ("== 9007199254740993", 1),
    ] {
        assert_eq!(
            b.run(&format!(
                "return logs.query() | filter(ms {test}) | count()"
            ))
            .val,
            Some(json!(n)),
            "{test}"
        );
    }
}

#[test]
fn count_text_and_objects() {
    let b = broker();
    for (text, n) in [
        ("", 0),
        ("a", 1),
        ("a\\nb\\n", 2),
        ("a\\r\\nb", 2),
        ("a\\rb", 2),
        ("a\\n\\n", 2),
        ("a\u{2028}b", 2),
    ] {
        assert_eq!(
            b.run(&format!("return \"{text}\" | count()")).val,
            Some(json!(n))
        );
    }
    assert_eq!(b.run("return {'a':1,'b':2} | count()").val, Some(json!(2)));
}

#[test]
fn named_assignments_return_only_readable_handles() {
    let mut b = broker();
    b.register_tool(ToolSpec::read_only(
        "data.restricted",
        IntegrityLevel::Trusted,
        ReaderSet::restricted(["other"]),
        |_| Ok(json!(42)),
    ));
    let out = b.run("a=logs.query(); _expr=3; private=data.restricted()");
    assert!(out.ok && out.val.is_none());
    let caps = out.completed_caps.unwrap();
    assert_eq!(caps.len(), 2);
    assert_eq!(b.get_handle(&caps["_expr"]).unwrap().0, json!(3));
    assert!(!caps.contains_key("private"));
    assert_eq!(b.run("logs.query() | count()").val, Some(json!(2)));
}

#[test]
fn reject_malformed_plans_before_invocation() {
    let mut b = broker();
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    b.register_tool(ToolSpec::read_only(
        "demo.read",
        IntegrityLevel::Trusted,
        ReaderSet::Public,
        move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(json!(1))
        },
    ));
    for plan in [
        "return demo.read();return 1",
        "a=demo.read() b=2;return b",
        "a=demo.read();;return a",
        "return demo.read()\nx=1",
    ] {
        let r = b.run(plan);
        assert_eq!(r.code.as_deref(), Some("COMPILE_ERROR"));
        assert_eq!(r.stage.as_deref(), Some("preflight"));
        assert_eq!(r.side_effects, Some(0));
    }
    assert_eq!(
        b.run(&("a=demo.read();".repeat(32) + "return a"))
            .code
            .as_deref(),
        Some("BUDGET_EXCEEDED")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(b.run(&("a=1;".repeat(31) + "return a")).ok);
}

#[test]
fn withholding_is_default_and_redacts_field_names() {
    let mut b = broker();
    b.register_tool(ToolSpec::read_only(
        "items.read",
        IntegrityLevel::Untrusted,
        ReaderSet::Public,
        |_| Ok(json!([{"private_key_name":"private_value"}])),
    ));
    let r = b.run("return items.read()");
    assert!(r.ok && r.val.is_none() && r.content_withheld);
    let wire = json!(r);
    assert_eq!(wire["mode"], "ref");
    assert_eq!(wire["fp"]["content_withheld"], true);
    assert_eq!(wire["fp"]["meta"]["col_count"], 1);
    assert_eq!(wire["fp"]["cap"], wire["cap"]);
    assert!(wire.get("val").is_none() && !wire.to_string().contains("private_"));
    b.withhold_untrusted_output = false;
    let raw = b.run("return items.read()");
    assert_eq!(raw.mode.as_deref(), Some("raw_tainted_return"));
    assert_eq!(raw.control_plane_taint.as_deref(), Some("UNTRUSTED"));
}

fn call(g: &GatewayState, p: &PrincipalContext, name: &str, args: Value) -> Value {
    let (status,out)=g.handle_jsonrpc("native",p,&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}),None,None,None);
    assert_eq!(status, 200, "{out:?}");
    out.unwrap()["result"]["structuredContent"].clone()
}

#[test]
fn native_discovery_and_execution_share_an_installed_broker() {
    let path = std::env::temp_dir().join(format!("actp-native-{:016x}", rand::random::<u64>()));
    std::fs::create_dir(&path).unwrap();
    let mut g = GatewayState::open(&path).unwrap();
    let p = PrincipalContext {
        principal_id: "ops".into(),
        token_id: "test-one".into(),
        harness_name: "tests".into(),
        scopes: vec!["mcp:native".into()],
    };
    let other = PrincipalContext {
        token_id: "test-two".into(),
        ..p.clone()
    };
    let catalog = |principal| call(&g, principal, "actp.find", json!({"query":"*"}));
    assert_eq!(catalog(&p)["n"], 0);
    assert_eq!(
        call(&g, &p, "actp.run", json!({"plan":"return logs.query()"}))["code"],
        "UNKNOWN_TOOL"
    );
    assert!(g
        .install_native_broker(&p, ACTPBroker::new("different"))
        .is_err());
    g.install_native_broker(&p, broker()).unwrap();
    assert_eq!(
        call(&g, &p, "actp.find", json!({"query":"*"}))["ns"]["logs"]["c"],
        1
    );
    assert_eq!(
        call(
            &g,
            &p,
            "actp.find",
            json!({"query":"logs.query","detail":"full"})
        )["t"][0]["name"],
        "logs.query"
    );
    let first = call(&g, &p, "actp.run", json!({"plan":"return logs.query()"}));
    assert_eq!(first["reg"], "$0");
    let later = call(
        &g,
        &p,
        "actp.run",
        json!({"plan":"return cap(\"$0\") | count()"}),
    );
    assert_eq!(later["val"], 2, "{later}");
    assert_eq!(call(&g, &other, "actp.find", json!({"query":"*"}))["n"], 0);
    g.close_native_session(&p);
    assert_eq!(call(&g, &p, "actp.find", json!({"query":"*"}))["n"], 0);
    drop(g);
    std::fs::remove_dir_all(path).unwrap();
}
