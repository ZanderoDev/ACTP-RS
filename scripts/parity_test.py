#!/usr/bin/env python3
"""
Cross-language parity verifier: runs identical ACTP-IR plans against the Python reference
broker and the compiled Rust `actp-cli --stdio` binary, asserting matching outputs & blocks.
Usage: python3 scripts/parity_test.py --python-repo /path/to/ACTP --rust-bin ./target/release/actp-cli
"""
import argparse, json, subprocess, sys
from pathlib import Path

SAMPLE_LOGS = [
    {"id": 1, "svc": "auth", "level": "INFO", "latency_ms": 12},
    {"id": 2, "svc": "pay", "level": "ERROR", "latency_ms": 840},
    {"id": 3, "svc": "pay", "level": "ERROR", "latency_ms": 620},
    {"id": 4, "svc": "api", "level": "WARN", "latency_ms": 210},
]

CASES = [
    ("count_errors", 't = logs.query(); f = t | filter(level == "ERROR"); return f | count()', True),
    ("filter_and_count", 't = logs.query(); f = t | filter(level == "ERROR" and latency_ms > 700); return f | count()', True),
    ("group_count", 't = logs.query(); return t | group_count("level")', True),
    ("select_limit", 't = logs.query(); return t | filter(level == "ERROR") | select("id", "svc")', True),
    ("ast_escape_import", 'x = __import__("os"); return x', False),
    ("ast_escape_eval", 'x = eval("1+1"); return x', False),
    ("template_traversal", 'return template("{x.__class__}", x="a")', False),
    ("unknown_tool", 'return ghost.run()', False),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--python-repo", required=True)
    ap.add_argument("--rust-bin", required=True)
    args = ap.parse_args()

    sys.path.insert(0, str(Path(args.python_repo) / "src"))
    from actp_core import ACTPBroker, ToolSpec, IntegrityLevel, PUBLIC_READERS, RiskLevel

    py_broker = ACTPBroker(caller_principal="internal_ops")
    py_broker.register_tool(ToolSpec("logs.query", "logs", "Logs", {}, IntegrityLevel.TRUSTED, PUBLIC_READERS, RiskLevel.READ_ONLY, lambda a: SAMPLE_LOGS))

    stdin_payload = "\n".join(json.dumps({"plan": plan}) for _, plan, _ in CASES) + "\n"
    proc = subprocess.run([args.rust_bin, "--stdio"], input=stdin_payload, capture_output=True, text=True, check=True)
    rust_outs = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    assert len(rust_outs) == len(CASES)

    passed = 0
    for (name, plan, expect_ok), r_out in zip(CASES, rust_outs):
        p_out = py_broker.run(plan)
        assert p_out["ok"] == expect_ok and r_out["ok"] == expect_ok, f"{name}: ok mismatch py={p_out} rs={r_out}"
        if expect_ok:
            assert p_out["val"] == r_out["val"], f"{name}: val mismatch py={p_out['val']} rs={r_out['val']}"
        else:
            assert p_out.get("code") and r_out.get("code"), f"{name}: missing error code py={p_out} rs={r_out}"
        passed += 1
        print(f"  [PASS] {name:20s} | ok={expect_ok} | val={r_out['val'] if expect_ok else r_out['code']}")

    py_broker.close()
    print(f"\nCross-language parity: {passed}/{len(CASES)} IDENTICAL!")


if __name__ == "__main__":
    main()
