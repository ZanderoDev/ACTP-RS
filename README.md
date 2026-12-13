# ACTP-rs - Pure Rust Core Implementation of ACTP

**Specification & Standards:** [IETF Internet-Draft (`draft-mufid-actp-02`)](https://datatracker.ietf.org/doc/draft-mufid-actp/) | [ACTP Specification Portal](https://zanderodev.github.io/ACTP/) | Harness Guides: [Claude Code](https://zanderodev.github.io/ACTP/guides/claude-code-mcp.html), [Codex](https://zanderodev.github.io/ACTP/guides/codex-mcp.html), [Hermes](https://zanderodev.github.io/ACTP/guides/hermes-agent-mcp.html), [VS Code](https://zanderodev.github.io/ACTP/guides/vscode-mcp.html)

*(Bahasa Indonesia: [README.id.md](README.id.md))*

**ACTP-rs** is a **100% pure Rust core broker port** of **ACTP** (*Algebraic Capability Transport Protocol*), built as a high-throughput, memory-safe, zero-GIL companion to the Python stdlib reference repository (`ZanderoDev/ACTP`).

- **Author:** M. Ilham Mufid
- **License:** Apache-2.0
- **Minimum Supported Rust Version (MSRV):** **Rust 1.77+** (required by `rusqlite 0.32`; Debian/Ubuntu `apt` Rust 1.75 is too old-install via `rustup`).
- **Scope Note (Not a Full Port):** This repository ports the **core broker engine & `v1.1.0` (`draft-mufid-actp-02`) protocol primitives** (`ACTP-IR` parser/VM, Dual-Lattice IFC & PC-taint, 128-bit HMAC-CAS + SQLite spillover, Monotonic Session Registers `$0..$255`, State-Budgeted Thompson NFA `<= 512` states / `<= 1,024` epsilons, Declarative Linear `ValueGuard` with single-level `$0.field` column projection, `ACTP-SGIE`, `ACTP-AutoGate`, `TieredQExtract`, Dual-Era Gateway HTTP/stdio server, plus a standalone CLI/stdio runner). It intentionally omits the Python repo's simulated baseline harness, live LLM/Q-LLM evaluation suite, and LaTeX paper. Its native Rust test suite has **41 conformance, security, v1.1.0 & gateway tests** (`cargo test --release`, 0 warnings) alongside 147 standalone adversarial probes in the Python reference.


## Overview Video

<img width="600" height="338" alt="ACTP" src="https://github.com/user-attachments/assets/dad65daa-a351-4667-8f1a-d6840f81ddbf" />

## Verified Apples-to-Apples Benchmarks (`--release` vs. Python Stdlib)

Measured on the same Linux x86_64 machine (`cargo run --release --bin actp-bench`, raw JSON in [`results/rust_benchmark_results.json`](results/rust_benchmark_results.json)). Actual ratios vary by CPU and system load (independent verification on another machine observed `~3.0–3.6×` on the 500-plan broker test).

| Benchmark (Identical Workloads) | Python Stdlib Reference | **ACTP-rs (`--release`)** | Observed Result |
|---|---|---|---|
| **Broker latency (500 plans × 200 rows) p50** | `0.788 ms` (`0.584 ms` on other host) | **`0.1602 ms`** | **~3.0–4.9× faster** (machine-dependent) |
| **Broker latency p95 / p99** | `0.925 ms` / `1.213 ms` | **`0.1743 ms` / `0.1815 ms`** | **5.3×–6.7× faster** |
| **Linear regex `\w*\w?\w?x` (4,096 chars, 1,000-iter median)** | `9,960 µs` (Python NFA) | **`6.33 µs`** (`3.18 µs` at 2,048c; **1.99×** linear) | **~1,570× faster** than Python NFA |
| **Linear regex `.*a?a?a?a?a?a?a?a?x` (4,096 chars, 1,000-iter median)** | `24,640 µs` (Python NFA) | **`6.33 µs`** (`3.18 µs` at 2,048c; **1.99×** linear) | **~3,890× faster** than Python NFA |
| **`ACTP-SGIE` 1,000-tool catalog (16 queries; expanded Rust lexicon)** | `5.95 ms` (`87.5%` Hard Sem R@5) | **`0.8875 ms`** (`100.0%` R@5 on in-lexicon queries) | **5.3× faster** (recall not directly comparable; Rust uses expanded anchor lexicon) |
| **20k-row `filter+join+sort+spillover` (256 KB RAM cap)** | `63.31 ms` (1 spill) | **`71.95 ms`** (5 SQLite WAL spills) | Comparable (dominated by SQLite WAL spillover I/O) |
| **20-thread TOCTOU idempotency race** | `WINS=1` | **`WINS=1`** | 100% atomic |
| **Cross-language parity (`scripts/parity_test.py`)** | Reference | **8/8 identical** | Verified against `actp-cli --stdio` |
| **v1.1.0 Conformance, Security & Gateway Suites** | **16/16** core · **8/8** gw · **4/4** v1.1.0 · **147/147** probes | **41/41 PASS** (`cargo test --release`, 0 warnings) | 100% parity for `$0..$255` registers, State-Budgeted NFA & `ValueGuard` |
| **Fuzzing & 20-Thread Concurrency Gate** | **100,020 ops · 0 failures** | Verified atomic (`WINS=1`) | Cross-repo `v1.1.0` release gate |

## Unified State-Budgeted Thompson NFA (`v1.1.0` Parity)

- **Python reference & `ACTP-RS` parity:** As of `v1.1.0` (`draft-mufid-actp-02`), both Python and Rust enforce the exact same compile-time NFA state-budget contract (`<= 512` NFA states, `<= 1,024` epsilon transitions, `<= 16` group nesting depth, `<= 64` bounded repeat, pre-allocation bounded-repeat explosion checks rejecting patterns like `(a{100}){100}` as `UNSAFE_REGEX`), plus pattern length (`128`), input length (`4,096`), and per-plan scan (`65,536`) caps.
- **Linear-time execution:** Python runs a pure-stdlib Thompson NFA with visited-set epsilon-closure cycle safety (`(a*)+`), while `ACTP-RS` runs the Rust `regex` finite-automaton engine, both guaranteeing $O(|P| \cdot |T|)$ linear time with zero catastrophic backtracking.

## Live LLM Benchmark: Standard MCP vs. ACTP (`gpt-6.2-astra`, 0 CFG)

![ACTP Benchmark Analysis](assets/actp_benchmark_analysis.png)

*(Raw evidence: [`results/live_mcp_vs_actp_gpt62.json`](results/live_mcp_vs_actp_gpt62.json).)*

Real API token usage and end-to-end latency measured live against the official `mcp-server-time` (`stdio`, v2026.11.27) and a 500-row production log triage task (zero retries, zero grammar-constrained decoding):

| Live Workload (`gpt-6.2-astra`) | Standard MCP (Tool-Calling) | **ACTP (`ACTP-IR` 1-Shot)** | ACTP Advantage |
|---|---|---|---|
| **W1: Live `mcp-server-time` (5 RPCs)** | `2,592 tok` (3 turns, `44.21 s`) | **`397 tok`** (1 turn, `19.90 s`, broker `14.64 ms`) | **6.53× less tokens (-84.7%)**, **2.22× faster** |
| **W2: 500-Row Log Triage (`ans = 36`)** | `2,146 tok` (2 turns, `22.76 s`) | **`153 tok`** (1 turn, `9.43 s`, broker `5.20 ms`) | **14.03× less tokens (-92.9%)**, **2.41× faster** |


## ACTP-RS Gateway vNext (`v1.1.0`)

### What's New in `v1.1.0` (`draft-mufid-actp-02`)
- **Monotonic Session Register Aliases (`$0..$255`)**: Append-only per-session aliases for `cap://<cid>.<tag>` handles (returned as `"reg": "$N"` and resolved via `cap("$0")`) with zero silent eviction (`REGISTER_LIMIT_EXCEEDED`) and out-of-bounds rejection (`CAP_FORGERY_DETECTED`).
- **State-Budgeted Thompson NFA (`<= 512` states, `<= 1024` epsilon transitions)**: Replaces rigid syntactic regex bans with compile-time NFA state/epsilon budgets, pre-allocation bounded-repeat explosion protection (`(a{100}){100}` -> `UNSAFE_REGEX`), and visited-set epsilon-closure cycle safety (`(a*)+`), allowing practical patterns (`a+b+`, `\w+@\w+\.com`, `(foo|bar)+`) in guaranteed `O(|P| * |T|)` linear time.
- **Declarative Linear Value Guards (`ValueGuard`)**: Broker-side loop-free predicates (`==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `startswith`) over resolved JCS arguments (static constants or `TRUSTED` `$ref` handles, strict int/type discipline rejecting floats/coercion via `GUARD_TYPE_MISMATCH`), authorizing `ENDORSED` inputs on `HIGH_SINK` tools without manual approval iff `control_plane_taint == TRUSTED` and all guards pass.


`actp-cli` now includes a pure-Rust, zero-extra-dependency **Dual-Era MCP Gateway** (`2026-07-28` + Legacy `2025-11-25`) with byte-for-byte HKDF-SHA256 parity with Python `ACTP`, per-harness Bearer auth (`0600`), Host/Origin guards, SQLite Registry, and Atomic Approval Queue (`PENDING -> APPROVED -> EXECUTING -> CONSUMED / FAILED / UNKNOWN`):

```bash
# Diagnostics & initialize ~/.actp/ (0700 dir, 0600 master.key & tokens.json)
cargo run --release --bin actp-cli -- doctor

# Mint a per-harness Bearer token
cargo run --release --bin actp-cli -- tokens create hermes principal_hermes
cargo run --release --bin actp-cli -- tokens list

# Start loopback Dual-Endpoint MCP Gateway (/mcp Native + /mcp/compat)
cargo run --release --bin actp-cli -- serve --host 127.0.0.1 --port 1400

# Manage pending HIGH_SINK approvals
cargo run --release --bin actp-cli -- approvals list
cargo run --release --bin actp-cli -- approve apr_1234567890ab
cargo run --release --bin actp-cli -- reject  apr_1234567890ab
```

## Quickstart

```bash
# Requires Rust 1.77+ (install via rustup if system apt rustc is older)
cargo test --release
cargo run --release --bin actp-bench

# Run a plan via CLI or JSON-lines stdio
cargo run --release --bin actp-cli -- --plan 't = logs.query(); f = t | filter(level == "ERROR"); return f | count()'
echo '{"plan":"t = logs.query(); return t | group_count(\"level\")"}' | cargo run --release --bin actp-cli -- --stdio

# Verify cross-language output parity against the Python ACTP repo
python3 scripts/parity_test.py --python-repo ../ACTP --rust-bin ./target/release/actp-cli
```
