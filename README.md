# ACTP-rs — Pure Rust Core Implementation of ACTP

*(Bahasa Indonesia: [README.id.md](README.id.md))*

**ACTP-rs** is a **100% pure Rust core broker port** of **ACTP** (*Algebraic Capability Transport Protocol*), built as a high-throughput, memory-safe, zero-GIL companion to the Python stdlib reference repository (`ZanderoDev/ACTP`).

- **Author:** M. Ilham Mufid
- **License:** MIT
- **Minimum Supported Rust Version (MSRV):** **Rust 1.77+** (required by `rusqlite 0.32`; Debian/Ubuntu `apt` Rust 1.75 is too old—install via `rustup`).
- **Scope Note (Not a Full Port):** This repository ports the **core broker engine** (`ACTP-IR` parser/VM, Dual-Lattice IFC & PC-taint, 128-bit HMAC-CAS + SQLite spillover, linear-time regex, `ACTP-SGIE`, `ACTP-AutoGate`, `TieredQExtract`, plus a standalone CLI/stdio runner). It intentionally omits the Python repo's MCP stdio/HTTP adapters, simulated baseline harness, live LLM/Q-LLM evaluation suite, and LaTeX paper. Its native test suite has **23 conformance & adversarial tests** (versus 73 standalone probes in the Python reference).


## Overview Video (60s)

Watch the 60-second architecture & benchmark overview of ACTP-Rust (Pure Rust Workspace, Native Broker, Linear-Time Regex, and 20-Thread TOCTOU Safety):

https://github.com/ZanderoDev/ACTP-Rust/raw/main/assets/actp-rs-explainer-1080p.mp4

*(Local file: [`assets/actp-rs-explainer-1080p.mp4`](assets/actp-rs-explainer-1080p.mp4))*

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

## Regex Validator Philosophy Difference

- **Python reference:** Uses a 3-layer defense combining static heuristic pattern rejection (e.g., rejecting `a*a*b` and `\w*\w?\w?x`) with a pure-stdlib linear-time Thompson NFA (`LinearRegexEngine`) and character/deadline budgets.
- **ACTP-rs:** Relies directly on the Rust `regex` crate's guaranteed $O(|P| \cdot |T|)$ finite-automaton engine (zero backtracking), rejecting non-regular features (backreferences, lookarounds) and enforcing pattern length (`128`), input length (`4,096`), and per-plan scan (`65,536`) caps.

## Live LLM Benchmark: Standard MCP vs. ACTP (`gpt-6.2-astra`, 0 CFG)

![ACTP Benchmark Analysis](assets/actp_benchmark_analysis.png)

*(Raw evidence: [`results/live_mcp_vs_actp_gpt62.json`](results/live_mcp_vs_actp_gpt62.json).)*

Real API token usage and end-to-end latency measured live against the official `mcp-server-time` (`stdio`, v2026.11.27) and a 500-row production log triage task (zero retries, zero grammar-constrained decoding):

| Live Workload (`gpt-6.2-astra`) | Standard MCP (Tool-Calling) | **ACTP (`ACTP-IR` 1-Shot)** | ACTP Advantage |
|---|---|---|---|
| **W1: Live `mcp-server-time` (5 RPCs)** | `2,592 tok` (3 turns, `44.21 s`) | **`397 tok`** (1 turn, `19.90 s`, broker `14.64 ms`) | **6.53× less tokens (-84.7%)**, **2.22× faster** |
| **W2: 500-Row Log Triage (`ans = 36`)** | `2,146 tok` (2 turns, `22.76 s`) | **`153 tok`** (1 turn, `9.43 s`, broker `5.20 ms`) | **14.03× less tokens (-92.9%)**, **2.41× faster** |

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
