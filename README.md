# ACTP-rs — Pure Rust Implementation of ACTP

*(Bahasa Indonesia: [README.id.md](README.id.md))*

**ACTP-rs** is the 100% pure Rust implementation of **ACTP** (*Algebraic Capability Transport Protocol*), designed as a high-throughput, memory-safe, zero-GIL companion to the Python stdlib reference implementation.

- **Author:** M.ilham Mufid
- **License:** MIT
- **Artifacts:** Library crate (`actp_rs`), standalone CLI & JSON-lines stdio broker (`actp-cli`), and release benchmark runner (`actp-bench`).

## Key Capabilities

- **Hand-Written `ACTP-IR` Lexer, Parser & Static Validator (`src/ir.rs`):** Total-functional pipe IR with AST depth/node caps (`16` / `128`), banned sandbox escape identifiers, safe `{ident}`-only template rendering (64 KB cap), and compile-time linear-time regex validation.
- **Native Linear-Time Regex (`regex` crate):** Guaranteed $O(|P| \cdot |T|)$ DFA/Thompson NFA execution with zero backtracking, plus 4,096-char/row and 65,536-char/plan scan budgets.
- **Dual-Lattice IFC & PC-Taint (`src/ifc.rs`, `src/broker.rs`):** Enforces $\text{Biba Integrity} \times \text{Decentralized Readers}$ across static pre-flight analysis, `branch()` PC-taint, `converge()` fuel & termination-channel checks, output confidentiality gating (`caller_principal`), and `IFC_REDACTED_RUNTIME_ERROR` error-oracle redaction.
- **128-bit HMAC-Authenticated CAS Heap + SQLite Spillover (`src/cas.rs`):** Constant-time MAC verification, strict `max_ram_bytes` hard cap, per-session composite primary key `(session_id, cid)`, SHA-256 tamper verification on read, and cross-restart handle recovery.
- **Concurrency & Reliability:** Atomic per-key idempotency (`Mutex` per normalized key + bounded LRU + TTL + `idempotency_scope`) and Saga rollback on downstream or CAS overflow failures.
- **Extensions (`src/extensions.rs`):** Unicode `NFKC` + zero-width/Cyrillic homoglyph canonicalization, `ACTP-SGIE` (0 MB neural weights, 1,000-tool discovery), `ACTP-AutoGate` fail-closed classifier, and `TieredQExtract` section-stratified windowing + enum-conflict guard.

## Verified Release Benchmarks (Rust vs. Python Reference)

Measured on the same Linux x86_64 machine (`cargo run --release --bin actp-bench`, raw JSON in [`results/rust_benchmark_results.json`](results/rust_benchmark_results.json)):

| Benchmark | Python Stdlib Reference | **ACTP-rs (`--release`)** | Speedup / Note |
|---|---|---|---|
| **Broker latency (500 plans × 200 rows) p50** | `0.788 ms` | **`0.1607 ms`** | **4.9× faster** |
| **Broker latency p95 / p99** | `0.925 ms` / `1.213 ms` | **`0.1805 ms` / `0.2006 ms`** | **5.1×–6.0× faster** |
| **Linear regex `\w*\w?\w?x` (4,096 chars)** | `9,960 µs` (Python NFA) / `347,240 µs` (`re`) | **`6.39 µs`** | **1,558× faster** than Python NFA |
| **Linear regex `.*a?a?a?a?a?a?a?a?x` (4,096 chars)** | `24,640 µs` (Python NFA) / `~22s` (`re`) | **`6.35 µs`** | **3,880× faster** than Python NFA |
| **`ACTP-SGIE` 1,000-tool discovery (median)** | `5.95 ms` | **`0.8985 ms`** (`100%` R@5) | **6.6× faster** |
| **20k-row `filter+join+sort+spillover` (256 KB cap)** | `63.31 ms` (1 spill) | **`68.496 ms`** (5 eager SQLite WAL spills) | Includes durable SQLite WAL writes per CAS put |
| **20-thread TOCTOU idempotency race** | `WINS=1` | **`WINS=1`** | 100% atomic |

## Quickstart

```bash
# Run all 19 conformance & adversarial security tests (0 warnings)
cargo test --release

# Run native release benchmark suite
cargo run --release --bin actp-bench

# Execute a plan via CLI
cargo run --release --bin actp-cli -- --plan 't = logs.query(); f = t | filter(level == "ERROR"); return f | count()'

# Run in JSON-lines stdio mode (for Python / TypeScript / Go integration)
echo '{"plan":"t = logs.query(); return t | group_count(\"level\")"}' | cargo run --release --bin actp-cli -- --stdio
```

## Current Limitations

- **Research Prototype:** While all 19 native conformance & security test suites pass with zero warnings, this crate has not undergone an external third-party security audit or formal verification of non-interference.
- **LLM & Network Bottleneck:** Rust accelerates broker execution, regex matching, and catalog discovery by 5×–3,800×, but end-to-end agent latency remains dominated by remote LLM inference and external tool I/O.
- **SQLite Eager Persistence:** When `SQLiteCASBackend` is attached, `CASHeap::put` eagerly writes objects to SQLite WAL for crash-safe cross-restart recovery; high-throughput ephemeral pipelines can run in-memory (`sqlite: None`) when durability is not required.
