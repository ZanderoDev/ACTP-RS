# ACTP-rs — Implementasi 100% Rust Murni untuk ACTP

*(English version: [README.md](README.md))*

**ACTP-rs** adalah implementasi **100% Rust murni** dari **ACTP** (*Algebraic Capability Transport Protocol*), dirancang sebagai pendamping berkecepatan tinggi, aman memori, dan bebas GIL untuk implementasi referensi Python stdlib.

- **Penulis:** M.ilham Mufid
- **Lisensi:** MIT
- **Komponen:** Library crate (`actp_rs`), CLI & broker JSON-lines stdio mandiri (`actp-cli`), serta suite benchmark release (`actp-bench`).

## Hasil Benchmark Terverifikasi (Rust vs. Referensi Python)

Diukur pada mesin Linux x86_64 yang sama (`cargo run --release --bin actp-bench`, data mentah di [`results/rust_benchmark_results.json`](results/rust_benchmark_results.json)):

| Benchmark | Referensi Python Stdlib | **ACTP-rs (`--release`)** | Peningkatan / Catatan |
|---|---|---|---|
| **Latensi broker (500 plan × 200 baris) p50** | `0,788 ms` | **`0,1607 ms`** | **4,9× lebih cepat** |
| **Latensi broker p95 / p99** | `0,925 ms` / `1,213 ms` | **`0,1805 ms` / `0,2006 ms`** | **5,1×–6,0× lebih cepat** |
| **Regex linear `\w*\w?\w?x` (4.096 karakter)** | `9.960 µs` (NFA Python) / `347.240 µs` (`re`) | **`6,39 µs`** | **1.558× lebih cepat** dari NFA Python |
| **Regex linear `.*a?a?a?a?a?a?a?a?x` (4.096 karakter)** | `24.640 µs` (NFA Python) / `~22s` (`re`) | **`6,35 µs`** | **3.880× lebih cepat** dari NFA Python |
| **Discovery `ACTP-SGIE` 1.000 tool (median)** | `5,95 ms` | **`0,8985 ms`** (`100%` R@5) | **6,6× lebih cepat** |
| **Pipeline 20k baris `filter+join+sort+spillover` (cap 256 KB)** | `63,31 ms` (1 spill) | **`68,496 ms`** (5 spill SQLite WAL eager) | Termasuk penulisan tahan-crash ke SQLite WAL tiap CAS put |
| **Uji balap TOCTOU 20 thread** | `WINS=1` | **`WINS=1`** | 100% atomik |

## Cara Menjalankan

```bash
# Jalankan seluruh 19 uji konformansi & keamanan adversarial (0 warning)
cargo test --release

# Jalankan benchmark release native
cargo run --release --bin actp-bench

# Eksekusi rencana lewat CLI
cargo run --release --bin actp-cli -- --plan 't = logs.query(); f = t | filter(level == "ERROR"); return f | count()'

# Mode JSON-lines stdio (bisa dipanggil dari Python / TypeScript / Go)
echo '{"plan":"t = logs.query(); return t | group_count(\"level\")"}' | cargo run --release --bin actp-cli -- --stdio
```
