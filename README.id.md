# ACTP-rs - Implementasi Inti Broker ACTP 100% Rust Murni

**Spesifikasi & Standar:** [IETF Internet-Draft (`draft-mufid-actp-02`)](https://datatracker.ietf.org/doc/draft-mufid-actp/) | [Portal Spesifikasi ACTP](https://zanderodev.github.io/ACTP/) | Panduan Harness: [Claude Code](https://zanderodev.github.io/ACTP/guides/claude-code-mcp.html), [Codex](https://zanderodev.github.io/ACTP/guides/codex-mcp.html), [Hermes](https://zanderodev.github.io/ACTP/guides/hermes-agent-mcp.html), [VS Code](https://zanderodev.github.io/ACTP/guides/vscode-mcp.html)

*(English version: [README.md](README.md))*

**ACTP-rs** adalah **port inti broker 100% Rust murni** dari **ACTP** (*Algebraic Capability Transport Protocol*), dibangun sebagai pendamping berkecepatan tinggi, aman memori, dan bebas GIL untuk repositori referensi Python stdlib (`ZanderoDev/ACTP`).

- **Penulis:** M. Ilham Mufid
- **Lisensi:** Apache-2.0
- **Versi Rust Minimum (MSRV):** **Rust 1.77+** (dibutuhkan `rusqlite 0.32`; paket `rustc` 1.75 bawaan `apt` terlalu lama-pasang lewat `rustup`).
- **Catatan Cakupan (Bukan Port Penuh):** Repositori ini mem-porting **mesin inti broker & primitif protokol `v1.1.0` (`draft-mufid-actp-02`)** (`ACTP-IR` parser/VM, Dual-Lattice IFC & PC-taint, HMAC-CAS 128-bit + spillover SQLite, Session Register Monotonik `$0..$255`, State-Budgeted Thompson NFA `<= 512` state / `<= 1.024` epsilon, `ValueGuard` deklaratif dengan proyeksi kolom tabel `$0.field`, `ACTP-SGIE`, `ACTP-AutoGate`, `TieredQExtract`, Dual-Era Gateway HTTP/stdio, serta CLI/stdio runner). Baseline simulasi, benchmark LLM live, dan paper LaTeX tetap berada di repo Python. Suite uji native Rust berisi **41 uji konformansi, keamanan, v1.1.0 & gateway** (`cargo test --release`, 0 warning) berdampingan dengan 155 probe adversarial mandiri di repo Python.


## Cara kerja ACTP

![ACTP menyaring log, menggunakan kembali hasil, dan memeriksa batas pembayaran](assets/actp-overview.gif)

### Video ringkasan arsitektur

Tonton ringkasan 60 detik arsitektur & benchmark ACTP-RS (Pure Rust Workspace, Native Broker, Linear-Time Regex, dan 20-Thread TOCTOU Safety):

https://github.com/ZanderoDev/ACTP-RS/raw/main/assets/actp-rs-explainer-1080p.mp4

*(Local file: [`assets/actp-rs-explainer-1080p.mp4`](assets/actp-rs-explainer-1080p.mp4))*

## Hasil Benchmark Setara (*Apples-to-Apples*, `--release` vs. Python Stdlib)

Diukur pada mesin Linux x86_64 yang sama (`cargo run --release --bin actp-bench`, data mentah di [`results/rust_benchmark_results.json`](results/rust_benchmark_results.json)). Rasio nyata bervariasi per mesin (pengujian independen di mesin lain mencatat `~3,0–3,6×` untuk uji broker 500 plan).

| Benchmark (Beban Kerja Identik) | Referensi Python Stdlib | **ACTP-rs (`--release`)** | Hasil Terukur |
|---|---|---|---|
| **Latensi broker (500 plan × 200 baris) p50** | `0,788 ms` (`0,584 ms` di mesin lain) | **`0,1602 ms`** | **~3,0–4,9× lebih cepat** (tergantung mesin) |
| **Latensi broker p95 / p99** | `0,925 ms` / `1,213 ms` | **`0,1743 ms` / `0,1815 ms`** | **5,3×–6,7× lebih cepat** |
| **Regex linear `\w*\w?\w?x` (4.096 char, median 1.000 iterasi)** | `9.960 µs` (NFA Python) | **`6,33 µs`** (`3,18 µs` di 2.048c; **1,99×** linear) | **~1.570× lebih cepat** dari NFA Python |
| **Regex linear `.*a?a?a?a?a?a?a?a?x` (4.096 char, median 1.000 iterasi)** | `24.640 µs` (NFA Python) | **`6,33 µs`** (`3,18 µs` di 2.048c; **1,99×** linear) | **~3.890× lebih cepat** dari NFA Python |
| **`ACTP-SGIE` 1.000 tool (16 query; leksikon Rust diperluas)** | `5,95 ms` (`87,5%` Hard Sem R@5) | **`0,8875 ms`** (`100,0%` R@5 pada query dalam-leksikon) | **5,3× lebih cepat** (recall tidak langsung setara karena leksikon anchor Rust diperluas) |
| **20k baris `filter+join+sort+spillover` (cap 256 KB)** | `63,31 ms` (1 spill) | **`71,95 ms`** (5 spill SQLite WAL) | Setara (didominasi I/O spillover SQLite WAL) |
| **Uji balap TOCTOU 20 thread** | `WINS=1` | **`WINS=1`** | 100% atomik |
| **Uji paritas lintas-bahasa (`scripts/parity_test.py`)** | Referensi | **8/8 identik** | Terverifikasi lewat `actp-cli --stdio` |
| **Suite Konformansi, Keamanan, v1.1.0 & Gateway** | **16/16** inti · **8/8** gw · **4/4** v1.1.0 · **155/155** probe | **41/41 PASS** (`cargo test --release`, 0 warning) | Paritas 100% untuk register `$0..$255`, State-Budgeted NFA & `ValueGuard` |
| **Fuzzing & Konkurensi 20-Thread** | **100.020 ops · 0 gagal** | Terverifikasi atomik (`WINS=1`) | Gerbang rilis lintas-repo `v1.1.0` |

## State-Budgeted Thompson NFA Terpadu (Paritas `v1.1.0`)

- **Paritas Python & `ACTP-RS`:** Mulai `v1.1.0` (`draft-mufid-actp-02`), Python dan Rust menegakkan kontrak anggaran state NFA saat kompilasi yang sama persis (`<= 512` state NFA, `<= 1.024` transisi epsilon, kedalaman grup `<= 16`, batas *bounded-repeat* `<= 64`, pengecekan ledakan sebelum alokasi untuk menolak pola seperti `(a{100}){100}` sebagai `UNSAFE_REGEX`), ditambah batas panjang pola (`128`), panjang input (`4.096`), dan total pindaian per rencana (`65.536`).
- **Eksekusi waktu linear:** Python menjalankan Thompson NFA *pure-stdlib* dengan *visited-set epsilon-closure* (`(a*)+`), sedangkan `ACTP-RS` memakai mesin finite-automaton crate `regex`, keduanya menjamin waktu linear $O(|P| \cdot |T|)$ tanpa *catastrophic backtracking*.

## Benchmark Live LLM: Standard MCP vs. ACTP (`gpt-6.2-astra`, 0 CFG)

![ACTP Benchmark Analysis](assets/actp_benchmark_analysis.png)

*(Data mentah: [`results/live_mcp_vs_actp_gpt62.json`](results/live_mcp_vs_actp_gpt62.json).)*

Penggunaan token API asli dan latensi *end-to-end* yang diukur langsung melawan server resmi `mcp-server-time` (`stdio`, v2026.11.27) dan triage 500 baris log produksi (0 retry, 0 grammar-constrained decoding):

| Beban Kerja Live (`gpt-6.2-astra`) | Standard MCP (Tool-Calling) | **ACTP (`ACTP-IR` 1-Shot)** | Keunggulan ACTP |
|---|---|---|---|
| **W1: Live `mcp-server-time` (5 RPC)** | `2.592 tok` (3 turn, `44,21 dtk`) | **`397 tok`** (1 turn, `19,90 dtk`, broker `14,64 ms`) | **6,53× lebih hemat (-84,7%)**, **2,22× lebih cepat** |
| **W2: Triage 500 Baris Log (`ans = 36`)** | `2.146 tok` (2 turn, `22,76 dtk`) | **`153 tok`** (1 turn, `9,43 dtk`, broker `5,20 ms`) | **14,03× lebih hemat (-92,9%)**, **2,41× lebih cepat** |

## Cara Menjalankan

```bash
# Butuh Rust 1.77+ (pasang lewat rustup bila apt masih 1.75)
cargo test --release
cargo run --release --bin actp-bench

# Uji paritas output lintas-bahasa terhadap repo Python ACTP
python3 scripts/parity_test.py --python-repo ../ACTP --rust-bin ./target/release/actp-cli
```

## ACTP-RS Gateway vNext (`v1.1.0`)

### Pembaruan di `v1.1.0` (`draft-mufid-actp-02`)
- **Session Register Alias Monotonik (`$0..$255`)**: Alias append-only per sesi untuk handle `cap://<cid>.<tag>` (dikembalikan sebagai `"reg": "$N"` dan diselesaikan lewat `cap("$0")`) tanpa silent eviction (`REGISTER_LIMIT_EXCEEDED`) serta penolakan out-of-bounds (`CAP_FORGERY_DETECTED`).
- **State-Budgeted Thompson NFA (`<= 512` state, `<= 1024` transisi epsilon)**: Mengganti larangan sintaks regex kaku dengan pagar anggaran state/epsilon NFA saat kompilasi, proteksi ledakan repetisi sebelum alokasi memori (`(a{100}){100}` -> `UNSAFE_REGEX`), dan pelacakan siklus epsilon-closure (`(a*)+`), sehingga pola praktis (`a+b+`, `\w+@\w+\.com`, `(foo|bar)+`) berjalan dalam waktu linear `O(|P| * |T|)`.
- **Declarative Linear Value Guards (`ValueGuard`)**: Predikat deterministik bebas-loop di sisi broker (`==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `startswith`) atas argumen JCS (konstanta statis atau referensi `$ref` berstatus `TRUSTED`, disiplin tipe ketat menolak float/koersi via `GUARD_TYPE_MISMATCH`), yang mengizinkan input `ENDORSED` ke `HIGH_SINK` tanpa approval manual jika dan hanya jika `control_plane_taint == TRUSTED` dan seluruh guard lolos.


`actp-cli` kini menyertakan **Dual-Era MCP Gateway** (`2026-07-28` + Legacy `2025-11-25`) dalam Rust murni tanpa crate tambahan, dengan paritas HKDF-SHA256 byte-for-byte terhadap Python `ACTP`, Bearer auth per harness (`0600`), validasi Host/Origin, SQLite Registry, dan Approval Queue atomik:

```bash
cargo run --release --bin actp-cli -- doctor
cargo run --release --bin actp-cli -- tokens create hermes principal_hermes
cargo run --release --bin actp-cli -- serve --host 127.0.0.1 --port 1400
cargo run --release --bin actp-cli -- approvals list
cargo run --release --bin actp-cli -- approve apr_1234567890ab
```

