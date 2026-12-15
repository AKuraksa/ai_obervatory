# AI Observatory 2.0 · M04

The server runs exclusively on Debian 13 amd64. The foreground Windows x64 client is a standalone Rust executable. It requires a verified public bootstrap profile on first use. Neither machine depends on this checkout after installation.

## Install M04

Start with the [Czech installation guide](downloads/M04-Instalace-Debian-13.md). The [download directory](downloads/) contains the Debian package, standalone Windows ZIP and a Debian source bundle. Check [SHA256SUMS](downloads/SHA256SUMS) before installation. Both binaries are unsigned laboratory builds.

* [Debian 13 installation and offline build](debian/README.md) covers the server and its private PostgreSQL 17 cluster. Use the prebuilt DEB for installation without Rust.
* [Windows x64 enrollment](windows/README.md) covers the public trust profile, one-time code and fingerprint approval. Choose **4** to test connectivity without a snapshot.
* M03 archives and runtime data stay local. Provision a fresh cluster and client identity for M04.

## Components

| Component | Files | Boundary |
|---|---|---|
| Shared protocol | src/contract.rs, src/protocol.rs, src/transport.rs | Versioned frames, challenges, TLS, grant, receipt and audience |
| Linux executable | src/main.rs, src/server.rs, src/web.rs, src/dashboard.rs, src/devices.rs | HTTPS administration, enrollment, ingestion and daily publishing |
| Windows executable | src/client.rs, src/station.rs, src/native.rs, src/detection.rs, src/queue.rs | Interactive preview, Windows identity and durable confirmed packets |
| Data | migrations/001.sql, migrations/004.sql | Fresh private cluster, separate roles and scopes |

## Development

On Windows x64 with Rust 1.94.0 GNU, MinGW and a populated Cargo cache, use `cargo build --offline --locked --release --bin ao-client` and `cargo test --offline --locked --release --bin ao-client`. The optional `windows.cmd` wrapper expects a private development toolchain, Python runtime and cache excluded from Git. Its build script remaps local paths and strips symbols for distribution. For everyday use, extract the ZIP and run `ao-client.exe` directly.

The Linux build uses `bash debian/build.sh`. A separate Debian-only check, `bash debian/check-replay.sh`, creates a temporary cluster with an owner-only Unix socket. It exercises SQL replay, visibility after D+9 and reader isolation. It never uses the installed database.

## Design

The initial trust file contains public endpoint and key information only. Its SHA-256 must come from an independent trusted channel. The server validates a fresh random challenge signed by the enrolling key, atomically consumes a 10-minute code and records a pending request for 15 minutes. A separate signed challenge retrieves the administrator-approved grant. The authority of the ingestion endpoint and the issuer key bind the signature audience. An independent signed probe tests the receipt key without storing counters. Inventory shows no activity or contact timestamps.

The client accepts only scope 2 with mask 168960. Each confirmed frame contains up to eight canonical rows. Each positive observation has value one. Services 11, 13, 16 and 18 correspond to Cursor, Ollama, ChatGPT Desktop and Codex Desktop. Metrics 10 and 11 denote installation and running observations. The dashboard reads only reports.closed as reader. M03 test visits cannot enter the Windows report.

The queue commits the complete signed packet and sequence together. Retries reuse it in sequence order. Failed attempts persist randomized exponential delays from 3–6 seconds up to 300–600 seconds. The verifier validates the complete frame before calling vault.apply. Only a signed receipt after PostgreSQL commit can retire a delivered packet. A repeat with the same sequence and digest is acknowledged without adding counts. The queue discards expired packets after day D+8 or grant expiry. The server closes D on D+9 UTC, with at least five distinct keys per full cell. It retains 21 closed days.

## Verification scope

The supplied Debian build report records nine passing server tests and a separate local TLS trial using a modified database connection. The packaged binary uses a Unix socket. The trial did not cover installation through APT, systemd startup or socket permissions on the target VM. The Windows tests use synthetic inputs. Real detection and a two-machine trial remain pending.
