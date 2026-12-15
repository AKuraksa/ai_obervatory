# AI Observatory 2.0 · M04 source notes

Project code uses Apache-2.0. M04 adapts the existing signed frame contract, PostgreSQL closure, SQLite queue and Czech dashboard. Cargo.lock pins the Rust dependencies. The source distribution may include original .crate archives with their package manifests and upstream license files. No third-party rights are reassigned.

The Windows binary statically links bundled SQLite through rusqlite and uses ring, rustls, base64, serde, serde_json and windows-sys. Native system calls are isolated in src/native.rs for user-scoped DPAPI, console modes, offline Authenticode checks, executable resources, current-user Store identity and limited process image queries. The Linux binary adds postgres and rcgen. Linux deployment uses the distribution's PostgreSQL 17, Python 3 and systemd. The server forbids Rust unsafe blocks. No external web resources are used.

No production signing, independent supply chain review or third-party redistribution clearance is claimed.
