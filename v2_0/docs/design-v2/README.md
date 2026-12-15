# AI Observatory 2.0 | Architecture decision package

**Revision A · 2026-12-15 · Proposed for independent review. Synthetic work only.**
This is a new design, with an offline reference model. It is not installable software, a security certificate or authorization to observe real users. Preserve 0.2.4 as separate evidence. No migration of its grants, identities or behavioral data is assumed.

| Document | Decision it supports |
| --- | --- |
| [BASELINE.md](BASELINE.md) | What was actually reviewed, differences between the VM and archive, old failure cases |
| [DESIGN.md](DESIGN.md) | Trust boundaries, deployment, privacy profiles, product features, implementation choices and failure containment |
| [PROTOCOL.md](PROTOCOL.md) | Closed vocabulary, transport, offline semantics, database consistency, suppression and deletion |
| [SECURITY.md](SECURITY.md) | Threats, concrete controls, remaining risks, key lifecycle and incident procedures |
| [CAPACITY.md](CAPACITY.md) | Reconnect math, recovery envelope, alternative brokers, measurement plan |
| [ACCEPTANCE.md](ACCEPTANCE.md) | Requirements, gates, measurable acceptance cases, stop conditions and rollout order |
| [SOURCES.md](SOURCES.md) | Primary source links and their relevance to design choices |
| [model/](model/) | Dependency-free Python reference model and test suite using synthetic values |
| [evidence/](evidence/) | Pure model results, deterministic arithmetic and an unfilled acceptance-template.json with 31 planned cases |

### Use the package

Review the files as text first. On an isolated workstation with Python 3.10+ and a standard SHA-256 tool, run from this directory. No install, network, administrator rights or credentials are required.

```sh
sha256sum --strict -c SHA256SUMS
python3 -B model/test_design.py -v
python3 -B model/capacity.py
```

SHA256SUMS detects accidental changes relative to this copy. The package is unsigned. No embedded release, customer data, deployment inputs, VM secrets, client binaries or third-party source files. The model tests structure and state transitions with an assumed authenticated context. Its in-memory objects do not implement durable storage, privacy guarantees, real concurrency, key handling, cryptography for transport, policy distribution, browser event capture or performance testing.

### Decision register

| Proposed decision | Benefit | Cost or review trigger |
| --- | --- | --- |
| A01 · No code or behavior changes through ingest | An ingest administrator cannot request new collection or run jobs on a host | A signed release or independent authorized policy change is necessary |
| A02 · Baseline without page access. Optional managed browser edition | Limits the consequence of a hostile browser update | Baseline cannot claim web interaction, file or permission coverage |
| A03 · Per-key signed batches of counter deltas, no raw event rows | Lower linkability, fewer signatures, retries with exact accounting | No action timeline, wire break with v1–3, client state must survive retries |
| A04 · Separate inventory and telemetry. No behavioral view by key | Preserves administrative lookup without a workstation activity report | Troubleshooting uses local diagnostics and synthetic fixtures |
| A05 · Direct PostgreSQL commit with an independent receipt key | A queue service cannot acknowledge data on its own | Outage pressure stays at endpoints, verify cryptographic overhead |
| A06 · Delayed, immutable daily release after a fixed lateness window | Reduces differencing and keeps delayed reports | Nine UTC date boundaries to publication, subject to owner approval |
| A07 · Separate service identities from one Rust workspace, native Windows bake-off | Lean deployment, reduced trust and credential overlap | OS-specific work and review are still required |
| A08 · Standard self-hosted package, optional higher availability only after tests | Small installations avoid mandatory queue and cluster overhead | Single-host loss is outside the baseline durability claim |

The original specification permitted an optional per-key behavioral view. This proposal deliberately excludes it for a safer default. Full 30-day published history needs an explicit retention decision. Verify that the locally approved browser and native scopes, delay, operational budgets and key lifecycle meet organizational needs before moving beyond isolated tests.

