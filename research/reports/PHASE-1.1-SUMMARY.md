# Phase 1.1 · organizational enrollment, 0.1.2

**NO-GO for Phase 2.** Automated enrollment is feasible in the synthetic lab. Browser TLS trust still blocks direct delivery. The earlier requirement for manual approval of each profile has been removed. No MVP or deployment is authorized.

## What worked

- [Two independent installations](MANAGED-PROFILE-VALIDATION.md) obtained different non-exportable P-256 keys under the same simulated fleet policy. Re-enrollment and restart preserved the first key. No personal identity, interactive sign-in, shared sensor secret or individual administrator approval. Profile restriction remains an optional scope.
- The [independent issuer](../../provision.cjs) verifies proof of possession, issues a scoped grant and produces a signed public inventory. The [one-time lab adapter](../../tests/enroll.cjs) handles browser storage in disposable profiles. Local installation passed before every direct test after initial enrollment. The receiver accepts no enrollment requests.
- Stale proof, forged grant, wrong issuer, tampering and rollback of only the inventory were rejected. The receiver pins the current list digest through a separate deployment record. Protect that record against rollback too.
- Aggregate counts stay enabled by default. In an explicit per-sensor experiment, two keys contributed two and one observations to the same three-event aggregate. No person, session or device field was added. These are installation counts. Never identify people or deduplicate physical computers from them.
- [Security regression](SECURITY-TEST-REPORT.md) passed six test programs. The Node validation suite reported 29/29 including setup. The browser recorder collected 40 signed fixture observations, accepted on separate Node replay. No successful direct browser delivery is implied.

## Remaining gates

The seventh program, [direct HTTPS](TRANSPORT-VALIDATION.md), failed. The browser handled unavailable and silent listeners, but rejected even the valid laboratory chain. Repeat the direct matrix on an independently isolated host with verified certificate provenance. Do not modify trust controls on the current host.

A real GPO or MDM rollout, a hardened one-time installer, shared domain sessions, kiosk reset, policy removal and credential retirement still require controlled deployment tests. An approved policy is insufficient without successful enrollment. Keep startup silent on failure. Review the [privacy implications](PRIVACY-VERIFICATION.md) of stable credential handles, issuance and optional sensor counters before any real use. The [phase plan](../../docs/PHASE-1.1.md) defines the remaining checks.

No dashboard, real employees or students, production data, deployment, commit or push. Upload outcome remains unknown. Firefox and OAuth stay in Phase 3.
