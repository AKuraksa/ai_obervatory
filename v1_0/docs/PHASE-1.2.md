# Phase 1.2 • Coverage decisions before MVP

## Repository audit and plan

The browser contract in sensor/contract.js accepts four kinds of browser events. The lab assembles a separate fixture-only snapshot from deployment/lab/runtime. Both use a separate issuer, local policy checks and a memory-only receiver. Neither provides an endpoint inventory API, IDE adapter, durable storage or administrative UI. The [VMware record](../research/reports/VMWARE-RESULTS.md) resolves the transport feasibility question for one configuration. [ADR 0006](adr/0006-organizational-enrollment.md) and the [specification](PROJECT-SPECIFICATION.md) still prohibit a privileged resident service, general file discovery and implicit authorization.

1. Preserve the field record and fix lab profile initialization. Add repeatable malformed-input and synthetic file probes for the existing slots.
2. Compare documented inventory, process, network and provider interfaces. Classify the strongest inference permitted for each.
3. Exercise strict separation on synthetic inputs. Leave the v1 receiver unchanged. No workstation inventory, packet capture, IDE invocation, provider calls or machine policy changes.
4. Decide which evidence sources merit separately authorized guest trials before expanding collection. Keep the browser path independently deployable.

## Proposed MVP sequence after scope confirmation

1. Preserve the signed browser path. Split public ingestion from administrative reads. Require PostgreSQL transactions for enrollment state, revocation, deduplication and aggregate updates. Test rotation, stale observations, restart, backup and restore before exposing reports.
2. Automate eligibility and key proof through a separate trusted deployment channel. Verify real GPO install, removal and live policy withdrawal on disposable Chrome and Edge guests. Test clean shared sessions and reset keys. No shared enrollment secret, audit response instructions or local anti-removal mechanism.
3. Add role-restricted aggregate views, retention, suppression of small groups, coverage labels and deployment health. Test denied roles and audit administrative changes. A silent sensor cannot distinguish inactivity, removal and outage.
4. Gate each additional source independently using the [research matrix](../research/reports/PHASE-1.2.md). Keep it disabled until the owner approves fields, authorization, privacy tests and distribution. Validate Firefox and Brave separately. Verify 500-client capacity, recovery, notices and independent security/privacy review before reconsidering pilot readiness.

This is a research gate. No production service or automatic endpoint collector is included.

## Local verification record

| Command from project root | Observed outcome |
|---|---|
| `bash deployment/lab/check.sh` | Passed syntax, two offline issuer runs (DNS and IP), ownership initialization and refusal, temporary certificate validation and mismatch rejection. |
| `node tests/security.cjs` | Passed local HTTPS, request limits, deduplication, hostile responses, redirect and ephemeral mTLS checks. |
| `node tests/validation.cjs` | 29 passed, including signing, replay, revocation, adverse TLS, bounded retry and simulated policy change. |
| `node tests/coverage-research.cjs` | Two synthetic evidence separation and rejection tests passed. |
| `node tests/browser.cjs` | Chromium 156.0.8078.4 exercised four synthetic adapters. Forty intercepted requests passed guards and storage checks and were replayed over local TLS by Node. |

The browser harness substitutes managed policy and fetch. It does not establish direct browser TLS, real vendor UI compatibility or enterprise deployment. The Windows installer was parsed only. The new files and malformed driver modes require guest execution. See the [VMware record](../research/reports/VMWARE-RESULTS.md) for separate field evidence.
