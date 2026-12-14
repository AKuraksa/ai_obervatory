# AI Observatory — project specification

## Purpose
A public, self-hosted, privacy-first open-source platform for organizational AI discovery, usage statistics, file exposure metadata and permission auditing. Learn about the organization, not employees' private lives. Initial deployment target: 200–500 managed endpoints. No mandatory paid services. Public product must remain independent of the pilot organization.

## Organizational authorization and shared stations

The unit of trust is a sensor installation. Support employee and student machines, classrooms, shared stations and kiosks. Anonymous, local, domain and shared sessions must work without interactive sign-in, a cloud account or any person identifier. The default view aggregates by service. An explicitly enabled restricted view may count by sensor. A sensor is not evidence of a particular person, physical device, purpose or active session. Do not join profiles through fingerprinting.

An organization may authorize a fleet through GPO, MDM or an independently trusted local installer. Use one scope decision for the target group, automatic per-installation key generation, independent enrollment and public-key distribution. No human profile approvals by default, shared embedded secret, privileged resident service, remote configuration or registration by the audit receiver. Optional profile restrictions may narrow the group. No authorization means no observation. A missing managed policy cannot switch a managed installation into local mode.

Each installation has its own non-exportable signing key. Do not clone an enrolled image. Require a clear notice before enabling managed observation, including shared stations and classroom resets. Assess risks for students, minors and small groups before any pilot. Ephemeral storage requires fresh automated enrollment after reset. Do not collect guest or private activity by inference. See ADR 0006 for the current laboratory contract. Browser guest and incognito modes remain outside the supported scope. Anonymous use means a regular session without a person identifier.

## Functional scope
| Area | Required behavior |
|---|---|
| Discovery | Versioned AI origin registry; distinguish visits from observed interactions without reading text. |
| Usage | Counts by service, coarse time bucket and event type. Aggregate by default. Optional restricted sensor counts use existing verified key handles without a person field. |
| File exposure | Observe user-selected file metadata only on supported AI sites. Distinguish selection, attempted transfer, confirmed transfer and unknown. Never infer successful transfer from selection. |
| Permissions | Report observable requested/granted/denied/revoked/unknown states with provenance. Browser permissions and OAuth grants are distinct. Read-only identity-provider integrations may be required. |
| Risk | Explainable service, exposure and permission indicators; no employee risk scoring. |
| Coverage | Explicitly report unsupported browsers, sites, native apps and detection gaps. Missing observations do not prove non-use. |

## Privacy and security
No prompt/response content, filenames, paths, hashes, file bytes, clipboard reads, screenshots, keylogging or general browsing history. No filesystem traversal or modification. No broad host permissions, debugger, native messaging, downloads or history permissions. Review any exception with owner before implementation. Even limited host access may technically expose page DOM: document residual capability and prove actual behavior through code review and negative tests; do not claim absolute impossibility where browser APIs cannot enforce it. Personal activity on managed profiles remains possible; minimize collection and provide visible notice and a separate unmonitored personal profile where organizational policy permits. Legal review (GDPR, Czech employment rules, retention and access policy) required before real-user pilot.

## Architecture proposal (not final)
- Browser sensor: TypeScript/WebExtensions, evaluate WXT; Chromium first, Firefox feasibility next; Windows/Linux/macOS via supported browsers, Safari later.
- Sensor has no inbound listener or remote configuration. Local versioned configuration shipped through normal IT deployment. HTTPS POST to fixed configured ingestion origin; bounded local queue, bounded retry, no redirect, ignore response body, no remote commands. Authentication design must avoid shared embedded secrets. Server unavailable must not disrupt browsing.
- Ingestion API: strict schema allowlist, size limits, authentication, rate limiting, deduplication, reject unexpected fields. Separate management API and ingestion privileges.
- Backend proposal: NestJS, PostgreSQL; console Next.js, Tailwind/shadcn; REST/OpenAPI; Docker Compose; GitHub Actions. Evaluate simpler alternatives. No Redis/Kubernetes requirement for MVP.
- Console: aggregate service usage, exposure, permissions, coverage, sensor versions, reports, RBAC and administrative audit trail. Retention and deletion controls; restricted individual-level access only if approved.
- Optional integrations: AD/LDAP, OIDC, Entra ID, Google Workspace, Wazuh, OpenSearch, Syslog, Pi-hole, OPNsense. Core must work independently. Network integrations require separate privacy review; no raw DNS/browsing history ingestion by default.

## Open-source release requirements
Inspect existing LICENSE; do not change it without approval. Apache-2.0 was proposed, MIT also discussed; actual repository license governs pending audit. Track upstream notices and provenance; do not assume public source is reusable. README, SECURITY, PRIVACY, CONTRIBUTING, governance, roadmap, changelog, third-party notices; SBOM, checksums, signed artifacts where feasible, build provenance, reproducibility assessment, documented permissions and event schema. No production secrets or real audit records in public repo. Git object format is SHA-256 in existing repository; preserve it and verify CI/tool compatibility.

## Roadmap
0. Research, license/security audit, architecture and feasibility plan.
1. Isolated PoC: limited AI origins, metadata-only interaction/file detection, send-only event transport, negative privacy tests.
   - Phase 1.1 validates organizational authorization, automated sensor enrollment, direct HTTPS, event integrity and shared-station threats before MVP.
   - [Phase 1.2](PHASE-1.2.md) assesses desktop, IDE, CLI, local model, provider and network evidence without authorizing any additional collection. Keep inventory, process presence, lookups and interactions separate.
2. [Modular MVP](PHASE-2.md) includes an optional, nonresident Windows probe restricted to an allowlisted WMI name projection and explicit IT registry receipts. Never collect general process lists, command lines or executable paths. Keep the signer separate from ingestion. See [ADR 0007](adr/0007-modules.md) for the approved development scope. Keep unverified integrations disabled.
3. Permission and organizational integrations, expanded service coverage.
4. Security review, cross-platform and 500-endpoint load tests, approved pilot.
5. Public stable release after independent approval.

Phase gates require owner approval. Use synthetic data only in development and tests.
