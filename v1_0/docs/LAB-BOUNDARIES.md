# Phase 1.1 · permissions, data flows and threat model

This document describes the current synthetic lab. [ADR 0006](adr/0006-organizational-enrollment.md) defines organizational authorization. [The acceptance plan](PHASE-1.1.md) separates test results from deployment requirements.

## Trust boundaries

| Boundary | What crosses it | What remains outside |
|---|---|---|
| Organization to installation | Public policy or local package trust anchor, plus an installation-specific signed grant | Issuer private key, person or account identifiers |
| Sensor to independent issuer during lab enrollment | Public key and a proof signed over a fresh challenge | Private signing key and observation data |
| Issuer to audit receiver | Offline signed public-key inventory and independently deployed trust record pinning issuer key and SHA-256 inventory digest | Grant issuance, registration commands and issuer private key |
| Page to isolated script to worker | Structural signals and closed metadata projection | Prompt, reply, DOM text, URL, clipboard, file name, path, bytes and hash |
| Worker to receiver | Signed event, credential handle and routine transport metadata | Login, session, profile name, physical device ID and raw file metadata |
| Receiver to worker | HTTP transport response. The worker cancels any body without parsing it. | Policy, commands, executable code and application configuration |

Provisioning uses an external test driver with temporary profiles. No application-level network connection joins the sensor to the issuer. The issuer and receiver are separate roles in the harness. They have not been independently deployed or hardened against each other on separate systems.

## Browser authority

- The manifest injects isolated, top-frame content scripts on HTTPS `chatgpt.com`, `claude.ai`, `gemini.google.com` and `copilot.microsoft.com`. Exact origin checks also reject non-default ports. The sole extra host permission is `https://127.0.0.1/*`. Extension-page CSP restricts connections to port 9443 and code fixes the path.
- The `storage` permission enables managed policy reads and change notifications. It also permits storage operations beyond those needed for policy. The tests inspect local, sync and session areas. The extension's IndexedDB enrollment record contains a key pair, scope and grant. This is separate from the volatile observation queue.
- No optional permissions, broad hosts, tabs, history, clipboard permission, downloads, debugger, native messaging, external messaging endpoint or page-world bridge. Incognito is disabled in the manifest and checked at runtime. Browser guest mode remains outside tested coverage. An anonymous session in a regular browser needs no identity-provider login.
- Injection on a supported origin can precede authorization. The script waits for worker authorization before registering observation listeners or querying permissions. A managed change stops listeners and aborts active delivery jobs. A request already transmitted cannot be recalled.
- Site access technically permits DOM reads and changes. Structural matching, passive listeners, narrow projection and negative tests constrain the implementation. They cannot guarantee that a future compromised extension would obey the same limits.

## Network and retention

Each worker delivery uses `POST https://127.0.0.1:9443/events` with `application/json`, a SHA-256 public-key handle in `X-Key` and a P-256 signature over the exact request bytes in `X-Signature`. No cookies, referrer, caching, redirects, vendor calls or policy retrieval. HTTPS is bidirectional. Only audit data flows at the application layer. The receiver can see client timing and network metadata.

At most 16 jobs may run concurrently. A failed fetch can retry twice after local delays of one and two seconds. Each attempt has a five-second timeout. The worker rechecks authorization before retrying and reuses the event ID and signature. Any returned HTTP response ends that job. The worker never follows a redirect. Excess work, interruptions, error responses and restarts can lose observations. No observation queue is persisted.

The shared [contract](../sensor/contract.js) supersedes the [early schema proposal](architecture/event-schema.md) for this lab. Require compact UTF-8 JSON, one object, unique allowed keys and at most 1024 bytes. Fields include a random UUIDv4, today or yesterday in UTC, an enumerated service code, kind, source, confidence and fixed version values `v=registry=sensor=1`. The sensor field is a version. The credential handle is outside the event.

| Kind | Source | Confidence | Additional fields |
|---|---|---|---|
| visit | document | observed | none |
| interaction | send_click | inferred | none |
| file | picker or drop | observed | state selected, outcome unknown, type and size |
| file | adapter_submit | inferred | state attempted, outcome unknown, type and size |
| permission | browser_query | observed | microphone, camera, geolocation or notifications with granted, denied or prompt |
| permission | unavailable | unknown | same capability, state unknown |

File types are document, archive, image, other or unknown. Map MIME locally. Sizes are zero, small through 1 MiB, medium through 10 MiB, large or unknown. Count at most 16 files per signal. Never infer upload success or count stages as distinct files.

The receiver checks the schema, inventory and signature before counting. Application responses have empty bodies. Status 204 denotes acceptance or duplicate, 400 malformed input, 401 invalid credentials, 409 conflicting ID, 413 oversized body and 429 test capacity limits. Default limits are 200 requests per ten seconds globally and 10,000 retained observation IDs. A daily sweep removes IDs older than the accepted calendar window. A receiver restart loses deduplication state. The retained digest is over the audit record, never a user file.

Daily buckets include service, kind, source, state, capability, type and size. By default counters combine installations. An explicit `perSensor` option in the lab API adds separate in-memory buckets keyed by the verified public-key digest. Both maps clear every 24 hours from startup or on exit. The CLI prints aggregate counters on manual shutdown and has no raw request log. The public inventory persists independently of event retention.

Test-only traffic includes locally fulfilled synthetic page navigations, a loopback GET certificate probe, captured-record replay to an ephemeral TLS listener, malformed requests, hostile responses, closed and silent listeners, and mTLS experiments. The direct browser test uses real worker fetch. Never count fixture interception, replay, Node trust or the GET probe as successful browser delivery.

## Threats and residual risks

| Threat | Control in the lab | Residual risk and required check |
|---|---|---|
| Unauthorized or ambiguous deployment | Deny observation without a matching scope, issuer grant and local key. Fleet packages have no local anchor. | A compromised installer can select unwanted targets. Validate real enterprise policy precedence and removal. A locally provisioned installation can resume when a temporary denial disappears. Revoke its grant on decommissioning. |
| Shared classroom, kiosk or personal use | No sign-in or person fields. Aggregate by default. Optional profile restrictions. | Timing, rare events and sensor counts can expose students or staff. Require visible notice, small-group controls, access review and legal review before any real use. Do not join keys to rosters, logons or timetables. |
| Cloned images, resets or stolen profiles | Per-installation key generation, proof of possession and scope-bound issuer signature | A cloned enrolled profile can duplicate identity. Enroll after imaging and re-enroll after resets. Retire stale keys and test credential isolation. No hardware attestation. |
| Issuer compromise or inventory rollback | Pinned key and current inventory digest, signed inventory, distinct signing prefixes and no enrollment on the audit API | An attacker who rolls back both the trust record and inventory can restore revoked keys. Protect issuance and the independent deployment channel. Remove obsolete local grants as well. |
| Deceptive page or unsupported layout | Trusted events, known form structure, no generic fallback, exact sender origin and top frame | Real clicks can be manipulated. Coverage gaps are expected. |
| Compromised audit service | Fixed endpoint, TLS, no redirect following, no body decoding, no commands | Can link the stable header, lie about delivery, suppress or distort counts, or cause loss. No privacy guarantee against network timing analysis. |
| Forgery, replay or resource exhaustion | Signature verification, strict validation, bounded IDs, request and job limits | A compromised sensor can sign false events. Global limits can starve peers. Restart permits replay within the accepted window. |
| Compromised build or automation | Synthetic profiles and separate test harness. No resident agent. | Playwright has broad test access. Exclude its control channel and issuer private keys from deployment. Independently review package integrity and credential distribution. |

### Historical comparison

Phase 1 evaluated a sensor without enrollment, retries or managed storage. Its browser test recorded requests and replayed them over TLS, and the negative browser test exercised an untrusted listener. These results remain in the [security report](../research/reports/SECURITY-TEST-REPORT.md). They do not prove direct authenticated delivery in Phase 1.1.
