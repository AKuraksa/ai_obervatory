# Privacy verification for shared stations

The sensor identifies an installation. No sign-in, user name, school identifier, workstation serial number or account mapping is part of the audit contract. A shared sensor can represent many people. Multiple installations or a kiosk reset can give one device several keys. Counts cannot establish unique people, devices, work purpose, attendance or productivity.

## Data and authority boundaries

| Boundary | Current behavior | Residual risk |
|---|---|---|
| Page | Isolated top-frame injection on four HTTPS host patterns. The worker checks sender and exact origin. The content script checks authorization before registering observation handlers and querying permissions. | Injection can precede approval. The DOM remains technically accessible, including personal activity on an authorized station. |
| Enrollment | An installer uses proof of possession and a scope-bound signed grant. The extension stores its WebCrypto pair and grant in IndexedDB. The private key is non-exportable through WebCrypto. | A compromised browser may use the signing capability. Cloning an enrolled image can defeat installation uniqueness. |
| Organizational settings | Storage permission allows managed policy reads and change detection. A local package may pin an issuer public key. | The permission also enables other storage APIs. The implementation and tests constrain use. |
| Audit transport | X-Key is a stable digest of a public key. X-Signature covers the event bytes. The event body contains no account or credential fields. | The handle, peer address and timing can link observations. Treat the handle and signed inventory as pseudonymous operational data. A signature provides no anonymity. |
| Receiver | Service-level aggregates are the default. The receiver can also keep separate in-memory counters by authenticated sensor when explicitly enabled. The ordinary command line prints aggregate counts only. | Rare events and small groups can expose activity. Per-sensor counts have no built-in access control in this lab. Do not expose them to ordinary viewers. |

The inventory contains public verification keys and a signature. A separately protected trust record pins the issuer public key and current inventory digest. Keep these operational records separate from personnel and student records. The receiver keeps volatile UUIDs, day and event digests for deduplication. No user file hash is collected. Counters clear on the daily sweep or restart. The credential store persists until removed or reset. Revoking acceptance and clearing the station require separate actions.

## Synthetic checks

[Browser regression](../../tests/browser.cjs) used unique canaries in synthetic prompts, responses, file names and bytes, and the URL path, query and fragment. Isolated-world traps covered selected text, HTML, input value, file metadata, byte-reading, clipboard and device accessors. Each installed guard was exercised before observation. Sixteen callback snapshots were empty. The driver verified that the disposable file stayed unchanged.

Forty signed requests were captured in a test recorder and replayed over HTTPS by Node. No canary appeared in the inspected targets, headers, bodies or aggregate counters. With sensor counters explicitly enabled, the one sensor's totals matched the aggregate. The worker reported empty local, sync, session and cache stores, one enrollment database and a non-exportable private key. The inventory check did not inspect every byte of the browser profile. Direct browser delivery has a separate [acceptance test](TRANSPORT-VALIDATION.md).

The [diagnostic test](../../tests/validation.cjs) injected an exception marker and checked retry arguments, captured worker diagnostics and release of pending jobs. The receiver has no raw request logger. The checks do not cover OS logs, third-party logging, every DOM accessor or every possible future implementation. Negative results cannot prove impossibility of misuse.

## Before any pilot

Provide visible notice before use, particularly on shared computers, student devices and kiosks. Explain supported sites, scope, limitations, retention, access, contact and private-use alternatives. Consider optional separate profiles where appropriate. Require privacy, legal and access review, especially for students, minors and small groups. Suppress identifying groups and prohibit joins with schedules, identity directories and classroom rosters. No pilot is authorized.
