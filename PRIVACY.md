# What the sensor observes

An optional Windows service can perform the same limited machine-level presence checks automatically without a user signed in. Large deployments must publish a notice before enabling it. Service status is visible in Windows Services. The automated server adds per-cell contributor digests for up to five sensor keys per daily bucket, retained with that bucket. Operator account aliases replace role-only audit actors on that installation. These fields are pseudonymous. Aggregation cannot establish anonymity on shared machines.

**Notice for people using a managed device.** In an authorized regular browser profile the extension can count visits, send clicks, selected and dropped file categories, possible attachment attempts and permission states on the four listed AI sites. A separate optional Windows check can report whether a listed AI program is running on the machine and whether IT has marked a package or extension as installed. Shared computers can include activity from other sessions. Ask the local administrator which modules are enabled, how to request access or correction and where to find an unmonitored profile. No real deployment is authorized by this build.

The project does not request clipboard, history, file contents, file names, full URLs, chats, passwords or prompts. No camera or microphone is activated. Browser host access can technically expose page content. Prohibitions are implemented and tested, not enforced by an absolute platform sandbox. No ranking or evaluation of people is supported.

## Field inventory

| Field | Source, reason and risk control | Receiver lifetime |
|---|---|---|
| v, sensor, registry | Fixed protocol, code family and catalog versions. No device fingerprint. Browser v1 and endpoint v2 both use sensor family 1 and catalog 1. | Validation only |
| id | Fresh UUIDv4 per observation from the client. Retry identity, never person identity. | Receipt for current and previous UTC day |
| day | Client UTC calendar day. Only today and yesterday accepted to bound replay. | Receipt window and daily rollup |
| service | Closed registry code for recognized site, app, plug-in or probe availability. No URL or generic process. | Daily rollup |
| kind, source, confidence | Adapter and fixed evidence labels separate counts and prevent inflation across categories. | Daily rollup |
| type, size | Browser MIME reduced to document, image, archive, other or unknown. Byte count becomes zero, small up to 1 MiB, medium up to 10 MiB or large. No exact size or MIME string sent. | Daily rollup |
| state, outcome | File selection or inferred attempt, unknown transfer result. Drop distinguished by source. No positive delivery claim. Outcome validated then discarded. | State in daily rollup |
| capability, state | Browser query for camera, microphone, geolocation or notifications, granted, denied, prompt or unknown. Never proves use. | Daily rollup |
| module, n | Derived from authorized scope and increments. One observation per file up to 16 per gesture. Multiple gestures may involve the same file. | Daily rollup |
| X-Key, scope, public key, grant, signature | Pseudonymous digest and public authentication evidence. Stored handle links activity to an installation. No private key, person or account required. | Key digest, module and last day for active inventory. Revoked digest retained until trust domain retirement. Signatures and SPKI discarded after verification |
| Receipt digest | SHA-256 of signed event bytes, never of user files. Conflicting retry detection. | Receipt window |
| Management time, role, action, revocation target | Server UTC time and authorization evidence for read and revocation accountability. No named operators in this version. | 90 days |

Rollups and stale non-revoked inventory expire after RETENTION_DAYS (default 30, range 2–365). Cleanup runs on start and hourly. Delay can exceed this during downtime. Backups and deployment records need separate protected expiry. Registration retains ticket digests, expiry, scope and redeemed key digest outside the audit service. Delete expired ticket and .used pairs under controlled custody. Tickets expire after one hour. Discard distributed bootstrap inputs after activation. Local key and grant live until profile removal or deprovisioning. Browser local packages may contain an expired ticket.

IP addresses necessarily reach the OS and proxies. Nginx access logs are disabled. Keep platform, DNS, shell, browser and container diagnostics restricted. Avoid payload capture. Small daily cells, permission combinations, uncommon software and key histories may indirectly identify people. There is no guaranteed anonymity or small-cell suppression yet. Require suppression and differencing tests before any pilot. No ingestion of user authentication material. Console access keys and secure HTTP-only session cookies are separate from audit events.
