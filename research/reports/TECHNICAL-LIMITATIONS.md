# Phase 1.1 technical limitations

**NO-GO for MVP.** See the [decision](PHASE-1.1-SUMMARY.md). Authorization and HTTPS delivery are separate acceptance criteria.

## Deployment and identity

- The lab demonstrated automatic issuance to two Chromium installations under one simulated fleet policy, optional profile restriction and local authorization after restart. Each installation has its own signing key. No individual sign-in or manual profile approval was needed. Provisioning used a controlled worker in Playwright. A production GPO, MDM or local installer has not been validated.
- An installation can serve many people and a device can contain multiple installations. No mapping to a person or hardware identity is available. If a kiosk wipes browser storage, it must receive a fresh grant automatically before observing again. Never clone an enrolled image. The end-to-end reset and retirement procedure remains untested.
- Actual domain, shared, guest and private-mode isolation, enterprise policy refresh and uninstall behavior on Chrome and Edge remain open. Incognito is excluded by the manifest. A regular unsigned-in session is the supported anonymous usage model.
- The lab issuer is ephemeral. A separately distributed SHA-256 pin binds the receiver to the current signed inventory. Rolling back both inventory and trust record, or compromising the receiver, can restore old trust. Changing the startup inventory and pin controls server acceptance. Local observation must be withdrawn independently. No production key custody or fleet recovery process has been demonstrated.

## HTTPS and availability

The [direct browser run](TRANSPORT-VALIDATION.md) authorized the local installation on all six launches. Offline and timeout cases passed. The valid, wrong-host, expired and repeated valid tests all produced certificate authority failures. No signed events reached the receiver directly. Separate Node transport and replay tests cannot prove successful Chrome delivery. Preserve full TLS verification and repeat on an independently isolated network with a controlled certificate path.

The worker holds at most 16 jobs and retries transport failures twice. It drops excess work and loses pending jobs on restart. An HTTP response ends that job regardless of status. No durable spool or confirmed delivery exists. The loopback server uses an in-memory global rate limit and deduplication map. Server restart loses deduplication history. Both aggregate and optional per-sensor counters are volatile. No RBAC, small-cell suppression or fleet-scale performance result is available.

## Detection scope

- The four Chromium fixtures use known forms and buttons. Locales, changed layouts, shadow DOM, keyboard-only actions, iframes, alternate Copilot tenants and some SPA transitions may be missed. Visits count visible document lifetimes. No live AI pages were visited.
- A trusted picker or drop shows selection. A trusted send click with the first associated file input still populated is a low-confidence attempt. Repeated clicks may refer to one file. Dropped files are not retained for later association. Up to 16 files are processed per signal. No permitted signal proves upload completion. Keep the outcome unknown and never sum stages as distinct files.
- Effective permission snapshots do not establish which actor made a decision, the history of requests or revocations, or an OAuth grant. Browser permission attribution still needs review. Firefox and OAuth remain deferred to Phase 3.

No employee or student data, live classroom, real kiosk rollout or production deployment was involved.
