# Phase 2.3 privacy review

| Boundary | Mitigation | Residual risk |
|---|---|---|
| Audit compromise | No configuration parser, redirects, listeners or command channel. Server identity and CRL checks. | Denial of service, false acknowledgements, visibility of signed pseudonyms, transport IP and timing. |
| Issuer or sensor compromise | Separate signer, scope-bound grants, one-key tickets, UUID receipts and revocation. | False evidence and threshold flooding by a compromised authority. Registry validation restricts vocabulary, not truth. |
| Malicious page | Exact origin, isolated world, trusted input, scoped forms, no text, clipboard or content reads. | Spoofed controls, misleading MIME and background actions. Host access is technically broader than reviewed behavior. |
| Desktop and runtime | Filter before metadata, optional cached Windows trust plus signer pin, no arguments or histories. | Unpinned metadata, renamed or portable apps and TOCTOU can defeat inference. No attempt to read blocked metadata with elevation. |
| IDE and CLI | Fixed package identities and bounded manifest reads. No activation or execution. | Forged metadata, inaccessible profiles, malicious intermediary links and parser input. Use trusted read-only roots. |
| Network | Exact positive summaries, separate key and channel. | DNS caching, encrypted DNS, VPNs, shared CDNs, prefetch and shared devices cause undercount and false attribution. Never correlate with sensor keys. |
| Provider | Closed synthetic interface with no operational token. | No entitlement or secure live retrieval tested. Never forward provider records. |
| Queue and policy | Dedicated identity, private files, normalized records, bounded age and size. Administrator-owned policy. | Corruption may stop delivery. Unix key is software-held. LocalService peers share the Windows security boundary. Protect backups. |
| Distribution | External signing pin, digest verification, private per-installation input. | A compromised packaging workstation or mutable media can replace scripts before verification. Do not trust a pin from the download itself. |

The automated composition sets SUPPRESS_SMALL=1. The receiver restricts daily cells before seven or thirty day view filtering. Both administrator and viewer reports apply the threshold. No new export, drilldown or cross-source join exists. The five stored per-cell contributor digests establish a floor, not an exact cardinality. A second day or module with one contributor remains hidden even after a visible browser cell qualifies. A blank chart may include suppressed values. Reporting key totals and admin revocation records remain visible independently. Differencing, unusual cells, time boundaries and colluding installations can still expose information. Never use development mode without suppression for organizational reporting.

No host trust changes or real infrastructure tests were performed. Negative fixtures exercise selected implementation paths, never a proof of impossibility.

## 0.2.4 inventory exception

This section supersedes earlier blanket exclusions of device labels for the platform only. Authorized native clients can send one short hostname in separate signed headers. The receiver checks the sensor key, event UUID, timestamp within five minutes and label syntax before updating current inventory on a fresh receipt. A signature identifies the reporting key, not the physical machine. Administrators may name unlabeled sensors manually. A native report takes precedence. The name is cleared on revocation. Protect database backups and exclude request headers from proxy logs. Use non-personal asset labels only. No hostname in event bodies, viewer reports, URL filters or behavioral dimensions. See docs/FLEET-DEPLOYMENT.md.
