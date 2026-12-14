# Phase 1.1 • VMware field record

Source: operator-reported results for two disposable VMware guests, Debian 13 and Windows 11. No raw requests, private addresses or identifiers retained. No independent rerun or aggregate deltas supplied. This supplements the earlier [local harness report](PHASE-1.1-SUMMARY.md). The successful guest test does not identify the earlier failure's root cause.

Two provisioned installations had distinct cryptographic identities and effective browser enterprise policies. Chrome ran signed out. The operator reported successful TLS 1.3 validation over private IPv4 with an IP SAN and a private CA confined to the lab profiles.

| Operator scenario | Chrome POST / ACK | Edge POST / ACK | Result |
|---|---|---|---|
| Initial delivery | 6 / 6 | 6 / 6 | PASS |
| Nginx unavailable after page load | 8 / 5 | 8 / 5 | PASS, three refused connections each |
| Service restored | 6 / 6 | 6 / 6 | PASS |
| Policy disabled | 0 / 0 | 0 / 0 | PASS |
| Reauthorized | 6 / 6 | 6 / 6 | PASS |

The synthetic page did not contact live AI services. Per browser, one observed click remained undelivered after three attempts. A 204 can acknowledge a duplicate. Counts do not establish durable storage or replay resistance across restart. The policy result does not establish revocation latency in an already open tab. Manual loading and a two-slot exchange do not demonstrate fleet deployment.

Pending on these guests: malformed requests, file metadata and canaries, backend-only outage, untrusted profile, unapproved installation, additional profiles, shared station, cross-account isolation and kiosk reset. Public DNS certificate deferred. See [test card](../../deployment/lab/SCENARIOS.md). No pilot or real data authorized.

Decision: transport evidence supports MVP development. Complete the cross-platform scope decision first. NO-GO for pilot and production.
