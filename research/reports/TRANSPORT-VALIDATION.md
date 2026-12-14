# Direct HTTPS validation · 0.1.2

**Failed mandatory gate.** [tests/direct.cjs](../../tests/direct.cjs) returned exit code 1. Two of six Chromium scenarios passed. Four independent Node controls passed. No audit POST was accepted from Chromium.

## Experiment

Windows, Chrome for Testing 156.0.8078.4, Node 24.22.1 and OpenSSL 4.1.0. An ephemeral issuer assembled the local lab package with a public trust anchor. The browser denied authorization until the independent installer enrolled its key. A temporary CA was added only to the closed, disposable lab profile. The profile was reopened for each scenario. All six launches reported approved=true, without a managed policy stub or browser account. Network functions, browser security and host trust were unchanged.

Only the synthetic page was fulfilled locally. The actual extension worker made its normal signed POST to https://127.0.0.1:9443/events. Tests counted POST attempts, transport errors, 204 acknowledgments and server aggregates independently. Node and browser GET probes did not submit events. A GET to the correct server should return 400 because ingestion permits only POST. The Node probe explicitly trusted the lab CA on the same port for each control.

| Scenario | Node control on same listener | Worker POST failures | Accepted | Result |
|---|---|---|---:|---|
| Valid certificate | HTTP 400 as expected | 18 × ERR_CERT_AUTHORITY_INVALID | 0 | Failed |
| Wrong IP SAN | ERR_TLS_CERT_ALTNAME_INVALID | 18 × ERR_CERT_AUTHORITY_INVALID | 0 | Wrong reason |
| Expired certificate | CERT_HAS_EXPIRED | 18 × ERR_CERT_AUTHORITY_INVALID | 0 | Wrong reason |
| Closed listener | Omitted | 18 × ERR_CONNECTION_REFUSED | 0 | Passed |
| Silent TCP listener | Omitted | 18 × ERR_ABORTED | 0 | Passed |
| Valid certificate after restart | HTTP 400 as expected | 18 × ERR_CERT_AUTHORITY_INVALID | 0 | Failed |

Each case generated six observations with three attempts each. All 108 requests failed before any audit acceptance. Every synthetic send click still completed and all pending jobs drained. The timeout experiment covered a stalled connection. The separate Node hostile-response test covered an established TLS connection with no response. A separate untrusted-listener browser test observed 19 certificate authority failures with zero HTTP requests, using simulated managed settings.

## Diagnosis and next gate

All four Chromium GET controls reported the same generic trust failure as the worker. Earlier isolated diagnostics showed a browser-presented leaf whose signature did not verify against the lab CA, whereas the generated leaf did verify. Its issuer indicated that the original server certificate was untrusted. No specific intermediary was identified. The latest run did not retain any network trace or repeat the leaf inspection. These observations prevent attributing the failure to the sensor key or calling hostname and expiry tests successful in Chromium.

Repeat the unchanged [matrix](../../docs/PHASE-1.1.md) on an independent disposable host with a known certificate path. Require six accepted signed POSTs and six 204 responses on each valid launch and specific browser failures on the invalid cases. Do not bypass verification, trust a substituted leaf, change security products, or use replay as proof. Separate replay of 40 synthetic observations and Node certificate checks verify other layers only.

The worker queue is volatile. Maximum 16 concurrent jobs, two bounded retries on transport failure. A browser restart loses pending work. A receiver restart loses deduplication history. No reliable delivery claim.
