# Phase 1.1 regression · 2026-12-14

Six of seven programs exited successfully in the 0.1.2 run. The separate mandatory direct test failed. The totals below count different units and must not be added together.

| Program | Observed result |
|---|---|
| inventory | Manifest and direct tool versions matched the SBOM. Static dependency checks passed. |
| security | Manifest, sender, schema, hostile response, redirect and Node mTLS checks passed. |
| validation | 29/29 named cases including one setup. Optional sensor counters split three events across two credentials while default aggregation retained no per-sensor map entries. |
| browser | 40 signed fixture observations with simulated fleet approval. Node replay verified all 40 and matched counters. Native prompt, geolocation denial and controlled notification grant were observed. Unsupported query was simulated. No microphone or camera activated. |
| browser-tls | 19 authority failures and zero accepted HTTP requests with untrusted TLS. No connection before authorization. |
| profiles | Two keys under one simulated fleet policy, restart, default denial, stale challenge, forged grant, wrong issuer and optional profile mode checks passed. A changed inventory and a stale but signed list under an updated pin were rejected. |
| direct | Local enrollment authorized six launches. Four Node controls passed. Only two browser cases passed, with zero accepted POSTs. See [transport evidence](TRANSPORT-VALIDATION.md). |

The following Phase 1 results are historical.

# Security and functional test report · 2026-12-14

Windows, Node 24.22.1, Chrome for Testing 156.0.8078.4, Playwright Core and OpenSSL versions in [components](../../docs/COMPONENTS.md). All three final commands in the README returned zero and printed PASS. Only generated pages, files and identities were used.

| Test surface | Observed result |
|---|---|
| tests/browser.cjs, tests/guards.js | Four recognized top documents, eight send clicks, four picker selections, four drops, four inferred attempts and sixteen permission snapshots. Exactly 40 recorded requests. All 40 accepted over local HTTPS replay. Four separate interaction counters of two. |
| Event boundaries | Programmatic clicks and clicks after the editor disappeared generated no additional interactions. Removing the file prevented a second attempt. An unrelated lookalike origin produced no extra injection signal or audit request. |
| Offline behavior | Worker fetch rejected every call in the browser fixture. Four page click callbacks per fixture still completed. No prevented clicks observed. No long outage or resource saturation benchmark. |
| Permission discovery | Native queries returned prompt on two default fixtures. A test-only per-origin geolocation denial in the disposable browser profile produced denied on the Gemini fixture and prompt for its three other capabilities. A fourth fixture injected granted, denied, prompt and a thrown query converted to unknown. Initial unmodified query run returned prompt on all four. No permission request or device activation. |
| Data minimization | Sixteen isolated-world guard snapshots were empty. Random canary absent from captured endpoint, headers, body and aggregate counters. Source fixture bytes unchanged. No worker Cache Storage or IndexedDB entries and no chrome.storage or chrome.history API exposed in worker. |
| tests/security.cjs | Closed manifest checks and forbidden API patterns passed. Wrong sender, foreign origin, subframe and extra field produced no worker POST. |
| HTTPS receiver | Valid POST returned 204. Replay counted once. Invalid JSON, duplicate keys, array, extra filename, invalid service, improper state, old day and GET rejected. Oversized body returned 413. |
| Hostile server | Worker code exercised through Node VM with transport remapped to local TLS. 301, 302, 303, 307 and 308 each resulted in one hit and fetch rejection. Script-like 200 body did not set the execution sentinel. Instrumented text/json readers were not called. |
| tests/browser-tls.cjs | Original extension, no fetch replacement. The loopback server saw a failed TLS handshake with an untrusted ephemeral certificate and zero HTTP requests. Both page clicks completed. This negative control does not validate successful delivery. |
| Client identity | Local TLS listener rejected a missing certificate and accepted two independently generated client identities with distinct serial numbers. Node-only proof. |

The initial sandboxed browser process failed at GPU startup. The successful run used a separate process outside that workspace restriction with Chromium sandbox enabled. A memory-backed synthetic file produced an untrusted change event and was ignored. Switching the test driver to a disposable on-disk fixture exercised the trusted path without relaxing the sensor.

This evidence covers instrumented code and controlled inputs. It does not cover live services, uninterrupted direct browser TLS, browser certificate selection, Firefox, all possible DOM APIs, compromised releases, full network capture or production load.
