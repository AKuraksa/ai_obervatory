# Lab execution card

Record only the scenario, browser and OS versions, synthetic slot number, trust branch, status or error category, counts, expected delta, queue drained and result. Keep diagnostic fingerprints local. Never collect packets, HAR files, screenshots of user activity, browser history, request headers, account names, full URLs, personal certificate subjects or page content.

## Station matrix

Use one batch with distinct slots. Each slot maps to separate browser storage. The existing policy is common to the batch. Tests never inspect who is signed in.

| Slot | Scenario | Procedure and expected result |
|---|---|---|
| 1 | Chrome, no browser account | Use a fresh synthetic local Windows account. Leave Chrome signed out. Run test twice across restart. Each run adds six records, with no second registration. |
| 2 | Edge, local account | Same local Windows account, Edge sync off. The machine policy must be real and the key distinct. Six records per test. |
| 3 | Multiple profiles | Second independent Chrome data directory in the same Windows account. Enroll and run test. Expect six. This verifies separate storage, not two profiles sharing a single browser process. |
| 4 | Shared station | Enroll Edge under a disposable shared local Windows account. Have two synthetic operators use the same persistent slot in succession. Expect twelve records in total. No person attribution, attendance or unique-device inference. |
| Extra | Cross-account isolation | Prepare a second synthetic Windows account with no grant. Run deny while the same machine policy is present. Expect zero. Include a fifth slot if later activating it. |

For a domain session repeat on a separately authorized test domain only. This pair of guests does not set up a domain controller. Browser Guest and private modes are outside supported coverage. Check that the extension is not available in private browsing. Do not enable it there.

## Transport and functional cases

### Repeatable controls for an existing private CA batch

Use the [driver update instructions](README.md#existing-batch) before running these commands. On VM1 take a baseline with `sudo bash diagnose.sh` before each command and check the delta afterwards with no other traffic. On VM2 use the slot owner and the existing PW_MODULE setting.

```powershell
Set-Location C:\ObservatoryLab
node .\station.cjs malformed chrome 1 C:\Transfer\front-ca.pem
node .\station.cjs files chrome 1
node .\station.cjs files msedge 2
```

The independent Node HTTPS client uses the verified lab CA and requires 200 for health, 400 for an empty JSON object and 405 for GET on events. Expect zero new observations. This does not test browser trust. Each files run requires nine POSTs, nine acknowledgments and a separate aggregate increase of nine. Expect one visit, four permission snapshots, one picker, one click, one inferred attempt and one drop. All three file observations must retain unknown outcome. The driver creates unique temporary picker and drop files, checks observed event bodies against the closed contract and canary, and removes the temporary files. This check covers observed event requests only. It cannot certify all network paths, local storage or server logs. A blocked drag simulation is a test failure to investigate.

Run commands in C:\ObservatoryLab using the slot's original account. Start each test with a working /health and a recorded baseline from Debian diagnose.sh unless specifically testing a failure. The harness accesses only the lab fixture and local installation page. Application requests use HTTPS with no cookies, redirect following or response-body parsing by the worker.

| Case | Action | Acceptance |
|---|---|---|
| Direct IP | Use 10.77.40.10 without DNS or hosts mappings. Check the IP SAN and verified profile trust in Chrome and Edge. | Six POSTs, six 204s and six new observations per run. No host mapping created. |
| DNS public | Run test in Chrome and Edge with public TLS, no laboratory CA imported | Browser reports six POSTs and six 204s per run. VM1 increases by six. |
| Negative control | Use a fresh enrolled profile with private-CA mode before trust | Navigation fails with untrusted certificate. No accepted events. The fixture shares the TLS origin, so this is a navigation-level control. |
| Private trust | Close browser, add only verified temporary profile CA, run test | Six accepted. If the certificate manager is unavailable, record blocked. No flag or machine-root workaround. |
| Unapproved | After activation prepare a separate unused slot 5. In IP mode or branch B apply the verified profile CA too. Run `node station.cjs deny chrome 5` without a grant. | Working page, zero attempted POSTs and zero count delta. |
| Withdraw policy | With the approved ID set Enabled to DWORD 0 for Chrome only via local registry policy, close and reopen Chrome and check effective policy. Run deny for slot 1. Restore DWORD 1 and run test. | Zero then six. This is a startup test. Record live-policy propagation separately. |
| File exposure | Open the synthetic fixture in a prepared profile, use an artificial text file, select once and click once. Drop another fixture into the form. Never use real documents. | Five initial observations plus picker, click, inferred attempt and drop. No confirmation, file name, bytes or text. |
| Backend unavailable | Stop observatory-lab on Debian but leave Nginx running. Run test, then restart the backend and repeat. | Initial test intentionally fails. Nginx returns a gateway error, no 204. Click still works. HTTP errors end jobs. Restart resets counters. |
| Network outage | Run `node station.cjs offline chrome 1`. At the prompt run `sudo systemctl stop nginx`, then press Enter on VM2. Restart with `sudo systemctl start nginx`. | Five successful initial POSTs, one click with three bounded attempts, eight total, five 204s, page remains usable. Repeat test after recovery. |
| Malformed input | From VM2 public branch use `curl.exe -sS -o NUL -w "%{http_code}" -H "Content-Type: application/json" --data "{}" https://YOUR_FQDN/events`. In IP mode use https://10.77.40.10/events. In both private CA modes add `--cacert C:\Transfer\front-ca.pem`. | 400, no increment. GET /events returns 405. A valid envelope without the signature would return 401. |
| Kiosk reset | Close browser, remove disposable profiles using the user cleanup script, prepare a new slot without enrollment. | Denied. Re-enroll through a fresh authorized batch before further observation. No cloned credential. |

For manual file testing, use the prepare command again for the existing slot and open the fixture in a new tab in that same browser. The form never transmits file contents. A send click with the input still populated is only an inferred attempt.

## Fault isolation

1. Confirm guest clocks, route and intended endpoint. In literal mode both diagnostics skip name resolution. Expect IP Address:10.77.40.10 in the front SAN. `bash check-cert.sh` also verifies rejection of a different IP and a DNS-only leaf offline. In DNS modes, VM2 diagnose.ps1 checks name resolution, TCP 443, proxy applicability, two policy keys and Windows TLS validation. VM1 diagnose.sh checks DNS when applicable, listeners, chain metadata, verified loopback TLS and aggregate output. In hosts-only mode VM1 need not resolve the public test name to the private address. Compare VM2 resolution with the assigned Debian IP. DNS alone does not prove browser routing.
2. On VM1 run `sudo nginx -t`, `systemctl is-active nginx observatory-lab` and `sudo bash diagnose.sh`. Only Nginx should be reachable remotely. An HTTP 400 response to a verified backend GET during activation is expected.
3. On VM2 public branch use `curl.exe --fail --show-error https://YOUR_FQDN/health`. In branch B use `curl.exe --cacert C:\Transfer\front-ca.pem --fail --show-error https://YOUR_FQDN/health`. For direct IPv4 replace YOUR_FQDN in the private CA command with 10.77.40.10. The output must be observatory-lab. These are independent controls. Never count them as browser delivery.
4. Compare the browser certificate viewer's SHA-256 leaf with VM1 openssl output. If different, record the mismatch and stop. If identical, inspect the SAN, issuer chain, validity interval, VM clock, intermediate availability and effective browser trust source. Do not change proxy or endpoint protection to make the test pass.
5. Where Windows and browser results differ, compare proxy mode at chrome://policy or edge://policy and the intended private route. Inspect only the lab request status in DevTools. Do not export the network log. A 403 suggests the source address ACL. A 502 indicates the backend service or upstream verification. A 401 indicates a key or signature mismatch. A 409 means conflicting observation IDs. A 429 indicates temporary lab capacity limits.
6. If the page loads without requests, verify manifest ID, extension status, actual managed settings, grant scope and active slot. If acknowledgments exist but aggregates do not advance, inspect the duplicate window and the service restart time.

The first run should answer a single question: can a signed, genuinely authorized browser observation arrive over a trusted certificate path? Until both delivery and policy checks are independently established, remain in Phase 1.1.
