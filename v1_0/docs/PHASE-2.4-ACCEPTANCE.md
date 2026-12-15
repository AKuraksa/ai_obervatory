# Independent 0.2.5 acceptance

All 0.2.5 guest steps are NOT TESTED. Apply the twenty supplemental gates in PHASE-2.4.1.md. Record software versions, UTC, pass/fail, aggregate counts and safe error categories per step. Do not copy prompts, local identifiers, paths, tickets or keys into evidence. Stop on any unauthorized observation, failed trust check or duplicate increment. No operational infrastructure, real accounts or unreviewed binaries.

## Preparation

Use isolated VMware guests with UTC, approved distribution access, management-only 443 and private ports 9443, 9444 and 9080. Allow 4 vCPU, 8 GB RAM and 20 GB free for the Debian 13 build. Use Windows 11 x64 with supported Chrome and Edge, a separate Debian endpoint, and an optional dedicated macOS test account. Use a reviewed Node 24 installation on the packaging and benchmark workstation. Use the existing independently pinned lab signer. Never use a key from the download as its own trust anchor. Verify the complete immutable release using platform/DEPLOYMENT.md before executing scripts or extracting source. Root means the extracted server archive directory except where noted. Test scripts require explicit operator selection.

## Guest acceptance sequence

1. Retire any prior lab with its matching original removal scripts after backup and explicit approval. Preserve external data. For installations without ownership markers use a separate empty guest. No snapshots required.
2. On Debian from the verified source root as root, set PIN to the approved lowercase PEM digest and use the single primary command below. For an interruption run step 3 first.
3. Prefix that command with OBS_TEST_PAUSE_BEFORE=startup once. Expect a controlled failure. Record the anchor digest privately. Repeat normally twice. Require unchanged authority, healthy services and no manual chmod. Repeat the invalid DB role experiment in PHASE-2.2.md on a separate guest.

```bash
bash deployment/lab/lab-server.sh /mnt/release "$PIN" 10.77.40.10
```

4. Run bash deployment/lab/accept23.sh server. Require verified CRL, readiness, non-root receiver, approved hashes and suppression. Sign in as administrator and verify both kits, MSI, checksums and public trust downloads. Viewer download must fail. Transfer platform/state/client only via a private channel, independent of signed media. Verify its CA and anchor against the server originals.
5. On Windows set $Pin to the same approved file digest. Run once from elevated x64 PowerShell with a protected bootstrap folder and read-only release. Expect LocalService, diagnostic HTTP 204 on both listeners, a local grant and completed cycle.

```powershell
E:\release\lab-client.ps1 -Server 10.77.40.10 -Release E:\release -Bootstrap D:\client -SignerHash $Pin
```

6. Repeat once and run bash deployment/lab/accept23.sh enrollment on Debian. Require enrolled and no second key. Delete the transferred ticket and protected server copies as in the deployment guide.
7. Run .\deployment\lab\accept-client.ps1 -RestartTest in the verified source tree. Require ten clean stops and starts. Inspect Application IDs 100–104 for safe counts and timestamps.
8. Reboot Windows through the guest console. Repeat step 6 verification only. Require original binding, no new ticket.
9. Run .\deployment\lab\accept-client.ps1 for immediate observation. Expect stable PID and key. Use E:\release\Diagnose.ps1 for local health. Lab interval 10 seconds, normal default 1800.
10. Follow PHASE-2.2.md steps 4–5 for an approved genuine app. Compare running samples before and after a 30-second run. Test two instances and two sessions. Expect at most one sample per product per cycle. Set an independently verified signer certificate SHA-256 hex under HKLM\SOFTWARE\AIObservatory\Publishers as REG_SZ named cursor. Matching cached Authenticode validation is required with that pin. Test an incorrect pin and an unsigned fixture. Require no running event. Never grant extra access for a miss.
11. Run the renamed loopback ping fixture for 25 seconds. Expect zero Cursor samples. Test a synthetic lookalike with forged product fields under a pin. Require rejection. Cursor always requires validated publisher evidence. Other unpinned product metadata can be forged.
12. Compare installed-but-closed, portable, inaccessible and unrelated cases. Installation records must never add interactions. Measure 2/5/15 second runs at ten offsets each. Record observed versus launched separately.
13. Use the synthetic extension folders in PHASE-2.2.md with name, publisher AND "version":"1.0.0" in each manifest. A mismatched publisher must not qualify. Only installation evidence is expected.
14. In a clean synthetic guest create a fixture under Program Files/nodejs/node_modules/@openai/codex/package.json with {"name":"@openai/codex","version":"1.0.0"}. Expect cli/npm only. Repeat with name node and python and expect no new count. Remove only created fixtures. Launch counts remain unsupported even if a generic runtime is short-lived.
15. Compare inactive and running approved Ollama fixtures. Require presence only. Do not query inference services.
16. Prepare Chrome as below with its own local ticket. Confirm popup grant, stable ID and no login.
17. Repeat independently for Edge with a different ticket and clean local browser profile. Redeeming a used ticket from another profile must fail.
18. Visit https://10.77.40.10:9443/fixture/ with the fixture build. Require one visit and a send attempt after a trusted click. No new observations on another origin. Do not contact live services.
19. Select two synthetic files, cancel, repeat, drop and click send. Expect item counts for selections, distinct drops and possible attempts. No confirmed or failed transfer. Confirm unknown MIME and the boundary fixtures with accept23.sh fixtures.
20. Verify permission snapshots without browser prompts. Check disabled managed policy and private windows for inactivity. No clipboard access. Review signed normalized fields in the synthetic tests.
21. Use the Linux procedure below. Require a dedicated unprivileged user, preserved identity, no inbound listener and successful local diagnostics.
22. Optional macOS source procedure below. If unavailable record NOT TESTED. Do not count as supported.
23. Use a separate Linux guest with scope network. Publish one synthetic allowlisted domain line chatgpt.com into a new root-owned file with group observatory23 mode 0640 and atomically replace /etc/observatory23/domains. Require one network/dns record per snapshot, none on a second tick without update. Invalid host fixtures must fail normalization. Never export raw resolver records.
24. In a verified build checkout with platform dependencies and server build, run bash deployment/lab/accept23.sh fixtures. Require provider fixture rejection for extra fields. No external API requests.
25. From platform stop gateway using docker compose stop gateway. Keep the receiver database running. Wait 60 seconds and record queue length only.
26. Restart the Windows service and run systemctl start observatory23.service on Debian. Restore gateway with docker compose start gateway. Follow PHASE-2.2.md step 6 for drain, receipt reconciliation and retry timing.
27. Repeat with Windows Enabled=0 and Linux policy enabled false before recovery. No new authorized collection or delivery after in-flight work finishes. Restore locally for later checks.
28. Revoke the lab handle in Sensors. Expect admission rejection and revoked in verify-client.sh. No remote shutdown command.
29. Use the unrelated CA fixture in PHASE-2.2.md step 7. Expect failure. Test changed signature.bin on a copy before installing. Never disable certificate validation.
30. Run platform/test/path.test.cjs with ENDPOINT_TEST=1 and the release build. Hostile redirect must yield one request. Verify the synthetic TLS regression suite in the development checkout.
31. Inspect structured diagnostics, counters and normalized synthetic events. Reject any prohibited fields. Never upload local registry state.
32. Confirm both roles hide sparse cells. Use five separate test grants for one daily cell and one for another day or channel. Only the qualifying cell may appear under either date window. Verify each of eleven console sections.
33. Quiesce writes and run bash deployment/lab/accept23.sh backup. Expect all five tables equal in an isolated restore database. Securely back up issuer and secrets separately.
34. From a build checkout with Node 24, OpenSSL, npm ci --ignore-scripts and npm run build in platform, set EMPTY_TEST_DATABASE_URL privately to an empty disposable PostgreSQL 17 database. From root run bash deployment/lab/accept23.sh postgres --empty-disposable-target. Require 500 keys, no rejected valid records, 50 replay acknowledgements and 1,483 unique increments. Record CPU, memory, table growth and percentiles. Use a fresh DB each time.
35. Revoke all guest keys, remove browser builds, private media and only owned fixtures. On Windows run E:\release\remove-client.ps1 -ConfirmRetirement. On Linux endpoint run bash platform/ops/unix.sh remove --retire from the extracted kit. On server run bash deployment/lab/remove-server.sh --keep-data. Confirm preservation. Only after explicit authorization run the same script with --delete-lab-database-and-keys. Check CA, timer, service, policy, containers, queues and unrelated controls. Remove separately staged release media under operator custody.

## Private browser deployment

From server source root use bash deployment/lab/prepare23.sh local chrome01 and repeat with edge01. Transfer each state/slot-NAME under platform privately within one hour. Never upload the resulting personalized directory. On the trusted workstation extract browser-0.2.5.zip. Use one stable independently maintained RSA extension public key in SPKI PEM, distinct from release and issuer signing. The corresponding private key remains offline. In a new private destination run once per slot, changing paths for Edge.

```bash
node platform/ops/lab-browser.cjs private-chrome 10.77.40.10 secure/chrome01/anchor secure/chrome01/ticket extension-public.pem
```

Use Developer mode and Load unpacked only where allowed in chrome://extensions or edge://extensions. Select the corresponding private directory. Protect it like a credential until removal. No public store or bypass is required. The popup validates local authorization only. Remove via the same extensions page. Never use a lab build as an organization package.

For managed staging, use the ops/browser.cjs command from DEPLOYMENT.md with your own trusted update manifest URL. Review Chromium/ and the generated managed.template.json. The id selects the policy subtree, not a policy field. Use the appropriate vendor HKLM Software/Policies/Google/Chrome or Microsoft/Edge subtree, then 3rdparty/extensions/ID/policy. Set Authority, Scope=fleet and a unique Voucher as strings via private machine-specific delivery. Enable with Enabled DWORD 1 last. Remove Voucher after enrollment. Prevent races by assigning one ticket per authorized installation, never a shared template secret. Multiple simultaneous profiles require separate delivery. Withdraw Enabled, remove installation assignment and only owned values on retirement. Validate distribution in [Chrome documentation](https://developer.chrome.com/docs/extensions/how-to/distribute) and [Edge self-hosting guidance](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-manage-extensions-webstore). Use approved stores or permitted enterprise signed distribution. Edge Windows self-hosting requires a domain-joined environment. No CRX signing or store publication has occurred.

## Unix lifecycle

Run bash deployment/lab/prepare23.sh linux linux01 on the server. Transfer platform/state/slot-linux01 privately to /secure/slot on the guest. Independently validate root, anchor and signed current.pem CRL. Supply the verified unix-0.2.5.tar.gz contents in a new protected directory. Debian 13 requires /usr/bin/node 20+ (24 recommended), OpenSSL and systemd. As root in the extracted kit run:

```bash
bash platform/ops/unix.sh install linux 10.77.40.10 /secure/slot 10
bash deployment/lab/accept23.sh linux
```

Run the second command from the full verified source archive. Use network instead of linux in both preparation and installation for a dedicated separate summary guest. Set interval 1800 outside fast tests. Policy is /etc/observatory23/policy. Replace current.pem privately before its seven-day validity ends. Remove ticket after successful grant. Inspect systemctl status observatory23.service and journalctl -u observatory23.service. Trigger with systemctl start observatory23.service. Use a separate clean guest per scope. The service never scans procfs or home directories. Linux installation evidence requires reviewed system npm roots or /opt/observatory-extensions/lowercase.publisher-id/package.json with validated metadata.

macOS is experimental source only. No bundle verification, entitlement request or live test. On a dedicated synthetic non-admin account, have an administrator stage the same kit under /opt/observatory23 and root-owned /etc/observatory23 files readable by that account only, with darwin ticket and policy JSON containing enabled true, scope darwin, private host and public anchor. Give only that account mode 0700 /var/db/observatory23. Verify the Node path in platform/ops/observatory23.plist. Copy that file to the dedicated account's Library/LaunchAgents/org.observatory.lab23.plist. Validate with plutil -lint. As that account run launchctl bootstrap gui/$(id -u) with the absolute plist path, then launchctl kickstart gui/$(id -u)/org.observatory.lab23. Inspect with launchctl print. Retire with launchctl bootout gui/$(id -u)/org.observatory.lab23 and remove only the staged files, policy and state. No system daemon or Full Disk Access.

## Upgrade safety

Use separate staging first. Preserve 0.2.1/0.2.2 operator accounts, ledger, lab CA, policy, CNG profile, queue and database. Stop writers, create a verified logical backup and secure state backup, then stage reviewed application files at the original location without overwriting state. From platform use bash ops/maintenance.sh upgrade /secure/new.dump --confirm-upgrade. Reload the gateway and test readiness. Publish only verified public release files using the manual catalog procedure in DEPLOYMENT.md. Do not adopt unmarked installations with lab-server.sh. Upgrade the MSI with the same service profile, verify its binding and use new client features last. No schema change. To roll back, disable new producers first, restore previous application files and compose definitions, then run bash ops/maintenance.sh rollback --confirm-rollback. Keep the database and revocation ledger. Old receivers reject v3. In-place upgrades and downgrade of the MSI are NOT TESTED.


## Additional gates for 0.2.5

Use the verified full server source, install reviewed locked dependencies on a test workstation as described in platform/DEPLOYMENT.md and build the platform. Stage the verified outer ZIP contents under platform/dist/phase25. Run node platform/ops/accept.cjs --fixtures from the source root. This creates a unique acceptance directory with result.json and result.md. Keep it outside published content. Set OPENSSL to the reviewed binary when required. Provide the reviewed Playwright installation and isolated Chromium for browser tests. Select --browser --security --infrastructure --performance only on the prepared workstation with --operator-approved. Use --server --windows --linux --backup --postgres --retirement individually at their matching guest steps with separate approval. Never run all modes indiscriminately. A missing selection is NOT TESTED. A nonzero exit or blocked case requires investigation. Retain the manual evidence below in addition to runner results.

* F01. Enroll LAB-PC-017. After a successful event, the administrator must find it in Sensors by pc-017. Check that the viewer gets no device list. Test a duplicate, a rename followed by another event, a missing name and manual assignment for a browser. Verify native reports take precedence and revocation clears the name. No hostname in analytics or access logs.
* F02. Repeat upgrade from each available 0.2.1, 0.2.2, 0.2.3 and 0.2.4 installation on separate disposable guests. Compare authority, receipts, grants and queues. Use original retirement media for rollback. Test Fleet.ps1 under a synthetic OU with unique protected tickets. Never clone keys.
* B01–B04. Interrupt transport across a browser restart. Compare UUIDs and counts after recovery. Test unsigned policy changes, expired tickets, denied permissions, cleared picker, unknown SPA layout and mixed profiles. Confirm no wider collection or duplicate receipt.
* I01–I05. Follow INFRASTRUCTURE-INTEGRATIONS.md. Log-only handoff and simulated counts cannot pass a live connector gate.
* W01–W04. Test trusted, mismatched and rotated reference pins. Measure actual short runs separately from the sampling model. Verify install-only evidence for IDE and CLI. Confirm ten restarts, reboot and clean retirement.
* D01. Check suppression before and after each filter, empty inventory, keyboard access and viewer denial. A01. Archive sanitized results for each guest, including skipped and failed tests.

The runner rejects empty selections and unknown switches. I01 tests SQLite independently of the I02 minimal handoff parser. Neither result establishes a live connection. P01 and P02 require numeric performance evidence in addition to a successful process exit. The actual field includes accepted, repeated and rejected counts, workload duration, throughput, latency percentiles, process CPU, RSS and relation size growth. The durationMs field includes setup and teardown. No raw child output is copied into reports.
