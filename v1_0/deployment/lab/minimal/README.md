# Test 0 · one HTTPS POST from a browser extension

**Question:** Can a click in a signed-out Chrome or Edge profile on Windows 11 send a synthetic POST to a trusted Nginx endpoint on Debian 13 and receive HTTP 204?

This folder is standalone. Review the entire executable surface in [manifest.json](extension/manifest.json), [worker.js](extension/worker.js) and [probe.conf](probe.conf). No sensor, AI page, content script, account, second TLS hop, Node, Playwright, enrollment, policy, scheduled activity or local queue. No host configuration script. Do not run the parent lab installer.

## 1. Prepare clean guests

Use disposable snapshots on an isolated Proxmox network. This test assumes Debian is 10.77.40.10 and Windows is 10.77.40.20. Permit only VM2 to VM1 TCP 443 plus the isolated DNS service and established replies. No NAT between guests, public listener or production access. Stage Debian's nginx and openssl packages in advance. Block port 80 even during package installation. Check the guest clocks.

Choose an approved test FQDN and a publicly trusted certificate covering it. The placeholder probe.example.org is deliberately blocked in the worker. Obtain the certificate independently using an authorized DNS-01 process, such as [Let's Encrypt DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge). Publish the required TXT challenge only. No public A record or inbound route is necessary. Use a non-sensitive name because public certificates appear in transparency logs. Do not use a staging issuer. Keep the private key on Debian only. No system or browser CA import.

In **isolated DNS**, point the FQDN to 10.77.40.10 without an unrelated AAAA answer. No hosts file edits. In a working copy replace **all** occurrences of `probe.example.org` in probe.conf and extension/manifest.json with that same lowercase FQDN. Use a bare hostname, no scheme, port or path. If your private addresses differ, replace the two example addresses in probe.conf too. Leave worker.js unchanged.

## 2. Debian 13

Use a fresh guest without another TLS site. From this folder, with fullchain.pem and privkey.pem already staged under /root/obs-input, run the following in a root shell on VM1 only. Set NAME to your actual FQDN.

```bash
set -eu
NAME=probe.example.org
test "$NAME" != probe.example.org
test ! -e /etc/obs-probe
test ! -e /etc/nginx/conf.d/obs-probe.conf
grep -Fq "server_name $NAME;" probe.conf
apt-get update
apt-get install -y --no-install-recommends nginx openssl ca-certificates
install -d -m 700 /etc/obs-probe
install -m 600 /root/obs-input/fullchain.pem /etc/obs-probe/
install -m 600 /root/obs-input/privkey.pem /etc/obs-probe/
openssl x509 -in /etc/obs-probe/fullchain.pem -noout -dates -issuer -fingerprint -sha256
openssl verify -verify_hostname "$NAME" -CAfile /etc/ssl/certs/ca-certificates.crt \
  -untrusted /etc/obs-probe/fullchain.pem /etc/obs-probe/fullchain.pem
install -m 644 probe.conf /etc/nginx/conf.d/obs-probe.conf
nginx -t
systemctl restart nginx
tail -n 0 -F /var/log/nginx/obs-probe.log
```

Keep the console visible. The dedicated log records time, a fixed request label, status and TLS version for successful requests only. No body, URL parameters, user agent, IP, cookie or identity is written to that log. The server sees normal transport metadata. Restrict its use to this test.

## 3. Windows 11

Copy only the configured **extension** directory to VM2. Open a clean, signed-out lab profile. Do not open a real AI service. Use PowerShell to check the private address and TCP reachability first.

```powershell
$Name = 'probe.example.org' # replace
Resolve-DnsName $Name -Type A
Test-NetConnection $Name -Port 443
```

Stop if the address differs from the intended VM or TCP fails. Navigate to `https://YOUR_FQDN/probe` in the same browser. Expect **405** on GET without a certificate warning. Compare the leaf SHA-256 fingerprint in the certificate viewer with VM1. Stop on mismatch. Never bypass a warning.

1. Open chrome://extensions or edge://extensions. In this disposable profile enable Developer mode, select **Load unpacked**, and choose the folder containing manifest.json. Pin the extension. If policy prevents loading, report that separately.
2. Keep a normal blank tab active. Click the toolbar icon once. Wait up to eight seconds. Do not click again while the badge shows three dots.
3. Require a **204 badge** and **one new corresponding line** in the Debian console, for example `2026-01-01T10:00:00+00:00 POST /probe 204 TLSv1.3`. A pre-existing badge alone is insufficient.
4. Repeat in the other browser. Record the browser version, badge code and new line count only.

| Browser | Correct DNS, GET 405, matching leaf | Badge after click | Additional 204 lines | Verdict |
|---|---|---|---|---|
| Chrome | pending | pending | pending | untested |
| Edge | pending | pending | pending | untested |

## What a result means

The worker uses a single fetch with a fixed 11-byte synthetic JSON body `{"probe":1}`, no credentials, no referrer, no redirects and no response decoding. Nginx checks the method, exact target, content type and declared length. Its immediate 204 does not parse or persist the JSON. This verifies the browser-to-Nginx request and response path, not payload integrity, reliable delivery, the production sensor, profile policy, enrollment or fleet installation.

- **CFG** means the manifest still has the placeholder or an invalid host pattern. Check both the host permission and the connection policy, then reload the extension.
- **ERR** covers TLS, DNS, policy, redirect and other fetch failures. **TIME** indicates timeout. Inspect only the failed /probe request in the extension service worker's Network panel. Record the error category, not a HAR. Check name, chain, time and proxy settings without modifying security controls.
- **400** means the exact path or declared length failed. **403** means the peer address was unexpected. **405** means wrong method. **415** means wrong content type. **421** means wrong hostname. These are HTTP results after the TLS handshake.
- If the GET succeeds but the extension fails, isolate its grant and CSP before investigating the sensor. If GET itself fails certificate validation, stop at TLS. Do not start the full lab on the strength of a GET or command-line probe.

## Cleanup

Remove the extension in both lab profiles, then discard the disposable profiles. On VM1 stop the log tail and revert the clean guest snapshot. Alternatively remove only /etc/nginx/conf.d/obs-probe.conf, validate and reload Nginx, then remove the two files created under /etc/obs-probe, its empty directory and the dedicated log. Retire the staging copies and the DNS record through the authorized lab process. Restore both snapshots for a clean comparison. Do not run the parent lab removal scripts for this test.

A pass is permission to review the next experiment only. Phase 2 remains paused.
