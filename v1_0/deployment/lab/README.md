# AI Observatory · two-VM transport lab

For a private IPv4 lab, start here. The separate minimal HTTPS probe is a DNS experiment outside this archive. It is optional and requires separate clean guests.

**Phase 1.1 only.** This directory is a portable snapshot. Use fresh disposable guests, synthetic accounts and a private bridge. No changes are needed on the Proxmox host beyond the operator providing the isolated guests and network. Do not run these installation commands on the hypervisor, a workstation in use or a production network. No step requires disabling TLS checks, adding a system trust root, intercepting TLS, or signing a user into a browser.

Use one endpoint per run. Direct IPv4 needs no domain, DNS record or hosts entry. The optional DNS runs compare a public certificate and a profile-trusted private CA on the same name. Restore both guests between runs. This kit is **prepared, not validated in Proxmox**.

## 1. Topology and preparation

| Guest | Resources | Example address | Role |
|---|---|---|---|
| Debian 13 | 2 vCPU, 2 GB RAM, 16 GB disk | 10.77.40.10/24 | Nginx 443, Node audit 127.0.0.1:9443, administrative batch issuer |
| Windows 11 | 4 vCPU, 8 GB RAM, 64 GB disk | 10.77.40.20/24 | Chrome and Edge stable, disposable profiles, machine policy |

1. Use a private Proxmox bridge with no physical uplink, VLAN trunk, default route, NAT or production DNS during tests. Assign static IPs through the guest consoles. Allow VM2 to VM1 TCP 443 and established replies only. Deny inbound 9443 and all unrelated traffic. Never expose the issuer. A trusted offline operator transfers files between guests. No shared production folders, SSH account or inbound client agent is required.
2. Stage Debian packages through a trusted offline APT mirror or temporary restricted preparation network. The installer uses APT and requires iproute2 and Bash. Take the preparation network offline before browser testing. A fresh Debian guest must have no existing Nginx installation or site. During installation Debian may start the default Nginx service briefly. Block port 80 at the lab boundary.
3. Stage **x64 Node 24.22.1**, the previously reviewed Microsoft Playwright Core (tested elsewhere in the project with 1.64.0-beta-1791568591000), and signed Chrome and Edge enterprise installers on Windows. The driver uses installed branded browsers. No browser binary download or npm lifecycle script runs here. Use the reviewed offline distribution including its licenses. Set PW_MODULE to the full directory containing the playwright-core package.json. If another reviewed release is used, record it as a different test environment. Use 64-bit PowerShell. MSI installation is optional. Do not change execution policy to run scripts.
4. Check UTC on both guests, create clean snapshots before installation, and retain known-good copies of the package outside the VMs. The lab includes first-party sensor 0.1.2, audit and issuer source in runtime/. No keys or enrollment inventory are shipped. Preserve LF in shell scripts.
5. On Debian copy this whole directory to a private, trusted location. Do not run root scripts from a folder writable by the Windows guest. Inspect files, then use Bash from that directory. The offline self-test can run after Node is installed.

## 2. Choose one TLS branch on VM1

### Direct private IPv4 (default)

On Debian verify the archive with `sha256sum -c observatory-lab.tar.gz.sha256` against a trusted digest before extraction. Extract with `tar -xzf observatory-lab.tar.gz` in an empty private directory. Use two distinct static RFC 1918 addresses (10/8, 172.16/12 or 192.168/16), dotted decimal without leading zeroes, scheme, port or CIDR suffix. The first is assigned to Debian and the second is the only permitted Windows source.

```bash
ENDPOINT=10.77.40.10
sudo bash install.sh --disposable-vm "$ENDPOINT" 10.77.40.20 lab-ca
sudo openssl x509 -in /opt/observatory-lab/secrets/front-ca.pem -noout -fingerprint -sha256
```

The installer verifies the IP SAN against the literal address. Nginx serves the certificate even without SNI and checks the HTTP host. Keep ENDPOINT set for section 3. Follow the private CA transfer below and skip A and B. Changing the server address requires a fresh certificate and client batch from clean snapshots.

### A. Optional DNS with publicly trusted leaf

Use an authorized lab subdomain. A DNS-01 challenge requires public authoritative TXT access. No public A record, public audit server or inbound Internet route is necessary. Certificate transparency may disclose the name. Never use a confidential host name. Use an existing approved ACME administration environment or a disposable preparation guest with outbound ACME access. No DNS credentials belong in this kit.

Example using a reviewed Certbot installation. Replace the sample name with a domain you control.

```bash
FQDN=audit.lab.example.org
sudo certbot certonly --manual --preferred-challenges dns --agree-tos \
  --email YOUR_APPROVED_ACME_EMAIL -d "$FQDN"
```

Publish only the requested TXT value at `_acme-challenge.$FQDN` using an authorized DNS console. Verify it from the preparation environment with `dig +short TXT "_acme-challenge.$FQDN"` against authoritative DNS before continuing. Remove only this TXT value after validation. Use the production ACME directory for the trust test. Staging certificates are not publicly trusted. Manual issuance does not provide unattended renewal. See [Let's Encrypt DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge) and [Certbot manual mode](https://eff-certbot.readthedocs.io/en/stable/using.html#manual).

Place a dereferenced copy of fullchain.pem and its matching privkey.pem in /root/obs-input/ on VM1 only, using protected storage and permissions 0600. Do not send the private key to Windows. On Debian set FQDN to the actual issued name.

```bash
ENDPOINT=$FQDN
sudo bash install.sh --disposable-vm "$FQDN" 10.77.40.10 10.77.40.20 public /root/obs-input/fullchain.pem /root/obs-input/privkey.pem
```

### B. Optional DNS with private laboratory CA

Start from clean guest snapshots. No public DNS changes. Use the same FQDN if comparing with A.

```bash
FQDN=audit.test
ENDPOINT=$FQDN
sudo bash install.sh --disposable-vm "$FQDN" 10.77.40.10 10.77.40.20 lab-ca
sudo openssl x509 -in /opt/observatory-lab/secrets/front-ca.pem -noout -fingerprint -sha256
```

### Certificate handling

For direct IPv4 and B, record the fingerprint from the VM1 console independently. Transfer **only** the public front-ca.pem to VM2 for the trust step. The installer generates a 14-day CA and 7-day leaf and removes the CA private key. All modes use a separate CA for the backend. Nginx connects directly to 127.0.0.1 and verifies the chain and fixed localhost certificate label without DNS resolution. Local probes verify the loopback IP SAN. Neither OS receives a trust root.

## 3. Issue a batch on Debian

The installation leaves Nginx stopped. This is intentional. The batch can finish before any audit receiver starts.

```bash
bash check.sh
umask 077
export RUN="$HOME/obs-run-01"
node issue.cjs "$ENDPOINT" 4 "$RUN"
```

Use a normal trusted lab administrator, not the audit service account. Keep this terminal open. Choose a **new** output directory for each run. Four slots support the matrix below. Use 2 for Chrome and Edge alone. The maximum is 16. The issuer waits up to one hour. All slots must present distinct keys before activation. If the batch expires or is interrupted, restart from clean snapshots with a new run directory. The ephemeral signer cannot be recovered.

In a second Debian terminal set RUN to the same value and prepare the public transfer after the challenge files appear.

```bash
export RUN="$HOME/obs-run-01"
cd "$RUN"
zip -r station.zip client exchange/*-challenge.json
sha256sum station.zip
```

Transfer station.zip on an operator-controlled lab disk to VM2. Compare the SHA-256 printed on VM1 against `Get-FileHash C:\Transfer\station.zip` on VM2. Never transfer private/, the whole Debian runtime directory, a TLS private key or an enrolled profile. The public manifest key gives one stable extension ID for the batch. It is separate from sensor event keys. The generated package restricts injection to **https://ENDPOINT/fixture/** and delivery to **https://ENDPOINT/events**. The first-party ChatGPT structural adapter runs against the synthetic form only. The service label in counts is synthetic. The four live AI origins are absent from this generated sensor. Do not install the runtime source template directly.

## 4. Prepare Windows

Extract into an empty folder. Use elevated 64-bit PowerShell in the disposable guest. For direct IP omit `-LabIP`. The script reads the literal address from deployment.json and leaves hosts untouched. Only in DNS modes, append `-LabIP 10.77.40.10` to add a tagged hosts entry if isolated DNS does not resolve the name.

```powershell
Expand-Archive -LiteralPath C:\Transfer\station.zip -DestinationPath C:\Batch
Set-Location C:\Batch\client
.\station.ps1 -DisposableVM
```

If browsers are not already installed, add `-ChromeMSI C:\Transfer\chrome.msi -EdgeMSI C:\Transfer\edge.msi` to that same call. The script checks Authenticode and expected vendor before unattended installation. It refuses to overwrite a lab root or existing policies for this extension ID. Verify MSI hashes against your trusted distribution source beforehand. Revert the guest snapshot if installation is interrupted.

The script installs a protected C:\ObservatoryLab directory and configures the following machine policies with registry values **Enabled** REG_DWORD 1, **Scope** REG_SZ fleet, and **Authority** REG_SZ containing only the issuer's Base64 SPKI. ApprovedKey must be absent.

| Browser | HKLM policy path beneath SOFTWARE\Policies |
|---|---|
| Chrome | Google\Chrome\3rdparty\extensions\ID\policy |
| Edge | Microsoft\Edge\3rdparty\extensions\ID\policy |

These are extension settings, **not force-installation policies**. The operator loads the unpacked lab package once per fresh browser data directory. Branded browsers may restrict automated side-loading. Do not bypass these restrictions. See [Chromium policy format](https://www.chromium.org/administrators/configuring-policy-for-extensions/), [Microsoft Edge policy guidance](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-manage-extensions-policies) and [Playwright extension constraints](https://playwright.dev/docs/chrome-extensions). If local policy is ignored, record a failed enterprise-policy gate. Never inject a mock value into this run.

## 5. Prepare profiles and automatically enroll

Run the remaining browser commands as the designated **non-administrator synthetic Windows account**. Use only disposable guest accounts. Do not sign in to a browser, enable sync or open another site. Grant that lab operator write access only to the transfer folder needed for proof files. Copy challenge files for other Windows accounts into their own writable inboxes when applicable. Never make C:\ObservatoryLab writable for ordinary users.

```powershell
Set-Location C:\ObservatoryLab
$env:PW_MODULE='C:\Tools\playwright-core'
$Exchange='C:\Batch\exchange'
node .\station.cjs prepare chrome 1
```

When the browser opens, use its Extensions page, enable Developer mode in this temporary profile only and select **Load unpacked** → C:\ObservatoryLab\sensor. Compare the displayed ID with deployment.json. Check chrome://policy or edge://policy, reload policies and verify the extension's three settings and their source. Return to the console and press Enter. Do not use any existing personal profile. The preparer only uses a new directory beneath %LOCALAPPDATA%\ObservatoryLab-ID.

For direct IPv4 and branch B, with the browser closed, run the following for each slot, replacing the fingerprint. This writes one certificate to the disposable browser profile's Chromium ServerCertificate database. It never writes to the Windows trust store. The database format is version-dependent. Stop if unavailable or unsupported, do not disable certificate checks.

```powershell
node .\station.cjs trust chrome 1 C:\Transfer\front-ca.pem 'SHA256_FINGERPRINT_FROM_VM1'
```

Now automatically generate a non-exportable key and sign the issuer challenge.

```powershell
node .\station.cjs prove chrome 1 $Exchange
```

Repeat prepare, trust (required with the private CA) and prove with `msedge 2`, `chrome 3`, and `msedge 4` if using four slots. Each command must exit 0. Use the same account and slot for every subsequent command for that installation. Do not reuse the same slot for independent profiles.

Transfer **only** the numbered proof JSON files back to VM1 through trusted operator custody. On VM1 install them atomically from a read-only transfer disk. Replace /mnt/inbox with its actual path. Never expose the issuer's working directory as a writable guest share.

```bash
set -eu
for i in 1 2 3 4; do
  f="$RUN/exchange/$i-proof.json"
  test ! -e "$f"
  install -m600 "/mnt/inbox/$i-proof.json" "$f.part"
  mv "$f.part" "$f"
done
```

The issuer verifies every challenge, signs the grants, verifies the batch count and writes the signed inventory and independent trust record. Wait for **Batch complete**. Copy only exchange/*-grant.json back to the respective VM2 inboxes. Accept without any browser user prompt.

```powershell
node .\station.cjs accept chrome 1 $Exchange
```

Repeat for all slots. The worker must confirm the signed fleet grant under the real policy. Where an isolated, authenticated courier already exchanges files atomically, `node .\station.cjs enroll chrome 1 $Exchange` combines prove and accept, waiting up to 20 minutes for the grant. The courier must authorize slot ownership independently. A public key proves possession, not eligibility. This lab automates cryptographic enrollment. Media movement and the unpacked extension load are operator tasks. There is no remote registration endpoint or resident driver.

## 6. Activate and test

On VM1 return to the original package directory. The activation script verifies the signed batch and the current member digest, starts the restricted systemd service, checks backend TLS and starts Nginx. The independent trust record must be deployment-protected against rollback. No private issuer material goes to the receiver.

```bash
sudo bash activate.sh "$RUN/private"
sudo bash diagnose.sh
```

On Windows use the same lab accounts and shells as preparation.

```powershell
.\diagnose.ps1
node .\station.cjs test chrome 1
node .\station.cjs test msedge 2
node .\station.cjs test chrome 3
node .\station.cjs test msedge 4
```

In direct IPv4 and B, Windows diagnose.ps1 uses OS trust and should fail with an untrusted chain. A name mismatch is always a failure. Independently check `curl.exe --cacert C:\Transfer\front-ca.pem --fail --show-error https://10.77.40.10/health` (substitute the name for B). Expect `observatory-lab`. Browser validation uses its own profile trust. Compare the SHA-256 leaf fingerprint in diagnostics and the browser certificate viewer to VM1. Stop on any difference.

After every run execute `sudo bash diagnose.sh` on VM1. A successful fresh profile run must add one visit, four permission snapshots and one send click. Verify **six HTTP 204 acknowledgments and six new aggregate observations**. A duplicate also returns 204, so both checks are needed. Signals trigger aggregate output only. No raw event log. See [scenarios and diagnostics](SCENARIOS.md). No phase gate is approved by packaging this kit.

### Existing batch

For an existing disposable guest with this same lab version, close both browsers and take a snapshot. Transfer only the reviewed station.cjs and profile.cjs together. Compare SHA-256 against the trusted source, then copy both into the protected C:\ObservatoryLab directory as the administrator. Preserve the ACL, deployment.json, sensor, policies, CA and profiles. Return to the non-administrator account for the [automated probes](SCENARIOS.md#repeatable-controls-for-an-existing-private-ca-batch). No new batch is needed for those two probes.

Only prepare may initialize an absent or empty profile directory. All other operations, including trust, require a matching lab-owner. A nonempty directory with an absent or invalid marker is refused. Never manufacture a marker to claim existing data. Restore a known-good snapshot if ownership cannot be established. This guard prevents accidental reuse and does not authenticate a local administrator.

## 7. Remove the lab

Close browsers and stop issuance. Run the first command in every synthetic account before removing the machine folder. Use a shell outside that folder. Then run the second in elevated 64-bit PowerShell.

```powershell
Set-Location C:\
& C:\ObservatoryLab\remove.ps1 -DisposableVM
# After every profile owner has completed the first step, elevated:
& C:\ObservatoryLab\remove.ps1 -DisposableVM -Machine
```

On VM1 run `sudo bash remove.sh --disposable-vm` from the package directory. This stops services, removes the dedicated service and Nginx configuration, restores the original site link with Nginx disabled and removes the fixed lab runtime and its TLS material. It does not purge packages, manually created transfers, certificates in external ACME custody, journal history or administrator working directories. If markers, paths, policy or hosts content differ, stop and revert snapshots. Finish by discarding lab transfer media, revoking the disposable public leaf if required, and reverting **both** VMs to the clean snapshots. No cleanup command targets the Proxmox host.
