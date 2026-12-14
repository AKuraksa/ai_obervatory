# AI Observatory 0.2 • Administrator guide

For the newer automated installer use [Phase 2.1](DEPLOYMENT.md). Do not combine the two deployment methods on one guest.

This is an unsigned development build for disposable guests and synthetic input only. Read ../PRIVACY.md and ../THREAT-MODEL.md before use. The operator must supply clean guests, management access, restricted firewall rules, trusted distribution and accurate UTC. Never enroll an operational machine. Do not copy a live profile.

## A. Shortest repeatable demonstration

Use the source archive on Windows x64, not the standalone endpoint ZIP. Check SHA256SUMS over an independent channel, extract into an empty directory and open PowerShell there. Prerequisites are Node 24 (tested 24.22.1), npm, .NET 8 SDK and OpenSSL 4.x. Set OPENSSL to its full executable path if needed. No Docker or browser extension required for this first check.

```powershell
Set-Location platform
$env:NEXT_TELEMETRY_DISABLED='1'
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE='false'
node ops/sbom.cjs
npm ci --ignore-scripts --no-audit --no-fund
npm run build
dotnet build windows/Endpoint.csproj -c Release --configfile windows/NuGet.Config
node demo.cjs
```

Open the printed loopback address and use the read-only key in the displayed temporary file. Choose **Applications**. Expect one synthetic Cursor running sample and zero web interactions. Press Enter in the terminal to dispose of the demo. This uses a real .NET sender with synthetic input, a separate local enrollment listener, HTTPS with an ephemeral CA and signed CRL, PGlite on disk and the real Next console. No machine inspection or trust-store import. The demo UI alone uses loopback HTTP. Keep the synthetic directory private. A terminated process can leave temporary files. Revert the guest after testing.

## B. Two-guest deployment candidate

Use a fresh Debian 13 VM, distinct from the old lab or restored to a clean snapshot. Preinstall Bash, OpenSSL, Docker Engine with Compose v2 and Node 24 from approved sources. Prepare dependency and image access on a restricted build network. The runtime has no cloud dependency. Restrict 443 to management, 9443 and 9444 to the test station. Do not expose 9081, 3000 or PostgreSQL. All shell examples start in platform/. Use a protected working directory and a separate issuer account. A dedicated issuer VM is preferable. In the two-guest test the issuer runs outside Compose under separate custody. Docker administrators remain trusted.

### 1. Registration authority

As the issuer operator use an issuer-only copy of issuer.cjs, protocol.cjs and ../sensor/contract.js. Keep this tree and its credentials separate from server build inputs. Replace the example addresses or names consistently. For a DNS deployment use a lowercase approved FQDN and supply the matching full chain and key. For a private IP use a matching IP SAN. Have a trusted PKI issue the registration listener its own TLS credential. On an isolated guest the following optional example uses the existing lab helper in a trusted full source checkout.

```bash
umask 077
export RA="$HOME/obs-issuer"
node issuer.cjs init "$RA"
source ../deployment/lab/lab-lib.sh
( cd "$RA" && makecert enrollment 10.77.40.10 )
export TLS_CERT="$RA/enrollment.pem" TLS_KEY="$RA/enrollment.key" BIND=10.77.40.10
node issuer.cjs serve "$RA"
```

Keep it running. Transfer only the public anchor file and public CA certificate through trusted IT distribution. Never mount the signer, ticket ledger or private enrollment TLS key in Compose. Public anchor is a Base64 P-256 SPKI. Verify its digest independently.

### 2. Server on Debian

As the stack operator in a separate clean checkout, copy the public anchor to a protected location outside the project. Verify isolation before proceeding. The setup script generates a new .env and refuses existing state.

```bash
bash ops/setup.sh 10.77.40.10 10.77.40.10 /secure/anchor
docker compose ps
curl --cacert state/tls/front-ca.pem --fail -i https://10.77.40.10:9443/ready
```

Expect HTTP 204 when migrations complete. For trusted DNS TLS replace the setup line with `bash ops/setup.sh 10.77.40.10 audit.example.org /secure/anchor /secure/fullchain.pem /secure/privkey.pem`. Install validated dependencies and stage images before isolating the guest. The example creates a disposable 7-day private leaf by default. It does not publish a CRL. The native Windows path requires a trusted chain and working revocation checks. For that path use a suitable existing PKI. Never disable verification. Before loading a browser extension, verify the CA fingerprints and trust them only in disposable browser profiles, using their certificate manager. Use the independent Node guest check below if profile trust is unavailable.

The wizard creates a least-privilege database login separate from the bootstrap superuser. Migrations run at receiver startup. On failure inspect statuses without dumping environment variables. Restore the VM snapshot before rerunning a partial setup. Compose uses a static service name for Nginx upstreams. Restart the gateway after replacing upstream containers. Rebuild and recreate the receiver and console together.

### 3. Console

Visit https://10.77.40.10/ through the authorized management network. Use VIEWER_KEY for aggregate reads or ADMIN_KEY for inventory and revocation. Retrieve them locally from .env without placing them on command lines or in logs. Keys are independent 256-bit bearer credentials for role accounts. The secure HTTP-only cookie expires in 30 minutes. Use Sign out on shared consoles. For rotation replace both role keys and recreate the receiver. The browser never receives the database password.

Use Overview for the 7/30-day view, Applications for running presence or receipts, Coverage for static support and Windows probe status, Reports for daily grouped evidence, Sensors for last seen keys and permanent revocation, Administration for recent operations and System Health for the limits of current availability checks. Verify /ready separately. Revoke a key before replacement, generate a fresh local key and ticket, and confirm the replacement handle. Old handles cannot be unblocked through the console. Existing signatures can falsely report counts if the sender is compromised.

### 4. Issue eligible installations in batches

From another issuer terminal set RA to the same protected directory. A trusted distribution system assigns one unique ticket per managed browser installation or endpoint account. Never place the whole batch on a target or use a shared GPO value. Each ticket expires in one hour, binds atomically to the first successful proof and can be retried only by that key. The server verifies grants on ingestion. No operator moves proofs or grants. Secure targeting of tickets still depends on the organization's deployment channel.

```bash
umask 077
node ops/tickets.cjs "$RA" endpoint 2 "$HOME/native-batch"
node ops/tickets.cjs "$RA" fleet 2 "$HOME/browser-batch"
node package-sensor.cjs "$HOME/browser" https://10.77.40.10:9443 https://10.77.40.10:9444 "$RA/anchor" fleet
```

Use a fresh batch path and target every time. Erase expired ticket material in the dedicated issuer lifecycle process. No endpoint receives the authority key. No public registration URL can obtain eligibility by itself.

### 5. Windows x64

Verify the ZIP, deployment scripts and manifest against a separate, authenticated release record. Require the .NET 8 x64 runtime. Extract to an administrator-controlled folder. The ZIP is unsigned. Use an organization-approved signing and review process. Never weaken execution policy. Set the example variables to trusted values from the operator, including the SHA-256 of files.json from SHA256SUMS.

```powershell
$anchor=(Get-Content -Raw C:\Transfer\anchor).Trim()
.\Install.ps1 -Audit https://10.77.40.10:9443 -Issuer https://10.77.40.10:9444 -Authority $anchor -ExpectedManifestHash $trustedHash
```

This one elevated, noninteractive step copies files to Program Files and writes machine policy. Run Authorize as the designated standard synthetic account. Do not run inventory on personal workstations. Approve only disposable test guests. The following last command actually queries the allowlisted process names.

```powershell
.\Authorize.ps1 -Module Endpoint -Ticket C:\Transfer\1.ticket
& "$env:ProgramFiles\AI Observatory\Endpoint.exe"
```

Dispatch through existing GPO software deployment and user logon tasks. A subsequent run may be scheduled by IT at a documented interval, e.g. every 30 minutes with jitter and no overlap. Each sample is separate. No built-in service, installer persistence or remote command loop. HKLM\\SOFTWARE\\AIObservatory Enabled DWORD 0 disables future probes. Authorized package managers may maintain DWORD 1 values under Packages or Extensions matching the exact protocol codes. Remove stale receipts. No scanning of extension folders occurs. Standard users can inspect local policy. WMI visibility may span sessions.

### 6. Chrome and Edge

The managed build is identical across a deployment group. Sign and publish using an approved enterprise extension channel, separate from audit and enrollment. Verify a stable store or signing ID. Generate the list entry below, then add it under the next unused list value in the official browser ADMX policy. Do not overwrite the list. Browser and OS enrollment restrictions apply.

```powershell
node ops/policy.cjs Chrome $approvedId $approvedUpdateUrl
node ops/policy.cjs Edge $approvedEdgeId $approvedEdgeUrl
```

Use the managed extension policy for Enabled (true), Scope (fleet), Authority (public SPKI) and Voucher (unique ticket). The Windows Authorize.ps1 helper writes an isolated current-user example. Do not combine conflicting machine and user policies. Verify effective policy in chrome://policy or edge://policy. Machine management may ignore user-level policy. The signed package and working distribution feed are external prerequisites, not shipped here.

```powershell
.\Authorize.ps1 -Module Chrome -Ticket C:\Transfer\chrome.ticket -ExtensionId $approvedId -Authority $anchor
```

For a single disposable local profile without a store, issue `node issuer.cjs issue "$RA" local "$HOME/one.ticket"`, then run `node package-sensor.cjs "$HOME/local-browser" https://10.77.40.10:9443 https://10.77.40.10:9444 "$RA/anchor" local "$HOME/one.ticket"`. Treat the resulting package as private. Deliver to exactly one authorized guest and load unpacked only in a clean lab profile. For synthetic test pages set FIXTURE_ONLY=1 during assembly. This restricts injection to /fixture/ at the audit origin. The production-shaped receiver intentionally never serves a page. Use the isolated browser test harness for this mode. Do not navigate to real AI services for development tests.

A browser restart or policy change triggers registration. Only the issuer response is parsed for a locally verified grant. Reuse across profiles is refused. Shared persistent sessions can use an existing key. Multiple profiles under one account require distinct targeting. Profile mode needs an independently approved key and is not automated here. Firefox, Brave, other browsers, Linux and macOS inventory are not certified. Do not deploy Chrome artifacts as Firefox packages.

### 7. Automated guest transport control

Copy this source kit to Windows, with Node 24 and a fresh endpoint ticket. Combine only the independently verified public audit and issuer CA certificates as PEM in roots.pem. Run in platform/.

```powershell
node test/guest.cjs https://10.77.40.10:9443 https://10.77.40.10:9444 C:\Transfer\anchor C:\Transfer\roots.pem C:\Transfer\guest.ticket
```

This disposable test uses an ephemeral Node key and synthetic values. It checks readiness, method, malformed input, bad signature and duplicate acceptance. Expect exactly one additional Cursor sample. Verify the count independently. It does not exercise browser policy, Windows WMI or live AI services.

## Automated checks

Run after section A builds. Supply an approved Playwright Core directory and matching installed Chromium for browser checks. Run only on a disposable test guest.

```powershell
$env:PW_MODULE='C:\Tools\playwright-core'
$env:ENDPOINT_TEST='1'
$env:CONSOLE_TEST='1'
node --test test/path.test.cjs
node test/mv3.cjs
node test/browser.cjs
node demo.cjs --check
node ops/release.cjs
```

The first suite uses real HTTPS and SQL, the synthetic .NET path and browser console when enabled. The second runs a temporary extension whose fetch is substituted and whose signed data is transported by Node with TLS verification. The third is a separate direct browser TLS gate and must fail closed on untrusted chains. Review every exit code independently. Releases go to dist/packages. The full repository also has the original tests/ and deployment/lab/check.sh.

## Maintenance and removal

- Set RETENTION_DAYS in .env to 2–365. Recreate the receiver and restart the gateway. Retention runs at startup and hourly. No payload logs.
- Run `bash ops/backup.sh /secure/new.dump` on an encrypted volume. Save anchor, secrets and TLS recovery records in separate custody. On a new isolated initialized database with no application tables, run `bash ops/restore.sh --empty-isolated-target /secure/new.dump`. Reconcile revocations offline before reopening. Practice restoration on disposable data first.
- Before upgrade verify signatures and dependency reports, take a backup, build the new receiver, then run `docker compose up -d --force-recreate receiver console gateway`. Validate readiness and the guest control. Roll back with matching previous code and a reconciled database snapshot.
- To remove, withdraw scheduling and browser policy, revoke keys, run Endpoint.exe --remove-key in each designated account, then elevated Remove.ps1. Remove only deployment-owned browser policy values and disposable profiles. Remove managed receipts via their originating package system. Stop the separate issuer. Use `docker compose down` to preserve the database. Dispose of the dedicated volume and backups only under approved retention procedures.
- Independently verify signed Windows scripts and DLLs using organization-controlled Authenticode and timestamping. Sign binaries before generating files.json. Protect SHA256SUMS with a detached organizational signature and verify it out of band. Check package hashes and machine policy independently through IT compliance tooling. Hashes alone cannot authenticate a release. No local administrator tamper resistance is promised.
