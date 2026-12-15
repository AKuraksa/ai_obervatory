# Phase 2.4.1 | VMware laboratory release 0.2.5

Use clean, isolated Debian 13 and Windows 11 x64 guests with synthetic inputs. Restrict ports as below. No host modifications or production use. Prepare a reviewed, read-only release directory on both guests. Obtain the SHA-256 of lab-signing.pem independently. Verify the complete folder as below before executing any script or extracting observatory-server.tar.gz. Keep trusted media immutable through installation.

1. Extract the verified server archive into an empty root-only /opt/obs25 directory. From there run as root `bash deployment/lab/lab-server.sh /mnt/release "$PIN" 10.77.40.10` with the lowercase independent PEM file digest in PIN. The script publishes public files, prepares one ticket and starts a bounded local enrollment check. Do not copy the full server state.
2. Transfer only platform/state/client via private, authenticated administrator-only media to D:\client, retaining the release at E:\release. Validate the CA and anchor against their original server hashes. Use a fresh guest without existing trust or policy. In elevated Windows PowerShell 5.1 x64 run `E:\release\lab-client.ps1 -Server 10.77.40.10 -Release E:\release -Bootstrap D:\client -SignerHash $Pin`. This authorizes lab CA trust, MSI and observations every ten seconds. No online downloader, administrator credential on the sensor, or execution policy bypass. Use the same command after interruption.
3. Check platform/state/enrollment-result on Debian within one hour. Expect enrolled. Run `bash deployment/lab/verify-client.sh` for current status. Remove the two protected ticket copies state/client/client.ticket and state/ledger/client.ticket and dispose of the transfer copy after success. Retain the digest and issuer ledger. A timed-out unused ticket requires administrator reissue through the separate issuer. Never clone the guest.
4. Follow docs/PHASE-2.4-ACCEPTANCE.md for all channels, diagnostic scripts, upgrade gates and retirement. The signed browser-0.2.5.zip and unix-0.2.5.tar.gz contain the respective build or install inputs. Use independent one-hour tickets. Retire on Windows with `E:\release\remove-client.ps1 -ConfirmRetirement` using the identical release. On Debian use `bash deployment/lab/remove-server.sh --keep-data` or explicitly `--delete-lab-database-and-keys` for irreversible destruction of lab database, issuer and trust. Preserve independent backups. Distribution packages, release media and shared base images remain operator-owned.

## Windows prerequisites and upgrade

Before running any script inspect Get-ExecutionPolicy -List and Get-AuthenticodeSignature. The detached manifest signature does not satisfy PowerShell execution policy. If the effective local or organizational policy blocks this lab media, stop there. Use approved distribution and a trusted code-signing process. Never set Bypass, disable GPO, remove internet marks as a workaround or lower machine policy. See [Microsoft execution policies](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies).

For a separately authorized signed build, sign reviewed PowerShell scripts with Set-AuthenticodeSignature using a code-signing certificate and an approved timestamp authority. Verify the signer and Valid status for every file. For binaries run signtool sign /fd SHA256 /tr APPROVED_TIMESTAMP_URL /td SHA256 /sha1 CERTIFICATE_THUMBPRINT FILE for project-owned release binaries before packaging and for the finished MSI. Verify each using signtool verify /pa /v FILE. Use the organization's protected key service and [SignTool procedure](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool). Recreate all archives, checksums and the detached signature after signing. Editing installed media invalidates verification.

### Upgrade from a verified 0.2.4 lab

1. Preserve the old directory, immutable release and verified independent backups, including private state, .env, ledger, CA, Compose configuration and database dump. Pause writers. Test on a separate guest. Never delete or overwrite state or initialize a new authority.
2. Stage the verified server source over the original source location after checking the archive list. Preserve state, .env and the project path. From platform run bash ops/maintenance.sh upgrade /secure/pre25.dump --confirm-upgrade with an unused protected destination. From the project root repeat the lab-server.sh command above to publish the 0.2.5 catalog. Compare original authority, accounts, revocations and counts. Schema version remains 2. Update the server first so the receiver accepts picker replacements.
3. On the existing lab Windows guest run E:\release\Fleet.ps1 -Action upgrade -Release E:\release -SignerHash $Pin after independent verification. Never run clean enrollment as an upgrade. Require unchanged Handle, key, Grant and pending UUIDs. Check service version and the updated lab ownership hash before retirement. If blocked by policy, record BLOCKED. For optional user evidence follow docs/WINDOWS-2.4.1.md. The MSI alone enables no user helper.
4. Retain the same browser public key, policy scope, authority and profile. Preserve existing grant storage and remove temporary vouchers. Test a new event and policy withdrawal. Stop on any migration error. For rollback stop new emitters first, restore the matching source and previous image and verify private state and all revocations. Windows downgrade in place is untested. Use a protected consistent recovery copy with the original instance offline. Never run two copies with the same identity.
5. On retirement withdraw UserEvidence and the user logon assignment, verify worker exit, revoke sensor grants, withdraw browser packages and use the matching removal scripts above. Confirm disposal of test-only ticket and comparison files. Historical phase numbers in script names and ownership markers are intentional.

## Alternative manual and offline procedures

**NO-GO for real devices.** No Linux or Windows release is certified. Debian 13, Debian 12 and Ubuntu 24.04 x64 are installer targets only. No live organization data, hidden installation, browser sign-in, remote administration or audit-driven updates. Keep the existing lab intact until the guest checks are approved. Use dedicated guests. Separate package custody, registration and audit privileges.

## Release verification

Obtain the fingerprint of lab-signing.pem over an independent channel. The pinned laboratory RSA certificate proves a signing exercise only. Compare the fingerprint with the approved record first. The signature covers SHA256SUMS including release.json.

```bash
sha256sum lab-signing.pem
openssl x509 -in lab-signing.pem -checkend 0 -noout
openssl x509 -in lab-signing.pem -pubkey -noout > verification.pub
openssl dgst -sha256 -verify verification.pub -signature signature.bin SHA256SUMS
sha256sum -c SHA256SUMS
```

All files must be present in one folder. Do not trust a digest from an unverified download. For production use a protected organizational signing key, sign the executable and DLL before MSI creation, sign MSI with Authenticode and an approved SHA-256 timestamp provider, verify with signtool verify /pa, then sign the final manifest independently. No production trust or store approval is implied.

## Linux server

Use a fresh dedicated x64 VM. Stage approved repositories and restrict network access before starting. Docker may manage firewall rules and published ports bind the specified guest address. If that is not authorized, preconfigure an approved Docker host instead. Do not run on a shared server. Supply the guest IP explicitly. Use a protected, permanent installation path. Example after verification in a root shell:

```bash
mkdir -m 700 /opt/obs25
tar -xzf observatory-server.tar.gz -C /opt/obs25
cd /opt/obs25
printf 'ip=10.77.40.10\nhost=10.77.40.10\n' > deployment.conf
bash install.sh --check --config deployment.conf
bash install.sh --non-interactive --config deployment.conf
```

Interactive alternative from the extracted root is `sudo bash install.sh`. The config is literal key=value, never sourced. Use host=audit.your-domain.example for DNS. For external PKI set certs=/secure/approved containing tls.pem, tls.key, registration.pem, registration.key and root.pem. Use distinct 0600 keys, matching SAN and chain. External PKI owns renewal and revocation. A dedicated client CA supplied through ADMIN_CLIENT_CA enables Nginx client certificate verification on the console as a second factor. Use a separate CA restricted to administrators. It is not bound to a specific role key. Do not use the generated server CA for this.

The wizard requires systemd, iproute2 and working package trust. It uses distribution docker.io and Compose packages when available. Prestage an approved Docker Compose v2 plugin on Debian 12. Do not substitute Compose v1. The installer will not add external repositories. Its local image is built from reviewed source and the npm lock. Pin production base images by digest before any rollout. For offline mode on a trusted connected build guest run `bash platform/ops/offline.sh`. Sign the resulting images.tar digest out of band. On a prepared offline guest place images.tar under platform/ and use `IMAGE_SHA256=APPROVED_DIGEST bash install.sh --offline --non-interactive --config deployment.conf`. The provided preparation kit does not contain images or OS packages. Use fresh hosts to avoid tag collisions.

Use TCP 443 from management only, 9443 from sensors, 9444 for enrollment and 9080 for the public signed CRL only. Do not publish PostgreSQL or management port 9081. In lab PKI mode the root is private under state/pki, available to the installation operator only. Leaves last 30 days. The daily systemd timer renews the seven-day CRL and replaces leaves within a week of expiry. Root rollover is manual. Never give the receiver or issuer the CA key. Verify the public root fingerprint independently and distribute only through explicitly authorized guest trust management. Never install a lab root on operational systems. Certificate rejection must stop enrollment.

After success check platform/state/report.txt and open https://10.77.40.10/. Use platform/state/credentials/bootstrap once. From platform/ run `bash ops/account.sh operator01 admin` and `bash ops/account.sh reader01 viewer`. Transfer each unique credential privately, delete its plaintext file, then `bash ops/account.sh bootstrap disable`. Run the same command with the desired role to rotate one credential. Individual key digests replace shared key login on the new installation. Legacy role secrets are still required by the process bootstrap but do not grant access in account-file mode. Account identifiers appear in the operator audit. Do not use names or emails. Cells with fewer than five reporting keys are suppressed in this installation, including for admins. This is not a guarantee of anonymity. Inventory counts are separate.

## Provisioning, Windows and AD

1. Restrict the issuer host and ledger to authorized administrators. The issuer is a separate unprivileged container on a dedicated network. To run it on a separate VM use the standalone command in README.md with independent DNS and TLS. Same-host Docker administrators remain trusted. Never put signing keys or tickets in the download catalog.
2. Run `docker compose exec -T issuer node ops/tickets.cjs /ledger/authority endpoint 500 /ledger/batch01` from platform/. Use fleet for browser batches. Each protected file under state/ledger/batch01 expires in one hour and can only bind to one key. An MDM secret channel or protected deployment job must deliver exactly one per installation. Do not publish tickets through SYSVOL, ordinary shares, shared policies, command lines or logs. Authenticate the recipient device independently with existing machine identity and ACLs. Automatic targeting is an external prerequisite. No AD connector, machine-certificate broker or universal bootstrap secret is included.
3. Review the MSI hash and scripts. In Group Policy Management link to an isolated test computer OU. Assign the signed MSI via Computer Configuration / Policies / Software Settings / Software installation from a read-only UNC package share. Use a controlled computer startup task for the separate provisioning script with machine-specific protected input. On a non-domain guest the local administrator can perform the same two steps. The endpoint needs no SDK, npm, Node or OpenSSL.
4. Example in elevated x64 PowerShell from the approved distribution directory after extracting policies.zip. Use the independent root and anchor verification procedures first. The final switch authorizes actual sampling. Omit it during installation-only tests.

```powershell
msiexec.exe /i AIObservatory-x64.msi /qn /norestart
.\windows\Provision.ps1 -Audit https://10.77.40.10:9443 -Issuer https://10.77.40.10:9444 -AnchorFile C:\Transfer\anchor -TicketFile C:\Protected\device.ticket -Enable
.\windows\Diagnose.ps1
```

Wait for MSI completion before provisioning. Without /qn Windows Installer shows the UI. Before sampling notify operators and limit the VM to synthetic data. Provision sets administrator-owned HKLM policy, protects Bootstrap with an ACL for SYSTEM, administrators and LocalService, and requests a cycle through local policy when enabled. A missing policy is inert. LocalService uses its own profile CNG key and HKCU grant, independent of signed-in people. Other LocalService processes share that security context. Remove the expired bootstrap input following independent confirmation in Sensors. Disable Enabled before removal. Use Services recovery settings or IT policy for process-crash recovery. The worker retries operational errors at two-minute intervals, otherwise samples roughly every 30 minutes. Use msiexec /fa for repair and /x for removal. Keep the authorized policy and grant across repair. Revoke the handle and explicitly retire deployment-owned policy and LocalService key state before reassignment. Removing the MSI does not erase enrollment. Never clone an enrolled VM.

## Browser distribution and downloads

The included browser ZIPs and .reg files are examples with reserved hosts and a disposable extension ID. They cannot be deployed as provided. Generate the group-specific set in platform/ on the trusted packaging workstation with Node 24:

```bash
node ops/browser.cjs /secure/candidates https://10.77.40.10:9443 https://10.77.40.10:9444 /secure/anchor /secure/extension-public.pem https://distribution.example.org/
```

Use the Chromium directory for managed Chromium builds. The extension scratch directory is overwritten for Firefox. Use the public RSA SPKI corresponding to the maintained signing identity. Reuse that key for stable IDs. Review the .reg entries, including list slot 21901, and merge only into a free slot via official ADMX. Use the actual authorized update feed and signed packages. For Firefox adapt policies.json with the approved signed XPI URL and validate its managed storage and background compatibility separately. No permission bypass. Browser and platform restrictions on private feeds still apply. Use docs/BROWSER-2.4.1.md for the protected per-installation policy generator. Revoke, withdraw managed policy and remove extension assignments through the original management system. See research/reports/PHASE-1.2.md for vendor policy references.

The Deployment Center displays admin-only downloads from a read-only catalog. After verifying release signatures offline, copy only approved public files into platform/state/catalog with file mode 0644. Append their independently verified SHA-256 lines in standard two-space format to approved. Never bless files by hashing an untrusted source on the server. The page checks hashes at read time. The server cannot issue tickets from the console.

## Operations and guest tests

From platform/ use `bash ops/maintenance.sh diagnose`, `renew` for lab PKI, `backup /secure/new.dump`, `upgrade /secure/pre-upgrade.dump --confirm-upgrade` after staging reviewed source, or `rollback --confirm-rollback` for the previous image only. Use `restore /secure/new.dump` on an isolated empty database. Reconcile revocations before resuming. Use `uninstall --keep-data` to remove containers and timer while retaining database and keys. Repeating install after successful installation checks health. Resume a marked partial install with the identical command. Use bash install.sh --repair with the original config to reapply initialization grants after diagnosed failure. Do not delete unknown state. Secrets and issuer state require separate protected backups.

On a clean isolated Debian guest from the extracted root run `sudo bash platform/test/server-vm.sh --disposable-vm deployment.conf` instead of manual installation. On a clean isolated Windows guest run elevated `./test/windows-vm.ps1 -DisposableVM -Msi ./AIObservatory-x64.msi -Digest $approvedDigest` after unpacking lab-tests.zip. This lifecycle test does not enable inventory. Use test/guest.cjs as described in README.md for transport. Run `node test/load.cjs` after building in platform/ for a local 500-key test. Set EMPTY_TEST_DATABASE_URL only to a newly created disposable PostgreSQL database to exercise the pg driver. Never aim it at a populated database. Guest reboots, GPO, server rollback and real device enrollment remain separate acceptance gates.

## 0.2.5 inventory exception

This section supersedes earlier blanket exclusions of device labels for the platform only. Authorized native clients can send one short hostname in separate signed headers. The receiver checks the sensor key, event UUID, timestamp within five minutes and label syntax before updating current inventory on a fresh receipt. A signature identifies the reporting key, not the physical machine. Administrators may name unlabeled sensors manually. A native report takes precedence. The name is cleared on revocation. Protect database backups and exclude request headers from proxy logs. Use non-personal asset labels only. No hostname in event bodies, viewer reports, URL filters or behavioral dimensions. See docs/FLEET-DEPLOYMENT.md.
