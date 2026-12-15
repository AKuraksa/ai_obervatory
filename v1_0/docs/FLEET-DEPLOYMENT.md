# Fleet operations | 0.2.5

## Finding machines

Sign in as an administrator and open Sensors. The first column is Hostname. Search is case-insensitive, matches partial labels and the displayed key prefix and stays inside the page. Filter by module and authorization, or list missing names. Shared name marks duplicate labels. Confirm the key prefix against independent inventory before revoking. The name is never an authenticator. Viewers do not receive the key list or hostnames. No device activity drilldown exists.

Windows LocalService reports the short machine name. Unix reports the first hostname label. Only ASCII letters, digits and internal hyphens, at most 63 characters and at least one letter, are accepted. Use non-personal asset labels such as LAB-PC-017. Never use a person's name. Devices with personal names require renaming or withholding authorization before rollout. Browser extensions cannot read an OS hostname. For browser profiles and legacy sensors use Set hostname or Edit manual name. Clear the field and save to remove a manual entry. A valid native report supersedes a manual name. Manual edits cannot override native reports. Revocation clears the name. An existing installation needs the upgraded receiver, proxy and native client plus a new accepted report. No new enrollment is required.

## Controlled Windows deployment

Use verified immutable release media and independently authenticated machine-specific delivery. Apply computer-based policy to a synthetic OU first. Preinstall approved TLS trust through the organization's existing management process only with explicit approval. The laboratory MSI has no Authenticode signature. Do not override policy to deploy it. Use a separately approved and signed installer for any later organizational pilot.

1. Create a pilot ring of five synthetic machines, then a ring of 25 only after each acceptance gate. Never apply the lab's ten-second cadence by GPO. Require a reviewed startup job running once as SYSTEM or an authorized administrator. No resident privileged process.
2. Run bash deployment/lab/prepare23.sh endpoint ring01-001 from the verified server source. For bulk issuance use docker compose exec -T issuer node ops/tickets.cjs /ledger/authority endpoint 25 /ledger/ring01 under platform. Each file expires in an hour and binds to one key. Deliver exactly one as ticket plus the independently verified anchor in an administrator-only directory. Use MDM per-device secret targeting or an existing Kerberos-authenticated, ACL-controlled pickup job using the AD computer account. Never place tickets in SYSVOL, shared scripts, release files or arguments. Do not issue based on hostname, IP or an asserted machine ID. Certificate-based brokers would require separate organizational PKI, renewal and revocation review. This build provides no unauthenticated broker.
3. In elevated x64 PowerShell, with the independent PEM hash in $Pin, run the following from the verified release. Installation alone does not set authorization.

```powershell
.\Fleet.ps1 -Action install -Release $PWD -SignerHash $Pin
.\Fleet.ps1 -Action authorize -Release $PWD -SignerHash $Pin -Bootstrap D:\Protected -Server 10.77.40.10
.\Fleet.ps1 -Action check -Release $PWD -SignerHash $Pin
```

4. Verify the grant and matching sensor key in the administrative inventory. Remove every ticket copy privately. Reissuing authorize uses the existing key. Incorrect origins require controlled migration. Use -Action disable before revocation. Use -Action repair or upgrade with Release and SignerHash against the appropriate approved MSI. Preserve LocalService state. Do not clone a provisioned VM.
5. For planned publisher rollover, independently verify each approved product executable and supplier first. Run .\Publisher.ps1 -App cursor -ApprovedExecutable $Current,$Next. This derives local pins from one to three approved signed reference binaries. Distribute reviewed values through HKLM policy. Remove stale pins by replacing with the new set. A matching pin still requires WinVerifyTrust. Cursor always requires a valid Anysphere signature. Metadata-free Ollama components require a local publisher pin. No auto-trust from the running executable.
6. On retirement disable locally and revoke in Sensors. For the owned lab use remove-client.ps1 -ConfirmRetirement with the original matching release. For separate managed staging set HKLM SOFTWARE/AIObservatory Retire DWORD 1 with Enabled 0, allow the running service to erase its CNG key and queue, verify the Retired marker in LocalService state, uninstall the matching MSI and withdraw only owned registry keys and trust via the original manager. Retire and re-enroll before reassignment.

Browser deployments use the signed browser kit and the private build commands in PHASE-2.4-ACCEPTANCE.md. Use a distinct local slot per browser. The browser ID is derived from the separate maintained public key. Update only with reviewed builds retaining that ID and profile. Keep one-use inputs private. The popup distinguishes local authorization from delivery. If inactive, check scope, policy, ticket expiry, clock, CA, CRL and private network policy without changing browser security. Withdrawing policy clears the outbox. Remove through the original extension manager.
