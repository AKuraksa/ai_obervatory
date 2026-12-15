# Browser adapters and provisioning | 0.2.5

The signed browser-0.2.5.zip contains a builder and source. Chrome.zip and Edge.zip in the public catalog are **non-installable examples** with reserved destinations. Build on a trusted isolated Node 24 workstation. Never copy a ticket, candidate with a local ticket, private key or private policy mapping to a web root. Keep public extension keys stable and distinct between lab and managed environments.

## Local fixture

From the verified server root run bash deployment/lab/prepare23.sh local chrome01 and repeat with a distinct slot for Edge. Transfer each protected slot separately. From the extracted browser kit use the following with an independently maintained RSA SPKI public key.

```sh
node platform/ops/lab-browser.cjs private-chrome 10.77.40.10 secure/chrome01/anchor secure/chrome01/ticket extension-public.pem
```

Only the exact approved origin and /fixture/ are configured. The URL match cannot restrict ports by itself. The origin guard checks the port. Load the private folder manually on a disposable nonsynced test profile only when unpacked installation is allowed. No automatic developer-mode changes. The popup shows applied settings and local grant state. Deactivate locally writes a persistent stop flag, clears the outbox and reloads the extension. For retirement revoke the key, uninstall through the browser and destroy private media. Disable the extension directly if popup operation fails.

## Managed installation

Run the following inside a protected working directory. Supply the organization's independently verified update manifest address. The last argument of the first command is fleet by default. Choose profile only for individually approved installations.

```sh
node platform/ops/browser.cjs candidates https://10.77.40.10:9443 https://10.77.40.10:9444 secure/anchor extension-public.pem https://distribution.example.org/update.xml fleet
node platform/ops/browser-policy.cjs candidates Chrome secure/chrome01/ticket private/chrome01.json
node platform/ops/browser-policy.cjs candidates Edge secure/edge01/ticket private/edge01.json
```

Use new fleet tickets from prepare23.sh fleet with separate slots. Never reuse local tickets. The private directory must already exist with restricted permissions. The JSON is a mapping for approved MDM deployment. Verify the generated ID in readiness.json against the final signed package. Apply Scope, Authority and the unique temporary Voucher as strings only to that installation. Enabled is a DWORD, deploy 0 then 1 after verification. Withdraw Voucher after binding. Do not assign a common ticket to multiple profiles. Machine-wide policy cannot isolate simultaneous new profiles, so stage one at a time or use a profile-specific manager. For profile mode use a profile ticket and Prepare profile approval in the popup. Independently validate the public fingerprint, then pass the protected fingerprint file as the last policy-generator argument. No profile approval is needed in fleet mode.

Use Chromium/ as the Chromium source and review the generated policy list slot before merging via ADMX. Use an approved store or a permitted managed signing and update channel under [Chrome distribution rules](https://developer.chrome.com/docs/extensions/how-to/distribute) and [Edge enterprise guidance](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-manage-extensions-webstore). No CRX signing, store approval or managed installation was performed. Firefox packaging remains experimental.

Verify configured policy in Diagnose.ps1 -ExtensionId ID, then applied values in chrome://policy or edge://policy and the popup. Do not copy secret values into reports. Managed builds reject missing policy, wrong scope, issuer mismatch and explicit disable. Policy changes abort pending work, invalidate queued work and stop the page observer. Reload policy or restart the browser if necessary, then reload the test tab for reactivation. Verify unchanged counts while disabled after in-flight work settles. A browser can delay policy delivery.

## Evidence contract

browser/adapters.js defines exact editor, send, alternate container and removal selectors for ChatGPT, Claude, Gemini, Copilot, Perplexity and DeepSeek. A form or an explicit alternate must contain both editor and send control. A trusted drop within that container can qualify without a form. Unknown layouts yield bounded coverage diagnostics. Delegated listeners handle replacement. No selector inspects message text.

One outstanding batch per composer. A picker change replaces the former batch on that input. Clearing it records removal. Cancel without change retains selection. Reset or an ambiguous removal invalidates the batch. A fresh drop or selection supersedes prior evidence. Clicking send consumes that batch exactly once. A new selection or drop can yield another attempt. Repeated clicks without fresh evidence remain interaction attempts only. Neither server transfer nor failure can be inferred. No File objects are retained. Up to sixteen entries are projected from MIME and byte length. Larger batches increment worker-local overflow buckets 17–32 or 33+. Diagnostics are capped by category and reset with the worker. No filenames or exact sizes are included.

Navigation and editor or form replacement invalidate associations. Silent site state changes, unsupported chips, keyboard-only sends and repeated network attempts without another selection may be missed. Never treat this as an upload counter. The outbox retains original UUIDs and the 128-entry limit. Status 204 removes a pending item. Alarm delays and profile deletion can cause loss.
