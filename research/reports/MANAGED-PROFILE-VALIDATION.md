# Organizational authorization and shared stations

**Phase 1.1 findings.** One simulated organizational policy authorized two independently enrolled Chromium installations. No browser account, personal identifier, per-profile approval or user interaction was required. The local package also authorized a sensor after automatic enrollment and restart. Actual GPO and MDM deployment remains untested.

## Authorization model

| Mode | Explicit organizational decision | Default-deny behavior |
|---|---|---|
| Fleet | Apply the same enabled fleet policy and issuer public key to the target group. An independent installer obtains an issuer-signed grant for each sensor. | A policy alone cannot enroll a sensor. Reject missing grants, an unexpected issuer, conflicting profile restrictions or a scope mismatch. |
| Local | A trusted installer assembles a package with a pinned public issuer key and provisions a matching local grant. | The ordinary package has no local anchor. Neither the anchor nor the sensor key alone enables observation. A fleet grant cannot become a local grant through policy removal. |
| Profile restriction, optional | Select profile scope, provision the corresponding grant and bind the policy to that installation's public key digest. | A fleet grant, a different digest or an absent binding fails the check. |

The browser profile supplies storage for the installation key. The organization authorizes enrollment through the distribution process. No person is authenticated. A non-signed-in regular browser session is distinct from browser Guest or private mode.

## Evidence and limits

- [Profile tests](../../tests/profiles.cjs) used two clean Chromium data directories. Native defaults denied access. With simulated managed settings, each installation generated a distinct key, the first retained it across repeated enrollment and restart, and a single policy authorized both. Disabled, incomplete, removed and foreign settings failed. Optional profile scope required a matching grant and digest.
- The same tests verified a signed public inventory containing both keys, rejection of a modified inventory or an unrelated issuer, and removal of a key from a newly issued inventory. To withdraw server acceptance, independently deploy the new inventory and its matching digest in the trust record, then restart the receiver. This does not erase the local grant or stop the sensor. Remove a local package and its grant when decommissioning. Simply clearing a managed override can reactivate a valid local grant.
- [Direct browser tests](../../tests/direct.cjs) denied the local package before enrollment. Automated local enrollment then passed the authorization check on all six launches. The offline and timeout cases passed. Certificate trust prevented successful event delivery. See [transport results](TRANSPORT-VALIDATION.md).
- [Provisioning](../../provision.cjs) uses a temporary Playwright-controlled worker for local key generation, proof of possession and storage of the signed grant. The test process controls which workers the issuer enrolls. No production installer, independent device attestation, domain infrastructure or policy-driven execution of that step was demonstrated.

## Required deployment checks

Use clean, isolated Chrome and Edge machines with genuine GPO or MDM and an independently trusted enrollment process. Apply one policy to the selected group. Test regular anonymous, local, domain and shared sessions with synthetic pages, including multiple profiles under the same OS account, classroom reset and kiosk restart. Require distinct keys per installation, no account prompts, automatic enrollment after storage reset and zero activity from unauthorized contexts. For an optional profile restriction, also require zero observations from the excluded profile.

Verify policy refresh during observation, disabling, removal, invalid settings, guest/private behavior, uninstall, reinstallation and local decommissioning. Check both local silence and server acceptance separately. Retain only synthetic counts and pass/fail results. The lab did not alter host policy or OS trust stores. Browser deployment references include [Chrome managed storage](https://developer.chrome.com/docs/apps/manifest/storage) and [Edge extension policy](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-manage-extensions-policies).
