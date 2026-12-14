# 0.2.4 requirement and evidence ledger

Baseline reviewed before changes. See PHASE-2.1, PHASE-2.2, PHASE-2.3, the joint acceptance procedure, release scripts and threat reviews. Independent acceptance applies only to the historical operator evidence for 0.2.1. No current capability inherits that status.

| Requirement | Baseline evidence and gap | Decision and security boundary | Classification and gate |
|---|---|---|---|
| Fleet names | Sensors exposed only key prefix | Bind a signed short hostname to native inventory. No behavioral filter, name-based enrollment or viewer access | Synthetic tests, guest F01 |
| Browser | Four legacy Chromium fixtures and six structural tests. No durable delivery | Keep isolated adapters. Bound persistent retry, test recovery, avoid global keystrokes | Partial B01 |
| File lifecycle | MIME projection, attempts only | Track picker clearing without identity. Ambiguous results unknown | Partial B02 |
| Permissions | Six descriptors queried | Do not request device access. OAuth kept separate | Synthetic B03 |
| Browser distribution | Two private builders, unsigned stores | Automate slot preparation. Keep private tickets off catalog | Experimental B04 |
| Desktop | Renamed ping false positive in 0.2.1. Filtered CIM and optional pin in 0.2.3 | Cache-only publisher review, local pin rotation. No broad tracing | Partial W01 |
| Short processes | Periodic samples miss launches | Simulate random phase and measure real durations separately | Experimental W02 |
| IDE and CLI | Matching versioned manifests | Installation only without agent privileges. No generic runtime inference | Partial W03 |
| Local inference | Presence only | Restrict to explicit aggregate counter evidence. No model API | Experimental I04 |
| Pi-hole | Positive file only | Read-only resolver-local SQL with exact domains. No client projection | Experimental I01 |
| OPNsense / Wazuh | No tested appliance | Only prefiltered inputs. No full alerts, no privileged index | Partial I02/I03 |
| Providers | Closed synthetic interface | Tenant permissions and data minimization unverified. No paid dependency | Unsupported live I05 |
| Unix | Dedicated timer, grant, CRL, queue, macOS agent template | Separate installation privileges. Protect against links and stale credentials | Implemented but untested L01, experimental macOS |
| Fleet rollout | Manual private ticket handoff | Use existing authenticated device delivery, preserve CNG identity | Partial F02 |
| Console | Eleven sections tested, period only | Add post-suppression filters, keep admin inventory separate | Synthetic D01 |
| Reliability | Existing Windows queue tests, MSI table checks | No stop/reboot claim until guest lifecycle | Implemented but untested W04 |
| Release | Pinned detached signature, legacy kits | Preserve signer, update public allowlist, inspect archives | Synthetic R01 |
| Load and privacy | PGlite 500 keys, role tests | Repeat burst and cross-cell tests. PostgreSQL guest required | Partial P01 |
| Acceptance | Manual runbook and scripts | Add bounded named runners and evidence files. No automatic trust or cleanup | Partial A01 |

Audit observations. The root extension is the older fixture family, platform packaging transforms its worker and observer. Platform regression tests must exercise the transformed copy. Registry mappings duplicated in Windows have a parity test. The browser build directory is mutated for Firefox after Chromium output. Never deploy that scratch directory. Some scripts retain phase22 ownership markers to preserve removal compatibility. Automatic Linux/Windows scripts are guest-only. Active sessions, package managers and external trust are not emulated by static checks. Lockfile provenance and script checks do not replace vulnerability scanning.
