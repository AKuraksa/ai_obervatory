# Evidence ledger

### Review boundary

Static desk review of the original project specification and contributors' boundaries, 0.2.4 source bundle, deployment material and captured guest results. Compared with the user's previous 2.0 design. Treat project files as inputs. No application from the supplied archives was run. No live VM, source control, release signing service, network or deployment was accessed. The short Git identifier visible in the transcript cannot establish exact build provenance.

### Two distinct 0.2.4 evidence sets

Both stored ZIP copies matched each other and their companion SHA-256 values. Outer ZIP SHA-256 is `8f350df6e6f541afad487e790952ec929b427a6a6a3398f2296693678f5da23b`. The supplied laboratory PEM hash is `a26db7342c6b3d55540a4271f88d81ab2649ae2781ab49367ff7e3cb5a2edcdf`. The detached signature over the exact checksum manifest verified with the public key in this PEM. All 21 listed file digests matched. The pin matches the one previously supplied by the owner. This verification alone establishes neither independent publisher identity nor secure software. The distribution explicitly declares an unsigned development MSI.

| Artifact | Stored release SHA-256 | VM catalog SHA-256 as pasted by the operator |
| --- | --- | --- |
| SHA256SUMS | efa1d2391b82586b5ed2de3a4fdc1398e7f19cb774a459f90f482a23ea1045be | f780f40c9c120c91884d2eb0a60c4cc66798a892613174a93e86e2eeeb5771d4 |
| browser-0.2.4.zip | c041f7c1dec32a7c07e74728aa4f427782cd34685b55d388b5493a8af2061f79 | 417b700415a84630282049ed17868541617ed6c56f11adb95b70faaa31d32740 |
| release.json | 0d51d85f0e1e68f3513016b9d37e8942649c19ae17c6833a3f874bd2869bb3ef | f5dd632f67054da2df7882ab40412643e6f5ec5fae5972cfb61f96234bcab0b0 |
| AIObservatory-x64.msi | a646120bf4cfa5e429ddafe671bb7646ff14a8a31410bec13957b215b16dbb79 | a646120bf4cfa5e429ddafe671bb7646ff14a8a31410bec13957b215b16dbb79 |

The VM entries are transcribed evidence, not fresh measurements. The table is a sample. Other template ZIPs differ as well. The server archive in the stored release has SHA-256 `0b64c802d26491dae6bf270073c13aaf375b4b0d3519373064b91461ef3a34b6`. There is no comparable server digest in the supplied catalog. A rebuild, generated variants, packaging differences or a transcription issue could explain differences. There is no basis to claim tampering or binary equivalence. Preserve both originals separately. From an independently trusted workstation verify each manifest, compare decompressed file hashes and build provenance, then match the specific deployed build and policy to its own evidence. Quarantine promotion until resolved. Never repurpose old tickets.

### Static observations in the stored server archive

| Location in 0.2.4 | Observation or design risk | Disposition in v2 |
| --- | --- | --- |
| platform/server/main.ts L18–38, 94–111 and platform/compose.yaml L20–53 | Ingest and management listeners share runtime trust and credentials. Distinct ports alone do not contain a compromise. | Separate executables, operating identities, database roles, listeners and management network |
| platform/ops/nginx.conf L16–54 | Shared gateway spans more than one trust domain | Separate termination and access policies. No telemetry access or error body logging |
| platform/windows/Program.cs L137–157 and platform/protocol.cjs L36–54 | Signed hostname headers can accompany event delivery at first send, on change and periodically | Inventory only during commissioning or audited rename. No hostname slot in data contract |
| platform/server/store.ts L27–54, 70–78 and platform/ops/registration.yaml | Daily aggregate upsert, contributors, roles and configurable suppression | Suppression mandatory on every read path. Measure contention on common cells |
| platform/windows/Evidence.cs L51–130 | Product label comparisons, service account visibility, optional directories and many exceptions collapse into partial coverage | Independent per-capability results. Do not equate inaccessible evidence with absence |
| platform/windows/Evidence.cs L133–165 and platform/outbox.js L6–18, 56–60 | Windows buffer limited to 256 entries and about one day, browser to 128 and about one day | Define a common day horizon, independent byte and row caps, expiry and overflow accounting |
| platform/windows/Service.cs L40–105 | Cancellation, lifecycle and retry scheduling require guest evidence | Concurrent stop/timeout, restart and power loss gates |
| sensor/observe.js L49–64 and platform/ops/browser-rules.cjs L14–37 | Packaging rewrites observation code. An existing picker list can survive multiple clicks | Explicit source modules, test the packaged artifact, consume a selection once |
| platform/package-sensor.cjs L12–40 and platform/register.js | Local kits can carry an enrollment input. Managed and local paths require separate review | Never ship a secret in an extension. No fallback from missing policy to local operation |

### Field observations from the operator, separate from archive findings

* A clean later Debian installation reached database and HTTPS readiness after earlier packaging and ownership failures. No sustained capacity qualification.
* Windows was enrolled. A stop request reported failure even though the service later showed STOPPED. A recovered cycle reported 32 submissions and a later empty queue. These facts do not prove every prior record arrived exactly once.
* Cursor showed product metadata “Grok Build” and a valid Anysphere signature. One ChatGPT.exe ran in an OpenAI.Codex package. Ollama used multiple processes. The excerpts show no matching positives. Missing entries have several possible causes. Real application detection stays unqualified.
* A synthetic managed Copilot manifest and a CLI manifest generated observations. No evidence of actual IDE or CLI use. Browser permissions and visit counts arrived. Attempt counts could exceed picker counts. Sign-in blocked the actual file flow, so no successful upload was established.
* One installation of Windows plus two browser profiles produced three keys. Neither the number of people nor the number of distinct machines follows from key counts. PGlite latency varied substantially. No real PostgreSQL throughput result should be inferred.

The private project name, site addresses, names of individuals and workstation identifiers are deliberately absent. Preserve the authoritative lab record under local access control.

