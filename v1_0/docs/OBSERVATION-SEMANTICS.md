# Observation contract 0.2.3

A signature authenticates the submitting key. It cannot prove the observation. The release registry in platform/registry.cjs has version 2. Its descriptors describe capability, never real-time reachability. Sensor 1 is the emission format family. Version 1 browser and version 2 Windows records remain accepted with registry 1. Windows npm receipts add kind cli, source npm, observed to version 2. Read this as CLI package installed. Update receivers before sensors.

Version 3 has exactly v, sensor, registry, id (UUIDv4), day (UTC today or yesterday), service, kind, source and confidence. The only extra keys are capability and state on permission, or type, size, state and outcome on file. The signed scope restricts the allowed combinations. The canonical JSON and signature checks in protocol.cjs run before database writes. Browser packaging injects the same contract23.js validation used by the receiver. Unix runs normalize locally. Windows uses a typed projection and a tested mirror of the approved IDs.

| Evidence | Count unit and confidence | What remains unknown |
|---|---|---|
| visit / document | One visible top-level document, observed | SPA navigation, human attention |
| interaction / send_click | Trusted click within recognized form, inferred attempt | Enter, processing, response, completed interaction |
| permission / browser_query | One granted, denied or prompt snapshot per capability per visit | Permission use, OS authorization, OAuth |
| permission / unavailable | Unknown on failure, unsupported on descriptor TypeError | Actual permission state |
| file / picker or drop | One selected or dropped file per action, observed | Upload and result |
| file / adapter_submit | One file still on the form input at click, inferred attempted | Success, failure or prior asynchronous upload |
| installed, extension, cli | One matching record per product per cycle, observed metadata or inferred binary | Genuine identity, activation or usage |
| running / cim | One inferred product sample per cycle across accessible sessions | Launch, instance count or user |
| network / dns | One allowlisted host present per newly published snapshot | Connection, visit, request count or interaction |
| coverage | Missing form at initial check, partial or unavailable inventory | Completeness of other channels |

Each file record represents one item up to 16 per action. Empty selections emit nothing. Repeated actions count again. The same DOM event object is ignored on redispatch. Separate duplicate events cannot always be linked without extra identifiers. MIME alone maps to document, spreadsheet, presentation, pdf, image, audio, video, archive, source, structured, other or unknown. No MIME string leaves the client. Bucket upper bounds are exclusive at 102400, 1048576, 10485760 and 104857600 bytes. Zero is in lt100k. Invalid sizes are unknown. Legacy small/medium/large/zero retain their old definitions and must stay separate. A failed upload still has outcome unknown. No confirmed or failed transfer event is accepted.

Process starts, successful interactions, service availability, active inference and provider requests have no production counter. Unsupported signals are rejected. Do not derive launches by counting samples. Do not add clicks, DNS, visits and files. One UTC cell groups equal module, service, kind, source, detail, size, state and confidence. The deduplication key is key digest plus UUID. Distinct reporting keys include installations on shared devices and multiple profiles. They do not measure unique people.

Pipeline ownership runs from local adapter or probe through structural validation, exact register match and closed projection to existing P-256 signing, bounded delivery, signature and schema validation and transactional receipts plus daily cells. No schema migration beyond existing schema 2 is required.

## 0.2.4 scope update

Administrative hostname inventory is separate from observations. A cleared known file selection signals removal only. Route changes reset local associations where navigation events exist. Retry uses the same event ID with up to 128 local entries eligible for less than 24 hours, pruned on queue access. A positive DNS observation cannot prove a visit. A positive inference counter delta cannot identify a request or user. See REQUIREMENTS-TRACEABILITY.md and KNOWN-LIMITATIONS.md for current evidence.
