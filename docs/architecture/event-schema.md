# Proposed event contract v1

One HTTPS POST per observation. Require a single UTF-8 JSON object at most 1024 bytes with unique keys, no compression, coercion, extra keys, arrays or nested values. All examples are synthetic. Version 1 proposes two service codes for isolated fixtures. A signed local release would define the actual exact origin map.

| Required key | Allowed value |
|---|---|
| v | integer 1 |
| id | fresh random UUIDv4 per observation, unchanged on retry |
| day | UTC calendar date YYYY-MM-DD, today or yesterday |
| service | demo_a or demo_b |
| registry, sensor | positive integers up to 65535 on a local release allowlist |
| kind | visit, interaction, file, permission |
| source, confidence | exactly one combination below |

| kind | source | confidence | Additional required keys |
|---|---|---|---|
| visit | document | observed | none |
| interaction | submit or send_click | inferred | none |
| file | picker or drop | observed | type, size, state=selected |
| file | adapter_submit | inferred | type, size, state=attempted |
| file | adapter_ack | observed | type, size, state=confirmed |
| file | ambiguous | unknown | type, size, state=unknown |
| permission | browser_query | observed | capability, state=granted or denied |
| permission | unavailable | unknown | capability, state=unknown |

Initially disable adapter_submit, adapter_ack and permission rows at both ends. Enable a row only after service-specific evidence and review. A file row counts an observation at one stage. Never add different stages as distinct files or join them by fingerprint. Report selection with outcome unknown by default. Use ambiguous only when the stage itself is unclear.

Map declared MIME locally to document, image, archive, other or unknown. Never forward the original string. Size is zero, small (1 through 1048576 bytes), medium (up to 10485760 inclusive), large (above that) or unknown. Capability is camera or microphone. Requested and revoked require separate direct evidence and a future schema revision. OAuth stays outside this channel.

```json
{"v":1,"id":"821c14ce-1fea-47de-8cf9-00acb4b58111","day":"2026-12-14","service":"demo_a","registry":1,"sensor":1,"kind":"file","source":"drop","confidence":"observed","type":"image","size":"small","state":"selected"}
```

```json
{"v":1,"id":"734e7fd6-85f7-41e5-a382-695441207bac","day":"2026-12-14","service":"demo_b","registry":1,"sensor":1,"kind":"interaction","source":"submit","confidence":"inferred"}
```

Forbid arbitrary text, prompt/response, DOM data, keys, clipboard, screenshots, file bytes, names, paths, hashes, exact sizes, URLs, titles, addresses, headers, credentials, timestamps beyond day, account, profile, device, session and user identifiers. Reject invalid combinations without logging payloads. Authentication lives only at the transport edge. Acknowledge durable acceptance or duplicate with 204 and no body. No response data can extend this contract.
