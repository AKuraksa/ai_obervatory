# Event integrity

audit.cjs validates path, POST, media type, 1024-byte limit, fatal UTF-8 decoding, compact JSON round trip, allowed field sets and combinations, current or preceding UTC day and UUIDv4. Validate the P-256 signature over original bytes before aggregation. No shared signing secret. Responses contain no application body.

Tests rejected missing credentials, unknown key handles, wrong signatures, unknown kind, old and future dates, private fields, unexpected URLs, duplicate JSON keys and oversized payloads. Two simultaneous valid duplicates produced one count. The same UUID with a different signed body returned 409. Key removal returned 401 and the replacement key worked. A burst of twelve requests against a test limit of four produced eight 429 responses. Default capacity is 200 requests per ten seconds globally and 10,000 retained IDs. This is a lab guard, not a fleet DoS defense.

Dedupe stores only observation ID, day and digest of the canonical event bytes. No file data or file hash enters it. Expire IDs after their acceptance window at daily sweep. Restart loses the map. A malicious authorized endpoint can sign false data or collide with a known ID. A compromised receiver can falsify aggregates. Require persistent atomic deduplication and per-client capacity controls before operational use.
