# Hostile receiver experiments

The original transport ran in Node VM with a lab identity, loopback destination substitution and accelerated retry delays. Real TLS servers returned JavaScript, JSON configuration, commands, a 1 MiB body, binary MIME, malformed HTTP, silent connections and four repeated 503 responses. Tests asserted no instrumented text, JSON or binary decoding, no execution sentinel and expected attempts. Malformed and silent connections received three attempts. The five-second timeout itself was preserved. HTTP statuses never set policy or retry delays.

The security regression exercised 301, 302, 303, 307 and 308. Fetch rejected redirects. The same original destination was retried up to three times. No follow-up destination was requested. A separate body trap confirmed no text or JSON call. Cancellation does not guarantee that zero network bytes are buffered.

Residual risks include dishonest acknowledgment, traffic analysis, withheld data, denial of service and false server-side totals. TLS is bidirectional. The application has no response command protocol. The tests do not establish browser-wide immunity to compromise or replace direct Chromium acceptance.
