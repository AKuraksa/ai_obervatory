# Test certificates (tests only)

Two self-signed EC P-256 certificates for the TLS tests in `agent/src/net.rs`.
They exist only to run a TLS server on 127.0.0.1 and are not used anywhere else.
The private keys are public on purpose. Never deploy them.

Generated on 2026-12-29 with OpenSSL from Git for Windows:

```
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 36500 \
  -subj /CN=ao-test-server-a -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
  -keyout a.key.pem -out a.pem
openssl x509 -in a.pem -outform DER -out server-a.der
openssl pkcs8 -topk8 -nocrypt -in a.key.pem -outform DER -out server-a.key.der
```

Same for `b` with `CN=ao-test-server-b`.

| File | SHA-256 |
|---|---|
| server-a.der | `BD:72:57:97:B9:65:5E:88:33:0E:AD:5A:7E:E2:84:F5:AA:13:33:68:47:9A:F9:37:11:30:DF:59:9F:93:F7:B8` |
| server-b.der | `2D:84:0F:F5:B8:D9:84:A1:6B:D6:30:78:05:91:AB:59:E0:12:94:84:ED:23:EE:CA:CF:05:CA:C6:89:4B:87:92` |
