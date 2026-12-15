# Lab wire profile 1

All literals below are ASCII, with no trailing newline. B is unpadded canonical base64url. K is B(SHA-256(uncompressed SEC1 P-256 point)), exactly 43 characters. Generation 1 is the only supported epoch per public key. Rotation requires a new key. The only organization is lab, the only audience is ao-loopback, and the only path is POST /v4 on 127.0.0.1:38443. TLS uses the exact IP SAN. Grant dates are inclusive integer UTC epoch days. Scope 1 is browser, 2 native. Mask bit service-1 allows that service within the scope. Decimal integers have no leading zeros.

Use detached [JWS](https://www.rfc-editor.org/rfc/rfc7515.html#appendix-F) with ES256. Protected bytes in exact order, replacing bracketed placeholders

    {"alg":"ES256","kid":"<signer K>","typ":"<purpose>","aud":"ao-loopback","org":"lab","path":"/v4","v":4,"r":1,"gen":1,"sub":"<installation K>","scope":<scope>,"mask":<mask>,"from":<first>,"until":<last>}

Sign B(protected) + "." + B(payload). Detached form B(protected) + ".." + B(raw 32-byte R || 32-byte S). No unprotected fields. Reconstruct the header from the local trust map. Reject any other bytes. No key URLs or negotiation.

* ao-grant uses issuer K and payload B(uncompressed installation point) as ASCII. Pre-provision detached grant and public key locally. No network issuance.
* ao-frame uses installation K and the exact protocol body, e.g. [4,1,20000,1,[[1,1,0,0,0,3]]]. Carry detached form in AO-Frame and installation K in AO-Key.
* ao-commit uses receipt K and payload committed|1|<installation K>|<sequence>|<B(SHA-256(body))>. Send only the 86-character signature component in AO-Receipt. The exact protected bytes are implicit. Require an empty 204, connection close and clean TLS end. No additional response fields.

This is a fixed private profile. Strict byte templates intentionally reject many otherwise valid HTTP and JWS messages. Day witnesses use HMAC-SHA256 with a separate random secret per day and length-prefixed components for purpose, organization, day, scope, five cell dimensions, generation and K. All lengths are unsigned 32-bit big endian.


## Examples and verification

[Public ES256 example](../../tests/interop.json) carries three independent public points, the detached grant and frame, exact body, committed payload and complete reconstructed receipt JWS. Only the final signature component of the receipt goes on the wire. The witness input uses decimal field values encoded as eight-byte unsigned big-endian integers for day, scope, dimensions and generation, and ASCII for the other components. Increment is excluded. The constant purpose is ao-witness. Witnesses are never client inputs.

The client sends the following lines with CRLF, one empty line, then exactly the body bytes without a newline. K and the signature come from the example. N is the decimal byte length.

    POST /v4 HTTP/1.1
    Host: 127.0.0.1:38443
    Connection: close
    Content-Type: application/json
    AO-Key: <K>
    AO-Frame: <frame>
    Content-Length: <N>

    [4,1,20000,1,[[1,1,0,0,0,3]]]

The accepted response ends with CRLF CRLF after the receipt line and a clean TLS close.

    HTTP/1.1 204 No Content
    Connection: close
    AO-Receipt: <signature>

The Rust tests verify the saved example and the public [RFC 7515 A.3](https://www.rfc-editor.org/rfc/rfc7515.html#appendix-A.3) signature. The optional generator uses Python 3.11+ and OpenSSL on PATH. It creates fresh temporary keys and emits a new public example. No key is required to run the ordinary tests. The Python and Rust parsers also exercise the same [27 body cases](../../tests/vectors.json).