# XMSS and XMSSMT verification fixtures

The independent provider was the [XMSS reference implementation](https://github.com/XMSS/xmss-reference/tree/171ccbd26f098542a67eb5d2b128281c80bd71a6)
at commit `171ccbd26f098542a67eb5d2b128281c80bd71a6`, built with the
ordinary `xmss_core.c` and OpenSSL 3. Go uses `github.com/bwesterb/go-xmssmt`
for verification. Run `go test ./xmldsig -run '^TestXMSS'` to check the fixtures.

Each XML file carries an enveloped signature. Its companion `.pub` file
contains the four-byte big-endian parameter identifier, root and public
seed. The trusted method URI is the prefix
`http://www.w3.org/2021/04/xmldsig-more#` followed by the filename stem.
Both the method and public key must come from a trusted source.

The four C parameter sets are `XMSS-SHA2_10_256`, `XMSS-SHAKE_10_512`,
`XMSSMT-SHA2_20/4_256` and `XMSSMT-SHAKE256_20/4_192`. To produce equivalent
vectors, compute SHA-256 over `<invoice>42</invoice>` with no newline and
place its base64 digest in SignedInfo. The literal UTF-8 bytes from
`<SignedInfo xmlns=` through `</SignedInfo>` in each file already have
canonical XML 1.0 form. For each file, the C driver generated a fresh
key pair, signed those bytes once and checked the recovered message for
byte equality with `xmss_sign_open` or `xmssmt_sign_open`. SignatureValue
contains the base64 encoding of the first `sig_bytes` of the signed
message. Only public material is retained. Regeneration produces new keys
and signatures. The C library checked the signature bytes. Go also checks
the XML structure, canonicalization and reference digest.

`profiles.txt` covers the 77 identifiers in
[RFC 9231 §2.2.6](https://www.rfc-editor.org/rfc/rfc9231.html#section-2.2.6).
The four columns are URI fragment, decimal parameter identifier, wire
public key size and signature size in bytes. For each standardized name
the C driver called `xmss_str_to_oid` and `xmss_parse_oid` or their
`xmssmt_` equivalents and recorded the identifier, `pk_bytes + 4` and
`sig_bytes`. This table tests method binding and encoding limits across
all sets. Only the four XML files carry positive signatures.
