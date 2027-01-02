Test-only certificates and keys of X.509 version 1; never a real key. Generated 2027-01-01 with OpenSSL 3.5, P-256 and
SHA-256, valid 2026 to 2126 unless noted. A version 1 certificate is `openssl req -x509v1` with a configuration that
names no extensions (`[req] distinguished_name=dn prompt=no [dn]`), with `-CA`/`-CAkey` when another one signs it. The
CA keys are not kept.

A certificate without extensions has one name, its common name. The tests reach a TLS server as `127.0.0.1` (keyclaw)
or `host.docker.internal` (the oracle's container), so every certificate below exists once per name, in the directory of
that name.

`trust.pem` is the trust store: `v1 root` (version 1), `v3 ca` (version 3, `CA:TRUE`), `v3 not a ca` (version 3,
`CA:FALSE`), `v3 ca without keyCertSign`, `v3 constrained ca` (`nameConstraints` permits `other.invalid` only),
`v3 without basic constraints` (version 3, no `basicConstraints`), and the certificates of each directory's `pinned.pem` and `pinned_expired.pem`.

Each other file holds a private key, then the certificate, then the intermediate when one is sent. Version 1 unless said
otherwise.

| File | Certificate |
|---|---|
| `pinned.pem` | self-signed, itself in the trust store |
| `pinned_expired.pem` | the same, valid 2020-01-01 to 2020-01-02 |
| `by_v3ca.pem` | signed by `v3 ca` |
| `by_v1root.pem` | signed by `v1 root` |
| `v3_by_v1root.pem` | version 3, signed by `v1 root` |
| `by_notca.pem` | signed by `v3 not a ca` |
| `by_stranger.pem` | signed by a CA that is not trusted |
| `self_untrusted.pem` | self-signed, not trusted |
| `expired_by_v3ca.pem` | signed by `v3 ca`, valid 2020-01-01 to 2020-01-02 |
| `future_by_v3ca.pem` | signed by `v3 ca`, valid from 2100 |
| `behind_int_v3.pem` | signed by a version 3 intermediate CA of `v3 ca` |
| `behind_int_v1.pem` | signed by a version 1 intermediate of `v3 ca` |
| `v3_behind_int_v1.pem` | version 3, signed by a version 1 intermediate of `v3 ca` |
| `by_pinned.pem` | signed by the certificate of `pinned.pem` |
| `by_nosign.pem` | signed by `v3 ca without keyCertSign` |
| `by_constrained.pem` | signed by `v3 constrained ca` |
| `by_bare.pem` | signed by `v3 without basic constraints` |
