Test-only certificates for the question which trusted certificates may issue others; never a real key. Generated
2027-01-01 with OpenSSL 3.5 (EC P-256, SHA-256, valid 2026 to 2126 unless noted). Leaves are version 3, `CA:FALSE`, for
`localhost`, `host.docker.internal` and `127.0.0.1`. Each `.pem` but the two lists holds a key and the chain to present.

`trust.pem`, the trust store, in order (`trust.p12`: the same as the JDK reads it, password `password`):

| Certificate | What it is |
|---|---|
| `ca` | a CA: `CA:TRUE`, `keyCertSign` |
| `root_v1` | version 1, self-signed |
| `ca_expired` | as `ca`, valid 2020-01-01 to 2020-01-02 |
| `ca_nousage` | `CA:TRUE` without a key usage |
| `ca_nosign` | `CA:TRUE`, key usage `digitalSignature` only |
| `notca` | self-signed, `CA:FALSE` |
| `notca_by_ca` | signed by `ca`, `CA:FALSE` |
| `pinned` | self-signed with the leaves' names, no basic constraints |
| `pinned_expired` | as `pinned`, valid 2020-01-01 to 2020-01-02 |
| `pinned_client`, `pinned_server` | as `pinned`, extended key usage `clientAuth`, `serverAuth` only |
| `pinned_by_stranger` | a leaf signed by a CA that is not trusted |

Presented besides the `pinned*` ones of that list:

- `by_<issuer>.pem`: a leaf signed by that certificate (`by_stranger`: by the CA that is not trusted);
  `by_notca_sent`, `by_notca_by_ca_sent`: the same leaf with its issuer behind it.
- `by_int_sent`, `by_int_nosign_sent`, `by_int_v1_sent`: a leaf and the intermediate that signed it, which `ca` signed: a CA,
  a CA with the key usage `digitalSignature` only, a version 1 certificate.
- `pinned_renewed.pem`: another certificate with the name and the key of `pinned`; `pinned_name.pem`: with its name and
  another key; `pinned_key.pem`: with its key and another name.
- `presented.pem`: every leaf above, for a listener that is to accept each of them.
- `ldap_by_notca.p12`: `by_notca` for the directory sidecar (alias `ldap`, password `changeit`).
- `attestation_by_notca.der`: a WebAuthn attestation certificate for the key of `../webauthn/attestation-key.jwk.json`,
  signed by `notca`.
