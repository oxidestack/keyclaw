Test-only certificates for the question which server certificate names the host; never a real key. Made by `generate.sh`
(OpenSSL 3, EC P-256, valid 2026 to 2126). Each `.pem` holds a key and its certificate; all but the two
`pinned_*` are signed by the CA of `trust.p12` (password `password`), and those two are themselves in that store.

| Certificate | Subject | Alternative names |
|---|---|---|
| `other` | `O=test, CN=other.example` | `other.example` |
| `cn_localhost` | `O=test, CN=localhost` | none |
| `cn_localhost_other_san` | `O=test, CN=localhost` | `other.example` |
| `san_localhost` | `O=test, CN=other.example` | `first.example`, `LocalHost` |
| `address` | `O=test, CN=other.example` | the address `127.0.0.1` |
| `service` | `O=test, CN=svc` | none |
| `two_cns` | `CN=localhost, O=test, CN=other.example` | none |
| `two_cns_other_first` | `CN=other.example, O=test, CN=localhost` | none |
| `no_cn` | `O=test` | `other.example` |
| `wildcard`, `wildcard_within`, `wildcard_other`, `wildcard_alone` | `O=test`, and `CN=*.0.0.1`, `CN=1*7.0.0.1`, `CN=2*.0.0.1`, `CN=*` | none |
| `pinned_other` | `O=test, CN=other.example`, self-signed | `other.example` |
| `pinned_issued` | `O=test, CN=other.example`, by a CA outside the store | `other.example` |

`rsa_public.pem`: an RSA-1024 public key whose private key was not kept, for a password sent without TLS.
