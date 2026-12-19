Test-only TLS material for the SMTP sink's TLS mode (`tests/common/smtp.rs`); never a real key. Generated
2026-11-10 by a python `cryptography` script (RSA 2048, SHA-256, validity 100 years unless noted):

- `ca.pem`: the trust anchor a scenario hands the server (`--truststore-paths`).
- `trusted.pem`: key and certificate signed by that CA for `localhost`, `host.docker.internal`, `127.0.0.1`.
- `untrusted.pem`: self-signed for the same names, not chained to the CA (the PKIX failure).
- `mismatch.pem`: signed by the CA for `mail.example.test` only (the host name check failure).
- `expired.pem`: signed by the CA for the same names as `trusted.pem`, valid 2020-01-01 to 2020-01-02.
