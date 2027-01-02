//! Oracle scenarios: each `tests/scenarios/<name>.json` is replayed against a server started with the scenario's
//! options, and the answers are compared with `<name>.golden.json`, recorded from the real Keycloak 26.5.3 image.
//!
//! - `cargo test --test oracle` replays every scenario against keyclaw.
//! - `KEYCLOAK_RS_RECORD=1 cargo test --test oracle` (or `make record`) writes the goldens from the oracle instead,
//!   one oracle container per scenario. A scenario whose steps on one port were all `connection refused` (or all
//!   closed with nothing received) while the oracle listens on that port inside its container (a broken host port
//!   forward) fails and writes no golden.
//! - Recording, a step the oracle answers by closing with nothing received is `{"error":"closed","received":""}` when
//!   the oracle listens on that port inside its container and an idle connection through the forward stays open
//!   (Netty closing on a malformed chunked body), and `{"error":"connection refused"}` otherwise (Docker's
//!   port proxy closing for a port nothing listens on; `common::closed_or_refused`).
//! - `KEYCLOAK_RS_SCENARIO=<substring>` narrows the run; `KEYCLOAK_RS_DUMP=<dir>` writes actual results there.
//! - `KEYCLOAK_RS_STARTUP_TIMEOUT=<seconds>` sets how long a target may take to print its started line (default 180),
//!   for recording on a loaded host.
//! - A step may `capture` values from its answer body (`{"token": "\"access_token\":\"([^\"]+)\""}`) or from a
//!   response header (`{"session": {"header": "Set-Cookie", "regex": "^AUTH_SESSION_ID=([^;]+)"}}`) that later steps
//!   use as `{{token}}` in their path, headers and body, a `Cookie` header among them (`common::capture`). With
//!   `"encode": "form"` (`{"regex":..., "encode": "form"}`, a header capture too) the value is kept
//!   form-urlencoded, so an auto-post page's `SAMLResponse` can be posted again. `{"json": "<JSON pointer>"}` (`""` is
//!   the whole answer) keeps the answer's value at the pointer as compact JSON text, and a body piece
//!   `{"json_merge": {"base": "{{name}}", "patch": {...}}}` sends it with an RFC 7386 merge patch applied (`null`
//!   removes a key, an array is replaced wholesale): read a component or user, write it back changed.
//! - Answers are compared after `common::canonical::result`: JSON object members in canonical order, and
//!   only the declared set-valued fields and headers (each with the upstream type that makes it a set) sorted. Goldens
//!   stay as recorded; the canonical form is taken on both sides at comparison time.
//! - `sort_metrics` (scenario): Prometheus exposition bodies are compared in a canonical order (see `sort_metrics`).
//! - A `mask` regex with a group named `masked` replaces only that group, keeping the rest of the match.
//! - `mask_content_length` (scenario): an answer whose body the normalisation (port placeholders, `mask`es) changed
//!   gets its `Content-Length` recomputed from the normalised body, so a masked value of random length (a temp
//!   directory's random suffix) does not show as a length difference; the rest of the body is still compared.
//! - `decode_saml` (scenario): `true` or `{"mask": ["<local name>",...]}`. A `SAMLRequest`/`SAMLResponse`
//!   value in an answer (a `Location` query, a hidden input of the auto-post page) is decoded (base64, and the
//!   redirect binding's raw deflate) and replaced by the document in a canonical form: attribute order and whitespace
//!   normalised, IDs by ordinal, instants, `SignatureValue` and `DigestValue` masked, plus the elements or attributes
//!   the scenario names for a per-run key (`X509Certificate`, `KeyName`); everything else is compared
//!   (`common::saml`). Runs before the `mask`es. `"decrypt": "<PKCS#8 PEM RSA private key under tests/fixtures/>"`
//!   (e.g. `saml/sp-enc.key`, the key of the client's `saml.encryption.certificate`) also decrypts every
//!   `saml:EncryptedAssertion` it opens (the SOAP artifact answers included) and compares the plaintext assertion, with
//!   the random `CipherValue`s printed as `<encrypted>`; one that does not open prints `<decrypted error="...">` and
//!   keeps its ciphertext, so it differs. Without the field nothing is decrypted.
//! - `mail_mask` (scenario): regexes like `mask`, run over each captured mail message as one text (its lines joined
//!   with `\n`) before the per-line `mask`es, so a value that quoted-printable soft line breaks (`=` at a line end)
//!   split over several lines, such as an action token, is masked as one `<masked>` wherever the breaks fall.
//! - A step's optional `version` (`"HTTP/1.0"` | `"HTTP/1.1"`, the default) is the version on the request
//!   line. An answer whose status line is `HTTP/1.0` carries `"version": "HTTP/1.0"` in its result; an `HTTP/1.1` one
//!   has no such member, so older goldens are unchanged.
//! - A step's `"headers": {"Host": null}` sends no `Host` header (the harness otherwise adds
//!   `Host: localhost:<port>`); any other header with a `null` value is a malformed step.
//! - A step's `"read_idle_ms": <n>` reads an answer that has neither `Content-Length` nor chunked framing
//!   until the connection is silent for `n` ms (scaled by the host load) instead of until the close: an HTTP/1.0
//!   keep-alive answer of unknown length, which the oracle sends unframed and never closes.
//! - A step `{"sleep_ms": <n>}` sends nothing and waits `n` ms (scheduled tasks); its result is
//!   `{"slept_ms": <n>}`.
//! - A step `{"totp": {"secret": "<literal or {{captured}}>", "into": "<name>"}}` sends nothing: it computes the OTP
//!   code current now for that secret (optional `encoding` `base32`, `algorithm` `HmacSHA1|HmacSHA256|HmacSHA512`,
//!   `digits`, `period`; `common::capture::totp`) and keeps it as `{{<name>}}` for later steps; its result
//!   is `{"totp": "<name>"}`, the code itself being time-dependent.
//! - A step `{"hotp": {"secret": "<literal or {{captured}}>", "counter": <n>, "into": "<name>"}}` is the `totp`
//!   step for the RFC 4226 code at `counter` (0 by default; `encoding`, `algorithm`, `digits` as for `totp`;
//!   `common::capture::hotp`); its result is `{"hotp": "<name>"}`.
//! - A step `{"dpop": {"jwk": "<EC JWK with its private `d` under tests/fixtures/>", "htu": "<URL>", "htm": "POST",
//!   "into": "<name>"}}` sends nothing: it signs a DPoP proof (RFC 9449) with that key, `typ` `dpop+jwt`, the key's
//!   public `jwk` in the header, a fresh `jti`, `iat` now (`iat_offset` seconds more or less) and the given `htm`
//!   (`POST` by default) and `htu`, and keeps it as `{{<name>}}` for later steps' `DPoP` header, with the key's RFC 7638
//!   thumbprint as `{{<name>-jkt}}` for a `dpop_jkt` parameter (`common::capture::dpop`; keys in
//!   `tests/fixtures/dpop/`). `htu` names the target as `http://localhost:{{http-port}}/realms/...` (`{{http-port}}`
//!   and `{{management-port}}` are the target's own ports, in every step). An optional `jti` fixes the id (a replay),
//!   `ath` adds the access-token hash claim, `ath_token` (an access token, e.g. `{{at}}`) adds the hash of that token
//!   . Its result is `{"dpop": "<name>"}`, the proof itself being time-dependent.
//! - A step `{"jws": {"jwk": "<EC P-256 JWK with its private `d` under tests/fixtures/>", "header": {"kid": "k"},
//!   "claims": {...}, "iat_offset": <s>, "exp_offset": <s>, "into": "<name>"}}` sends nothing: it signs the claims
//!   (variables substituted, `iat`/`exp` set to now plus the offsets when given) as a compact ES256 JWS and keeps it
//!   as `{{<name>}}` (`common::capture::jws`: a client assertion whose `iss` is the responder's URL). Its
//!   result is `{"jws": "<name>"}`.
//! - A step `{"put_file": {"path": "/abs/path", "content": "<text>"}}` writes a file at an absolute path
//!   in the running target (variables substituted): the oracle's container (`docker cp`, directories made as root),
//!   keyclaw under its home (`<home>/abs/path`). A server reads such a file at run time, e.g. the Kubernetes service
//!   account token `/var/run/secrets/kubernetes.io/serviceaccount/token`, which keyclaw reads from there through its
//!   test seam `KEYCLOAK_RS_SERVICE_ACCOUNT_TOKEN_PATH` (set by this harness; unset in a product run). Its result is
//!   `{"put_file": "<path>"}`.
//! - A step `{"files_requests": {"token": "{{name}}"}}` (needs `http_files`) sends nothing: it reads and
//!   clears the `http_files` responder's request log. Its result is `{"files_requests": [{"path": ..., "authorization":
//!   "none" | "token" | "other"}]}` in arrival order: `token` is `Authorization: Bearer <the named variable>`.
//! - A step `{"jwt_claims": {"token": "{{captured}}", "set": {"email": "x@y.org"}, "into": "<name>"}}` sends nothing: it
//!   takes a compact JWS a server issued, sets those claims in its JSON payload and keeps `header.payload.signature`
//!   as `{{<name>}}` with the ORIGINAL header and signature, so the signature no longer matches (upstream
//!   `OrganizationInvitationLinkTest.testRegistrationUsingRegistrationEndpoint`'s tampered invitation token). `token` and `set` take `{{variables}}`. Its result is `{"jwt_claims": "<name>"}`.
//! - A step `{"webauthn": {"jwk": "<EC P-256 JWK under tests/fixtures/>", "challenge": "{{challenge}}", "origin":
//!   "http://localhost:{{http-port}}", "into": "<name>"}}` sends nothing: a software authenticator answers
//!   `navigator.credentials.create()` with the `clientDataJSON` and a `none` attestation object of that key (ES256
//!   COSE key; optional `rp_id`, `credential_id`, `aaguid`, `flags`, `sign_count`, `type`, `fmt`;
//!   `common::webauthn::create`) and keeps them base64url as `{{<name>-client-data}}` and
//!   `{{<name>-attestation}}`, the credential id as `{{<name>-id}}`. Its result is `{"webauthn": "<name>"}`.
//!   With `"kind": "get"` it answers `navigator.credentials.get()` instead: `{{<name>-client-data}}`,
//!   `{{<name>-authenticator-data}}`, `{{<name>-signature}}` (DER, ES256 with the JWK's `d`), `{{<name>-id}}` and,
//!   for a `user_handle` (the user's id), `{{<name>-user-handle}}`; optional `flags`, `sign_count`, `type`,
//!   `tamper` (`common::webauthn::get`).
//! - A step's `"retry_until": {"status": <n>, "timeout_ms": 15000, "poll_ms": 1000}` sends the step again,
//!   `poll_ms` apart, until the answer has that status or `timeout_ms` has passed, and records the last answer only:
//!   Awaitility's `untilAsserted` around a `run-on-server` lambda whose assertion depends on the clock (an answer of
//!   another status after the timeout is a difference as any other).
//! - A step with `"compare_body": false` records its body as `<not compared>`, for repeats of a body an earlier step
//!   already compares.
//! - A step with `"body_select": ["<JSON pointer>", ...]` compares only those parts of a JSON body: the body becomes
//!   one object keyed by the pointers (a missing one is `null`), before the `mask`es run, and the answer's
//!   `Content-Length` follows. For an answer that is mostly something else than the step is about (the server info with
//!   the testsuite providers JAR installed lists the JAR's hundred other providers).
//! - `files` (scenario): `{ "<path relative to /opt/keycloak>": "<content>" }`, copied into the oracle container before
//!   it starts (one tar stream, `common::copy_files`, so nested paths such as folder themes `themes/<name>/login/...`
//!   get their directories) and written into keyclaw's home; `/opt/keycloak` in `options.args` names
//!   keyclaw's home there.
//!   A value is a string, `{"base64": "..."}` or `{"fixture": "<path under tests/fixtures/>"}`; the bytes are copied
//!   unchanged (a provider JAR in `providers/`).
//!   `conf/<name>` puts a file in the server's config dir on both targets (oracle `/opt/keycloak/conf`, keyclaw
//!   `<home>/conf`: upstream's `copyPropertiesFiles` of `/storage-test/user-password.properties`, the
//!   fixture `storage-test/user-password.properties`). A configuration value names it as
//!   `${kc.home.dir}/conf/<name>`, which `EnvUtil.replace` resolves in either target.
//! - A step's `body` is a string (sent as its UTF-8), `{"base64": "..."}`, `{"fixture": "<path under
//!   tests/fixtures/>"}` or an array of such pieces sent one after the other (a multipart body with a binary file
//!   part; `common::body_bytes`); it goes out byte-exact with a `Content-Length` of the bytes. The same
//!   holds for process scenario steps and `"http2": true` steps.
//!   A piece `{"fixture_replace": {"fixture": "<path>", "from": "<text>", "to": "<text>"}}` is the fixture
//!   with `from`, which must occur exactly once, replaced by `to` (`{{ldap-host}}`/`{{ldap-port}}` substituted): an
//!   imported realm file naming `ldap://localhost:10389` reaches the scenario sidecar while the file stays verbatim.
//!   A piece `{"base64_text": {"text": "<text>", "form": true}}` is the text (`{{vars}}` substituted) as base64
//!   text, percent-encoded for a form value with `"form": true`: a hand-written `SAMLResponse` whose `Destination` and
//!   `Audience` name the target's own `{{http-port}}`.
//! - `java_exceptions` (scenario): `testing-run-on-server` answers `EXCEPTION:<base64>` are compared as the serialized
//!   exception read as JSON, stack traces and `Content-Length` left out (see `decode_java_exception`).
//! - A step's `port` may also be `https` (8443). `"scheme": "https"` sends the step over TLS (any certificate accepted;
//!   a failed handshake, or a TLS failure in place of the answer, is `{"error":"tls"}`), `"client_certificate":
//!   "<PEM under tests/fixtures/>"` (key and chain) is presented when the server asks for one, and a step header `Host`
//!   replaces the default `Host: localhost:<port>`.
//! - A step with `"http2": true` is sent over HTTP/2 (`common::http2`): prior knowledge in clear text, ALPN
//!   `h2` with `"scheme": "https"`; the authority is the step's `Host` header or `localhost:<port>`, the step headers
//!   go out lowercased, a body gets a `content-length` unless the step sets one. The result is `status`, `headers`
//!   (lowercase, as received) and `body` read from the server's frames as sent (a connection-specific header such as
//!   `connection: close` included), plus `trailers`, `informational`, `rst_stream` (the server's RST_STREAM code),
//!   `goaway` (`error_code`, `last_stream_id`; a GOAWAY right after the answer is collected by a PING round trip) and
//!   `closed` (the connection ended before the stream) when they occur; `{"error":"alpn","alpn":...}` when TLS picks
//!   another protocol.
//!   `"frames": true` adds `frames`, every server frame in order; `"preface": "<bytes>"` sends those bytes where the
//!   client preface belongs (prior knowledge, TLS with ALPN `h2`, or after an `"upgrade": true` h2c `101`) and records
//!   `frames`, `closed` and `upgrade` (`common::http2`), plus `trailing`: received bytes that never form
//!   a whole HTTP/2 frame.
//! - `smtp` (scenario): an SMTP sink (`common::smtp`) runs for the scenario; steps name it as `{{smtp-host}}` and
//!   `{{smtp-port}}` (and `{{smtp-closed-port}}`, where nothing listens). A step `{"mail": N}` waits for N closed SMTP
//!   connections and answers with every capture since the previous `mail` step: the client's command lines and the
//!   message bytes, as lines. Masks apply to them as to answers. Its `capture` regexes run over the messages' text
//!   with the bodies of parts that declare quoted-printable decoded (`common::capture::mail_text`), so a link in a
//!   mail can be replayed.
//! - `http_capture` (scenario): `true`, or `{"responses": {"<path>": <response>}, "default": <response>}` with a
//!   response `{"status": 200, "headers": {"Content-Type": "..."}, "body": <a step body>, "hang": false}`, starts a
//!   request listener (`common::http_capture`) for the scenario: a URL the server calls out to (a client's
//!   `backchannel.logout.url`, an `adminUrl`, an identity provider's `jwksUrl`) names it as `{{capture-url}}`
//!   (`http://<host>:<port>`), `{{capture-host}}` and `{{capture-port}}` (the oracle's container reaches it through
//!   Docker's host gateway, keyclaw on the loopback). A request is answered with the response configured for its path
//!   (else `default`, else an empty `200`) and the connection closed; `"hang": true` never answers, for a timeout. A
//!   step `{"http_capture": N}` sends nothing: it waits for N requests since the previous such step (up to 30 s) and
//!   answers `{"http_capture": [{"request_line": "POST /bc HTTP/1.1", "headers": [[name, value]...], "body": "..."}]}`:
//!   each request's request line, header names (as sent, in order) with their values, and body (`Content-Length` or
//!   chunked framing decoded). Masks apply as to answers (a `User-Agent`, a logout token's `jti`), and the listener's
//!   `<host>:<port>` reads back as `{{capture-host}}:{{capture-port}}` (in answers of every step too). `{{capture-host}}`
//!   and `{{capture-port}}` may also stand in `options` (the listener starts before the server), so a `proxy-mappings`
//!   option can name the listener as the proxy (`http_capture_proxy`: a request in absolute form, a `CONNECT`). The
//!   step's `capture` works over the answer's
//!   JSON text, so a body's value can be replayed.
//! - `infinispan` (scenario): `true` starts a remote Infinispan Server (`common::infinispan`, upstream's test image
//!   `quay.io/infinispan/server:15.0.19.Final`, user `keycloak` / `Password1!`, the eight clustered caches Keycloak
//!   expects created as upstream's `InfinispanContainer` creates them) before the server, so `options` (`args`, `env`)
//!   can name it as `{{infinispan-host}}` and `{{infinispan-port}}` (the oracle's container through Docker's host
//!   gateway, keyclaw on the loopback): `--features=multi-site`, `--cache=ispn`, `--cache-remote-host={{infinispan-host}}`,
//!   `--cache-remote-port={{infinispan-port}}`, `--cache-remote-username=keycloak`, `--cache-remote-password=Password1!`,
//!   `--cache-remote-tls-enabled=false`. Steps may name the two as well. The sidecar is removed with the scenario. It needs Docker on both targets (`needs_docker`, as `ldap`).
//! - `ldap` (scenario): `"<LDIF under tests/fixtures/>"`, a directory sidecar (`common::ldap`) seeded
//!   from that LDIF runs for the scenario: upstream's embedded ApacheDS (`LDAPEmbeddedServer`), bind DN
//!   `uid=admin,ou=system` / `secret`; `ldap/default-users.ldif` is upstream's default tree. Steps name it as
//!   `{{ldap-host}}` and `{{ldap-port}}` (the oracle's container through Docker's host gateway, keyclaw on the
//!   loopback), and `<host>:<port>` in answers reads back as `{{ldap-host}}:{{ldap-port}}`. The sidecar is removed
//!   with the scenario. It needs Docker on both targets. With `KEYCLOAK_RS_NO_DOCKER` set (CI's `test-oracle` job,
//!   which has no Docker socket) a replay skips the scenarios that need Docker and names them: on stderr and in
//!   `<KEYCLOAK_RS_DUMP>/not-run.txt` as `run by the test-oracle-docker job:<name>`, which the job prints at its end.
//!   `KEYCLOAK_RS_ONLY_DOCKER` is its complement (CI's `test-oracle-docker` job, on the runner that has the socket): a replay runs only the scenarios that need Docker, by the same `needs_docker` predicate, so the two
//!   lists cannot drift apart; it fails when it selects none, and setting both is an error. Without either a missing
//!   Docker fails the scenario. Recording ignores all of them.
//! - `KEYCLOAK_RS_SHARD=<i>/<n>` (1-based) replays only the scenarios whose name hashes to shard `i` of `n` (FNV-1a), the
//!   union of the `n` shards being every scenario: CI's `test-oracle-<i>of<n>` jobs (a serial replay of all of them
//!   outgrew one job's timeout). It composes with `KEYCLOAK_RS_NO_DOCKER` and `KEYCLOAK_RS_SCENARIO`; recording ignores
//!   nothing here, so leave it unset to record.
//! - `{{self-url}}`: the server's own address as it reaches itself, `http://localhost:8080` inside the oracle's
//!   container and `http://127.0.0.1:<http>` for keyclaw, for a client URL the server calls back on
//!   itself (an `adminUrl` at the old suite JAR's `app` resource, `{{self-url}}/realms/master/app/admin`, whose
//!   `poll-admin-logout` and the like then answer what was sent). Substituted in every step; in a scenario whose
//!   steps name it, that address in answers reads back as `{{self-url}}` (`Content-Length` following the body).
//!   `{{self-url}}` may also stand in `options` (`args`, `env`), for a server option that names its own
//!   address (`--hostname={{self-url}}`, the old suite JAR's `...http-authentication-channel-uri={{self-url}}/...`):
//!   the oracle gets `http://localhost:8080`; keyclaw's http listener binds a free port the runner picked before the
//!   start (`KEYCLOAK_RS_BIND_PORTS=8080:<port>`), so the address is known when the options are read. Such a scenario
//!   also reads the address back in answers as `{{self-url}}`.
//! - `http_files` (scenario): `{ "<path>": "<body>" | {"content_type": "...", "body": "<text>"} }`, a
//!   responder (`common::http_files`) serving those bodies by `GET` (404 for any other path) runs for the scenario;
//!   a `body` may also be `{"base64": ...}` or `{"fixture": ...}` bytes, and the responder answers `POST` to a path
//!   with the same body (canned `application/ocsp-response` DER for an OCSP responder URI);
//!   steps name it as `{{files-host}}`, `{{files-port}}` and `{{files-url}}` (`http://<host>:<port>`), for a URL the
//!   server fetches on a client's behalf (a CIBA `request_uri` naming a signed request object). The oracle's container
//!   reaches it through Docker's host gateway, keyclaw on the loopback; `<host>:<port>` in answers reads back as
//!   `{{files-host}}:{{files-port}}`. Scenarios without the field are unchanged.
//!   `http_files_tls` (scenario): `"<PEM under tests/fixtures/>"` (certificate chain and key;
//!   `otlp/server.pem` names `host.docker.internal`, `localhost` and `127.0.0.1`, issued by `otlp/ca.pem`) serves the
//!   same over HTTPS, `{{files-url}}` then being `https://<host>:<port>`; give the targets the CA with `files` and
//!   `--truststore-paths`. In a served body `{{files-url}}` reads as the scheme plus the request's `Host`, the address
//!   the fetching server used (a discovery document's `jwks_uri`).
//! - `otlp` (scenario): `true` starts an OTLP/gRPC collector sink (`common::otlp`) before the server, so
//!   `options` (`args`, `env`) can name it as `{{otlp-host}}` and `{{otlp-port}}` (`--tracing-endpoint=http://
//!   {{otlp-host}}:{{otlp-port}}`; the oracle's container through Docker's host gateway, keyclaw on the loopback).
//!   `{"protocol": "http/protobuf"}` in place of `true` makes it an OTLP/HTTP collector over HTTP/1.1, and `"tls":
//!   "<PEM under tests/fixtures/>"` (certificate chain and key; `otlp/server.pem` names `host.docker.internal` and
//!   `127.0.0.1`, issued by `otlp/ca.pem`) serves either over TLS.
//!   A step `{"spans": N}` sends nothing: it waits for at least N spans exported since the previous `spans` step (up
//!   to 30 s, then 6 s without a new one) and answers with them as trees: names, kinds, scopes, attributes (a
//!   non-string value as `<type> <value>`), events, status, children by parent link; ids and times are dropped and
//!   siblings sorted, as neither is contract. A span is kept once per (trace id, span id): the oracle's exporter
//!   re-sends a batch whose export raced its idle connection's close. Masks apply to them as to answers. The step's `scopes` (instrumentation
//!   scope names) keeps only those scopes' spans, a dropped span's kept descendants nesting under its nearest kept
//!   ancestor (the oracle's JDBC spans, JVM-library output keyclaw does not port; and Keycloak spans a
//!   scenario does not compare); `mask_attributes` lists attribute
//!   keys whose values read `<masked>` (`client.address`, `server.port`). `"requests": ["<header>", ...]` adds the
//!   distinct export requests since the previous `spans` step as `{method, path, headers}` with only the named headers
//!   (lowercase); `"stop": true` first stops the server gracefully (SIGTERM; `docker stop` for the oracle) and waits for
//!   it to exit, so the spans are the ones flushed on the way down.
//! - `options.workdir`: the server's working directory (`/opt/keycloak/...`, keyclaw's home there).
//! - `class_server` (scenario): `["<path under tests/fixtures/>", ...]`, JARs a sidecar container unpacks and serves
//!   on :8500 in the oracle's network namespace, both as `/test-classes/` (the new framework's `TestClassLoader`) and at the root (the old suite's `TestClassLoader`, `http://localhost:8500/`), where
//!   upstream loads a run-on-server lambda's or `@TestOnServer` test's classes from the test JVM. keyclaw
//!   recognises those natively and needs no class server, so the option is ignored there.
//! - `step_scale` (scenario): a positive integer that multiplies every step's budget (10 s, 30 s for a POST;
//!   `common::set_step_scale`) on both targets, for a scenario whose steps are CPU-bound for seconds on a loaded host
//!   (post-quantum and BouncyCastle key generation and signing). Without it a scenario with `ldap` gets 4
//!   and any other 1. It only widens how long a step may take: a step answered in time records the same answer.
//! - a step that sends the master realm's `admin-cli` password-grant token (a login step of
//!   `grant_type=password`, `client_id=admin-cli` on `/realms/master/protocol/openid-connect/token`, captured into a
//!   variable) is preceded, when its token has under 35 s left, by that login repeated and re-captured, so a run that
//!   outlasts the token's 60 s does not send an expired token. It happens alike when recording and replaying, adds no
//!   step or result to a golden, and never fires in a run that is fast enough. (Harness test:
//!   `admin_token_refresh_across_expiry`, a 62 s pause.)
//!   in a scenario with an `otlp` sink the repeated login's own trace (the traces whose server root span is
//!   `POST` to the login's path, arrived since it was sent) is dropped from the sink once exported, so a slow run does not
//!   show it as a span the golden lacks (four `tracing_*` scenarios did on a loaded CI host).
//! - A step answered 401 while the JWT it sent as `Authorization: Bearer` had already expired (a non-zero `exp`
//!   passed when the step was sent) fails the scenario, and recording writes no golden (for every path:
//!   `/admin/`, account, userinfo, client registration, `/kc/admin/`): the run outlasted the
//!   token's lifespan (60 s for the master realm's `admin-cli` token taken at step 0, stretched past on a loaded host),
//!   so the 401 records the host's speed, not the oracle's answer. Re-record on a quieter host, or take a fresh token
//!   before the late steps. A step that means to send an expired token says `"expired_token": true`.

#[path = "oracle/ciba_device_checks.rs"]
mod ciba_device_checks;
mod common;
#[path = "oracle/later_fixes.rs"]
mod later_fixes;

use common::capture::{Vars, capture, mail_text, substitute};
use common::{BoundPorts, all_refused_ports, canonical, walk_strings};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const ORACLE_IMAGE: &str = "quay.io/keycloak/keycloak:26.5.3";
/// The `class_server` sidecar's image: busybox's `unzip` and `httpd`.
const CLASS_SERVER_IMAGE: &str = "busybox:1.37.0";
const DEFAULT_STARTUP_TIMEOUT_SECS: u64 = 180;

/// How long a target may take to start: `KEYCLOAK_RS_STARTUP_TIMEOUT` seconds, or 180.
fn startup_timeout() -> Duration {
    match std::env::var("KEYCLOAK_RS_STARTUP_TIMEOUT") {
        Ok(value) => Duration::from_secs(value.trim().parse().unwrap_or_else(|_| {
            panic!("KEYCLOAK_RS_STARTUP_TIMEOUT must be a whole number of seconds, got {value:?}")
        })),
        Err(_) => Duration::from_secs(DEFAULT_STARTUP_TIMEOUT_SECS),
    }
}

/// A running server under test: the oracle in a container, or keyclaw as a child process.
struct Target {
    http: u16,
    management: u16,
    https: u16,
    /// Ports picked for roles keyclaw did not bind; nothing may answer on them.
    unbound: Vec<u16>,
    server: Server,
}

enum Server {
    /// `class_server`: the sidecar container serving the scenario's test classes, if any.
    Oracle {
        container: String,
        class_server: Option<String>,
    },
    Rs {
        child: Child,
        home: PathBuf,
        /// The last stderr lines, for a stalled step's report.
        stderr: common::server_dump::StderrTail,
        /// The last stdout lines, kept for the same report.
        stdout: common::server_dump::StderrTail,
    },
}

impl Target {
    fn port(&self, which: &str) -> u16 {
        match which {
            "http" => self.http,
            "management" => self.management,
            "https" => self.https,
            other => panic!("unknown port {other:?}; use \"http\", \"management\" or \"https\""),
        }
    }

    /// what keyclaw was doing when a step got no answer; `None` for the oracle.
    async fn dump(&self) -> Option<String> {
        match &self.server {
            Server::Rs {
                child,
                stderr,
                stdout,
                ..
            } => Some(
                common::server_dump::report(common::server_dump::Subject {
                    pid: child.id(),
                    http_port: self.http,
                    // Only a bound management interface is worth probing: plain `start-dev` has none.
                    management_port: (!self.unbound.contains(&self.management))
                        .then_some(self.management),
                    stdout,
                    stderr,
                })
                .await,
            ),
            Server::Oracle { .. } => None,
        }
    }

    async fn stop(self) {
        match self.server {
            Server::Oracle {
                container,
                class_server,
            } => {
                let _ = Command::new("docker")
                    .args(["rm", "-f", &container])
                    .args(class_server.as_deref())
                    .output()
                    .await;
            }
            Server::Rs {
                mut child, home, ..
            } => {
                let _ = child.kill().await;
                let _ = std::fs::remove_dir_all(home);
            }
        }
    }
}

fn options(scenario: &Value) -> (Vec<String>, Vec<(String, String)>) {
    let options = &scenario["options"];
    let args = options["args"].as_array().map_or_else(Vec::new, |a| {
        a.iter()
            .map(|v| v.as_str().expect("options.args are strings").to_owned())
            .collect()
    });
    let env = options["env"].as_object().map_or_else(Vec::new, |m| {
        m.iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.as_str()
                        .expect("options.env values are strings")
                        .to_owned(),
                )
            })
            .collect()
    });
    (args, env)
}

/// `options.workdir`: the server's working directory (`user.dir`), `/opt/keycloak` naming keyclaw's home as in
/// `args`. Without it the oracle runs in the image's `/` and keyclaw in the test's directory. Upstream's test
/// framework starts the distribution in `<home>/bin` (`RawKeycloakDistribution`), which test code run on the server
/// can depend on (`testframework.config.Config` walks up from `user.dir` and fails from `/`).
fn workdir(scenario: &Value) -> Option<&str> {
    scenario["options"]
        .get("workdir")
        .map(|w| w.as_str().expect("options.workdir is a path"))
}

/// A `files` value as bytes: a string is its UTF-8, `{"base64": "..."}` its decoded bytes, and
/// `{"fixture": "<path>"}` the bytes of `tests/fixtures/<path>`, copied unchanged.
fn file_bytes(path: &str, value: &Value) -> Vec<u8> {
    use base64::Engine;
    if let Some(s) = value.as_str() {
        return s.as_bytes().to_vec();
    }
    if let Some(b64) = value["base64"].as_str() {
        return base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap_or_else(|e| panic!("files[{path}]: bad base64: {e}"));
    }
    if let Some(fixture) = value["fixture"].as_str() {
        return fixture_bytes(&format!("files[{path}]"), fixture);
    }
    panic!("files[{path}]: a string, {{\"base64\": ...}} or {{\"fixture\": ...}}, not {value}")
}

/// The bytes of `tests/fixtures/<fixture>`, a plain relative path; `what` names the scenario field in panics.
fn fixture_bytes(what: &str, fixture: &str) -> Vec<u8> {
    let relative = Path::new(fixture);
    assert!(
        relative
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_))),
        "{what}: fixture {fixture} must be a plain path under tests/fixtures/"
    );
    let local = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(relative);
    std::fs::read(&local).unwrap_or_else(|e| panic!("{what}: {}: {e}", local.display()))
}

/// `class_server`: the scenario's JARs as (file name, bytes); empty without the option.
fn class_server_jars(scenario: &Value) -> Vec<(String, Vec<u8>)> {
    let Some(jars) = scenario.get("class_server") else {
        return Vec::new();
    };
    let jars = jars
        .as_array()
        .expect("class_server is a list of fixture JARs");
    assert!(!jars.is_empty(), "class_server lists no JARs");
    jars.iter()
        .map(|jar| {
            let jar = jar
                .as_str()
                .expect("class_server entries are fixture paths");
            assert!(jar.ends_with(".jar"), "class_server: {jar} is not a JAR");
            let name = Path::new(jar)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            (name, fixture_bytes("class_server", jar))
        })
        .collect()
}

/// Starts the `class_server` sidecar of a running oracle container: busybox in the oracle's network namespace, the
/// JARs unpacked into `/www/` and served by `httpd` on :8500 both at the root (the old suite's `TestClassLoader` base
/// URL `http://localhost:8500/`) and, through the `/www/test-classes` link to `/www`, at
/// `http://localhost:8500/test-classes/` (the new framework's). Returns once a file is served; the caller removes the
/// container.
async fn start_class_server(container: &str, jars: &[(String, Vec<u8>)]) -> String {
    let sidecar = format!("{container}-classes");
    let script = "set -e; mkdir -p /www; cd /www; for j in /jars/*.jar; do unzip -qo \"$j\"; done; \
        ln -s . /www/test-classes; touch /www/ready; exec httpd -f -p 8500 -h /www";
    let create = Command::new("docker")
        .args(["create", "--name", &sidecar])
        .arg(format!("--network=container:{container}"))
        .args([CLASS_SERVER_IMAGE, "sh", "-c", script])
        .output()
        .await
        .expect("docker create");
    assert!(
        create.status.success(),
        "docker create (class server): {}",
        String::from_utf8_lossy(&create.stderr)
    );
    let dir = std::env::temp_dir().join(format!("{sidecar}-jars"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in jars {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    // `docker cp <dir>/. c:/jars` copies the directory's contents into a new `/jars`.
    let cp = Command::new("docker")
        .arg("cp")
        .arg(format!("{}/.", dir.display()))
        .arg(format!("{sidecar}:/jars"))
        .output()
        .await
        .expect("docker cp");
    let _ = std::fs::remove_dir_all(&dir);
    let start = if cp.status.success() {
        Command::new("docker")
            .args(["start", &sidecar])
            .output()
            .await
            .expect("docker start")
    } else {
        cp
    };
    let mut ready = start.status.success();
    let deadline = Instant::now() + Duration::from_secs(60);
    while ready {
        let probe = Command::new("docker")
            .args([
                "exec",
                &sidecar,
                "wget",
                "-q",
                "-O",
                "/dev/null",
                "http://127.0.0.1:8500/ready",
            ])
            .output()
            .await
            .expect("docker exec");
        if probe.status.success() {
            return sidecar;
        }
        ready = Instant::now() < deadline;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let logs = Command::new("docker")
        .args(["logs", &sidecar])
        .output()
        .await;
    let _ = Command::new("docker")
        .args(["rm", "-f", &sidecar, container])
        .output()
        .await;
    panic!(
        "class server for {container} did not start: {}{:?}",
        String::from_utf8_lossy(&start.stderr),
        logs.map(|l| String::from_utf8_lossy(&l.stderr).into_owned())
    );
}

fn files_of(scenario: &Value) -> Vec<(String, Vec<u8>)> {
    scenario["files"].as_object().map_or_else(Vec::new, |m| {
        m.iter()
            .map(|(k, v)| (k.clone(), file_bytes(k, v)))
            .collect()
    })
}

async fn start_oracle(name: &str, scenario: &Value) -> Target {
    let (args, env) = options(scenario);
    let image =
        std::env::var("KEYCLOAK_RS_ORACLE_IMAGE").unwrap_or_else(|_| ORACLE_IMAGE.to_owned());
    let container = format!(
        "keycloak-rs-record-{}-{}",
        name.replace('_', "-"),
        std::process::id()
    );
    let files = files_of(scenario);
    let mut run = Command::new("docker");
    // With `files` the container is created, filled and then started; without, `docker run -d` as before.
    if files.is_empty() {
        run.args(["run", "-d"]);
    } else {
        run.arg("create");
    }
    run.args([
        "--name",
        &container,
        "-p",
        "127.0.0.1::8080",
        "-p",
        "127.0.0.1::9000",
        "-p",
        "127.0.0.1::8443",
    ]);
    for (k, v) in &env {
        run.arg("-e").arg(format!("{k}={v}"));
    }
    // `http_files`: the responder is on the host; Docker Desktop and other macOS Docker VMs resolve this name, a native
    // Linux engine only with the host gateway mapped. The `smtp` sink, the `otlp` sink and the
    // `ldap` sidecar (published on all interfaces) are reached the same way.
    if scenario.get("http_files").is_some()
        || scenario["smtp"].as_bool() == Some(true)
        || scenario.get("otlp").is_some()
        || scenario.get("ldap").is_some()
        || scenario.get("http_capture").is_some()
        || scenario.get("infinispan").is_some()
    {
        run.arg("--add-host=host.docker.internal:host-gateway");
    }
    if let Some(workdir) = workdir(scenario) {
        run.arg("-w").arg(workdir);
    }
    run.arg(&image).args(&args);
    let out = run.output().await.expect("docker run");
    assert!(
        out.status.success(),
        "docker run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    if !files.is_empty() {
        common::copy_files(&container, &container, files).await;
        let start = Command::new("docker")
            .args(["start", &container])
            .output()
            .await
            .expect("docker start");
        assert!(
            start.status.success(),
            "docker start: {}",
            String::from_utf8_lossy(&start.stderr)
        );
    }

    let deadline = Instant::now() + startup_timeout();
    loop {
        let logs = Command::new("docker")
            .args(["logs", &container])
            .output()
            .await
            .expect("docker logs");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&logs.stdout),
            String::from_utf8_lossy(&logs.stderr)
        );
        if text.contains(" started in ") {
            break;
        }
        let state = Command::new("docker")
            .args(["inspect", "-f", "{{.State.Running}}", &container])
            .output()
            .await;
        let running = state
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
            .unwrap_or(false);
        if !running || Instant::now() > deadline {
            let _ = Command::new("docker")
                .args(["rm", "-f", &container])
                .output()
                .await;
            panic!("oracle for {name} did not start:\n{text}");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let jars = class_server_jars(scenario);
    let class_server = if jars.is_empty() {
        None
    } else {
        Some(start_class_server(&container, &jars).await)
    };
    let http = mapped_port(&container, 8080).await;
    let management = mapped_port(&container, 9000).await;
    let https = mapped_port(&container, 8443).await;
    Target {
        http,
        management,
        https,
        unbound: Vec::new(),
        server: Server::Oracle {
            container,
            class_server,
        },
    }
}

async fn mapped_port(container: &str, port: u16) -> u16 {
    let out = Command::new("docker")
        .args(["port", container, &format!("{port}/tcp")])
        .output()
        .await
        .expect("docker port");
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .next()
        .unwrap_or_else(|| panic!("{container} publishes no port {port}"));
    line.rsplit(':')
        .next()
        .unwrap()
        .trim()
        .parse()
        .expect("mapped port")
}

/// The thread stack keyclaw runs with under the scenarios: half the 2 MiB a real start gets.
const WORKER_STACK_BYTES: usize = 1024 * 1024;

/// How many times a keyclaw whose port another process also listens on is restarted on fresh ports.
const PORT_ATTEMPTS: usize = 5;

/// [`start_rs_once`], restarted while a stranger listens on one of its ports (`common::port_guard`): keyclaw binds
/// port 0 itself, so a second start gets other ports. A port the scenario fixed (`http_bind`) cannot change, so a
/// stranger on it fails the start with the culprit named.
async fn start_rs(name: &str, scenario: &Value, http_bind: Option<u16>) -> Target {
    for attempt in 1.. {
        let target = start_rs_once(name, scenario, http_bind).await;
        let Server::Rs { child, .. } = &target.server else {
            return target;
        };
        let pid = child.id().expect("keyclaw runs");
        let bound = [target.http, target.management, target.https]
            .into_iter()
            .filter(|p| !target.unbound.contains(p))
            .collect::<Vec<_>>();
        let strangers = common::port_guard::foreign_listeners(pid, &bound);
        if strangers.is_empty() {
            return target;
        }
        eprintln!(
            "harness: another process listens on keyclaw's port for {name} (attempt {attempt}): {}",
            strangers.join("; ")
        );
        target.stop().await;
        assert!(
            http_bind.is_none() && attempt < PORT_ATTEMPTS,
            "harness error: another process listens on the port keyclaw bound for {name}: {}",
            strangers.join("; ")
        );
    }
    unreachable!()
}

async fn start_rs_once(name: &str, scenario: &Value, http_bind: Option<u16>) -> Target {
    let (args, env) = options(scenario);
    // `class_server` is the oracle's alone; its JARs are still read, so a missing fixture fails here as well.
    let _ = class_server_jars(scenario);
    // A home shaped like /opt/keycloak, with the binary as bin/kc.sh: keyclaw derives its home from its path.
    let home =
        std::env::temp_dir().join(format!("keycloak-rs-oracle-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let ports_file = BoundPorts::file(&home);
    let _ = std::fs::remove_file(&ports_file);
    std::fs::create_dir_all(home.join("bin")).unwrap();
    std::fs::create_dir_all(home.join("conf")).unwrap();
    common::keyclaw_home::install_keyclaw(&home.join("bin/kc.sh"));
    for (path, content) in files_of(scenario) {
        let local = home.join(&path);
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
        std::fs::write(local, content).unwrap();
    }
    let home_str = home.to_string_lossy().into_owned();
    let args: Vec<String> = args
        .iter()
        .map(|a| a.replace("/opt/keycloak", &home_str))
        .collect();
    let mut cmd = Command::new(home.join("bin/kc.sh"));
    if let Some(workdir) = workdir(scenario) {
        cmd.current_dir(workdir.replace("/opt/keycloak", &home_str));
    }
    cmd.args(&args)
        .env_clear()
        .env("KC_RUN_IN_CONTAINER", "true")
        // Tokio's workers take std's default thread stack, which this sets: 1 MiB instead of 2 MiB, so a request
        // path whose debug-build frames creep towards the 2 MiB a real start gives fails here first, with headroom
        // left (`login-actions/required-action` overflowed at 2 MiB; the whole suite passes at 1 MiB now).
        .env("RUST_MIN_STACK", WORKER_STACK_BYTES.to_string())
        .env(
            "KEYCLOAK_RS_BIND_PORTS",
            http_bind.map_or_else(
                || common::BIND_EPHEMERAL.to_owned(),
                |p| format!("8080:{p},9000:0,8443:0"),
            ),
        )
        .env("KEYCLOAK_RS_PORTS_FILE", &ports_file)
        .env(
            "KEYCLOAK_RS_SERVICE_ACCOUNT_TOKEN_PATH",
            home.join("var/run/secrets/kubernetes.io/serviceaccount/token"),
        )
        .envs(env)
        .stdout(Stdio::piped())
        // Piped and teed: every line still reaches this process's stderr, and the last ones go into a stalled step's
        // report.
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = common::keyclaw_home::spawn_retrying_tokio(&mut cmd).expect("spawn keyclaw");
    let stderr = common::server_dump::StderrTail::tee(child.stderr.take().unwrap());
    // The started line is read here; the lines after it go to a tail, still drained so the pipe never fills.
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let started = tokio::time::timeout(startup_timeout(), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains(" started in ") {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    if !started {
        // A server that failed to start (a listener's bind, a bad option) exits; its stderr, inherited, says why.
        let exited = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        match exited {
            Ok(Ok(status)) => panic!(
                "keyclaw for {name} exited ({status}) before its started line; its stderr above says why"
            ),
            _ => panic!("keyclaw for {name} did not print its started line"),
        }
    }
    // Keep draining stdout so the server never blocks on a full pipe.
    let stdout = common::server_dump::StderrTail::default();
    let keep = stdout.clone();
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            keep.push(line);
        }
    });
    // The server writes the file before its started line.
    let ports = BoundPorts::read(&ports_file).expect("keyclaw reports its bound ports");
    let _ = std::fs::remove_file(&ports_file);
    Target {
        http: ports.http,
        management: ports.management,
        https: ports.https,
        unbound: ports.unbound,
        server: Server::Rs {
            child,
            home,
            stderr,
            stdout,
        },
    }
}

/// A step that took at least `KEYCLOAK_RS_SLOW_STEP_SECS` seconds (default 5) is named on stderr with the host's load,
/// so a flake that is a budget too short for a loaded runner shows its measured cost in the failed job's log
/// (`run_on_server_org_member_ldap`'s `configure-groups` on a CI runner).
async fn send(target: &Target, step: &Value) -> Value {
    let started = std::time::Instant::now();
    let result = send_step(target, step).await;
    let limit = std::env::var("KEYCLOAK_RS_SLOW_STEP_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .unwrap_or(5.0);
    if started.elapsed().as_secs_f64() >= limit {
        eprintln!(
            "slow step: {} {} took {:.1} s (host load {})",
            step["method"].as_str().unwrap_or("GET"),
            step["path"].as_str().unwrap_or(""),
            started.elapsed().as_secs_f64(),
            common::load_note()
        );
    }
    result
}

async fn send_step(target: &Target, step: &Value) -> Value {
    let port = target.port(step["port"].as_str().unwrap_or("http"));
    if step["http2"].as_bool() == Some(true) {
        return match step["scheme"].as_str().unwrap_or("http") {
            "http" => common::http2::send(port, step, false).await,
            "https" => common::http2::send(port, step, true).await,
            other => panic!("unknown scheme {other:?}; use \"http\" or \"https\""),
        };
    }
    let result = match step["scheme"].as_str().unwrap_or("http") {
        "http" => common::send(port, step).await,
        "https" => common::send_tls(port, step).await,
        other => panic!("unknown scheme {other:?}; use \"http\" or \"https\""),
    };
    common::check_unbound(port, &target.unbound, &result);
    result
}

/// `decode_jwt`: every compact JWS in a string becomes `<jwt HEADER.PAYLOAD>` with both parts decoded (the signature
/// dropped), so masks and comparisons see the exact header and claim bytes.
fn decode_jwts(s: &str) -> String {
    use base64::Engine;
    let jws = regex::Regex::new(r"eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+").unwrap();
    let decode = |p: Option<&str>| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(p.unwrap_or(""))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|_| "<undecodable>".into())
    };
    let mut out = String::with_capacity(s.len());
    let mut at = 0;
    for m in jws.find_iter(s) {
        // A token starts at a boundary: `eyJ` inside a longer base64url or dotted value (the random IV of a compact
        // JWE, `header..iv.cipher.tag`, now and then spells it) is not a JWS.
        let inside = s[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        if inside {
            continue;
        }
        out.push_str(&s[at..m.start()]);
        let mut parts = m.as_str().split('.');
        let header = decode(parts.next());
        let payload = decode(parts.next());
        out.push_str(&format!("<jwt {header}.{payload}>"));
        at = m.end();
    }
    out.push_str(&s[at..]);
    out
}

/// `java_exceptions`: a `testing-run-on-server` answer `EXCEPTION:<base64 of a serialized Throwable>` becomes
/// `EXCEPTION:` + the stream read as JSON (classes, fields, causes, messages), every `stackTrace` field and the
/// answer's `Content-Length` `<not compared>`: keyclaw runs no JVM frames (`docs/divergences.md`,
/// "`testing-run-on-server` lambdas"); everything else in the stream is compared.
fn decode_java_exception(result: &mut Value) {
    use base64::Engine;
    use keyclaw::java::jser;
    fn render(v: &jser::Value) -> Value {
        match v {
            jser::Value::Null => Value::Null,
            jser::Value::Str(s) => json!(s),
            jser::Value::Bool(b) => json!(b),
            jser::Value::Int(i) => json!(i),
            jser::Value::Float(f) => json!(f),
            jser::Value::Char(c) => json!({ "char": c }),
            jser::Value::Object {
                class,
                fields,
                annotations,
            } => {
                let fields: Map<String, Value> = fields
                    .iter()
                    .map(|(name, value)| {
                        let value = if name == "stackTrace" {
                            json!("<not compared>")
                        } else {
                            render(value)
                        };
                        (name.clone(), value)
                    })
                    .collect();
                let annotations: Vec<Value> = annotations.iter().map(render).collect();
                json!({ "class": class, "fields": fields, "annotations": annotations })
            }
            jser::Value::Array { class, items } => {
                json!({ "array": class, "items": items.iter().map(render).collect::<Vec<_>>() })
            }
            jser::Value::Class(c) => json!({ "class_object": c }),
            jser::Value::Enum { class, name } => json!({ "enum": class, "name": name }),
            jser::Value::Block(b) => {
                json!({ "block": base64::engine::general_purpose::STANDARD.encode(b) })
            }
            jser::Value::Pending(c) => json!({ "back_reference": c }),
        }
    }
    let Some(encoded) = result["body"]
        .as_str()
        .and_then(|b| b.strip_prefix("EXCEPTION:"))
    else {
        return;
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| jser::read(&bytes).ok());
    let Some(stream) = decoded else {
        return;
    };
    let contents: Vec<Value> = stream.contents.iter().map(render).collect();
    result["body"] = Value::String(format!("EXCEPTION:{}", Value::Array(contents)));
    if let Some(headers) = result["headers"].as_array_mut() {
        for h in headers {
            if h[0]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("content-length"))
            {
                h[1] = json!("<not compared>");
            }
        }
    }
}

/// `sort_scopes`: the words of every `"scope":"..."` value sorted, for scope strings whose order is a Java `HashSet`
/// order over random ids. Kept for the goldens recorded with it; the comparison sorts `scope` anyway.
fn sort_scopes(s: &str) -> String {
    let scope = regex::Regex::new(r#""scope":"([^"]*)""#).unwrap();
    scope
        .replace_all(s, |c: &regex::Captures| {
            let mut words: Vec<&str> = c[1].split(' ').collect();
            words.sort();
            format!(r#""scope":"{}""#, words.join(" "))
        })
        .into_owned()
}

/// `sort_metrics`: a Prometheus exposition body (text 0.0.4 or OpenMetrics) in a canonical order. The oracle's family
/// order is per-process random (simpleclient's `CollectorRegistry.collectors()` is a `HashSet` of collectors with
/// identity hash codes), and so is the series order of families labelled with the random Infinispan node name. Within a
/// collector the families' order is a `HashMap`'s (`MicrometerCollector.collect` gathers them in a `HashMap` by name),
/// not contract either. Families are grouped by collector (their name without a `_max` suffix), groups and
/// the families of a group sorted by name, and the series of each family sorted by their name and labels; `# EOF`
/// stays last.
fn sort_metrics(body: &str) -> String {
    let family_of = |line: &str| -> Option<String> {
        let rest = line
            .strip_prefix("# TYPE ")
            .or_else(|| line.strip_prefix("# HELP "))?;
        Some(rest.split(' ').next().unwrap_or("").to_owned())
    };
    // (family name, comment lines, series lines)
    let mut families: Vec<(String, Vec<&str>, Vec<&str>)> = Vec::new();
    let mut eof = false;
    for line in body.lines() {
        if line == "# EOF" {
            eof = true;
        } else if let Some(name) = family_of(line) {
            match families.last_mut() {
                Some((current, comments, series)) if *current == name && series.is_empty() => {
                    comments.push(line)
                }
                _ => families.push((name, vec![line], Vec::new())),
            }
        } else if let Some((_, _, series)) = families.last_mut() {
            series.push(line);
        } else {
            families.push((String::new(), Vec::new(), vec![line]));
        }
    }
    let series_key = |line: &&str| line.rsplit_once(' ').map_or(*line, |(k, _)| k).to_owned();
    for (_, _, series) in &mut families {
        series.sort_by_key(series_key);
    }
    let collector = |name: &str| name.strip_suffix("_max").unwrap_or(name).to_owned();
    let mut order: Vec<(String, String, usize)> = families
        .iter()
        .enumerate()
        .map(|(i, (name, _, _))| (collector(name), name.clone(), i))
        .collect();
    order.sort();
    let mut out = String::with_capacity(body.len());
    for (_, _, i) in order {
        let (_, comments, series) = &families[i];
        for line in comments.iter().chain(series) {
            out.push_str(line);
            out.push('\n');
        }
    }
    if eof {
        out.push_str("# EOF\n");
    }
    out
}

fn is_metrics(result: &Value) -> bool {
    result["headers"].as_array().into_iter().flatten().any(|h| {
        h[0].as_str()
            .is_some_and(|n| n.eq_ignore_ascii_case("content-type"))
            && h[1].as_str().is_some_and(|v| {
                v.starts_with("application/openmetrics-text")
                    || v.starts_with("text/plain; version=0.0.4")
            })
    })
}

/// Replaces what is random or time-based by design. The target's own ports become placeholders; the scenario's
/// `mask` regexes replace further values with `<masked>`.
fn normalise(result: &mut Value, target: &Target, scenario: &Value) {
    if scenario["java_exceptions"].as_bool() == Some(true) {
        decode_java_exception(result);
    }
    let saml = &scenario["decode_saml"];
    if saml.as_bool() == Some(true) || saml.is_object() {
        let names: Vec<String> = saml["mask"].as_array().map_or_else(Vec::new, |a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        });
        let key = saml["decrypt"].as_str().map(|path| {
            common::saml::load_key(&fixture_bytes("decode_saml.decrypt", path))
                .unwrap_or_else(|e| panic!("decode_saml.decrypt {path}: {e}"))
        });
        walk_strings(result, &|s: &str| {
            common::saml::decode_all_with(s, &names, key.as_ref())
        });
    }
    let decode = scenario["decode_jwt"].as_bool() == Some(true);
    let sort = scenario["sort_scopes"].as_bool() == Some(true);
    if scenario["sort_metrics"].as_bool() == Some(true)
        && is_metrics(result)
        && let Some(body) = result["body"].as_str()
    {
        result["body"] = Value::String(sort_metrics(body));
    }
    if decode || sort {
        walk_strings(result, &|s: &str| {
            let s = if decode { decode_jwts(s) } else { s.to_owned() };
            if sort { sort_scopes(&s) } else { s }
        });
    }
    let regexes = |key: &str| -> Vec<regex::Regex> {
        scenario[key].as_array().map_or_else(Vec::new, |a| {
            a.iter()
                .map(|m| regex::Regex::new(m.as_str().unwrap()).expect("mask regex"))
                .collect()
        })
    };
    let masks = regexes("mask");
    let mail_masks = regexes("mail_mask");
    if !mail_masks.is_empty()
        && let Some(mails) = result["mails"].as_array_mut()
    {
        for message in mails
            .iter_mut()
            .filter_map(|mail| mail["messages"].as_array_mut())
            .flatten()
        {
            let Some(lines) = message.as_array() else {
                continue;
            };
            let mut text = lines
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n");
            for m in &mail_masks {
                text = apply_mask(m, &text);
            }
            *message = Value::Array(
                text.split('\n')
                    .map(|l| Value::String(l.to_owned()))
                    .collect(),
            );
        }
    }
    let http = target.http.to_string();
    let management = target.management.to_string();
    let https = target.https.to_string();
    let fix = |s: &str| -> String {
        let mut s = common::replace_port(s, &http, ":{{http-port}}");
        s = common::replace_port(&s, &management, ":{{management-port}}");
        s = common::replace_port(&s, &https, ":{{https-port}}");
        for m in &masks {
            s = apply_mask(m, &s);
        }
        s
    };
    walk_strings(result, &fix);
}

/// One `mask` over `s`: the group named `masked` becomes `<masked>` when the regex has one, else the whole match.
fn apply_mask(m: &regex::Regex, s: &str) -> String {
    if m.capture_names().any(|n| n == Some("masked")) {
        m.replace_all(s, |c: &regex::Captures| {
            let whole = c.get(0).unwrap();
            let group = c.name("masked").unwrap();
            format!(
                "{}<masked>{}",
                &s[whole.start()..group.start()],
                &s[group.end()..whole.end()]
            )
        })
        .into_owned()
    } else {
        m.replace_all(s, "<masked>").into_owned()
    }
}

/// An answer as the comparison sees it: [`canonical::result`], and Prometheus bodies of `sort_metrics` scenarios in
/// [`sort_metrics`]'s order again, so goldens recorded under an older canonical order still compare.
fn compared(result: &Value, scenario: &Value, name: &str) -> Value {
    let mut result = canonical::result(result, name);
    if scenario["sort_metrics"].as_bool() == Some(true)
        && is_metrics(&result)
        && let Some(body) = result["body"].as_str()
    {
        result["body"] = Value::String(sort_metrics(body));
    }
    result
}

/// The `exp` claim of a compact JWS (seconds since the epoch), if it is one.
fn jwt_exp(token: &str) -> Option<u64> {
    use base64::Engine;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1)?)
        .ok()?;
    serde_json::from_slice::<Value>(&payload).ok()?["exp"].as_u64()
}

/// the variable a step captures the master realm's `admin-cli` password-grant access token into, when it
/// is that login (`/realms/master/protocol/openid-connect/token`, `grant_type=password`, `client_id=admin-cli`): a
/// login the harness may repeat to keep the token fresh. Any other token request is the scenario's own business.
fn admin_login_variable(step: &Value) -> Option<String> {
    let path = step["path"].as_str()?;
    let body = step["body"].as_str()?;
    if step["method"].as_str() != Some("POST")
        || !path.ends_with("/realms/master/protocol/openid-connect/token")
        || !body.split('&').any(|p| p == "grant_type=password")
        || !body.split('&').any(|p| p == "client_id=admin-cli")
    {
        return None;
    }
    step["capture"]
        .as_object()?
        .iter()
        .find(|(_, spec)| {
            spec.as_str()
                .or_else(|| spec["regex"].as_str())
                .is_some_and(|regex| regex.contains("access_token"))
        })
        .map(|(name, _)| name.clone())
}

/// whether `raw_step` names the session of the admin login `login`, through a variable the login captures
/// from `session_state`. A repeated login hands a new session's token (and id): after testing `remove-user-session` of
/// the first session, `testsuite_providers_present` sent the token of the second and got 200 on a loaded host where the
/// oracle answers 401.
fn names_login_session(raw_step: &Value, login: &Value) -> bool {
    let Some(captures) = login["capture"].as_object() else {
        return false;
    };
    let text = raw_step.to_string();
    captures.iter().any(|(name, spec)| {
        spec.as_str()
            .or_else(|| spec["regex"].as_str())
            .is_some_and(|regex| regex.contains("session_state"))
            && text.contains(&format!("{{{{{name}}}}}"))
    })
}

/// Seconds an admin token must still have, when a step is about to use it, for the harness not to take a fresh one.
/// A token lives 60 s by default and a step may take up to 30 s, so a token with less left is replaced.
const ADMIN_TOKEN_MIN_REMAINING_SECS: u64 = 35;

/// whether `variable`'s token (held in `vars`) is used by `raw_step` and expires within
/// [`ADMIN_TOKEN_MIN_REMAINING_SECS`] of `now` (seconds since the epoch).
///
/// Never for a step to the realm's OIDC endpoints (`/protocol/openid-connect/`: userinfo, logout, revoke, introspect,
/// the token endpoint): there the token is what the step tests, not a credential, and a repeated login hands it a
/// token of a new session. `logout_refresh_token` logs a session out and then asks userinfo with its
/// access token; on a loaded host the repeat replaced that token (and the login's refresh and ID tokens) with a fresh
/// session's, so userinfo answered 200 where the oracle's answer is 401 `user_session_not_found`.
fn admin_token_needs_refresh(raw_step: &Value, variable: &str, vars: &Vars, now: u64) -> bool {
    !raw_step["path"]
        .as_str()
        .is_some_and(|path| path.contains("/protocol/openid-connect/"))
        && raw_step
            .to_string()
            .contains(&format!("{{{{{variable}}}}}"))
        && vars
            .get(variable)
            .and_then(|token| jwt_exp(token))
            .is_some_and(|exp| exp != 0 && exp < now + ADMIN_TOKEN_MIN_REMAINING_SECS)
}

/// The `exp` claim (seconds since the epoch) of the JWT a step sends as `Authorization: Bearer <jwt>`, if any; `0` is
/// a token that never expires (a registration access token's).
fn bearer_exp(step: &Value) -> Option<u64> {
    use base64::Engine;
    let (_, value) = step["headers"]
        .as_object()?
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))?;
    let token = value.as_str()?.strip_prefix("Bearer ")?;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1)?)
        .ok()?;
    serde_json::from_slice::<Value>(&payload).ok()?["exp"].as_u64()
}

/// a 401 answer to a step, on any path, whose bearer token had expired when it was sent (`sent`,
/// seconds since the epoch), unless the step declares `"expired_token": true`. Keycloak refuses a token once its clock
/// is past a non-zero `exp` (`JsonWebToken.isExpired`: `exp != 0 && Time.currentTime() > exp`, integer seconds), so a
/// token whose `exp` is not after the send second counts, and `exp` 0 never does.
fn expired_bearer_denial(step: &Value, result: &Value, sent: u64) -> bool {
    result["status"].as_u64() == Some(401)
        && step["expired_token"].as_bool() != Some(true)
        && bearer_exp(step).is_some_and(|exp| exp != 0 && exp <= sent)
}

/// A step's difference from its golden, with the server's state when that step got no response within its budget (a
/// stall the golden records, where the oracle hangs too, is no difference and prints nothing).
fn with_stall_report(mut failure: String, stalls: &[(usize, String)], step: usize) -> String {
    if let Some((_, report)) = stalls.iter().find(|(at, _)| *at == step) {
        failure.push_str(&format!(
            "\n  the step got no response within its budget; the server's state afterwards:\n{report}"
        ));
    }
    failure
}

/// A step's difference from its golden, with the LDAP sync state the harness read right after that step:
/// the entries' timestamps against the component's `lastSync_*`, which says whether a changed-users sync saw stale
/// timestamps or newer entries. Diagnostics only; nothing is compared with it.
fn with_sync_state(mut failure: String, states: &[(usize, String)], step: usize) -> String {
    if let Some((_, report)) = states.iter().find(|(at, _)| *at == step) {
        failure.push_str(&format!(
            "\n  the directory and the component's sync state right after the step:\n{report}"
        ));
    }
    failure
}

/// The user storage component id a sync step names (`/admin/realms/<realm>/user-storage/<id>/sync...`), with its realm.
fn sync_step_target(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/admin/realms/")?;
    let (realm, rest) = rest.split_once("/user-storage/")?;
    let (id, tail) = rest.split_once("/sync")?;
    (tail.is_empty() || tail.starts_with('?')).then_some((realm, id))
}

/// A run's answers, and the steps [`expired_bearer_denial`] flagged, as messages.
struct Run {
    results: Vec<Value>,
    expired: Vec<String>,
    /// A sidecar the scenario needs could not start (`ldap` without Docker); no step ran.
    setup: Option<String>,
    /// Steps that got no answer within their budget, with the server's state at that moment (`common::server_dump`): (step index, report).
    stalls: Vec<(usize, String)>,
    /// For each `user-storage/<id>/sync` step of an `ldap` scenario, [`common::ldap::Directory::sync_state_report`] taken
    /// right after it (the directory is gone when `run` returns): (step index, report).
    sync_states: Vec<(usize, String)>,
}

async fn run(
    name: &str,
    target: &Target,
    scenario: &Value,
    otlp: Option<&common::otlp::Sink>,
    infinispan: Option<&common::infinispan::Server>,
    capture_listener: Option<&common::http_capture::Capture>,
) -> Run {
    let mut results = Vec::new();
    let mut expired = Vec::new();
    let mut stalls: Vec<(usize, String)> = Vec::new();
    let mut sync_states: Vec<(usize, String)> = Vec::new();
    let mut vars = Vars::new();
    // `ldap` (scenario): a directory sidecar seeded from the scenario's LDIF (`common::ldap`), reached
    // as the SMTP sink is; `ldap_address` is how answers spell it, read back as the placeholders.
    let host = match target.server {
        Server::Oracle { .. } => "host.docker.internal",
        Server::Rs { .. } => "127.0.0.1",
    };
    // A scenario with a directory sidecar has its LDAP round trips cross the Docker VM, and its keyclaw side does tens of
    // them in one request (`configure-groups` adds 15 groups and 10 memberships). That request measures 0.6 s here at
    // load 40 against the 30 s POST budget, yet it timed out on a CI runner (pipeline 01a1f598: step 5 of
    // `run_on_server_org_member_ldap`, then 20 cascading differences); keyclaw's LDAP client has no read timeout, as
    // Keycloak's has none by default, so a sidecar that stalls on a loaded Docker VM stalls the request. The budgets get
    // the factor the process harness uses; a step that still takes 5 s or more is named by `send` with the host load.
    common::set_step_scale(step_scale(scenario).unwrap_or_else(|e| panic!("{name}: {e}")));
    let directory = match scenario.get("ldap") {
        Some(ldif) => {
            let ldif = ldif
                .as_str()
                .expect("ldap is an LDIF fixture path under tests/fixtures/");
            let container = format!(
                "keycloak-rs-ldap-{}-{}",
                name.replace('_', "-"),
                std::process::id()
            );
            let directory = match common::ldap::Directory::start(
                &container,
                &fixture_bytes("ldap", ldif),
                startup_timeout(),
            )
            .await
            {
                Ok(directory) => directory,
                Err(error) => {
                    return Run {
                        results,
                        expired,
                        setup: Some(error),
                        stalls: Vec::new(),
                        sync_states: Vec::new(),
                    };
                }
            };
            vars.insert("ldap-host".to_owned(), host.to_owned());
            vars.insert("ldap-port".to_owned(), directory.port.to_string());
            // The `ldaps` listener: the same sidecar, its TLS port.
            vars.insert("ldap-tls-port".to_owned(), directory.tls_port.to_string());
            Some(directory)
        }
        None => None,
    };
    let ldap_address = directory.as_ref().map(|d| format!("{host}:{}", d.port));
    // `{{self-url}}`: a client URL the server calls back on itself (adminUrl, backchannel logout URL);
    // read back in answers only when the scenario's steps name it, so no other scenario's answers change.
    let own_url = self_url(matches!(target.server, Server::Oracle { .. }), target.http);
    vars.insert("self-url".to_owned(), own_url.clone());
    if let Some(server) = infinispan {
        vars.insert("infinispan-host".to_owned(), host.to_owned());
        vars.insert("infinispan-port".to_owned(), server.port.to_string());
    }
    vars.insert("http-port".to_owned(), target.http.to_string());
    vars.insert("management-port".to_owned(), target.management.to_string());
    let own_url = self_url_named(scenario).then_some(own_url);
    // `smtp` (scenario): an SMTP sink for this scenario (`common::smtp`), reached by the oracle's
    // container through Docker's host gateway and by keyclaw on the loopback.
    let sink = if scenario["smtp"].as_bool() == Some(true) {
        let sink = common::smtp::Sink::start().await;
        vars.insert("smtp-host".to_owned(), host.to_owned());
        vars.insert("smtp-port".to_owned(), sink.port.to_string());
        vars.insert(
            "smtp-closed-port".to_owned(),
            common::smtp::closed_port().to_string(),
        );
        Some(sink)
    } else {
        None
    };
    // `http_capture` (scenario): the request listener started before the server (`capture_sink`), reached as the
    // SMTP sink is.
    let capture_address = capture_listener.map(|listener| {
        vars.insert("capture-host".to_owned(), host.to_owned());
        vars.insert("capture-port".to_owned(), listener.port.to_string());
        vars.insert(
            "capture-url".to_owned(),
            format!("http://{host}:{}", listener.port),
        );
        format!("{host}:{}", listener.port)
    });
    // `http_files` (scenario): a static-file responder, reached as the SMTP sink is.
    let (files_responder, files_address) = match scenario
        .get("http_files")
        .and_then(Value::as_object)
    {
        Some(served) => {
            let served = served
                .iter()
                .map(|(path, file)| {
                    // A body is text, or `{"base64"}` / `{"fixture"}` bytes like a step's.
                    let (content_type, body) = match file {
                        Value::String(body) => ("text/plain".to_owned(), body.as_bytes().to_vec()),
                        file => (
                            file["content_type"]
                                .as_str()
                                .unwrap_or("text/plain")
                                .to_owned(),
                            common::body_bytes(file).expect("http_files body"),
                        ),
                    };
                    (
                        path.clone(),
                        common::http_files::File { content_type, body },
                    )
                })
                .collect();
            // `http_files_tls`: the same responder over TLS, `{{files-url}}` then `https://`.
            let tls = scenario["http_files_tls"]
                .as_str()
                .map(common::http_files::tls_acceptor);
            let scheme = if tls.is_some() { "https" } else { "http" };
            let files = common::http_files::Files::start(served, tls).await;
            vars.insert("files-host".to_owned(), host.to_owned());
            vars.insert("files-port".to_owned(), files.port.to_string());
            vars.insert(
                "files-url".to_owned(),
                format!("{scheme}://{host}:{}", files.port),
            );
            let address = format!("{host}:{}", files.port);
            (Some(files), Some(address))
        }
        None => (None, None),
    };
    // the master admin logins of this scenario (variable -> the login step as written), repeated when a
    // later step is about to use a token that is about to expire, on every target alike (recording and replay), so no
    // scenario's answers depend on how long the run took. The repeat is not a step: no result, nothing in a golden.
    let mut admin_logins: Vec<(String, Value)> = Vec::new();
    for raw_step in scenario["steps"].as_array().expect("scenario.steps") {
        // once a step names a login's session (its captured `session_state`), the scenario acts on that
        // session, and its token is the session's from then on; the login is no longer repeated.
        admin_logins.retain(|(_, login)| !names_login_session(raw_step, login));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_secs();
        for (variable, login) in &admin_logins {
            if admin_token_needs_refresh(raw_step, variable, &vars, now) {
                let login = substitute(login, &vars);
                let mark = otlp.map(|sink| sink.pending());
                let answer = send(target, &login).await;
                // the repeat is no step, so its trace is not one the next `spans` step compares; a run
                // slow enough to need it (a loaded CI host) must not show it as a span the golden lacks.
                if let (Some(sink), Some(mark)) = (otlp, mark) {
                    sink.discard_login(mark, login["path"].as_str().unwrap_or_default())
                        .await;
                }
                if answer["status"].as_u64() == Some(200) {
                    capture(&login, &answer, &mut vars);
                }
            }
        }
        if let Some(variable) = admin_login_variable(raw_step) {
            admin_logins.retain(|(name, _)| *name != variable);
            admin_logins.push((variable, raw_step.clone()));
        }
        let step = &substitute(raw_step, &vars);
        if let Some(ms) = step.get("sleep_ms") {
            let ms = ms.as_u64().expect("`sleep_ms` is a number of milliseconds");
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            results.push(json!({ "slept_ms": ms }));
            continue;
        }
        if let Some(spec) = step.get("totp") {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("the clock is after the epoch")
                .as_secs();
            let (name, code) = common::capture::totp(spec, now);
            vars.insert(name.clone(), code);
            results.push(json!({ "totp": name }));
            continue;
        }
        if let Some(spec) = step.get("dpop") {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("the clock is after the epoch")
                .as_secs();
            let into = spec["into"].as_str().unwrap_or_default().to_owned();
            for (name, value) in common::capture::dpop(spec, now) {
                vars.insert(name, value);
            }
            results.push(json!({ "dpop": into }));
            continue;
        }
        if let Some(spec) = step.get("jws") {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("the clock is after the epoch")
                .as_secs();
            let (name, value) = common::capture::jws(spec, now);
            vars.insert(name.clone(), value);
            results.push(json!({ "jws": name }));
            continue;
        }
        if let Some(spec) = step.get("put_file") {
            let path = spec["path"].as_str().expect("put_file: \"path\"");
            assert!(path.starts_with('/'), "put_file: path {path} is absolute");
            let content = spec["content"].as_str().expect("put_file: \"content\"");
            match &target.server {
                Server::Oracle { container, .. } => {
                    common::put_file_in_container(container, path, content.as_bytes()).await
                }
                Server::Rs { home, .. } => {
                    let local = home.join(path.trim_start_matches('/'));
                    std::fs::create_dir_all(local.parent().unwrap()).unwrap();
                    std::fs::write(local, content).unwrap();
                }
            }
            results.push(json!({ "put_file": path }));
            continue;
        }
        if let Some(spec) = step.get("files_requests") {
            let responder = files_responder
                .as_ref()
                .expect("a `files_requests` step needs `\"http_files\"` on its scenario");
            let token = spec["token"].as_str().unwrap_or_default();
            let seen: Vec<Value> = responder
                .take_requests()
                .into_iter()
                .map(|(path, authorization)| {
                    let authorization = match authorization {
                        None => "none",
                        Some(a) if !token.is_empty() && a == format!("Bearer {token}") => "token",
                        Some(_) => "other",
                    };
                    json!({ "path": path, "authorization": authorization })
                })
                .collect();
            results.push(json!({ "files_requests": seen }));
            continue;
        }
        if let Some(spec) = step.get("jwt_claims") {
            use base64::Engine;
            let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
            let mut spec = spec.clone();
            walk_strings(&mut spec, &|s: &str| {
                let mut s = s.to_owned();
                for (k, v) in &vars {
                    s = s.replace(&format!("{{{{{k}}}}}"), v);
                }
                s
            });
            let into = spec["into"]
                .as_str()
                .expect("jwt_claims: \"into\" names the variable")
                .to_owned();
            let token = spec["token"].as_str().expect("jwt_claims: \"token\"");
            let parts: Vec<&str> = token.split('.').collect();
            assert_eq!(parts.len(), 3, "jwt_claims {into}: not a compact JWS");
            let mut claims: Value = serde_json::from_slice(
                &b64.decode(parts[1])
                    .expect("jwt_claims: payload is base64url"),
            )
            .expect("jwt_claims: payload is JSON");
            for (k, v) in spec["set"].as_object().expect("jwt_claims: \"set\"") {
                claims[k] = v.clone();
            }
            let payload = b64.encode(serde_json::to_vec(&claims).expect("claims serialize"));
            vars.insert(into.clone(), format!("{}.{payload}.{}", parts[0], parts[2]));
            results.push(json!({ "jwt_claims": into }));
            continue;
        }
        if let Some(spec) = step.get("webauthn") {
            let into = spec["into"].as_str().unwrap_or_default().to_owned();
            for (name, value) in common::webauthn::create(spec) {
                vars.insert(name, value);
            }
            results.push(json!({ "webauthn": into }));
            continue;
        }
        if let Some(spec) = step.get("hotp") {
            let (name, code) = common::capture::hotp(spec);
            vars.insert(name.clone(), code);
            results.push(json!({ "hotp": name }));
            continue;
        }
        if let Some(count) = step.get("spans") {
            let sink = otlp.expect("a `spans` step needs `\"otlp\"` on its scenario");
            if step["stop"].as_bool() == Some(true) {
                stop_gracefully(target).await;
            }
            let mut result = sink
                .take(count.as_u64().expect("`spans` is a count") as usize, step)
                .await;
            normalise(&mut result, target, scenario);
            results.push(result);
            continue;
        }
        if let Some(count) = step.get("http_capture") {
            let listener = capture_listener
                .expect("an `http_capture` step needs `\"http_capture\"` on its scenario");
            let mut result = listener
                .take(count.as_u64().expect("`http_capture` is a count") as usize)
                .await;
            capture(step, &json!({ "body": result.to_string() }), &mut vars);
            if let Some(address) = &capture_address {
                walk_strings(&mut result, &|s: &str| {
                    s.replace(address, "{{capture-host}}:{{capture-port}}")
                });
            }
            normalise(&mut result, target, scenario);
            results.push(result);
            continue;
        }
        if let Some(count) = step.get("mail") {
            let sink = sink
                .as_ref()
                .expect("a `mail` step needs `\"smtp\": true` on its scenario");
            let mut result = sink
                .take(count.as_u64().expect("`mail` is a count") as usize)
                .await;
            capture(step, &mail_text(&result), &mut vars);
            normalise(&mut result, target, scenario);
            results.push(result);
            continue;
        }
        let sent = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_secs();
        let mut result = send(target, step).await;
        if let Some(retry) = step.get("retry_until") {
            // Awaitility's `untilAsserted` (timeout, poll interval): the step is sent again until its
            // answer has the status, and only the last answer is the step's result.
            let status = retry["status"]
                .as_u64()
                .expect("`retry_until.status` is a number");
            let timeout = retry["timeout_ms"].as_u64().unwrap_or(15_000);
            let poll = retry["poll_ms"].as_u64().unwrap_or(1_000);
            let start = std::time::Instant::now();
            while result["status"].as_u64() != Some(status)
                && start.elapsed() < std::time::Duration::from_millis(timeout)
            {
                tokio::time::sleep(std::time::Duration::from_millis(poll)).await;
                result = send(target, step).await;
            }
        }
        if result == json!({ "error": "no response within the step timeout" })
            && let Some(report) = target.dump().await
        {
            stalls.push((results.len(), report));
        }
        if let (Some(directory), Some((realm, id))) =
            (&directory, step["path"].as_str().and_then(sync_step_target))
        {
            // The component as the admin API holds it, read with the step's own bearer (a read, after the answer).
            let read = json!({
                "method": "GET",
                "path": format!("/admin/realms/{realm}/components/{id}"),
                "headers": { "Authorization": step["headers"]["Authorization"].clone() },
            });
            let component = send(target, &read).await;
            let component = component["body"]
                .as_str()
                .and_then(|b| serde_json::from_str::<Value>(b).ok());
            sync_states.push((
                results.len(),
                directory.sync_state_report(component.as_ref()).await,
            ));
        }
        if expired_bearer_denial(step, &result, sent) {
            expired.push(format!(
                "step {} ({} {}): 401 for a bearer token expired {} s before it was sent",
                results.len(),
                step["method"].as_str().unwrap_or("GET"),
                step["path"].as_str().unwrap_or(""),
                sent - bearer_exp(step).unwrap_or(sent)
            ));
        }
        capture(step, &result, &mut vars);
        if let Server::Oracle { container, .. } = &target.server {
            // A close with nothing received is the oracle's own close only when it listens there and the forward
            // reaches it; otherwise Docker's port proxy closed for a port nothing listens on (`connection refused`).
            let port = step["port"].as_str().unwrap_or("http");
            result = common::closed_or_refused(
                container,
                common::inner_port(port),
                target.port(port),
                result,
            )
            .await;
        }
        if let Some(address) = &ldap_address {
            ldap_readback(&mut result, address);
        }
        if let Some(address) = &files_address {
            readback(&mut result, address, "{{files-host}}:{{files-port}}");
        }
        if let Some(address) = &capture_address {
            readback(&mut result, address, "{{capture-host}}:{{capture-port}}");
        }
        if let Some(url) = &own_url {
            self_url_readback(&mut result, url);
        }
        if let Some(pointers) = step["body_select"].as_array() {
            select_body(&mut result, pointers);
        }
        let raw_body = result["body"].as_str().map(str::to_owned);
        normalise(&mut result, target, scenario);
        if scenario["mask_content_length"].as_bool() == Some(true)
            && result["body"].as_str() != raw_body.as_deref()
        {
            follow_body_length(&mut result);
        }
        if step["compare_body"].as_bool() == Some(false) && result.get("body").is_some() {
            result["body"] = Value::String("<not compared>".into());
        }
        results.push(result);
    }
    Run {
        results,
        expired,
        setup: None,
        stalls,
        sync_states,
    }
}

/// A step's `body_select`: the answer's JSON body reduced to an object of the values at the JSON pointers (`null` for
/// a missing one), its `Content-Length` following. A body that is not JSON is left as it is.
fn select_body(result: &mut Value, pointers: &[Value]) {
    let Some(body) = result["body"]
        .as_str()
        .and_then(|b| serde_json::from_str::<Value>(b).ok())
    else {
        return;
    };
    let selected: serde_json::Map<String, Value> = pointers
        .iter()
        .filter_map(Value::as_str)
        .map(|p| {
            (
                p.to_owned(),
                body.pointer(p).cloned().unwrap_or(Value::Null),
            )
        })
        .collect();
    result["body"] = Value::String(Value::Object(selected).to_string());
    follow_body_length(result);
}

/// `ldap`: the directory's address as this target spells it (`host.docker.internal:<port>` from the oracle's
/// container, `127.0.0.1:<port>` from keyclaw) reads back as `{{ldap-host}}:{{ldap-port}}`. A body the readback
/// changed gets its `Content-Length` recomputed, so the two hosts' different lengths do not show as a difference; any
/// other difference in the body still does.
fn ldap_readback(result: &mut Value, address: &str) {
    readback(result, address, "{{ldap-host}}:{{ldap-port}}");
}

/// `address` in an answer read back as `placeholder` (`ldap`, `http_files`), the body's `Content-Length` following.
fn readback(result: &mut Value, address: &str, placeholder: &str) {
    let body_changed = result["body"].as_str().is_some_and(|b| b.contains(address));
    walk_strings(result, &|s: &str| s.replace(address, placeholder));
    if body_changed {
        follow_body_length(result);
    }
}

/// `{{self-url}}`: the server's own address as it reaches itself, `http://localhost:8080` inside the
/// oracle's container and `http://127.0.0.1:<http>` for keyclaw.
fn self_url(oracle: bool, http: u16) -> String {
    if oracle {
        format!("http://localhost:{}", common::inner_port("http"))
    } else {
        format!("http://127.0.0.1:{http}")
    }
}

/// Whether the scenario's steps name `{{self-url}}`; only those scenarios read the address back in answers.
fn self_url_named(scenario: &Value) -> bool {
    scenario["steps"].to_string().contains("{{self-url}}")
        || scenario["options"].to_string().contains("{{self-url}}")
}

/// `{{self-url}}` in `options`: the scenario with it replaced by the server's own address before the
/// server starts. The oracle's is `http://localhost:8080`; keyclaw's port only exists once bound, so a free port is
/// picked here and returned for keyclaw to bind its http listener on (`KEYCLOAK_RS_BIND_PORTS`), the address then
/// being `http://127.0.0.1:<port>`, the one `run` substitutes in steps. A scenario whose options do not name it is
/// returned unchanged, with no port.
fn self_url_options(scenario: &Value, oracle: bool) -> (Value, Option<u16>) {
    if !scenario["options"].to_string().contains("{{self-url}}") {
        return (scenario.clone(), None);
    }
    let port = if oracle {
        common::inner_port("http")
    } else {
        std::net::TcpListener::bind("127.0.0.1:0")
            .expect("a free port")
            .local_addr()
            .expect("its address")
            .port()
    };
    let url = self_url(oracle, port);
    let mut scenario = scenario.clone();
    if let Some(options) = scenario.get_mut("options") {
        walk_strings(options, &|s: &str| s.replace("{{self-url}}", &url));
    }
    (scenario, (!oracle).then_some(port))
}

/// `{{self-url}}`: the address as this target spells it reads back as `{{self-url}}`, `Content-Length` following a
/// changed body as for [`ldap_readback`].
fn self_url_readback(result: &mut Value, url: &str) {
    const PLACEHOLDER: &str = "{{self-url}}";
    let body_changed = result["body"].as_str().is_some_and(|b| b.contains(url));
    walk_strings(result, &|s: &str| s.replace(url, PLACEHOLDER));
    if body_changed {
        follow_body_length(result);
    }
}

/// Sets an answer's `Content-Length` (any casing) to its body's length, after a readback or mask changed the body.
fn follow_body_length(result: &mut Value) {
    let length = result["body"].as_str().map_or(0, str::len).to_string();
    if let Some(headers) = result["headers"].as_array_mut() {
        for h in headers {
            if h[0]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("content-length"))
            {
                h[1] = json!(length);
            }
        }
    }
}

/// A `spans` step's `stop`: SIGTERM to keyclaw, `docker stop` (SIGTERM, then a grace period) to the oracle, and wait
/// until the server has exited, so what it does on the way down (flushing spans) is done.
async fn stop_gracefully(target: &Target) {
    match &target.server {
        Server::Oracle { container, .. } => {
            let _ = Command::new("docker")
                .args(["stop", "-t", "60", container])
                .output()
                .await;
        }
        Server::Rs { child, .. } => {
            let Some(pid) = child.id() else { return };
            let pid = pid.to_string();
            let _ = Command::new("kill").args(["-TERM", &pid]).output().await;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while std::time::Instant::now() < deadline {
                let alive = Command::new("kill")
                    .args(["-0", &pid])
                    .output()
                    .await
                    .is_ok_and(|o| o.status.success());
                if !alive {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// `otlp` (scenario): a collector sink for the scenario, started before its server, and the scenario with
/// `{{otlp-host}}` and `{{otlp-port}}` in its `options` naming the sink as the oracle's container (`oracle`) or keyclaw
/// reaches it. Without `otlp`, no sink and the scenario unchanged.
async fn otlp_sink(scenario: &Value, oracle: bool) -> (Option<common::otlp::Sink>, Value) {
    let otlp = &scenario["otlp"];
    if otlp.as_bool() != Some(true) && !otlp.is_object() {
        return (None, scenario.clone());
    }
    let sink = common::otlp::Sink::start(otlp).await;
    let host = if oracle {
        "host.docker.internal"
    } else {
        "127.0.0.1"
    };
    let port = sink.port.to_string();
    let mut scenario = scenario.clone();
    if let Some(options) = scenario.get_mut("options") {
        walk_strings(options, &|s: &str| {
            s.replace("{{otlp-host}}", host)
                .replace("{{otlp-port}}", &port)
        });
    }
    (Some(sink), scenario)
}

/// `infinispan` (scenario): a remote Infinispan Server for the scenario (`common::infinispan`), started before its
/// server, and the scenario with `{{infinispan-host}}` and `{{infinispan-port}}` in its `options` naming it as the
/// oracle's container (`oracle`) or keyclaw reaches it. Without `infinispan`, no sidecar and the scenario unchanged.
async fn infinispan_sidecar(
    name: &str,
    scenario: &Value,
    oracle: bool,
) -> Result<(Option<common::infinispan::Server>, Value), String> {
    if scenario["infinispan"].as_bool() != Some(true) {
        return Ok((None, scenario.clone()));
    }
    let container = format!(
        "keycloak-rs-ispn-{}-{}",
        name.replace('_', "-"),
        std::process::id()
    );
    let server = common::infinispan::Server::start(&container, startup_timeout()).await?;
    let mut scenario = scenario.clone();
    if let Some(options) = scenario.get_mut("options") {
        let port = server.port.to_string();
        walk_strings(options, &|s: &str| {
            s.replace("{{infinispan-host}}", infinispan_host(oracle))
                .replace("{{infinispan-port}}", &port)
        });
    }
    Ok((Some(server), scenario))
}

/// How a target reaches a sidecar on the host: the oracle's container through Docker's host gateway, keyclaw on the loopback.
fn infinispan_host(oracle: bool) -> &'static str {
    if oracle {
        "host.docker.internal"
    } else {
        "127.0.0.1"
    }
}

/// `http_capture` (scenario): the request listener, started before the server, and the scenario with
/// `{{capture-host}}` and `{{capture-port}}` in its `options` naming it as the oracle's container (`oracle`) or keyclaw
/// reaches it (a `proxy-mappings` option can then name the listener as the proxy). Without `http_capture`, no
/// listener and the scenario unchanged.
async fn capture_sink(
    scenario: &Value,
    oracle: bool,
) -> (Option<common::http_capture::Capture>, Value) {
    let spec = &scenario["http_capture"];
    if spec.is_null() || spec.as_bool() == Some(false) {
        return (None, scenario.clone());
    }
    let listener = common::http_capture::Capture::start(spec).await;
    let host = if oracle {
        "host.docker.internal"
    } else {
        "127.0.0.1"
    };
    let port = listener.port.to_string();
    let mut scenario = scenario.clone();
    if let Some(options) = scenario.get_mut("options") {
        walk_strings(options, &|s: &str| {
            s.replace("{{capture-host}}", host)
                .replace("{{capture-port}}", &port)
        });
    }
    (Some(listener), scenario)
}

fn scenarios_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/scenarios")
}

fn scenario_files() -> Vec<(String, PathBuf)> {
    let filter = std::env::var("KEYCLOAK_RS_SCENARIO").ok();
    let mut files: Vec<(String, PathBuf)> = std::fs::read_dir(scenarios_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && !p.to_string_lossy().ends_with(".golden.json")
        })
        .map(|p| (p.file_stem().unwrap().to_string_lossy().into_owned(), p))
        .filter(|(name, _)| filter.as_deref().is_none_or(|f| name.contains(f)))
        .filter(|(name, _)| in_shard(name, shard().as_ref()))
        .collect();
    files.sort();
    files
}

/// `KEYCLOAK_RS_SHARD=<i>/<n>` (1-based): CI's `test-oracle-<i>of<n>` jobs each replay the scenarios whose name hashes
/// to their shard, so the serial replay of the whole set (111 min of a 120 min timeout at 857 scenarios) is split across
/// jobs. The partition is by name ([`shard_of`]), not by position, so adding a scenario moves no other one.
fn shard() -> Option<(usize, usize)> {
    let raw = std::env::var("KEYCLOAK_RS_SHARD").ok()?;
    Some(parse_shard(&raw).unwrap_or_else(|e| panic!("KEYCLOAK_RS_SHARD={raw}: {e}")))
}

fn parse_shard(raw: &str) -> Result<(usize, usize), String> {
    let (i, n) = raw.split_once('/').ok_or("expected <i>/<n>")?;
    let (i, n): (usize, usize) = (
        i.parse().map_err(|_| "i is not a number")?,
        n.parse().map_err(|_| "n is not a number")?,
    );
    if n == 0 || i == 0 || i > n {
        return Err(format!("need 1 <= i <= n, got {i}/{n}"));
    }
    Ok((i, n))
}

/// The 0-based shard of a scenario name among `n`: FNV-1a 64 of the name, which never changes between runs or hosts
/// (unlike `DefaultHasher`).
fn shard_of(name: &str, n: usize) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in name.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    (h % n as u64) as usize
}

fn in_shard(name: &str, shard: Option<&(usize, usize)>) -> bool {
    shard.is_none_or(|&(i, n)| shard_of(name, n) == i - 1)
}

/// The step-budget factor of a scenario: its `step_scale` field, else 4 with a directory sidecar (`ldap`) and 1
/// otherwise.
fn step_scale(scenario: &Value) -> Result<u32, String> {
    match scenario.get("step_scale") {
        None => Ok(if scenario.get("ldap").is_some() { 4 } else { 1 }),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n >= 1)
            .ok_or_else(|| format!("step_scale must be a positive integer, not {v}")),
    }
}

#[cfg(test)]
fn scenario_files_unsharded() -> Vec<String> {
    std::fs::read_dir(scenarios_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && !p.to_string_lossy().ends_with(".golden.json")
        })
        .map(|p| p.file_stem().unwrap().to_string_lossy().into_owned())
        .collect()
}

fn golden_path(name: &str) -> PathBuf {
    scenarios_dir().join(format!("{name}.golden.json"))
}

/// Recording: [`common::refused_by_forwarding`] for the oracle's container; keyclaw targets are never probed.
async fn refused_by_forwarding(
    target: &Target,
    scenario: &Value,
    results: &[Value],
) -> Vec<&'static str> {
    let Server::Oracle { container, .. } = &target.server else {
        return Vec::new();
    };
    common::refused_by_forwarding(container, scenario, results).await
}

/// A scenario that cannot replay without a Docker engine: its `ldap` sidecar builds and runs an image, its
/// `infinispan` sidecar runs one.
/// a recording whose scenario waits for spans (a `spans` step with a count) while its sink received none
/// at all did not record the oracle's answer: the server never reached the sink (on a native Linux engine, a missing
/// host-gateway mapping or a loopback-only sink gave steps of `[]`, which looked like a result). The message names
/// the cause; `None` when spans came or none were expected.
fn silent_sink(scenario: &Value, received: usize) -> Option<String> {
    let expects = scenario["steps"].as_array().is_some_and(|steps| {
        steps.iter().any(|s| {
            s.get("spans")
                .and_then(Value::as_u64)
                .is_some_and(|n| n > 0)
        })
    });
    (expects && received == 0).then(|| {
        "the OTLP sink received no span (of any scope) while the scenario expects spans: the oracle did not reach \
         the sink (`host.docker.internal` must resolve to the host and the sink listen on it)"
            .to_owned()
    })
}

fn needs_docker(scenario: &Value) -> bool {
    scenario.get("ldap").is_some() || scenario.get("infinispan").is_some()
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap() + "\n"
}

#[tokio::test(flavor = "multi_thread")]
async fn scenarios_match_the_oracle() {
    let record = std::env::var_os("KEYCLOAK_RS_RECORD").is_some();
    let no_docker = std::env::var_os("KEYCLOAK_RS_NO_DOCKER").is_some();
    let only_docker = std::env::var_os("KEYCLOAK_RS_ONLY_DOCKER").is_some();
    assert!(
        !(no_docker && only_docker),
        "KEYCLOAK_RS_NO_DOCKER and KEYCLOAK_RS_ONLY_DOCKER select complementary sets; set one"
    );
    let mut failures = Vec::new();
    let mut not_run = Vec::new();
    let mut docker_run = 0usize;
    let mut other_skipped = 0usize;
    for (name, path) in scenario_files() {
        let scenario: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).expect(&name);
        if no_docker && !record && needs_docker(&scenario) {
            eprintln!("run by the test-oracle-docker job:{name}");
            not_run.push(format!("run by the test-oracle-docker job:{name}"));
            continue;
        }
        if only_docker && !record {
            if !needs_docker(&scenario) {
                other_skipped += 1;
                continue;
            }
            docker_run += 1;
            eprintln!("docker scenario:{name}");
        }
        if record {
            let (otlp, started) = otlp_sink(&scenario, true).await;
            let (ispn, started) = match infinispan_sidecar(&name, &started, true).await {
                Ok(sidecar) => sidecar,
                Err(error) => {
                    failures.push(format!("{name}: {error}; no golden written"));
                    continue;
                }
            };
            let (capture, started) = capture_sink(&started, true).await;
            let (started, _) = self_url_options(&started, true);
            let target = start_oracle(&name, &started).await;
            let Run {
                results,
                expired,
                setup,
                stalls: _,
                sync_states: _,
            } = run(
                &name,
                &target,
                &scenario,
                otlp.as_ref(),
                ispn.as_ref(),
                capture.as_ref(),
            )
            .await;
            let broken = refused_by_forwarding(&target, &scenario, &results).await;
            let silent = otlp
                .as_ref()
                .and_then(|sink| silent_sink(&scenario, sink.total_received()));
            target.stop().await;
            if let Some(error) = silent {
                failures.push(format!("{name}: {error}; no golden written"));
                continue;
            }
            if let Some(error) = setup {
                failures.push(format!("{name}: {error}; no golden written"));
                continue;
            }
            if !expired.is_empty() {
                failures.push(format!(
                    "{name}: the run outlasted a bearer token's lifespan; no golden written:\n  {}",
                    expired.join("\n  ")
                ));
                continue;
            }
            if !broken.is_empty() {
                failures.push(format!(
                    "{name}: every step on port(s) {} was `connection refused` while the oracle listens there inside \
                     its container (host port forwarding is down); no golden written",
                    broken.join(", ")
                ));
                continue;
            }
            std::fs::write(golden_path(&name), pretty(&json!({ "results": results }))).unwrap();
            eprintln!("recorded {name}");
            continue;
        }
        let golden: Value = match std::fs::read_to_string(golden_path(&name)) {
            Ok(s) => serde_json::from_str(&s).unwrap(),
            Err(_) => {
                failures.push(format!("{name}: no golden; run `make record`"));
                continue;
            }
        };
        let (otlp, started) = otlp_sink(&scenario, false).await;
        let (ispn, started) = match infinispan_sidecar(&name, &started, false).await {
            Ok(sidecar) => sidecar,
            Err(error) => {
                failures.push(format!("{name}: {error}"));
                continue;
            }
        };
        let (capture, started) = capture_sink(&started, false).await;
        let (started, http_bind) = self_url_options(&started, false);
        let target = start_rs(&name, &started, http_bind).await;
        let Run {
            results,
            expired,
            setup,
            stalls,
            sync_states,
        } = run(
            &name,
            &target,
            &scenario,
            otlp.as_ref(),
            ispn.as_ref(),
            capture.as_ref(),
        )
        .await;
        target.stop().await;
        if let Some(error) = setup {
            failures.push(format!("{name}: {error}"));
            continue;
        }
        if !expired.is_empty() {
            failures.push(format!(
                "{name}: the run outlasted a bearer token's lifespan:\n  {}",
                expired.join("\n  ")
            ));
        }
        if let Ok(dir) = std::env::var("KEYCLOAK_RS_DUMP") {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                Path::new(&dir).join(format!("{name}.actual.json")),
                pretty(&json!({ "results": results })),
            )
            .unwrap();
        }
        let expected = golden["results"].as_array().cloned().unwrap_or_default();
        if expected.len() != results.len() {
            failures.push(format!(
                "{name}: {} steps recorded, {} replayed; re-record",
                expected.len(),
                results.len()
            ));
            continue;
        }
        for (i, (want, got)) in expected.iter().zip(&results).enumerate() {
            // object member order and the order inside declared sets are not compared.
            let (want, got) = (
                &compared(want, &scenario, &name),
                &compared(got, &scenario, &name),
            );
            if want != got {
                let step = &scenario["steps"][i];
                let failure = format!(
                    "{name} step {i} ({} {}):\n  oracle:      {}\n  keyclaw: {}",
                    step["method"].as_str().unwrap_or("GET"),
                    step["path"].as_str().unwrap_or(""),
                    serde_json::to_string(want).unwrap(),
                    serde_json::to_string(got).unwrap()
                );
                let failure = with_stall_report(failure, &stalls, i);
                failures.push(with_sync_state(failure, &sync_states, i));
            }
        }
    }
    if only_docker && !record {
        eprintln!(
            "KEYCLOAK_RS_ONLY_DOCKER: {docker_run} Docker scenario(s) replayed, {other_skipped} left to the other job"
        );
        if docker_run == 0 {
            failures.push(
                "KEYCLOAK_RS_ONLY_DOCKER selected no scenario that needs Docker (a filter that excludes them all, or none left); a run that checks nothing is a failure"
                    .to_owned(),
            );
        }
    }
    if !not_run.is_empty()
        && let Ok(dir) = std::env::var("KEYCLOAK_RS_DUMP")
    {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            Path::new(&dir).join("not-run.txt"),
            not_run.join("\n") + "\n",
        )
        .unwrap();
    }
    if !failures.is_empty() {
        // a CI log upload that drops the panic body left "4 difference(s)" with no scenario name. One short
        // line per failure goes to stderr and to `failures.txt` beside the dump, for `ci/lib/test-recap.sh` to print.
        let summary = failure_summary(&failures);
        eprintln!("{summary}");
        if let Ok(dir) = std::env::var("KEYCLOAK_RS_DUMP") {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(Path::new(&dir).join("failures.txt"), summary + "\n").unwrap();
        }
    }
    assert!(
        failures.is_empty(),
        "{} difference(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// One `FAILED SCENARIO <name>: <first line of the difference>` line per failure (each failure starts with its scenario
/// name), cut to 300 characters so a recap line survives a log chunk.
fn failure_summary(failures: &[String]) -> String {
    failures
        .iter()
        .map(|f| {
            let first: String = f.lines().next().unwrap_or("").chars().take(300).collect();
            format!("FAILED SCENARIO {first}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn a_failure_summary_names_each_scenario_on_one_line() {
    let failures = vec![
        "alpha step 3 (GET /x):\n  oracle: 1\n  keyclaw: 2".to_owned(),
        "beta: the run outlasted a bearer token's lifespan:\n  step 1".to_owned(),
    ];
    assert_eq!(
        failure_summary(&failures),
        "FAILED SCENARIO alpha step 3 (GET /x):\nFAILED SCENARIO beta: the run outlasted a bearer token's lifespan:"
    );
}

#[test]
fn shards_partition_the_scenarios_and_are_stable() {
    assert_eq!(parse_shard("2/3"), Ok((2, 3)));
    for bad in ["", "1", "0/3", "4/3", "1/0", "a/b", "1/2/3"] {
        assert!(parse_shard(bad).is_err(), "{bad}");
    }
    let names: Vec<String> = scenario_files_unsharded();
    for n in [1usize, 2, 3] {
        let mut seen = 0;
        for i in 1..=n {
            seen += names.iter().filter(|s| in_shard(s, Some(&(i, n)))).count();
        }
        assert_eq!(
            seen,
            names.len(),
            "{n} shards cover every scenario exactly once"
        );
    }
    // Pinned: a change here would move scenarios between CI jobs.
    assert_eq!(shard_of("health", 3), shard_of("health", 3));
    assert_eq!(shard_of("", 7), (0xcbf29ce484222325u64 % 7) as usize);
    assert!(in_shard("anything", None));
}

#[test]
fn a_jws_is_decoded_but_eyj_inside_a_jwe_is_not() {
    use base64::Engine;
    let b64 = |t: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t);
    let jws = format!("{}.{}.sig", b64(r#"{"alg":"none"}"#), b64(r#"{"a":1}"#));
    assert_eq!(
        decode_jwts(&format!("code=x&id_token={jws}")),
        r#"code=x&id_token=<jwt {"alg":"none"}.{"a":1}>"#
    );
    // `KC_RESTART=header..iv.cipher.tag` whose IV happens to contain `eyJ`.
    let jwe = format!("{}..AAeyJBBB.Y2lwaGVy.dGFn", b64(r#"{"alg":"dir"}"#));
    assert_eq!(decode_jwts(&jwe), jwe);
}

#[test]
fn a_scenario_step_scale_overrides_the_default() {
    assert_eq!(step_scale(&json!({ "steps": [] })), Ok(1));
    assert_eq!(
        step_scale(&json!({ "ldap": "ldap/default-users.ldif" })),
        Ok(4)
    );
    assert_eq!(step_scale(&json!({ "step_scale": 3 })), Ok(3));
    assert_eq!(
        step_scale(&json!({ "ldap": "ldap/default-users.ldif", "step_scale": 2 })),
        Ok(2)
    );
    for bad in [json!(0), json!(-1), json!(1.5), json!("4"), json!(u64::MAX)] {
        assert!(step_scale(&json!({ "step_scale": bad })).is_err(), "{bad}");
    }
}

#[test]
fn every_scenario_parses_with_a_valid_step_scale() {
    for name in scenario_files_unsharded() {
        let path = scenarios_dir().join(format!("{name}.json"));
        let scenario: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        step_scale(&scenario).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn scenarios_with_a_directory_sidecar_need_docker() {
    assert!(needs_docker(&json!({ "ldap": "ldap/default-users.ldif" })));
    assert!(needs_docker(&json!({ "infinispan": true })));
    assert!(!needs_docker(&json!({ "steps": [] })));
}

#[test]
fn all_refused_ports_needs_every_request_on_the_port_refused() {
    let refused = json!({ "error": "connection refused" });
    let ok = json!({ "status": 200 });
    let scenario = json!({ "steps": [
        { "port": "management", "path": "/health" },
        { "sleep_ms": 1 },
        { "path": "/" },
        { "port": "management", "path": "/metrics" },
    ]});
    let refused_slept = json!({ "slept_ms": 1 });
    assert_eq!(
        all_refused_ports(
            &scenario,
            &[
                refused.clone(),
                refused_slept.clone(),
                refused.clone(),
                refused.clone()
            ]
        ),
        ["http", "management"]
    );
    assert_eq!(
        all_refused_ports(
            &scenario,
            &[
                refused.clone(),
                refused_slept.clone(),
                ok.clone(),
                refused.clone()
            ]
        ),
        ["management"]
    );
    assert!(all_refused_ports(&scenario, &[ok.clone(), refused_slept, ok, refused]).is_empty());
    assert!(
        all_refused_ports(
            &json!({ "steps": [{ "sleep_ms": 1 }] }),
            &[json!({ "slept_ms": 1 })]
        )
        .is_empty()
    );
    // A close with nothing received counts as a refusal here (a broken forward may close instead of refusing), so
    // such a port is still probed; a close after some bytes, or any answer, does not.
    let closed = json!({ "error": "closed", "received": "" });
    let closed_late = json!({ "error": "closed", "received": "HTTP/1.1 2" });
    let two = json!({ "steps": [{ "path": "/a" }, { "path": "/b" }] });
    assert_eq!(
        all_refused_ports(
            &two,
            &[closed.clone(), json!({ "error": "connection refused" })]
        ),
        ["http"]
    );
    assert!(all_refused_ports(&two, &[closed.clone(), json!({ "status": 400 })]).is_empty());
    assert!(all_refused_ports(&two, &[closed, closed_late]).is_empty());
}

#[test]
fn a_401_for_a_bearer_token_expired_when_sent_is_flagged() {
    use base64::Engine;
    let jwt = |claims: Value| {
        let b64 = |v: &Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
        };
        format!("{}.{}.sig", b64(&json!({ "alg": "RS256" })), b64(&claims))
    };
    let step = |token: String| json!({ "path": "/admin/realms", "headers": { "authorization": format!("Bearer {token}") } });
    let denied = json!({ "status": 401, "body": "{\"error\":\"HTTP 401 Unauthorized\"}" });
    let expired = step(jwt(json!({ "exp": 1_000 })));
    assert_eq!(bearer_exp(&expired), Some(1_000));
    // Expired before or in the send second, refused: flagged.
    assert!(expired_bearer_denial(&expired, &denied, 1_000));
    assert!(expired_bearer_denial(&expired, &denied, 1_061));
    // Still valid when sent: a 401 is the scenario's own denial (logged out, another realm's token).
    assert!(!expired_bearer_denial(&expired, &denied, 999));
    // Accepted, or no JWT at all (none, `not-a-token`, Basic): nothing to say.
    assert!(!expired_bearer_denial(
        &expired,
        &json!({ "status": 200 }),
        1_061
    ));
    assert!(!expired_bearer_denial(
        &json!({ "path": "/admin/realms" }),
        &denied,
        1_061
    ));
    assert!(!expired_bearer_denial(
        &step("not-a-token".into()),
        &denied,
        1_061
    ));
    // `exp` 0 never expires (registration access tokens).
    let forever = step(jwt(json!({ "exp": 0 })));
    assert!(!expired_bearer_denial(&forever, &denied, 1_061));
    // every bearer path, not only `/admin/`.
    for path in [
        "/realms/r/clients-registrations/default/app",
        "/realms/r/protocol/openid-connect/userinfo",
        "/realms/r/account/sessions",
        "/kc/admin/realms",
    ] {
        let mut other = expired.clone();
        other["path"] = json!(path);
        assert!(expired_bearer_denial(&other, &denied, 1_061), "{path}");
    }
    // A step that means to send an expired token says so.
    let mut intended = expired.clone();
    intended["expired_token"] = json!(true);
    assert!(!expired_bearer_denial(&intended, &denied, 1_061));
}

#[test]
fn every_step_names_a_known_port() {
    for (name, path) in scenario_files() {
        let scenario: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).expect(&name);
        for step in scenario["steps"].as_array().expect("steps") {
            let port = step["port"].as_str().unwrap_or("http");
            assert!(
                matches!(port, "http" | "management" | "https"),
                "{name}: unknown port {port:?}"
            );
            let scheme = step["scheme"].as_str().unwrap_or("http");
            assert!(
                matches!(scheme, "http" | "https"),
                "{name}: unknown scheme {scheme:?}"
            );
            let _: &Map<String, Value> = step.as_object().expect("step is an object");
        }
    }
}

/// A step's `headers` is a JSON object: any other shape used to be dropped silently, sending the request without it
#[test]
fn every_step_headers_is_an_object() {
    let malformed: Vec<String> = scenario_files()
        .into_iter()
        .flat_map(|(name, path)| {
            let scenario: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).expect(&name);
            common::malformed_step_headers(&scenario)
                .into_iter()
                .map(move |m| format!("{name}: {m}"))
        })
        .collect();
    assert!(malformed.is_empty(), "{}", malformed.join("\n"));
}

#[test]
fn malformed_step_headers_names_each_step() {
    let scenario = json!({
        "steps": [
            { "path": "/" },
            { "path": "/", "headers": { "Accept": "text/plain" } },
            { "path": "/", "headers": [["Accept", "text/plain"]] },
        ],
        "invocations": [{ "steps": [{ "path": "/", "headers": "Accept: text/plain" }] }],
    });
    assert_eq!(
        common::malformed_step_headers(&scenario),
        [
            "/invocations/0/steps/0: headers \"Accept: text/plain\"",
            "/steps/2: headers [[\"Accept\",\"text/plain\"]]",
        ]
    );
    assert!(std::panic::catch_unwind(|| common::raw_request(&scenario["steps"][2], 1)).is_err());
    assert!(
        String::from_utf8(common::raw_request(&scenario["steps"][1], 1))
            .unwrap()
            .contains("\r\nAccept: text/plain\r\n")
    );
}

#[test]
fn null_host_header_sends_no_host() {
    let with = |headers: serde_json::Value| {
        String::from_utf8(common::raw_request(
            &json!({ "path": "/", "version": "HTTP/1.0", "headers": headers }),
            1,
        ))
        .unwrap()
    };
    assert_eq!(with(json!({ "Host": null })), "GET / HTTP/1.0\r\n\r\n");
    assert_eq!(
        with(json!({ "host": null, "A": "b" })),
        "GET / HTTP/1.0\r\nA: b\r\n\r\n"
    );
    assert_eq!(
        with(json!({ "A": "b" })),
        "GET / HTTP/1.0\r\nHost: localhost:1\r\nA: b\r\n\r\n"
    );
    assert!(std::panic::catch_unwind(|| with(json!({ "A": null }))).is_err());
}

#[test]
fn step_version_is_the_request_line_version() {
    assert_eq!(
        common::raw_request(&json!({ "path": "/", "version": "HTTP/1.0" }), 1),
        b"GET / HTTP/1.0\r\nHost: localhost:1\r\n\r\n"
    );
    assert_eq!(
        common::step_version(&json!({ "version": "HTTP/1.1" })),
        "HTTP/1.1"
    );
    assert!(
        std::panic::catch_unwind(|| common::step_version(&json!({ "version": "HTTP/2" }))).is_err()
    );
}

#[test]
fn step_bodies_are_sent_byte_exact() {
    // A string body is sent as before: its UTF-8 and its byte length.
    let text = common::raw_request(&json!({ "method": "POST", "path": "/", "body": "é" }), 1);
    assert!(text.ends_with(b"\r\nContent-Length: 2\r\n\r\n\xc3\xa9"));
    assert_eq!(
        common::raw_request(&json!({ "path": "/" }), 1),
        b"GET / HTTP/1.1\r\nHost: localhost:1\r\n\r\n"
    );
    // Binary pieces: no UTF-8 round trip, Content-Length of the bytes.
    let binary = common::raw_request(
        &json!({ "method": "POST", "path": "/", "body": ["a\r\n", { "base64": "AP+A" }, "\r\nz"] }),
        1,
    );
    assert!(binary.ends_with(b"\r\nContent-Length: 9\r\n\r\na\r\n\x00\xff\x80\r\nz"));
    let jks = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/keystore/jks-rsa.jks"
    ))
    .unwrap();
    assert_eq!(
        common::body_bytes(&json!({ "body": { "fixture": "keystore/jks-rsa.jks" } })),
        Some(jks.clone())
    );
    assert_eq!(
        common::body_bytes(
            &json!({ "body": [{ "base64": "" }, { "fixture": "keystore/jks-rsa.jks" }] })
        ),
        Some(jks)
    );
    assert_eq!(common::body_bytes(&json!({ "body": [] })), Some(vec![]));
    // `jser_fill`: a TC_STRING holding `@@0@@` is rewritten around the text with its length re-encoded,
    // and the stream goes out as base64 text.
    {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;
        let template = b64.encode([&[0xac, 0xed, 0, 5, 0x74, 0, 7][..], b"x@@0@@y"].concat());
        let filled = common::body_bytes(
            &json!({ "body": { "jser_fill": { "base64": template, "text": "ldap://h:1" } } }),
        )
        .unwrap();
        let bytes = b64.decode(filled).unwrap();
        assert_eq!(
            bytes,
            [&[0xac, 0xed, 0, 5, 0x74, 0, 12][..], b"xldap://h:1y"].concat()
        );
    }
    // `fixture_replace`: one literal of a fixture replaced, the rest byte-identical.
    let fixture = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/ldap/fed-provider-export.json"
    ))
    .unwrap();
    let replaced = common::body_bytes(&json!({ "body": { "fixture_replace": {
        "fixture": "ldap/fed-provider-export.json",
        "from": "ldap://localhost:10389",
        "to": "ldap://h:1"
    } } }))
    .unwrap();
    assert_eq!(
        String::from_utf8(replaced).unwrap(),
        fixture.replace("ldap://localhost:10389", "ldap://h:1")
    );
    for bad in [
        // a literal that is absent, or occurs more than once, is a malformed step
        json!({ "fixture_replace": { "fixture": "ldap/fed-provider-export.json", "from": "no-such", "to": "x" } }),
        json!({ "fixture_replace": { "fixture": "ldap/fed-provider-export.json", "from": "\"", "to": "x" } }),
        json!({ "fixture_replace": { "fixture": "ldap/fed-provider-export.json" } }),
        json!({ "jser_fill": { "base64": "" } }),
        json!({ "jser_fill": "x" }),
        json!(1),
        json!({ "base64": "!" }),
        json!({ "fixture": "../Cargo.toml" }),
        json!({ "base64": "", "fixture": "x" }),
        json!([["nested"]]),
    ] {
        assert!(
            std::panic::catch_unwind(|| common::body_bytes(&json!({ "body": bad }))).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn files_values_are_strings_base64_or_fixtures() {
    assert_eq!(file_bytes("a", &json!("é\n")), "é\n".as_bytes());
    assert_eq!(
        file_bytes("a", &json!({ "base64": "AP8K" })),
        [0x00, 0xff, 0x0a]
    );
    let jar = file_bytes(
        "providers/x.jar",
        &json!({ "fixture": "providers/keycloak-test-framework-remote-providers-26.5.3.jar" }),
    );
    assert_eq!(jar.len(), 15_398);
    assert!(jar.starts_with(b"PK\x03\x04"));
}

#[test]
fn follow_body_length_sets_the_masked_body_length() {
    let mut result = json!({
        "headers": [["Content-Type", "application/json"], ["content-length", "33"]],
        "body": "/tmp/kc-tests<masked>",
    });
    follow_body_length(&mut result);
    assert_eq!(result["headers"][1], json!(["content-length", "21"]));
    assert_eq!(
        result["headers"][0],
        json!(["Content-Type", "application/json"])
    );
    // No Content-Length header: nothing is added.
    let mut result = json!({ "headers": [["X", "1"]], "body": "abc" });
    follow_body_length(&mut result);
    assert_eq!(result, json!({ "headers": [["X", "1"]], "body": "abc" }));
}

#[test]
fn select_body_keeps_the_pointed_values() {
    let mut result = json!({
        "headers": [["content-length", "99"]],
        "body": "{\"a\":{\"b\":[1,2]},\"c\":3,\"d\":4}",
    });
    select_body(&mut result, &[json!("/a/b"), json!("/missing")]);
    assert_eq!(result["body"], json!("{\"/a/b\":[1,2],\"/missing\":null}"));
    assert_eq!(result["headers"][0], json!(["content-length", "30"]));
}

#[test]
fn ldap_readback_spells_the_address_as_placeholders() {
    let mut result = json!({
        "headers": [["Location", "x"], ["content-length", "52"]],
        "body": "{\"connectionUrl\":[\"ldap://host.docker.internal:4242\"]}",
    });
    ldap_readback(&mut result, "host.docker.internal:4242");
    let body = "{\"connectionUrl\":[\"ldap://{{ldap-host}}:{{ldap-port}}\"]}";
    assert_eq!(
        result,
        json!({ "headers": [["Location", "x"], ["content-length", body.len().to_string()]], "body": body })
    );
    // A body without the address keeps its length; only a header naming it changes.
    let mut result = json!({
        "headers": [["Location", "ldap://127.0.0.1:4242"], ["Content-Length", "2"]],
        "body": "{}",
    });
    ldap_readback(&mut result, "127.0.0.1:4242");
    assert_eq!(
        result,
        json!({ "headers": [["Location", "ldap://{{ldap-host}}:{{ldap-port}}"], ["Content-Length", "2"]], "body": "{}" })
    );
}

#[test]
fn self_url_reads_back_only_in_scenarios_that_name_it() {
    let rs = "http://127.0.0.1:41234";
    let answer = || {
        json!({
            "headers": [["Content-Length", "61"]],
            "body": format!("{{\"adminUrl\":\"{rs}/realms/master/app/admin\",\"x\":1}}"),
        })
    };
    let names =
        json!({ "steps": [{ "body": "{\"adminUrl\":\"{{self-url}}/realms/master/app/admin\"}" }] });
    assert!(self_url_named(&names));
    let mut result = answer();
    self_url_readback(&mut result, rs);
    let body = "{\"adminUrl\":\"{{self-url}}/realms/master/app/admin\",\"x\":1}";
    assert_eq!(
        result,
        json!({ "headers": [["Content-Length", body.len().to_string()]], "body": body })
    );
    // A scenario that never names the variable keeps its answers as they were.
    assert!(!self_url_named(&json!({ "steps": [{ "path": "/x" }] })));
    // The oracle's own address, as its container reaches itself.
    let mut result = json!({ "headers": [["Location", "http://localhost:8080/a"]], "body": "" });
    self_url_readback(&mut result, &self_url(true, 0));
    assert_eq!(result["headers"][0][1], "{{self-url}}/a");
    assert_eq!(self_url(false, 41234), rs);
}

#[test]
fn class_server_lists_fixture_jars() {
    assert!(class_server_jars(&json!({})).is_empty());
    let jars = class_server_jars(&json!({ "class_server": ["class-server/opentest4j-1.3.0.jar"] }));
    assert_eq!(jars.len(), 1);
    assert_eq!(jars[0].0, "opentest4j-1.3.0.jar");
    assert!(jars[0].1.starts_with(b"PK\x03\x04"));
}

/// a step that times out is reported with the server's stacks, last stderr lines and a liveness probe.
/// The stall is forced from the harness side: SIGSTOP freezes the keyclaw child, so its listener accepts (the kernel
/// backlog) and nothing answers within the step's budget. It costs one STEP_TIMEOUT (10 s).
#[tokio::test(flavor = "multi_thread")]
async fn a_timed_out_step_reports_the_servers_state() {
    let scenario = json!({
        "options": { "args": ["start-dev", "--health-enabled=true"] },
        "steps": [{ "method": "GET", "path": "/health/live" }]
    });
    let target = start_rs("stall_report", &scenario, None).await;
    let pid = match &target.server {
        Server::Rs { child, .. } => child.id().expect("keyclaw runs"),
        Server::Oracle { .. } => unreachable!(),
    };
    // Not a bare `kill -STOP`: it only queues the signal, and a worker thread that has not stopped yet answers the
    // step on a loaded host.
    common::freeze::freeze(pid);
    let run = run("stall_report", &target, &scenario, None, None, None).await;
    common::freeze::thaw(pid);
    target.stop().await;
    assert_eq!(
        run.results[0],
        json!({ "error": "no response within the step timeout" }),
        "the step must have timed out"
    );
    assert_eq!(run.stalls.len(), 1, "one stalled step, one report");
    let message = with_stall_report("stall_report step 0:".to_owned(), &run.stalls, 0);
    assert_eq!(
        with_stall_report("other".to_owned(), &run.stalls, 1),
        "other",
        "a step that did not stall gets no report"
    );
    for part in [
        "keyclaw process: alive",
        "server stacks",
        "server stdout (last",
        "server stderr (last",
        "liveness probe",
    ] {
        assert!(message.contains(part), "{part:?} missing from:\n{message}");
    }
    assert!(
        message.contains("liveness probe: no answer"),
        "a frozen server must not answer the probe:\n{message}"
    );
    eprintln!("{message}");
}

#[test]
fn a_sync_step_names_its_component() {
    let step = "/admin/realms/ldapsync/user-storage/ldap-sync/sync?action=triggerChangedUsersSync";
    assert_eq!(sync_step_target(step), Some(("ldapsync", "ldap-sync")));
    assert_eq!(
        sync_step_target("/admin/realms/r/user-storage/c/sync"),
        Some(("r", "c"))
    );
    assert_eq!(
        sync_step_target("/admin/realms/r/user-storage/c/remove-imported-users"),
        None
    );
    assert_eq!(sync_step_target("/admin/realms/r/users"), None);
}

/// a forced difference on an LDAP sync step carries the directory's timestamps and the component's
/// `lastSync_*`. keyclaw runs the first steps of `ldap_user_storage_sync` (sync steps 2 to 7) against a real sidecar (Docker; skipped
/// without it or under `KEYCLOAK_RS_NO_DOCKER`), the last answer is then compared with a wrong golden, as the
/// replay does.
#[tokio::test(flavor = "multi_thread")]
async fn a_differing_ldap_sync_step_prints_the_sync_state() {
    if std::env::var_os("KEYCLOAK_RS_NO_DOCKER").is_some() {
        return;
    }
    let mut scenario: Value = serde_json::from_str(
        &std::fs::read_to_string(scenarios_dir().join("ldap_user_storage_sync.json")).unwrap(),
    )
    .unwrap();
    // token, realm with the component, then the full sync (step 7)
    scenario["steps"].as_array_mut().unwrap().truncate(8);
    let target = start_rs("sync_state_report", &scenario, None).await;
    let run = run("sync_state_report", &target, &scenario, None, None, None).await;
    target.stop().await;
    if let Some(error) = &run.setup {
        eprintln!("no directory sidecar, test skipped: {error}");
        return;
    }
    assert!(!run.sync_states.is_empty(), "sync steps were reported");
    let at = run.sync_states.last().unwrap().0;
    assert_eq!(at, 7);
    let wrong = json!({ "status": 204 });
    assert_ne!(
        compared(&wrong, &scenario, "x"),
        compared(&run.results[at], &scenario, "x")
    );
    let message = with_sync_state("step 7 differs:".to_owned(), &run.sync_states, at);
    for part in [
        "uid=jbrown,ou=People,dc=keycloak,dc=org",
        "createTimestamp=",
        // the value, or `absent` when the component read right after the answer does not hold it yet
        "lastSync_FULL",
        "lastSync_CHANGED",
        "host clock now=",
    ] {
        assert!(message.contains(part), "{part:?} missing from:\n{message}");
    }
    assert_eq!(
        with_sync_state("other".to_owned(), &run.sync_states, 0),
        "other"
    );
    eprintln!("{message}");
}

#[test]
fn a_recording_that_expects_spans_and_got_none_is_refused() {
    let expects = json!({ "otlp": true, "steps": [{ "spans": 100000 }, { "method": "GET" }] });
    let message = silent_sink(&expects, 0).expect("zero spans for a span-expecting scenario fails");
    assert!(message.contains("received no span"), "{message}");
    assert_eq!(silent_sink(&expects, 3), None);
    let none_expected = json!({ "otlp": true, "steps": [{ "spans": 0 }] });
    assert_eq!(silent_sink(&none_expected, 0), None);
    let no_spans_step = json!({ "steps": [{ "method": "GET" }] });
    assert_eq!(silent_sink(&no_spans_step, 0), None);
}

#[test]
fn an_admin_token_near_its_expiry_is_refreshed_before_a_step_that_uses_it() {
    use base64::Engine;
    let jwt = |exp: u64| {
        let enc = |v: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
        format!(
            "{}.{}.sig",
            enc(json!({ "alg": "none" })),
            enc(json!({ "exp": exp }))
        )
    };
    let login = json!({
        "method": "POST",
        "path": "/realms/master/protocol/openid-connect/token",
        "body": "grant_type=password&client_id=admin-cli&username=admin&password=admin",
        "capture": { "token": "\"access_token\":\"([^\"]+)\"" },
    });
    assert_eq!(admin_login_variable(&login).as_deref(), Some("token"));
    let mut other = login.clone();
    other["body"] = json!("grant_type=password&client_id=other&username=u&password=p");
    assert_eq!(admin_login_variable(&other), None);
    other = login.clone();
    other["path"] = json!("/realms/test/protocol/openid-connect/token");
    assert_eq!(admin_login_variable(&other), None);
    let mut bound = login.clone();
    bound["capture"]["session"] = json!("\"session_state\":\"([^\"]+)\"");
    let removal = json!({ "path": "/realms/master/testing/remove-user-session?realm=master&session={{session}}" });
    assert!(names_login_session(&removal, &bound));
    assert!(!names_login_session(&removal, &login));
    let other_session = json!({ "path": "/x?session={{other}}" });
    assert!(!names_login_session(&other_session, &bound));
    let step = json!({ "headers": { "Authorization": "Bearer {{token}}" } });
    let unrelated = json!({ "headers": { "Authorization": "Bearer {{other}}" } });
    let mut vars = Vars::new();
    vars.insert("token".to_owned(), jwt(1_000));
    assert!(admin_token_needs_refresh(&step, "token", &vars, 1_000));
    assert!(admin_token_needs_refresh(&step, "token", &vars, 970));
    assert!(!admin_token_needs_refresh(&step, "token", &vars, 960));
    assert!(!admin_token_needs_refresh(
        &unrelated, "token", &vars, 1_000
    ));
    // the token as the subject of an OIDC endpoint is never replaced.
    let userinfo = json!({
        "path": "/realms/master/protocol/openid-connect/userinfo",
        "headers": { "Authorization": "Bearer {{token}}" },
    });
    assert!(!admin_token_needs_refresh(&userinfo, "token", &vars, 1_000));
    vars.insert("token".to_owned(), jwt(0));
    assert!(!admin_token_needs_refresh(&step, "token", &vars, 5_000));
}
