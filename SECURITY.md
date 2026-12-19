# Security policy

keyclaw is an identity and access management server: it holds credentials, signs tokens and decides who may do what,
so a vulnerability in it matters. Please report one privately, and give us the chance to fix it before it is public.

**keyclaw is unfinished** and is not yet meant for production use or real credentials; reports are still welcome and
taken seriously.

## Reporting a vulnerability

Report it through GitHub's private vulnerability reporting: on the repository's **Security** tab, choose
**Report a vulnerability**, or go straight to
[the form](https://github.com/oxidestack/keyclaw/security/advisories/new). Only the maintainers see the report.

**Do not open a public issue or pull request for a vulnerability.**

What helps us most:

- the version: the image tag or digest, or the commit you built;
- how it is deployed: `docker run`, Docker Compose or Kubernetes, the database, and the settings you changed;
- what an attacker sends and what happens: the request, the token or the realm configuration that triggers it;
- what it lets an attacker do: sign in as someone else, read or write another realm's data, forge a token, run code,
  exhaust memory or CPU.

## What happens next

We answer in the report's thread, confirm the problem or explain why it is not one, and agree with you on a fix and a
date to disclose it. The fix is released with a GitHub security advisory, a CVE where one applies, and an entry in the
release notes; you are credited in the advisory unless you would rather not be.

## Supported versions

There is no release yet. Until there is, security fixes go into the `main` branch only; once there are releases, into
the latest one.

## What is in scope

The server and its listeners, its handling of tokens, sessions and credentials, its database access, and the
container image built from this repository.

keyclaw aims to behave as Keycloak 26.5.3 does. A behaviour that differs from Keycloak is a bug, to report as one,
unless it also breaks a security boundary. A vulnerability in Keycloak itself belongs to the
[Keycloak project](https://github.com/keycloak/keycloak/security/policy); if it also affects keyclaw, report it here
too.
