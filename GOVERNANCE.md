# Governance

keyclaw is a small project with one maintainer. This page says how decisions are made now and how that is meant to
grow. The maintainers are listed in [MAINTAINERS.md](MAINTAINERS.md).

## Principles

- **Behaviour is decided by Keycloak.** keyclaw aims to behave identically to Keycloak 26.5.3 (see
  [CONTRIBUTING.md](CONTRIBUTING.md)). A question of the form "what should keyclaw answer?" is settled by asking the
  real `quay.io/keycloak/keycloak:26.5.3` image, not by opinion. Where keyclaw differs, the difference is listed in
  [`docs/divergences.md`](docs/divergences.md) as work to do.
- **Open by default.** Work happens in public issues and pull requests. The one exception is a vulnerability, which
  is reported privately ([SECURITY.md](SECURITY.md)) and disclosed when a fix is out.
- **Everyone follows the [code of conduct](CODE_OF_CONDUCT.md).**

## Roles

- **Contributor**: anyone who opens an issue or a pull request. Changes are signed off under the
  [Developer Certificate of Origin](https://developercertificate.org/); there is no contributor licence agreement.
- **Maintainer**: may review and merge pull requests, and triage and close issues. Maintainers are listed in
  `MAINTAINERS.md` and in `.github/CODEOWNERS`.

## How decisions are made

- A pull request is merged when a maintainer approves it and the required checks pass. A maintainer does not merge
  their own change without the checks passing; while there is one maintainer, the checks are the second pair of eyes.
- A change in direction (the supported Keycloak version, the scope of the drop-in, the licence, this governance)
  is proposed as an issue and stays open for at least 14 days for comment before it is decided. The decision and its
  reason are written on the issue.
- Maintainers aim for consensus. When there is no consensus among several maintainers, a simple majority of the
  maintainers decides; with one maintainer, that maintainer decides.

## Becoming a maintainer

A contributor who has landed several substantial changes, reviewed others' work, and shown they follow the oracle-first
method can be nominated by any maintainer in an issue. The nomination is accepted when every current maintainer
agrees and stays open for at least 7 days. The new maintainer is added to `MAINTAINERS.md` and `CODEOWNERS` in a pull
request.

## Stepping down and removal

A maintainer may step down at any time by a pull request removing their entry. A maintainer who has been inactive for
12 months may be moved to an emeritus list by the other maintainers. If the last maintainer steps down, the project
looks for a successor in the open before archiving the repository.

## Changing this document

By a pull request approved by every maintainer, after the notice period above.
