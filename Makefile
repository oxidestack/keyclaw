PY ?= python3

.PHONY: tools-test layering layering-check deny java-compat-rev-check

LAYERING = $(PY) -I tools/layering/modgraph.py src --layers tools/layering/layers.txt --breaks tools/layering/breaks.txt

layering: ## the crates, the back-edge weight per crate pair and per break, the total (LAYERING_FULL=1 adds every item path)
	$(LAYERING) $(if $(LAYERING_FULL),,--brief)

layering-check: ## the layering gate: fails on an unassigned module or use, or uses above tools/layering/baseline.txt
	$(LAYERING) --check tools/layering/baseline.txt

tools-test: layering-check ## the tests of tools/, and the layering gate
	$(PY) -m unittest discover -s tools/tests
	$(PY) -m unittest discover -s tools/public

# The publication gate (tools/public/public_check.py, from mock-server-rs): no company's name, nothing of the author's
# environment, no internal host, no local path and no reference to the private worklog (a ticket, decision record or
# research number, one of its paths) in a tracked file or an unpushed commit message. The denylist names the private
# things and so lives outside the repository: PUBLIC_DENYLIST, default ~/.config/oxidestack/public-denylist (shared by
# the oxidestack repositories); PUBLIC_DENYLIST=none runs the built-in patterns and the worklog rule alone. A
# worklog path in the tree is a finding too (PUBLIC_WORKLOG_PATHS=findings; `exclude` skips those paths). The pre-push hook calls it with PUSH=<remote> and
# git's ref lines on stdin.
.PHONY: public-check hooks
HOOKS_DIR ?= $(shell git rev-parse --git-path hooks)
PUBLIC_WORKLOG_PATHS ?= findings

public-check: ## fail on a private name, a local path, an internal host or a worklog reference in a tracked file or an unpushed commit message; PUBLIC_DENYLIST=<file>|none
	PUBLIC_WORKLOG_PATHS='$(PUBLIC_WORKLOG_PATHS)' $(if $(PUBLIC_DENYLIST),PUBLIC_DENYLIST='$(PUBLIC_DENYLIST)') $(PY) tools/public/public_check.py $(if $(PUSH),--pre-push $(PUSH))

hooks: ## install the pre-push hook: make public-check before every push
	@mkdir -p '$(HOOKS_DIR)'
	@if [ -e '$(HOOKS_DIR)/pre-push' ] && ! cmp -s tools/public/pre-push '$(HOOKS_DIR)/pre-push'; then \
		echo "hooks: $(HOOKS_DIR)/pre-push exists and differs from tools/public/pre-push; move it away first" >&2; exit 1; fi
	install -m 755 tools/public/pre-push '$(HOOKS_DIR)/pre-push'

# The commit-message gate (tools/lint/commits.py, CONTRIBUTING.md "Commit messages"): its fixtures, then every commit
# after the base (BASE in the script, COMMITS_BASE overrides; empty checks the fixtures alone), each with the DCO
# sign-off unless COMMITS_SIGNOFF=0. The pre-push hook may call it with PUSH=<remote> and git's ref lines on stdin.
.PHONY: commits-check lint-actions gitleaks
commits-check: ## the commit messages after the base, each Conventional and signed off; PUSH=<remote> with git's pre-push ref lines on stdin: the pushed ones
	COMMITS_SIGNOFF='$(or $(COMMITS_SIGNOFF),1)' $(PY) tools/lint/commits.py $(if $(PUSH),--pre-push $(PUSH))

lint-actions: ## actionlint and zizmor on .github/ (Linux: tools/ci/lint-actions.sh fetches the pinned binaries; on the Mac run it in a rust container)
	sh tools/ci/lint-actions.sh

gitleaks: ## credentials in the history and the tree (Linux: tools/ci/gitleaks.sh, .gitleaks.toml)
	sh tools/ci/gitleaks.sh

deny: ## the licence gate (CI `licenses` job): every crate allowlisted or a named exception in deny.toml
	cargo deny --locked check licenses

java-compat-rev-check: ## every crates/*/java-compat-rs.rev names crates/java-compat-rs's HEAD (CI `test`)
	bin/check-java-compat-rev

# `make` alone runs `cargo test`.
.DEFAULT_GOAL := test

ORACLE_IMAGE ?= quay.io/keycloak/keycloak:26.5.3
ORACLE_NAME ?= keycloak-rs-oracle
ORACLE_PORT ?= 28080
ORACLE_MANAGEMENT_PORT ?= 29000
IMAGE ?= keycloak-rs:26.5.3

.PHONY: test record record-oracle record-process record-tty record-postgres record-h2 swap oracle oracle-stop image image-test image-process \
	image-platform submodules worktree-image upstream-tests upstream-tests-all upstream-results testsuite-providers \
	upstream-dist-tests upstream-dist-tests-all upstream-dist-results upstream-ci

test:
	cargo test

# Goldens: one oracle container per scenario (oracle scenarios) or per invocation (process scenarios), on ephemeral
# ports. KEYCLOAK_RS_SCENARIO=<substring> records only matching oracle/process scenarios, and then `record` skips
# `record-postgres` and `record-h2` (their goldens have no per-scenario filter), so `KEYCLOAK_RS_SCENARIO=<name> make
# record` re-records only that scenario's golden. `record-oracle` / `record-process` record one harness.
record: record-oracle record-process record-tty $(if $(KEYCLOAK_RS_SCENARIO),,record-postgres record-h2)
	$(if $(KEYCLOAK_RS_SCENARIO),@echo "KEYCLOAK_RS_SCENARIO is set: record-postgres and record-h2 skipped")

record-oracle:
	KEYCLOAK_RS_RECORD=1 KEYCLOAK_RS_ORACLE_IMAGE=$(ORACLE_IMAGE) cargo test --test oracle scenarios_match_the_oracle -- --nocapture

record-process:
	KEYCLOAK_RS_RECORD=1 KEYCLOAK_RS_ORACLE_IMAGE=$(ORACLE_IMAGE) cargo test --test process process_scenarios_match_the_oracle -- --nocapture

record-tty:
	KEYCLOAK_RS_RECORD=1 KEYCLOAK_RS_ORACLE_IMAGE=$(ORACLE_IMAGE) cargo test --test tty -- --nocapture

# PostgreSQL goldens: the embedded schema snapshot (src/storage/postgres/golden/) and tests/postgres/*.golden.*.
# Builds and keeps the local image keycloak-rs-oracle-postgres:26.5.3 (the oracle after `build --db=postgres`);
# `docker rmi` it after changing ORACLE_IMAGE.
record-postgres:
	KEYCLOAK_RS_RECORD=1 KEYCLOAK_RS_ORACLE_IMAGE=$(ORACLE_IMAGE) cargo test --test postgres -- --nocapture --test-threads=1

# dev-file goldens: Liquibase's JDBC program (src/storage/h2/golden/liquibase.java) and tests/h2/schema.golden.txt,
# from the oracle's start-dev with H2's file trace.
record-h2:
	KEYCLOAK_RS_RECORD=1 KEYCLOAK_RS_ORACLE_IMAGE=$(ORACLE_IMAGE) cargo test --test h2 -- --nocapture

# The swap harnesses: every tests/swap/*.json flow on the oracle and keycloak-rs against shared throwaway databases,
# then a dev-file data/h2 one implementation wrote served by the other, both ways; then partialImport's PostgreSQL error records and a non-imported LDAP user's rows.
swap:
	KEYCLOAK_RS_SWAP=1 KEYCLOAK_RS_ORACLE_IMAGE=$(ORACLE_IMAGE) cargo test --test postgres_swap -- --nocapture
	KEYCLOAK_RS_SWAP=1 KEYCLOAK_RS_ORACLE_IMAGE=$(ORACLE_IMAGE) cargo test --test h2_swap -- --nocapture
	KEYCLOAK_RS_SWAP=1 KEYCLOAK_RS_ORACLE_IMAGE=$(ORACLE_IMAGE) cargo test --test postgres_partial_import -- --nocapture
	KEYCLOAK_RS_SWAP=1 KEYCLOAK_RS_ORACLE_IMAGE=$(ORACLE_IMAGE) cargo test --test postgres_ldap_no_import -- --nocapture

# A long-running oracle for exploring by hand (start-dev, admin/admin, health and metrics on).
oracle:
	docker run -d --name $(ORACLE_NAME) -p $(ORACLE_PORT):8080 -p $(ORACLE_MANAGEMENT_PORT):9000 \
		-e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
		-e KC_HEALTH_ENABLED=true -e KC_METRICS_ENABLED=true $(ORACLE_IMAGE) start-dev

oracle-stop:
	docker rm -f $(ORACLE_NAME)

# The drop-in image (Dockerfile), tagged as the oracle's version so a swap changes only the repository name. Its build
# inputs include every submodule; it stops before Docker when they are not checked out (a fresh `git worktree add`).
# PLATFORMS = the platforms to build, as `docker build --platform` takes them (`linux/amd64,linux/arm64`, as the
# oracle's index; the binary is cross-compiled); empty builds the Docker host's own. A multi-platform tag
# needs Docker's containerd image store. The provenance labels name this repository's remote, commit and build time.
# PLATFORM (the test targets' one platform) does not feed PLATFORMS: testing a platform never rebuilds the tag.
SUBMODULES := upstream/keycloak crates/h2-rs crates/freemarker-rs crates/java-compat-rs crates/client-cli-rs crates/jgroups-rs crates/infinispan-rs crates/caffeine-rs
PLATFORMS ?=
IMAGE_SOURCE ?= $(patsubst %.git,%,$(shell git remote get-url $$(git remote | head -n 1) 2>/dev/null))
image:
	@for p in $(SUBMODULES); do [ -e $$p/.git ] || { echo "$$p is not checked out: run \`make worktree-image\` in a" \
		"git worktree, or \`git submodule update --init\` in the main checkout" >&2; exit 1; }; done
	docker build $(if $(PLATFORMS),--platform $(PLATFORMS)) --build-arg ORACLE_IMAGE=$(ORACLE_IMAGE) \
		--build-arg IMAGE_SOURCE=$(IMAGE_SOURCE) --build-arg IMAGE_REVISION=$$(git rev-parse HEAD) \
		--build-arg IMAGE_CREATED=$$(date -u +%Y-%m-%dT%H:%M:%SZ) -t $(IMAGE) .

# Checks out the submodules of a linked worktree (`git worktree add`) from the main checkout's own submodule
# repositories, offline. The URL is overridden for this command only, so the shared .git/config and the main checkout
# are left as they are; the clones land in the worktree's private .git/worktrees/<name>/modules and go with it.
submodules:
	@main=$$(git worktree list --porcelain | sed -n '1s/^worktree //p'); \
	for p in $(SUBMODULES); do \
		[ -e $$p/.git ] && continue; \
		[ -e "$$main/$$p/.git" ] || { echo "$$p is not checked out in the main checkout $$main either:" \
			"run \`git submodule update --init\` there" >&2; exit 1; }; \
		name=$$(git config -f .gitmodules --get-regexp '^submodule\..*\.path$$' | awk -v p=$$p '$$2 == p {print $$1}' \
			| sed -e 's/^submodule\.//' -e 's/\.path$$//'); \
		git -c protocol.file.allow=always -c "submodule.$$name.url=$$main/$$p" \
			submodule update --init -- $$p || exit 1; \
	done

# `make image` in a linked worktree: the submodules from the main checkout, then the image.
worktree-image: submodules
	$(MAKE) image

# The test targets' image. Without PLATFORM they build $(IMAGE) for the host's platform first (`image`). With PLATFORM
# they test that platform's variant of the $(IMAGE) already there and build nothing, so a multi-arch tag
# (`make image PLATFORMS=linux/amd64,linux/arm64`) stays a two-platform index and each platform is tested in turn;
# `image-platform` stops when the tag has no such variant and names the revision it tests.
IMAGE_UNDER_TEST = $(if $(PLATFORM),image-platform,image)
# `docker image inspect --platform` is newer than the hosted runners' docker, so the check reads the platform of the
# image the tag resolves to (`.Os/.Architecture`): the host's own variant of a multi-arch tag.
image-platform:
	@[ -n "$(PLATFORM)" ] || { echo "image-platform needs PLATFORM=<os/arch>" >&2; exit 1; }
	@have=$$(docker image inspect --format '{{.Os}}/{{.Architecture}}' $(IMAGE)) && [ "$$have" = "$(PLATFORM)" ] || { \
		echo "$(IMAGE) has no $(PLATFORM) variant (it is $${have:-missing}):" \
		"build it first, e.g. \`make image PLATFORMS=linux/amd64,linux/arm64\`" >&2; exit 1; }
	@echo "testing the $(PLATFORM) variant of $(IMAGE) as built (revision $$(docker image inspect --format \
		'{{index .Config.Labels "org.opencontainers.image.revision"}}' $(IMAGE)); HEAD is" \
		"$$(git rev-parse HEAD)); not rebuilt"

# Image checks against the oracle image (tests/image.rs): layout and metadata, and a Dockerfile `FROM` each image
# running `kc.sh build` then `start --optimized`. Plain `cargo test` skips them. PLATFORM = one platform to check
# (`linux/amd64`; emulated where it is not the host's): both images run as that platform (DOCKER_DEFAULT_PLATFORM),
# and $(IMAGE) is the one already built (see IMAGE_UNDER_TEST).
image-test: $(IMAGE_UNDER_TEST)
	$(if $(PLATFORM),DOCKER_DEFAULT_PLATFORM=$(PLATFORM)) KEYCLOAK_RS_IMAGE=$(IMAGE) \
		KEYCLOAK_RS_ORACLE_IMAGE=$(ORACLE_IMAGE) cargo test --test image -- --nocapture

# The process scenarios of tests/process.rs against the image instead of the binary, compared with the same goldens.
# PLATFORM as for image-test.
image-process: $(IMAGE_UNDER_TEST)
	$(if $(PLATFORM),DOCKER_DEFAULT_PLATFORM=$(PLATFORM)) KEYCLOAK_RS_IMAGE=$(IMAGE) \
		cargo test --test process process_scenarios_match_the_oracle -- --nocapture

# Upstream's new-framework suite (keycloak-tests-base 26.5.3, unmodified), run by upstream-tests/run.sh in a
# throwaway container. UPSTREAM_TARGET = oracle-distribution (upstream's own way) | oracle-rs (our supplier, the oracle
# image's /opt/keycloak) | rs (our supplier, the /opt/keycloak of $(IMAGE); run `make image` first). TRANCHE = a file in
# upstream-tests/new-framework/tranches/ (smoke, t1, admin, all); CLASSES=<surefire patterns> overrides it.
UPSTREAM_TARGET ?= rs
TRANCHE ?= smoke
upstream-tests:
	ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) upstream-tests/run.sh $(UPSTREAM_TARGET) $(TRANCHE)

# The three targets in the agreed order, then the per-test tallies and diffs between them. run.sh exits non-zero when a
# test failed; a red target does not stop the next ones, and the target exits with the worst code.
upstream-tests-all: image
	@code=0; for t in oracle-distribution oracle-rs rs; do \
		ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) upstream-tests/run.sh $$t $(TRANCHE) || { c=$$?; [ $$c -gt $$code ] && code=$$c; }; \
	done; \
	upstream-tests/results.py tally oracle-distribution oracle-rs rs; \
	upstream-tests/results.py diff oracle-distribution oracle-rs; \
	upstream-tests/results.py diff oracle-rs rs; \
	echo "upstream-tests-all: worst run.sh exit $$code"; exit $$code

upstream-results:
	upstream-tests/results.py tally oracle-distribution oracle-rs rs
	upstream-tests/results.py diff oracle-distribution oracle-rs
	upstream-tests/results.py diff oracle-rs rs
	upstream-tests/results.py check

# Upstream's distribution tests (quarkus/tests/integration 26.5.3, tranche T5, unmodified), run by
# upstream-tests/distribution/run.sh in a throwaway container: RawKeycloakDistribution unpacks the Maven dist zip
# (oracle-distribution) or a zip of the /opt/keycloak of $(ORACLE_IMAGE) (oracle-rs) or $(IMAGE) (rs). UPSTREAM_TARGET as
# above; DIST_TRANCHE = a file in upstream-tests/distribution/tranches/ (smoke, cli-dist); CLASSES=<surefire patterns>
# overrides it (e.g. CLASSES=org/keycloak/it/cli/dist/HelpCommandDistTest).
DIST_TRANCHE ?= smoke
upstream-dist-tests:
	ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) upstream-tests/distribution/run.sh $(UPSTREAM_TARGET) $(DIST_TRANCHE)

# As upstream-tests-all: every target runs, then the results; the worst exit code of the runs and the results wins.
upstream-dist-tests-all: image
	@code=0; for t in oracle-distribution oracle-rs rs; do \
		ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) upstream-tests/distribution/run.sh $$t $(DIST_TRANCHE) || { c=$$?; [ $$c -gt $$code ] && code=$$c; }; \
	done; \
	$(MAKE) upstream-dist-results || { c=$$?; [ $$c -gt $$code ] && code=$$c; }; \
	echo "upstream-dist-tests-all: worst exit $$code"; exit $$code

upstream-dist-results:
	upstream-tests/results.py tally distribution/oracle-distribution distribution/oracle-rs distribution/rs
	upstream-tests/results.py diff distribution/oracle-distribution distribution/oracle-rs
	upstream-tests/results.py diff distribution/oracle-rs distribution/rs
	upstream-tests/results.py check

# The CI jobs' way of running upstream's suites on `rs` (upstream-tests/ci.sh): no image and no Docker
# inside, so it runs here in the CI jobs' own images, neither with the Docker socket. `upstream-home` builds keycloak-rs
# (Linux, release) and assembles its home; the suite then runs in the Maven image and gates as the job does.
# UPSTREAM_MODULE = new-framework (TRANCHE as above) | distribution (TRANCHE=cli-dist or smoke). The build and the Maven
# repository live in docker volumes; the home and the reports land in this checkout (target/upstream-home,
# upstream-tests/*/target/rs).
UPSTREAM_MODULE ?= new-framework
UPSTREAM_CI_RUST_IMAGE ?= rust:1.98.0-bookworm
UPSTREAM_CI_MAVEN_IMAGE ?= maven:3.9.16-eclipse-temurin-21-noble
upstream-ci:
	docker run --rm -v "$(CURDIR)":/workspace -w /workspace -v keycloak-rs-upstream-ci-cargo:/usr/local/cargo/registry \
		-v keycloak-rs-upstream-ci-target:/cargo-target -e CARGO_TARGET_DIR=/cargo-target $(UPSTREAM_CI_RUST_IMAGE) \
		bash upstream-tests/ci.sh home
	docker run --rm -v "$(CURDIR)":/workspace -w /workspace -v keycloak-rs-upstream-m2:/root/.m2 \
		-e M2_REPO=/root/.m2/repository $(UPSTREAM_CI_MAVEN_IMAGE) bash -c \
		'apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 >/dev/null \
		&& bash upstream-tests/ci.sh run $(UPSTREAM_MODULE) $(TRANCHE)'

# Upstream's old-suite provider JARs (integration-arquillian-testsuite-providers[-deployment] 26.5.3), built from the
# upstream/keycloak submodule in a Maven container (they are not on Maven Central); for providers/ of a server under test.
testsuite-providers:
	bin/build-testsuite-providers target/testsuite-providers

# Per-ticket targets live in mk/, so concurrent agents never edit the Makefile.
-include mk/*.mk
