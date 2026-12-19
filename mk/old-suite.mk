# Upstream's old Arquillian suite (testsuite/integration-arquillian/tests/base 26.5.3, unmodified), run by
# upstream-tests/old-suite/run.sh in throwaway containers through upstream's own auth-server-quarkus container, which
# runs `kc.sh` from a home: upstream's (oracle-distribution) or servers/auth-server/quarkus's overlay on the
# /opt/keycloak of $(ORACLE_IMAGE) (oracle-rs) or $(IMAGE) (rs; run `make image` first). OLD_TARGET picks one;
# OLD_TRANCHE = a file in upstream-tests/old-suite/tranches/ (smoke, organization, exportimport, cli; all = the whole
# suite upstream CI runs: hours per target, run it a package at a time with CLASSES=<line>); CLASSES=<surefire
# patterns> overrides it. The suite is built from the submodule on first use (it is not on Maven Central).
# OLD_CLI = the kcadm.sh/kcreg.sh the cli classes run: dist (upstream's JARs) or rs (client-cli-rs's
# binaries, built from CLIENT_CLI_SRC, default crates/client-cli-rs); an rs run's results are old-suite/<target>-cli-rs.
OLD_TARGET ?= rs
OLD_TRANCHE ?= smoke
OLD_CLI ?= dist

.PHONY: upstream-old-tests upstream-old-tests-all upstream-old-results upstream-old-tests-cli upstream-old-results-cli

upstream-old-tests:
	CLIENT_CLI=$(OLD_CLI) ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) upstream-tests/old-suite/run.sh $(OLD_TARGET) \
		$(OLD_TRANCHE)

# oracle-distribution then rs (a failing run does not stop the next), then the tallies and the diff; the target exits
# with the worst code of the runs (a red run is no longer swallowed).
upstream-old-tests-all:
	@code=0; for t in oracle-distribution rs; do \
		ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) upstream-tests/old-suite/run.sh $$t $(OLD_TRANCHE) || { c=$$?; [ $$c -gt $$code ] && code=$$c; }; \
	done; \
	$(MAKE) upstream-old-results || { c=$$?; [ $$c -gt $$code ] && code=$$c; }; \
	echo "upstream-old-tests-all: worst exit $$code"; exit $$code

upstream-old-results:
	upstream-tests/results.py tally old-suite/oracle-distribution old-suite/rs
	upstream-tests/results.py diff old-suite/oracle-distribution old-suite/rs

# The cli tranche's three runs: the baseline (upstream's server and JARs), client-cli-rs against
# upstream's server (the CLI alone), keycloak-rs's server with client-cli-rs; then the tallies and both diffs against
# the baseline. Exits with the worst code, as upstream-old-tests-all does.
upstream-old-tests-cli:
	@code=0; for run in oracle-distribution:dist oracle-distribution:rs rs:rs; do \
		CLIENT_CLI=$${run#*:} ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) \
			upstream-tests/old-suite/run.sh $${run%%:*} cli || { c=$$?; [ $$c -gt $$code ] && code=$$c; }; \
	done; \
	$(MAKE) upstream-old-results-cli || { c=$$?; [ $$c -gt $$code ] && code=$$c; }; \
	echo "upstream-old-tests-cli: worst exit $$code"; exit $$code

upstream-old-results-cli:
	upstream-tests/results.py tally old-suite/oracle-distribution old-suite/oracle-distribution-cli-rs \
		old-suite/rs-cli-rs
	upstream-tests/results.py diff old-suite/oracle-distribution old-suite/oracle-distribution-cli-rs
	upstream-tests/results.py diff old-suite/oracle-distribution old-suite/rs-cli-rs
