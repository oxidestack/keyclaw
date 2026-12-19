# A third-party client's own suite, unmodified, against one image, run by consumer-tests/run.sh.
# SUITE = a directory under consumer-tests/ (testcontainers-keycloak); CONSUMER_TARGET = oracle ($(ORACLE_IMAGE)) |
# rs ($(IMAGE); run `make image` first); CONSUMER_TRANCHE = all | a file in consumer-tests/$(SUITE)/tranches/ (smoke).
# Results: consumer-tests/results.py tally|diff|list|failures|gate $(SUITE)/<label>, label <target>[-<tranche>].
# An rs image older than 12 hours fails testcontainers-keycloak's shouldReturnServerInfoNightly: `withNightly()` sets a
# 12-hour age-based pull policy, and the pull of a local-only tag fails. Rebuild it (`make image`) first; CI always does
# (consumer-tests/testcontainers-keycloak/ci.sh, the `consumer-testcontainers` job).
SUITE ?= testcontainers-keycloak
CONSUMER_TARGET ?= rs
CONSUMER_TRANCHE ?= smoke
CONSUMER_LABEL = $(if $(filter all,$(CONSUMER_TRANCHE)),,-$(CONSUMER_TRANCHE))

.PHONY: consumer-tests consumer-tests-all consumer-results consumer-gate

consumer-tests:
	ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) consumer-tests/run.sh $(SUITE) $(CONSUMER_TARGET) $(CONSUMER_TRANCHE)

# oracle then rs (a failing run does not stop the next), then the tallies and the diff (exit 1 on any difference).
consumer-tests-all:
	-ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) consumer-tests/run.sh $(SUITE) oracle $(CONSUMER_TRANCHE)
	-ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) consumer-tests/run.sh $(SUITE) rs $(CONSUMER_TRANCHE)
	$(MAKE) consumer-results

consumer-results:
	consumer-tests/results.py tally $(SUITE)/oracle$(CONSUMER_LABEL) $(SUITE)/rs$(CONSUMER_LABEL)
	consumer-tests/results.py diff $(SUITE)/oracle$(CONSUMER_LABEL) $(SUITE)/rs$(CONSUMER_LABEL)

# The CI gate over a finished run: exit 1 on a failing test outside the suite's expected-failures.txt,
# or on an entry there that no longer fails.
consumer-gate:
	consumer-tests/results.py gate $(SUITE)/$(CONSUMER_TARGET)$(CONSUMER_LABEL) consumer-tests/$(SUITE)/expected-failures.txt
