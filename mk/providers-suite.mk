# The published-providers suite (providers-suite/): third-party provider JARs fetched by URL and checked against recorded
# SHA-256 sums, each placed in providers/ of the oracle image and of keyclaw's, `build` and `start-dev` run with it, the
# providers it adds read back from /admin/serverinfo and its probes (the behaviour it adds, over HTTP) answered.
# PROVIDERS_TARGET = oracle ($(ORACLE_IMAGE)) | rs ($(IMAGE); run `make image` first). A JAR keyclaw refuses today is
# listed in providers-suite/expected-red.txt; `providers-suite-gate` fails on any other difference from the oracle and on
# an entry that no longer differs. Records: providers-suite/target/<target>/<id>.json.
PROVIDERS_TARGET ?= rs

.PHONY: providers-suite providers-suite-all providers-suite-gate

providers-suite: ## the suite's JARs on one target (PROVIDERS_TARGET=oracle|rs; ID filters: PROVIDERS_IDS="metrics-spi protocol-cas")
	providers-suite/run.py fetch
	ORACLE_IMAGE=$(ORACLE_IMAGE) IMAGE=$(IMAGE) providers-suite/run.py run $(PROVIDERS_TARGET) $(PROVIDERS_IDS)

providers-suite-all: ## the oracle, then keyclaw, then the gate
	$(MAKE) providers-suite PROVIDERS_TARGET=oracle
	$(MAKE) providers-suite PROVIDERS_TARGET=rs
	$(MAKE) providers-suite-gate

providers-suite-gate: ## the gate over finished runs: oracle green, keyclaw as expected-red.txt says
	providers-suite/run.py gate $(PROVIDERS_TARGET)
