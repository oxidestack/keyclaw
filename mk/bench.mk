# Resource and speed comparison with the oracle: bench/all.sh on this Docker host, oracle and keyclaw
# on dev-file and PostgreSQL, each alone, then bench/report.py's Markdown report in $(BENCH_OUT)/report.md.
# KEYCLAW_IMAGE is the drop-in image under test (`make image` builds $(IMAGE)); run it on a quiet host (a loaded one
# measures the load) with its native architecture, never under emulation. Knobs: BENCH_TARGETS, BENCH_STORES,
# BENCH_FLOWS, BENCH_VUS, BENCH_DURATION, BENCH_RATE, BENCH_MIX_DURATION, BENCH_MEMORY, BENCH_STARTS (bench/run.sh).
# `make bench-smoke` is a short pass (seconds per flow) that checks every flow answers on both targets.
BENCH_OUT ?= bench/results/$(shell date -u +%Y%m%dT%H%M%SZ)
KEYCLAW_IMAGE ?= $(IMAGE)

.PHONY: bench bench-smoke
bench:
	ORACLE_IMAGE=$(ORACLE_IMAGE) KEYCLAW_IMAGE=$(KEYCLAW_IMAGE) bench/all.sh $(BENCH_OUT)

bench-smoke:
	BENCH_STARTS=1 BENCH_SETTLE=2 BENCH_IDLE=2 BENCH_WARMUP=2s BENCH_DURATION=5s BENCH_MIX_DURATION=5s \
		ORACLE_IMAGE=$(ORACLE_IMAGE) KEYCLAW_IMAGE=$(KEYCLAW_IMAGE) bench/all.sh $(BENCH_OUT)
