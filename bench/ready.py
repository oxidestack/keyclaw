#!/usr/bin/env python3
"""ready.py <url> <t0> <timeout-seconds>: poll <url> every 50 ms until it answers 200; print the seconds since <t0>
(a `time.time()` value taken before the container was started). Exit 1 on timeout."""
import sys
import time
import urllib.request

url, t0, timeout = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
while time.time() - t0 < timeout:
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            if r.status == 200:
                print(f"{time.time() - t0:.3f}")
                sys.exit(0)
    except Exception:
        pass
    time.sleep(0.05)
sys.exit(1)
