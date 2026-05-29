#!/usr/bin/env python3
from __future__ import annotations

"""Fast deterministic CI entrypoint for the canonical ALISX architecture.

Runs canonical suites in small bounded chunks.  This prevents a single hanging
legacy-adjacent test path from hiding the actual failing component.
"""

import subprocess
import sys

TEST_TARGETS = [
    ["tests/core"],
    ["tests/model"],
    ["tests/pipeline"],
    ["tests/engines"],
    ["tests/reporting"],
    ["tests/operator"],
    ["tests/regression/test_historical_failures.py"],
    ["tests/regression/test_dead_code_cleanup.py"],
    ["tests/production"],
]


def main() -> int:
    for target in TEST_TARGETS:
        cmd = [sys.executable, "-m", "pytest", "-q", *target]
        print("Running canonical CI chunk:", " ".join(cmd), flush=True)
        try:
            completed = subprocess.run(cmd, timeout=75)
        except subprocess.TimeoutExpired:
            print("Canonical CI chunk timed out:", " ".join(target), file=sys.stderr)
            return 124
        if completed.returncode != 0:
            return completed.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
