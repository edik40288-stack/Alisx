from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from .real_target import run_real_target


def run_one_command(*, selftest: bool = False, skip_capture: bool = False, skip_stage3: bool = False, require_verified: bool = False) -> int:
    """Single entry point for the real-target organism.

    Real mode executes the whole real-target chain:
    preflight -> actor capture -> professional matrix -> stage3 verifier/report.

    Selftest mode executes the integrated benchmark, so the one-command path can be
    verified without access to the user's Windows Chrome ports.
    """
    if selftest:
        script = Path("benchmarks/pro_real_matrix_v9/run_real_matrix_v9.py")
        if not script.exists():
            print(f"ALISX one-command selftest: missing {script}")
            return 2
        proc = subprocess.run([sys.executable, str(script)], text=True)
        return int(proc.returncode)
    return run_real_target(
        skip_capture=skip_capture,
        skip_stage3=skip_stage3,
        fail_on_gate=True,
        require_verified=require_verified,
    )
