"""Reproducible test evidence for Still Valid.

Run from the repository root:
    python3 docs/evidence/run_evidence.py

Writes docs/evidence/test-evidence.txt with the full verbose test
output, the held-out scenario configuration, the git commit, and a UTC
timestamp. Anyone with the source can rerun this and compare.
"""
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).parent / "test-evidence.txt"


def run(cmd):
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


def main():
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    _, commit = run(["git", "rev-parse", "HEAD"])
    _, status = run(["git", "status", "--porcelain"])
    code, tests = run([sys.executable, "-m", "unittest", "discover",
                       "-s", "tests", "-v"])
    lines = [
        "Still Valid test evidence",
        f"generated_at_utc: {now}",
        f"git_commit: {commit.strip()}",
        f"working_tree_dirty: {bool(status.strip())}",
        f"python: {sys.version.split()[0]}",
        "",
        "Held-out scenario configuration (tests/test_heldout.py):",
        "  seed: 20261226 (random.Random)",
        "  trials: 300 randomized policies, 1 to 4 tiers",
        "  thresholds_hours: sample of [6, 18, 40, 90, 200, 500, 1000]",
        "  cooling_off_hours: choice of [0, 2, 12, 36]",
        "  steps per trial: 5 to 40, advancing [1, 5, 13, 30, 100] hours",
        "  actions: 25% owner check-in, 10% replay/forgery attempts",
        "  invariant: zero false releases; audit and manifest verify",
        "",
        f"unittest exit code: {code}",
        "",
        tests.rstrip(),
        "",
    ]
    OUT.write_text("\n".join(lines))
    print(f"wrote {OUT} (tests exit {code})")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
