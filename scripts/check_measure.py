"""Re-run the labelled lab and require the README numbers."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = """detection_rate: 1.000
false_positive_rate: 0.000
true_positives: 35
false_negatives: 0
false_positives: 0
true_negatives: 24
unexpected: 0
"""
COMMANDS = (
    [
        sys.executable,
        "-m",
        "ad_attack_path_audit",
        "measure",
        "--input",
        "samples/lab/bloodhound",
        "--labels",
        "samples/lab/expected.json",
        "--as-of",
        "2026-12-15",
    ],
    [
        sys.executable,
        "-m",
        "ad_attack_path_audit",
        "measure",
        "--input",
        "samples/lab/directory.ldif",
        "--labels",
        "samples/lab/expected.json",
        "--as-of",
        "2026-12-15",
    ],
)


def main() -> int:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    if EXPECTED.strip() not in readme:
        print("README is missing the measured block", file=sys.stderr)
        return 1
    for command in COMMANDS:
        completed = subprocess.run(command, cwd=ROOT, check=False, capture_output=True, text=True)
        if completed.returncode != 0 or completed.stdout != EXPECTED:
            print(completed.stdout)
            print(completed.stderr, file=sys.stderr)
            print("measurement did not match the README", file=sys.stderr)
            return 1
        print(command[5], "ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
