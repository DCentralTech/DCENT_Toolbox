# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) D-Central Technologies - https://d-central.tech
"""Run and verify the canonical DCENT_Toolbox pytest count."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = Path(__file__).with_name("canonical_pytest_count.json")
SUMMARY_RE = re.compile(
    r"(?P<count>\d+)\s+"
    r"(?P<kind>passed|failed|skipped|error|errors|xfailed|xpassed|warning|warnings)"
)


def load_manifest(path: Path = MANIFEST_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def normalize_kind(kind: str) -> str:
    if kind == "error":
        return "errors"
    if kind == "warning":
        return "warnings"
    return kind


def parse_pytest_counts(output: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in reversed(output.splitlines()):
        if not any(marker in line for marker in (" passed", " failed", " error", " skipped")):
            continue
        parsed = {
            normalize_kind(match.group("kind")): int(match.group("count"))
            for match in SUMMARY_RE.finditer(line)
        }
        if parsed:
            counts.update(parsed)
            return counts
    raise ValueError("could not find a pytest terminal summary line")


def expected_counts(manifest: dict) -> dict[str, int]:
    expected = manifest["expected"]
    return {str(key): int(value) for key, value in expected.items()}


def command_from_manifest(manifest: dict) -> list[str]:
    return [str(part) for part in manifest["command"]]


def compare_counts(actual: dict[str, int], expected: dict[str, int]) -> list[str]:
    mismatches = []
    for key, expected_value in expected.items():
        actual_value = actual.get(key, 0)
        if actual_value != expected_value:
            mismatches.append(f"{key}: expected {expected_value}, got {actual_value}")
    return mismatches


def format_command(command: Iterable[str]) -> str:
    return " ".join(command)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--summary-only",
        action="store_true",
        help="print the manifest command and expected count without running pytest",
    )
    args = parser.parse_args(argv)

    manifest = load_manifest()
    command = command_from_manifest(manifest)
    expected = expected_counts(manifest)

    if args.summary_only:
        print(f"cwd: {manifest['cwd']}")
        print(f"command: {format_command(command)}")
        print(f"expected: {expected}")
        return 0

    completed = subprocess.run(
        command,
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    output = completed.stdout or ""
    sys.stdout.write(output)

    actual = parse_pytest_counts(output)
    mismatches = compare_counts(actual, expected)
    if completed.returncode != 0:
        print(f"canonical pytest command failed with exit code {completed.returncode}", file=sys.stderr)
        return completed.returncode
    if mismatches:
        print("canonical pytest count mismatch:", file=sys.stderr)
        for mismatch in mismatches:
            print(f"  {mismatch}", file=sys.stderr)
        print(
            "Update scripts/canonical_pytest_count.json only after rerunning the exact manifest command.",
            file=sys.stderr,
        )
        return 1

    print(f"canonical pytest count verified: {actual}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
