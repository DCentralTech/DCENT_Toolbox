from __future__ import annotations


def test_canonical_pytest_count_manifest_pins_windows_command() -> None:
    from pathlib import Path

    from scripts.verify_canonical_pytest_count import command_from_manifest, load_manifest

    manifest = load_manifest(Path("scripts/canonical_pytest_count.json"))

    assert command_from_manifest(manifest) == ["py", "-3", "-m", "pytest"]
    assert manifest["cwd"] == "projects/dcent-toolbox"
    assert manifest["recorded_date"] == "2026-07-05"


def test_canonical_pytest_count_parser_handles_full_summary_line() -> None:
    from scripts.verify_canonical_pytest_count import parse_pytest_counts

    output = """
    ================= 5364 passed, 39 skipped, 1 warning in 121.42s =================
    """

    assert parse_pytest_counts(output) == {
        "passed": 5364,
        "skipped": 39,
        "warnings": 1,
    }
