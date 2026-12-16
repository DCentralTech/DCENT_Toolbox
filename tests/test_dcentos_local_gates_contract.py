"""Local no-remote gate contract pins for DCENT_OS source checkouts."""

from __future__ import annotations

import re
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
DCENTOS_DIR = REPO_ROOT / "projects" / "dcentos"

if not DCENTOS_DIR.is_dir():
    pytest.skip(
        "DCENT_OS monorepo (projects/dcentos) not present",
        allow_module_level=True,
    )


def _make_target_body(makefile_text: str, target: str) -> str:
    match = re.search(rf"^{re.escape(target)}:\n", makefile_text, re.MULTILINE)
    assert match is not None, f"missing make target: {target}"
    rest = makefile_text[match.end() :]
    next_target = re.search(r"^[A-Za-z0-9_.-]+:", rest, re.MULTILINE)
    return rest if next_target is None else rest[: next_target.start()]


def _assert_release_target_runs_verify(makefile_text: str) -> None:
    release_body = _make_target_body(makefile_text, "release")
    verify_index = release_body.index("$(MAKE) verify")
    if "DCENT_RELEASE_IMAGE=1" in release_body:
        build_index = release_body.index("DCENT_RELEASE_IMAGE=1")
    else:
        build_index = release_body.index("build_release_capsule.sh")
        capsule_script = (DCENTOS_DIR / "scripts" / "build_release_capsule.sh").read_text(encoding="utf-8")
        assert "export DCENT_RELEASE_IMAGE=1" in capsule_script
    assert verify_index < build_index
    assert "DCENT_SKIP_VERIFY" not in release_body


def _assert_precommit_skip_after_hygiene(precommit_text: str) -> None:
    lines = precommit_text.splitlines()
    hygiene_call = next(
        index
        for index, line in enumerate(lines)
        if line == "reject_staged_repo_hygiene_violations"
    )
    skip_branch = next(
        index for index, line in enumerate(lines) if "DCENT_SKIP_VERIFY:-0" in line
    )
    assert hygiene_call < skip_branch


def test_make_release_runs_verify_before_building_release_artifacts() -> None:
    makefile_text = (DCENTOS_DIR / "Makefile").read_text(encoding="utf-8")
    _assert_release_target_runs_verify(makefile_text)


def test_make_release_verify_gate_negative_control() -> None:
    makefile_text = (DCENTOS_DIR / "Makefile").read_text(encoding="utf-8")
    missing_verify = makefile_text.replace("\n\t@$(MAKE) verify\n", "\n", 1)

    with pytest.raises((AssertionError, ValueError)):
        _assert_release_target_runs_verify(missing_verify)


def test_precommit_skip_cannot_bypass_staged_path_hygiene() -> None:
    precommit_text = (
        DCENTOS_DIR / "scripts" / "git-hooks" / "pre-commit"
    ).read_text(encoding="utf-8")
    _assert_precommit_skip_after_hygiene(precommit_text)


def test_local_gate_onboarding_documents_install_hooks_and_hook_only_bypass() -> None:
    readme_text = (DCENTOS_DIR / "README.md").read_text(encoding="utf-8")
    makefile_text = (DCENTOS_DIR / "Makefile").read_text(encoding="utf-8")

    assert "make install-hooks" in readme_text
    assert "make release` runs `make verify`" in readme_text
    assert "hook-only emergency bypass" in makefile_text
