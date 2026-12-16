# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Drift + honesty gate for the public ANTMINER-COVERAGE.md table.

The coverage page (``tools/public-release/dcent-os-mirror-extras/
ANTMINER-COVERAGE.md``) is GENERATED from the registry projections by
``tools/public-release/gen-antminer-coverage.py``. These tests keep it from
rotting or overclaiming:

* ``--check`` regeneration test — the committed copy must be byte-identical
  to what the generator produces from the current registry projections
  (same pattern as the other drift gates; skips cleanly when the monorepo
  is not co-located);
* honesty assertions — exactly ONE "installable today" row and it is
  am1-s9; every registry row from SUPPORT_MATRIX_GENERATED.md appears;
  the operator-gated ("route designed") rows never say installable;
  the fund link is present (workspace HARD RULE);
* the export script still ships the page.

Monorepo-scoped: the generator itself imports the toolbox src tree, so this
suite only runs where the monorepo is co-located.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

FUND_URL = "https://d-central.tech/fund/"


def _find_repo_root() -> Path | None:
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "public-release" / "dcent-os-mirror-extras" / "QUICKSTART.md").is_file():
            return parent
    return None


REPO_ROOT = _find_repo_root()

pytestmark = pytest.mark.skipif(
    REPO_ROOT is None,
    reason="public-release extras not co-located (wheel/standalone export)",
)

EXTRAS = REPO_ROOT / "tools" / "public-release" / "dcent-os-mirror-extras"
COVERAGE = EXTRAS / "ANTMINER-COVERAGE.md"
GENERATOR = REPO_ROOT / "tools" / "public-release" / "gen-antminer-coverage.py"
MATRIX_MD = REPO_ROOT / "projects" / "dcentos" / "docs" / "SUPPORT_MATRIX_GENERATED.md"


def _matrix_targets() -> set[str]:
    targets = set()
    for line in MATRIX_MD.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\| (?:INSTALLABLE|ENGINE-BETA|MANAGEMENT-ONLY|NO-PUBLISHED-ROUTE) \| ([a-z0-9-]+) \|", line)
        if m:
            targets.add(m.group(1))
    return targets


def _coverage_rows() -> list[tuple[str, str]]:
    """(board_target, status) from the committed coverage table."""
    rows = []
    for line in COVERAGE.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\| [^|]+ \| `([a-z0-9-]+)` \|[^|]+\|[^|]+\| ([^|]+) \|", line)
        if m:
            rows.append((m.group(1), m.group(2).strip().strip("*")))
    return rows


# ── regeneration drift gate ─────────────────────────────────────────────────


def test_coverage_check_regenerates_clean():
    """The committed copy must match the generator's current output."""
    result = subprocess.run(
        [sys.executable, str(GENERATOR), "--check"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, (
        f"ANTMINER-COVERAGE.md drifted from the registry projections.\n"
        f"stdout: {result.stdout}\nstderr: {result.stderr}\n"
        "Regenerate: python3 tools/public-release/gen-antminer-coverage.py --write"
    )


def test_generator_writes_deterministic_output(tmp_path):
    """Two runs produce identical bytes (no timestamps → --check is stable)."""
    outs = []
    for _ in range(2):
        result = subprocess.run(
            [sys.executable, str(GENERATOR)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0
        outs.append(result.stdout)
    assert outs[0] == outs[1]


# ── honesty assertions ───────────────────────────────────────────────────────


def test_every_registry_row_is_listed():
    matrix = _matrix_targets()
    listed = {bt for bt, _status in _coverage_rows()}
    assert listed == matrix, (
        f"coverage table diverged from the generated matrix: "
        f"missing={sorted(matrix - listed)[:6]} extra={sorted(listed - matrix)[:6]}"
    )


def test_exactly_one_installable_row_and_it_is_the_s9():
    import json

    rows = _coverage_rows()
    by_bt = dict(rows)
    installable = sorted(bt for bt, status in rows if status == "installable today")
    matrix_installable = sorted(
        m.group(1)
        for line in MATRIX_MD.read_text(encoding="utf-8").splitlines()
        if (m := re.match(r"\| INSTALLABLE \| ([a-z0-9-]+) \|", line))
    )
    cat_path = (
        REPO_ROOT
        / "projects"
        / "dcent-toolbox"
        / "src"
        / "dcent_toolbox"
        / "data"
        / "install_route_catalog.json"
    )
    cat = json.loads(cat_path.read_text(encoding="utf-8"))
    if cat.get("channels_sha256"):
        published = {str(r["board_target"]) for r in cat["routes"] if r.get("channel") == "beta"}
        expected_installable = sorted(bt for bt in matrix_installable if bt in published)
        expected_designed = sorted(bt for bt in matrix_installable if bt not in published)
        assert installable == expected_installable, (
            "installable rows in ANTMINER-COVERAGE.md drifted from published CHANNELS.json routes"
        )
        assert len(installable) == 46
        assert len(expected_designed) == 8
        for unbuilt in expected_designed:
            assert by_bt[unbuilt] == "route designed", (
                f"unbuilt v0.11.0 target {unbuilt} must be 'route designed', not {by_bt[unbuilt]!r}"
            )
    else:
        assert installable == matrix_installable, (
            "installable rows in ANTMINER-COVERAGE.md drifted from SUPPORT_MATRIX_GENERATED.md"
        )
        assert len(installable) == 54
    assert "am1-s9" in installable
    for gated in (
        "am1-t9",
        "am1-t9plus",
        "am2-s19i",
        "am2-s19proa",
        "am3-t21",
        "amlogic-s21plus",
        "amlogic-s21imm",
        "amlogic-s23",
        "bcb100-s19jpro",
        "cv1835-s19jpro",
    ):
        assert gated not in installable, f"gated/unbuilt SKU must not be installable: {gated}"


def test_no_non_installable_row_claims_an_install():
    text = COVERAGE.read_text(encoding="utf-8").lower()
    for banned in ("one-click", "works on every miner", "any miner"):
        assert banned not in text, f"coverage page overclaims: {banned!r}"
    # every row carries one of the six honest public statuses
    valid = {
        "installable today",
        "trial-boot (beta)",
        "beta-manage",
        "route designed",
        "research captured",
        "not yet",
    }
    for bt, status in _coverage_rows():
        assert status in valid, f"{bt}: unknown public status {status!r}"


def test_route_designed_rows_name_the_operator_gate_as_coming():
    text = COVERAGE.read_text(encoding="utf-8")
    assert "route designed" in text
    assert "operator-gated" in text and "coming" in text, (
        "the operator-gated boundary must be stated as coming, not implied available"
    )


def test_s23_scope_is_stated_honestly():
    rows = dict(_coverage_rows())
    assert rows["amlogic-s23"] == "not yet"
    assert rows["amlogic-u3s23h"] == "not yet"
    text = COVERAGE.read_text(encoding="utf-8")
    visible = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    title, introduction, *_ = re.split(r"\n\s*\n", visible.strip(), maxsplit=2)
    introduction = " ".join(introduction.split())
    opening = f"{title} {introduction}"
    start = opening.index("S23")
    qualifier = "The S23 Hydro and U3S23H entries cover management and diagnostics."
    assert qualifier in introduction
    assert qualifier in opening[start:start + 200]


def test_coverage_carries_fund_link():
    text = COVERAGE.read_text(encoding="utf-8")
    assert FUND_URL in text, "coverage page must carry the fund link (HARD RULE)"


def test_coverage_points_at_identify_and_preflight():
    text = COVERAGE.read_text(encoding="utf-8")
    assert "`dcent identify`" in text
    assert "dcent preflight --model" in text


# ── shipping wiring ─────────────────────────────────────────────────────────


def test_export_script_ships_coverage_and_model_guides():
    script = (REPO_ROOT / "tools" / "public-release" / "export-dcent-os.sh").read_text(
        encoding="utf-8"
    )
    assert "ANTMINER-COVERAGE.md" in script, "export-dcent-os.sh lost the coverage page"
    assert "models" in script, "export-dcent-os.sh lost the per-model guides"


def test_landing_readme_links_coverage():
    readme = (EXTRAS / "README.md").read_text(encoding="utf-8")
    assert "ANTMINER-COVERAGE.md" in readme, "landing README lost the coverage link"
