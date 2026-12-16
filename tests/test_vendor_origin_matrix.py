# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Lane C9 (2026-10-11) — vendor-origin install matrix consistency tests.

The matrix (:func:`dcent_toolbox.core.vendor_origin.build_origin_install_matrix`)
is CODE-DERIVED from the planner's own InstallSupportFact registry, the
detection signature registry and the revert-safety metadata. These tests
keep the three in lockstep so the published matrix can never overclaim:

* full coverage: every in-scope (origin, family) fact is represented, and
  every cell's outcome/methods are exactly what the facts say;
* no false GREEN: a GREEN cell requires a planner-``supported`` persistent
  fact with an executable install method; runtime-only and evidence-gap
  rows can never be GREEN;
* the ePIC row and the CV1835 column stay RED/absent (brick-vector refusal
  + offline-analysis-only policy);
* the revert-safety metadata mirrors the CLI's
  ``_revert_route_for_firmware`` route table byte-for-byte (transport,
  command, guard, needs_recovery) so core metadata and the executable CLI
  path cannot drift;
* renderers are deterministic and complete.

All offline: the fact registry is a pure tuple, no SSH/HTTP anywhere.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core.installer import iter_install_support_facts
from dcent_toolbox.core.miner import FirmwareType
from dcent_toolbox.core.vendor_origin import (
    MATRIX_BOARD_FAMILIES,
    MATRIX_ORIGINS,
    ORIGIN_REVERT_SAFETY,
    ORIGIN_SIGNATURES,
    OriginMatrixCell,
    build_origin_install_matrix,
    cell_for,
    render_matrix_md,
    render_revert_safety_md,
)

_FACTS = iter_install_support_facts(accept_risk=True)
_CELLS = build_origin_install_matrix(_FACTS)

_OUTCOME_RANK = {"supported": 0, "runtime-only": 1, "evidence-gap": 2, "absent": 3}


# ---------------------------------------------------------------------------
# 1. Coverage + shape
# ---------------------------------------------------------------------------


def test_matrix_covers_every_origin_family_pair() -> None:
    assert len(_CELLS) == len(MATRIX_ORIGINS) * len(MATRIX_BOARD_FAMILIES)
    keys = {(cell.origin, cell.board_family) for cell in _CELLS}
    assert keys == {
        (origin, family) for origin in MATRIX_ORIGINS for family in MATRIX_BOARD_FAMILIES
    }


def test_every_in_scope_fact_is_represented() -> None:
    for fact in _FACTS:
        if fact.source_firmware not in MATRIX_ORIGINS:
            continue
        if fact.board_family not in MATRIX_BOARD_FAMILIES:
            continue
        cell = cell_for(fact.source_firmware, fact.board_family, _CELLS)
        assert cell is not None
        assert fact.route_id in cell.route_ids, (
            f"fact {fact.route_id} missing from cell "
            f"({fact.source_firmware}, {fact.board_family})"
        )


def test_out_of_scope_families_are_excluded() -> None:
    out_of_scope = {
        (fact.source_firmware, fact.board_family)
        for fact in _FACTS
        if fact.source_firmware in MATRIX_ORIGINS
        and fact.board_family not in MATRIX_BOARD_FAMILIES
    }
    keys = {(cell.origin, cell.board_family) for cell in _CELLS}
    for pair in out_of_scope:
        assert pair not in keys


def test_cell_best_outcome_matches_facts() -> None:
    for cell in _CELLS:
        rows = [
            fact
            for fact in _FACTS
            if fact.source_firmware == cell.origin
            and fact.board_family == cell.board_family
        ]
        if not rows:
            assert cell.best_outcome == "absent"
            continue
        expected = min(
            {fact.planner_outcome for fact in rows},
            key=lambda outcome: _OUTCOME_RANK.get(outcome, 99),
        )
        assert cell.best_outcome == expected


# ---------------------------------------------------------------------------
# 2. Honesty: no false GREEN
# ---------------------------------------------------------------------------


def test_green_requires_supported_persistent_fact() -> None:
    for cell in _CELLS:
        if cell.status != "GREEN":
            continue
        supported = [
            fact
            for fact in _FACTS
            if fact.source_firmware == cell.origin
            and fact.board_family == cell.board_family
            and fact.planner_outcome == "supported"
        ]
        assert supported, (
            f"cell ({cell.origin}, {cell.board_family}) is GREEN without a "
            "supported fact — matrix overclaim"
        )
        assert any(fact.install_availability == "available" for fact in supported)
        assert cell.install_methods, "GREEN cell must name its install methods"
        # Green cells must name their operator gates.
        assert "Gate:" in cell.gap


def test_runtime_only_is_partial() -> None:
    for cell in _CELLS:
        if cell.best_outcome == "runtime-only":
            assert cell.status == "PARTIAL"


def test_evidence_gap_and_absent_are_red() -> None:
    for cell in _CELLS:
        if cell.best_outcome in ("evidence-gap", "absent"):
            assert cell.status == "RED"


def test_absent_cells_carry_gap_text() -> None:
    for cell in _CELLS:
        if cell.best_outcome == "absent":
            assert cell.gap.strip(), (
                f"absent cell ({cell.origin}, {cell.board_family}) must "
                "explain the gap"
            )


def test_epic_row_is_all_red() -> None:
    """The brick-vector refusal: ePIC is detect-only in every family."""
    for family in MATRIX_BOARD_FAMILIES:
        cell = cell_for("epic_umcos", family, _CELLS)
        assert cell is not None
        assert cell.status == "RED"
        assert cell.best_outcome == "absent"
        assert cell.route_ids == ()


def test_cv1835_column_is_all_absent() -> None:
    for origin in MATRIX_ORIGINS:
        cell = cell_for(origin, "cv1835", _CELLS)
        assert cell is not None
        assert cell.best_outcome == "absent"
        assert cell.route_ids == ()


def test_supported_cell_gates_name_optin_for_vnish_amlogic() -> None:
    cell = cell_for("vnish", "amlogic", _CELLS)
    assert cell is not None
    assert "--accept-vnish-aml-rootfs-window" in cell.gap


# ---------------------------------------------------------------------------
# 3. Revert-safety metadata vs the CLI route table
# ---------------------------------------------------------------------------


def _cli_revert_route(firmware: FirmwareType):
    from dcent_toolbox.cli.commands import install as install_command

    return install_command._revert_route_for_firmware(firmware)


@pytest.mark.parametrize(
    "origin,firmware",
    [
        ("braiinsos", FirmwareType.BRAIINSOS),
        ("vnish", FirmwareType.VNISH),
        ("luxos", FirmwareType.LUXOS),
        ("dcentos", FirmwareType.DCENTOS),
    ],
)
def test_revert_safety_mirrors_cli_route(origin: str, firmware: FirmwareType) -> None:
    route = _cli_revert_route(firmware)
    safety = ORIGIN_REVERT_SAFETY[origin]
    assert route is not None
    assert safety.revert_to_stock_route_id == route.route_id
    assert safety.revert_transport == route.transport
    assert safety.revert_command == route.command
    assert safety.revert_guard == route.guard
    assert safety.needs_recovery == route.needs_recovery


@pytest.mark.parametrize(
    "origin,firmware",
    [
        ("stock", FirmwareType.STOCK_BITMAIN),
        ("epic_umcos", FirmwareType.EPIC_UMCOS),
        ("stock_canaan", FirmwareType.STOCK_CANAAN),
    ],
)
def test_origins_without_cli_route_declare_none(origin: str, firmware: FirmwareType) -> None:
    assert _cli_revert_route(firmware) is None
    safety = ORIGIN_REVERT_SAFETY[origin]
    assert safety.revert_transport == "none"
    assert safety.revert_to_stock_route_id == ""


def test_every_matrix_origin_has_revert_safety() -> None:
    for origin in MATRIX_ORIGINS:
        assert origin in ORIGIN_REVERT_SAFETY, (
            f"origin {origin!r} lacks revert-safety metadata"
        )


def test_post_install_restore_names_the_only_wired_executors() -> None:
    """The honest one-liner from cli/commands/revert.py must survive intact."""
    from dcent_toolbox.cli.commands.revert import NO_EXECUTOR_GAP

    for safety in ORIGIN_REVERT_SAFETY.values():
        # Every metadata row must cite the same executor reality the
        # standing command refuses with: AM2 journey restore + am1 recovery
        # transaction, and the explicit NOT-built list.
        assert "AM2 journey restore" in safety.post_install_restore
        assert "NOT built" in safety.post_install_restore
    assert "not built" in NO_EXECUTOR_GAP


def test_needs_recovery_braiins_route_is_recovery_pending() -> None:
    safety = ORIGIN_REVERT_SAFETY["braiinsos"]
    assert safety.needs_recovery is True
    assert safety.verdict == "recovery-pending"
    assert "live-validation" in safety.summary() or "pending" in safety.summary()


def test_stock_snapshot_capture_names_families() -> None:
    capture = ORIGIN_REVERT_SAFETY["stock"].origin_snapshot_capture
    for family in ("am1:", "am2:", "amlogic:", "am3-bb:"):
        assert any(item.startswith(family) for item in capture), (
            f"stock origin snapshot capture must name {family}"
        )


# ---------------------------------------------------------------------------
# 4. Cell dataclass + renderers
# ---------------------------------------------------------------------------


def test_cell_for_returns_none_on_miss() -> None:
    assert cell_for("nonexistent", "am1", _CELLS) is None
    assert cell_for("stock", "nonexistent", _CELLS) is None


def test_render_matrix_md_shape() -> None:
    table = render_matrix_md(_CELLS)
    lines = [line for line in table.splitlines() if line.startswith("|")]
    # header + separator + one row per origin
    assert len(lines) == 2 + len(MATRIX_ORIGINS)
    assert "am1 Zynq" in lines[0] and "CV1835" in lines[0]
    for origin in MATRIX_ORIGINS:
        row = next(line for line in lines if line.startswith(f"| {origin} "))
        # Skip the origin column: [1:-1] of the pipe-split is origin + 5 cells.
        cells = [c.strip() for c in row.split("|")[2:-1]]
        assert len(cells) == len(MATRIX_BOARD_FAMILIES)
        for value in cells:
            assert value.startswith(("GREEN", "PARTIAL", "RED"))


def test_render_matrix_md_matches_cell_status() -> None:
    table = render_matrix_md(_CELLS)
    for cell in _CELLS:
        assert cell.status in table


def test_render_revert_safety_md_rows() -> None:
    table = render_revert_safety_md()
    for origin in MATRIX_ORIGINS:
        assert any(
            line.startswith(f"| {origin} ") for line in table.splitlines()
        ), f"revert table missing origin {origin}"


def test_renderers_deterministic() -> None:
    assert render_matrix_md(_CELLS) == render_matrix_md(_CELLS)
    assert render_revert_safety_md() == render_revert_safety_md()


def test_c9_doc_matrix_table_matches_generator() -> None:
    """The published C9 matrix doc's summary table must equal the generator.

    Skipped when the monorepo docs tree is absent (standalone/public export).
    """
    from pathlib import Path

    doc = (
        Path(__file__).resolve().parents[2]
        / ".."
        / "docs"
        / "dev"
        / "2026-10-11-supremacy-master-plan"
        / "C9-VENDOR-ORIGIN-MATRIX.md"
    ).resolve()
    if not doc.exists():
        pytest.skip("C9 doc not present in this tree (export/standalone)")
    text = doc.read_text(encoding="utf-8")
    generated = render_matrix_md(_CELLS)
    header = "| origin \\ family |"
    start = text.index(header)
    end = text.index("\n\n", start)
    doc_table = text[start:end].strip()
    assert doc_table == generated, (
        "internal development notes "
        "summary table drifted from build_origin_install_matrix(); regenerate "
        "with render_matrix_md()"
    )


def test_cell_is_frozen_dataclass() -> None:
    cell = _CELLS[0]
    with pytest.raises(Exception):  # FrozenInstanceError
        cell.origin = "mutated"  # type: ignore[misc]


def test_detection_surfaces_populated_for_cells() -> None:
    for cell in _CELLS:
        assert cell.detection_surfaces == ORIGIN_SIGNATURES[cell.origin].surfaces


# ---------------------------------------------------------------------------
# C9 reconciliation (2026-10-12): per-registry-row origin evidence
# ---------------------------------------------------------------------------


class TestRowOriginEvidence:
    """ROW_ORIGIN_EVIDENCE — the post-charter rows' detection stories."""

    def test_every_row_is_a_current_registry_row(self) -> None:
        from dcent_toolbox.core.vendor_origin import ROW_ORIGIN_EVIDENCE, row_origin_evidence

        # The pinned roster of post-charter rows (40 -> 69 registry growth:
        # am-s9-family +2, am-hydro-rows +14, registry-c9 +1,
        # bm1370-ladder +2, r-queue-rows +7 catalog-sweep R1-R7 2026-10-13,
        # s19-refresh-rows +2 beyond-catalog S19 (88)/(126) 2026-10-13,
        # silicon-rows +1 R9 air S19 XP+ 2026-10-13).
        assert len(ROW_ORIGIN_EVIDENCE) == 29
        assert row_origin_evidence("am2-t19pro-hydro") is not None
        assert row_origin_evidence("am1-not-a-row") is None
        for row in ROW_ORIGIN_EVIDENCE:
            assert row.entries, f"{row.board_target}: empty evidence"
            assert len(row.story) > 24, f"{row.board_target}: story must be substantive"
            for entry in row.entries:
                # "awesome" = the Awesome Miner vnish-lineage fork (distinct
                # vendor build; its images self-identify fw_name "Awesome").
                assert entry.origin in {
                    "stock",
                    "vnish",
                    "awesome",
                    "braiinsos",
                    "luxos",
                    "epic_umcos",
                }
                assert entry.evidence_class in {
                    "vendor-image",
                    "stock-image",
                    "stock-catalog-only",
                    "none",
                }
                assert len(entry.citation) > 8

    def test_hydro_rows_carry_both_stock_and_vnish_evidence(self) -> None:
        from dcent_toolbox.core.vendor_origin import (
            ROW_ORIGIN_EVIDENCE,
            ROW_ORIGIN_IMAGE_HELD,
            ROW_ORIGIN_STOCK_HELD,
        )

        hydro_rows = [
            r for r in ROW_ORIGIN_EVIDENCE if "hydro" in r.board_target and r.board_target.startswith("am2")
        ]
        assert (
            len(hydro_rows) == 12
        )  # s19/s21/s21xp/s21plus/s21e-xp/s19xp/s19pro/s19pro-plus/t19pro + r-queue s19xp-plus/s19exp/t19
        for row in hydro_rows:
            classes_by_origin = {e.origin: e.evidence_class for e in row.entries}
            assert classes_by_origin.get("vnish") == ROW_ORIGIN_IMAGE_HELD, row.board_target

    def test_am1_t9_is_the_only_no_image_row(self) -> None:
        from dcent_toolbox.core.vendor_origin import ROW_ORIGIN_EVIDENCE, ROW_ORIGIN_NONE

        none_rows = [
            r.board_target
            for r in ROW_ORIGIN_EVIDENCE
            if any(e.evidence_class == ROW_ORIGIN_NONE for e in r.entries)
        ]
        assert none_rows == ["am1-t9"]

    def test_scorecard_matches_table(self) -> None:
        from dcent_toolbox.core.vendor_origin import origin_coverage_scorecard

        score = origin_coverage_scorecard()
        assert score["rows-total"] == 29
        assert score["vnish:vendor-image"] == 27
        assert score["awesome:vendor-image"] == 3
        assert score["stock:stock-image"] == 15
        assert score["stock:stock-catalog-only"] == 9
        assert score["rows-with-no-held-stock-image"] == 14

    def test_row_evidence_confers_no_install_authority(self) -> None:
        """The C1 rule: no row-origin evidence may ever create a route fact.

        The hydro/container wave is overwhelmingly am2-family VNish evidence
        and aml-family VNish evidence, yet neither cell may move because of
        it: vnish x am2 must stay RED-gap and the vnish x amlogic GREEN must
        remain attributable to the S21-family rootfs-window rail only (the
        rail's route ids are unchanged). Detection coverage is never install
        authority.
        """
        from dcent_toolbox.core.vendor_origin import cell_for

        vnish_am2 = cell_for("vnish", "am2", _CELLS)
        assert vnish_am2 is not None
        assert vnish_am2.best_outcome == "evidence-gap", (
            "vnish x am2 flipped green: row-origin evidence leaked into install authority"
        )
        vnish_aml = cell_for("vnish", "amlogic", _CELLS)
        assert vnish_aml is not None
        assert vnish_aml.best_outcome == "supported"
        assert all(
            "hydro" not in route and "t19pro" not in route for route in vnish_aml.route_ids
        ), "hydro/T19Pro rows must not appear as vnish x amlogic routes"

    def test_row_coverage_renders_deterministic_markdown(self) -> None:
        from dcent_toolbox.core.vendor_origin import render_row_origin_coverage_md

        first = render_row_origin_coverage_md()
        assert first == render_row_origin_coverage_md()
        lines = first.splitlines()
        assert lines[0].startswith("| board_target | origin | evidence | citation |")
        # 2 + 55: header + separator + 55 evidence entries (29 rows; the
        # r-queue-rows lane added 7 rows / 15 entries 2026-10-13; the
        # s19-refresh-rows lane added 2 rows / 6 entries 2026-10-13; the
        # silicon-rows lane added 1 row / 1 entry 2026-10-13).
        assert len(lines) == 2 + 55
