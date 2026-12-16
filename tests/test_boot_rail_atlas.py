# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Boot-rail atlas read API (wave-13 bootloader-atlas lane) — honesty tests.

The atlas data file is GENERATED (single generation point:
dcentos/scripts/export_boot_rail_atlas.py from the Rust
``control_board_desc.rs`` boot-rail table). These tests pin the shipped
copy's shape and the loader's fail-closed contract; they never re-type an
install fact.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dcent_toolbox.core import boot_rail_atlas
from dcent_toolbox.core.boot_rail_atlas import (
    BootRailError,
    RAIL_TOKENS,
    board_for_id,
    boards_for_sku,
    is_desk_inference,
    load_atlas,
    rails_for_sku,
    summary_line,
)

ATLAS_PATH = (
    Path(__file__).resolve().parent.parent
    / "src" / "dcent_toolbox" / "data" / "boot_rail_atlas.json"
)


@pytest.fixture(scope="module")
def atlas() -> dict:
    return json.loads(ATLAS_PATH.read_text(encoding="utf-8"))


def _restore_atlas(payload: dict) -> None:
    ATLAS_PATH.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


# ---------------------------------------------------------------------------
# shipped-copy shape
# ---------------------------------------------------------------------------

def test_shipped_atlas_matches_this_source_tree(atlas: dict) -> None:
    """The loader reads the file we ship, at the pinned schema."""
    assert atlas["schema_version"] == boot_rail_atlas.SCHEMA_VERSION
    assert "control_board_desc.rs" in atlas["source"]


def test_ten_board_classes_and_unevidenced_travel_verbatim(atlas: dict) -> None:
    """15 board classes (wave-14 added the BM1880 S9k board; the 2026-11-05/06
    registrations added the BCB100 stm32mp15 and CB6 Allwinner-H616 boards;
    the 2026-11-06 U2L9H evidence-only registration added its carrier row;
    the 2026-11-06 k230 registration merged the canaan-k230-nano3s row —
    the 14->15 census pin move was left to the merge-follow and is made
    here deliberately); the wave-13 unevidenced-partition rows are now
    settled — every row's partitions cell is evidenced, and the zero-rail
    rows must survive."""
    boards = atlas["boards"]
    assert len(boards) == 15
    ids = {row["board_id"] for row in boards}
    assert "xilinx-zynq-7010-am1" in ids
    assert "cvitek-cv1835-cvctrl" in ids
    assert "bitmain-bm1880-s9k" in ids
    assert "canaan-k230-nano3s" in ids
    # Wave-14 settles: c43/bm1391/bcb100 partitions are evidenced now. The
    # 2026-11-05/06 registrations (amlogic-h6hb83-s23, microbt-cb6) ship
    # partitions "unevidenced" by their own evidence law — their settlement
    # is pending future held evidence; the pin names exactly them (the
    # 2026-11-06 u2l9h carrier joins them — its storage map is undecoded;
    # the 2026-11-06 k230 row joins them — whole-device SPI-NAND map, no
    # partition law may be guessed).
    unevidenced_partitions = {
        row["board_id"] for row in boards if row["partitions"] == "unevidenced"
    }
    assert unevidenced_partitions == {
        "amlogic-h6hb83-s23",
        "microbt-cb6",
        "amlogic-u2l9h-carrier",
        "canaan-k230-nano3s",
    }
    zero_rails = {row["board_id"] for row in boards if not row["install_rails"]}
    assert {
        "cvitek-cv1835-cvctrl",
        "stm32mp15-bcb100",
        "bitmain-bm1880-s9k",
        "canaan-k230-nano3s",
    } <= zero_rails
    # The wave-14 storage/selection settles, exported verbatim.
    by_id = {row["board_id"]: row for row in boards}
    assert by_id["amlogic-axg-bhb42"]["partitions"] == "nand-mtd-aml-android-aml42"
    assert by_id["xilinx-zynq-c43"]["partitions"] == "nand-mtd-ramdisk-c43"
    assert by_id["xilinx-zynq-bm1391"]["partitions"] == "nand-mtd-ramdisk-c43"
    assert by_id["stm32mp15-bcb100"]["partitions"] == "emmc-gpt-stm32mp15-bcb"
    sd_selections = {
        step["selection"]
        for row in boards
        for step in row["boot_order"]
        if step["medium"] == "sd-card"
    }
    assert "uboot-gpio" in sd_selections
    assert "insert-and-reset" in sd_selections


def test_no_amlogic_row_claims_sd_media(atlas: dict) -> None:
    """The OTP wall, exported: no Amlogic board class carries an SD-media
    rail (vendor restore packages only)."""
    for row in atlas["boards"]:
        if row["board_id"].startswith("amlogic-"):
            assert "sd-media" not in row["install_rails"], row["board_id"]


def test_amlogic_rows_carry_the_fleet_global_digest_law(atlas: dict) -> None:
    """BC-06 (BOOT-CHAIN-ADVERSARIAL §4.4/§12.7): every Amlogic row's
    evidence carries the fleet-global-digest sentence — the AMLSECU record
    key digest is fleet-global across Bitmain AND VNish 2021-2026, so VNish
    AML media decrypting fleet-wide is never evidence a third party can
    build ROM-level images. This is the citation-of-record against any
    future 'SD install for Amlogic' request (2026-10-12-amlsecu-format-
    and-key-ladder.md)."""
    for row in atlas["boards"]:
        if row["board_id"].startswith("amlogic-"):
            assert "FLEET-GLOBAL DIGEST LAW" in row["evidence"], row["board_id"]
            assert "5dc75d64bec75d4f" in row["evidence"], row["board_id"]
    # And no non-Amlogic row carries it (the law names that family only).
    for row in atlas["boards"]:
        if not row["board_id"].startswith("amlogic-"):
            assert "FLEET-GLOBAL DIGEST LAW" not in row["evidence"], row["board_id"]


def test_no_automatic_sd_boot_claimed(atlas: dict) -> None:
    """The JP4 law, exported: no board claims automatic SD boot."""
    for row in atlas["boards"]:
        for step in row["boot_order"]:
            if step["medium"] == "sd-card":
                assert step["selection"] != "automatic", row["board_id"]


# ---------------------------------------------------------------------------
# loader contract
# ---------------------------------------------------------------------------

def test_load_atlas_succeeds_and_is_unique() -> None:
    source, boards = load_atlas()
    assert "control_board_desc.rs" in source
    ids = [board.board_id for board in boards]
    assert len(set(ids)) == len(ids)


def test_boards_and_rails_for_sku() -> None:
    boards = boards_for_sku("am1-s9")
    assert [board.board_id for board in boards] == ["xilinx-zynq-7010-am1"]
    # am1-s9 remains the maximal legacy-rail board (all five original
    # bits); the sixth rail (usb-autoscript) is the G-017 install rail and
    # belongs to the BHB56 S19k-class row, pinned below.
    assert rails_for_sku("am1-s9") == (
        "sd-media", "sysupgrade", "capsule", "flasher", "vendor-web-ui",
    )
    # G-017 (GAP-TABLE Part 2.11): the S19k Pro's AML control board
    # carries the DCENT aml_autoscript USB install rail alongside
    # sysupgrade — and the cross-carrier sku union exposes it (s19kpro
    # also rides the CV1835 board, whose rails join in).
    hbh56 = next(b for b in boards_for_sku("am3-s19kpro")
                 if b.board_id == "amlogic-axg-bhb56")
    assert hbh56.install_rails == ("sysupgrade", "usb-autoscript")
    assert "usb-autoscript" in rails_for_sku("am3-s19kpro")

    # Cross-carrier sku joins every serving board; rails union across them.
    cross = boards_for_sku("am3-s19-88")
    assert len(cross) == 4
    assert "sd-media" in rails_for_sku("am3-s19-88")

    # The S9k rides one of exactly two boards (C43 Zynq or BM1880 RISC-V,
    # wave-14 ATLAS-UNKNOWNS discovery); only the C43 class carries the rail.
    s9k = boards_for_sku("am1-s9k")
    assert [board.board_id for board in s9k] == [
        "xilinx-zynq-c43",
        "bitmain-bm1880-s9k",
    ]
    assert rails_for_sku("am1-s9k") == ("sd-media",)

    # A sku only the CV board serves: honest zero rails, not an error.
    assert rails_for_sku("cv1835-s19jpro") == ()

    # Unknown sku: empty join, open-gap summary.
    assert boards_for_sku("am2-s99-future") == ()
    assert "NO BOOT-RAIL BOARD (open gap)" in summary_line("am2-s99-future")


def test_summary_line_shape() -> None:
    line = summary_line("am1-s9")
    assert line.startswith("am1-s9: xilinx-zynq-7010-am1 [boot: sd-card(jumper)")
    assert "vendor-web-ui" in line


# ---------------------------------------------------------------------------
# BC-04: the desk-inference posture travels with the boot-order cell
# ---------------------------------------------------------------------------

def test_summary_line_carries_desk_inference_posture() -> None:
    """BC-04 (BOOT-CHAIN-ADVERSARIAL §12.5): the microbt-cb6
    sd-card(insert-and-reset) order is a desk inference with ZERO boot
    receipts — the caveat must ride the order cell itself on every summary
    surface (render_install_guide.py appends the same posture); the cell
    must never render as a confident claim."""
    line = summary_line("whatsminer-m60s")
    assert (
        "microbt-cb6 [boot: sd-card(insert-and-reset)"
        " [DESK INFERENCE — zero boot receipts]; rails: none]" in line
    )


def test_desk_inference_marker_follows_the_evidence() -> None:
    """The posture derives from the row's own evidence text (the
    DESK_INFERENCE_MARKERS phrases), never from a hardcoded board list —
    and evidenced rows stay unmarked."""
    _, boards = load_atlas()
    marked = {board.board_id for board in boards if is_desk_inference(board)}
    assert marked == {"microbt-cb6"}
    assert "DESK INFERENCE" not in summary_line("am1-s9")


def test_desk_inference_marker_derives_from_evidence_text(
    monkeypatch, atlas: dict
) -> None:
    """A future row whose evidence carries the marker renders marked with
    no code change; the marker's absence in evidence renders unmarked."""
    drifted = json.loads(json.dumps(atlas))
    drifted["boards"][0]["evidence"] = (
        drifted["boards"][0]["evidence"]
        + " the boot order is a desk inference with ZERO boot receipts"
    )
    monkeypatch.setattr(
        boot_rail_atlas, "_atlas_path", lambda: _tmp_atlas(drifted)
    )
    sku = drifted["boards"][0]["serves"][0]
    assert "[DESK INFERENCE — zero boot receipts]" in summary_line(sku)


def test_board_for_id_lookup() -> None:
    assert board_for_id("ti-am335x-bbctrl") is not None
    assert board_for_id("does-not-exist") is None


# ---------------------------------------------------------------------------
# fail-closed
# ---------------------------------------------------------------------------

def test_missing_atlas_fails_closed(monkeypatch) -> None:
    monkeypatch.setattr(
        boot_rail_atlas, "_atlas_path", lambda: Path("/nonexistent/atlas.json")
    )
    with pytest.raises(BootRailError):
        load_atlas()


def test_schema_drift_fails_closed(monkeypatch, atlas: dict) -> None:
    drifted = dict(atlas)
    drifted["schema_version"] = 999
    monkeypatch.setattr(
        boot_rail_atlas, "_atlas_path", lambda: _tmp_atlas(drifted)
    )
    with pytest.raises(BootRailError):
        load_atlas()


def test_unknown_rail_token_fails_closed(monkeypatch, atlas: dict) -> None:
    drifted = json.loads(json.dumps(atlas))
    drifted["boards"][0]["install_rails"].append("magic-rail")
    monkeypatch.setattr(
        boot_rail_atlas, "_atlas_path", lambda: _tmp_atlas(drifted)
    )
    with pytest.raises(BootRailError):
        load_atlas()


def _tmp_atlas(payload: dict) -> Path:
    import tempfile

    handle = tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False, encoding="utf-8"
    )
    json.dump(payload, handle)
    handle.close()
    return Path(handle.name)
