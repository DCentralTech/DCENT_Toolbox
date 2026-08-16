# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the decoded stock NAND maps, the /proc/mtd matcher, and the
stage1 WRITER contract (``core/stock_nand_writer_contract.py``).

Every pinned constant here comes from the 2026-08-15 desk decodes of the
held plaintext stock corpora (XIL sd2nand-zynq7007-20210515 + current-gen
BMUs; BB sd2nand-BBCtrl-20210622) — see
research/extractions/antminer-stock/s19jpro/README.md. These tests
exist so the maps can never silently drift from the decode.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from dcent_toolbox.core.stock_nand_writer_contract import (
    BB_PARTITION_COUNT,
    BB_ROOT_PUBKEY_SHA256,
    FAMILY_BB_AM335X,
    FAMILY_XIL_ZYNQ7007,
    STOCK_ROOT_FOOTHOLD_22322,
    VERDICT_LAYOUT_CAPTURE_INVALID,
    VERDICT_LAYOUT_MATCH,
    VERDICT_LAYOUT_MATCH_UNPINNED,
    VERDICT_LAYOUT_MISMATCH,
    XIL_PARTITION_COUNT,
    XIL_ROOT_PUBKEY_SHA256,
    build_stock_first_install_writer_plan,
    canonical_stock_family,
    match_stock_nand_map,
    parse_proc_mtd,
    stock_family_map,
    stock_first_install_writer_contract,
)
from dcent_toolbox.cli.commands import stock_nand_writer as cli

# --- synthetic captures built from the pinned tables --------------------------------

# (name, size) for every BB partition, dtb-pinned.
_BB_ROWS = (
    ("spl", 0x20000),
    ("spl_backup1", 0x20000),
    ("spl_backup2", 0x20000),
    ("spl_backup3", 0x20000),
    ("u-boot", 0x1C0000),
    ("bootenv", 0x20000),
    ("fdt", 0x20000),
    ("kernel", 0x500000),
    ("root", 0x1400000),
    ("config", 0x200000),
    ("sig", 0x200000),
    ("nvdata", 0x6000000),
)


def _bb_capture() -> str:
    return "\n".join(
        f'mtd{i}: {size:08x} 00020000 "{name}"'
        for i, (name, size) in enumerate(_BB_ROWS)
    )


def _xil_capture(count: int = 7) -> str:
    return "\n".join(
        f'mtd{i}: 01000000 00040000 "part{i}"' for i in range(count)
    )


# --- the decoded maps ---------------------------------------------------------------


def test_xil_map_is_the_decoded_seven_partition_single_slot_layout():
    xil = stock_family_map("xil")
    assert len(xil.partitions) == XIL_PARTITION_COUNT == 7
    assert [p.index for p in xil.partitions] == list(range(7))
    assert xil.single_firmware_slot is True
    assert xil.volatile_root is True
    assert xil.staging_partition is None or xil.partitions[6].roles == ("staging",)
    assert "update-marker" in xil.partitions[0].roles
    assert xil.update_marker == "flash_erase /dev/mtd0 0x1B00000 0x1"
    # /config mtd2 and /var/log/miner mtd4 are the persistent ubifs mounts
    assert xil.persistent_mounts == (
        ("/config", "mtd2", "ubifs"),
        ("/var/log/miner", "mtd4", "ubifs"),
    )


def test_xil_map_marks_labels_and_sizes_unpinned_never_guessed():
    xil = stock_family_map(FAMILY_XIL_ZYNQ7007)
    for part in xil.partitions:
        assert part.label is None
        assert part.size is None
    assert "pin" in xil.layout_note


def test_xil_sub_writes_pin_every_decoded_offset():
    xil = stock_family_map("xil")
    got = {(w.partition, w.offset): w.payload for w in xil.sub_writes}
    assert got[("mtd0", 0x0)] == "BOOT.bin"
    assert got[("mtd0", 0x800000)] == "BOOT.bin"
    assert got[("mtd0", 0x1000000)] == "BOOT.bin"
    assert got[("mtd0", 0x1A00000)] == "devicetree.dtb"
    assert got[("mtd0", 0x2000000)] == "uImage"
    assert got[("mtd0", 0x1B00000)] == "update-request marker"
    assert got[("mtd1", 0x0)] == "minerfs.image.gz"
    assert got[("mtd3", 0x0)] == "sigImage"
    assert got[("mtd3", 0x100000)] == "sigImage backup"
    assert got[("mtd5", 0x0)] == "update.image.gz"


def test_xil_apply_model_is_the_stock_two_reboot_rail():
    xil = stock_family_map("xil")
    assert "two-reboot" in xil.apply_model
    assert "mtd6" in xil.apply_model
    assert "0x1B00000" in xil.apply_model


def test_bb_map_pins_the_dtb_twelve_partition_table():
    bb = stock_family_map("bb")
    assert len(bb.partitions) == BB_PARTITION_COUNT == 12
    got = [(p.label, p.offset, p.size) for p in bb.partitions]
    assert got == [
        ("spl", 0x0, 0x20000),
        ("spl_backup1", 0x20000, 0x20000),
        ("spl_backup2", 0x40000, 0x20000),
        ("spl_backup3", 0x60000, 0x20000),
        ("u-boot", 0x80000, 0x1C0000),
        ("bootenv", 0x240000, 0x20000),
        ("fdt", 0x260000, 0x20000),
        ("kernel", 0x280000, 0x500000),
        ("root", 0x800000, 0x1400000),
        ("config", 0x1C00000, 0x200000),
        ("sig", 0x1E00000, 0x200000),
        ("nvdata", 0x2000000, 0x6000000),
    ]
    assert bb.total_bytes == 0x8000000
    # contiguous except the kernel->root reserve span (a dtb fact, not a
    # partition — /proc/mtd cannot see offsets, the matcher does not lie)
    assert "reserve" in bb.layout_note


def test_bb_map_carries_the_decoded_roles_and_mounts():
    bb = stock_family_map(FAMILY_BB_AM335X)
    roles = {p.index: p.roles for p in bb.partitions}
    assert "factory-recovery" in roles[8]
    assert "nvdata-window" in roles[11]
    assert "bootenv" in roles[5]
    assert bb.persistent_mounts == (
        ("/config", "mtd9", "jffs2"),
        ("/var/log/miner", "mtd11", "jffs2"),
    )
    assert bb.volatile_root is True
    assert "LIVE direct-write" in bb.apply_model
    assert "NO staging" in bb.apply_model
    assert "NO on-board fallback" in bb.apply_model


def test_family_maps_pin_distinct_per_family_root_keys():
    xil = stock_family_map("xil")
    bb = stock_family_map("bb")
    assert xil.root_pubkey_sha256 == XIL_ROOT_PUBKEY_SHA256
    assert bb.root_pubkey_sha256 == BB_ROOT_PUBKEY_SHA256
    assert XIL_ROOT_PUBKEY_SHA256.startswith("00b72c28")
    assert BB_ROOT_PUBKEY_SHA256.startswith("bba5d1c4")
    assert XIL_ROOT_PUBKEY_SHA256 != BB_ROOT_PUBKEY_SHA256


def test_canonical_family_aliases_and_fail_closed():
    assert canonical_stock_family("xil") == FAMILY_XIL_ZYNQ7007
    assert canonical_stock_family("am2-s19jpro-zynq") == FAMILY_XIL_ZYNQ7007
    assert canonical_stock_family("bb") == FAMILY_BB_AM335X
    assert canonical_stock_family("am3-bb-s19jpro") == FAMILY_BB_AM335X
    with pytest.raises(ValueError, match="unknown stock NAND family"):
        canonical_stock_family("cv")


# --- /proc/mtd parser ---------------------------------------------------------------


def test_parse_proc_mtd_real_format():
    entries = parse_proc_mtd(_bb_capture())
    assert len(entries) == 12
    assert entries[0].index == 0 and entries[0].name == "spl"
    assert entries[4].size == 0x1C0000 and entries[4].name == "u-boot"
    assert entries[11].size == 0x6000000 and entries[11].erasesize == 0x20000


@pytest.mark.parametrize(
    "capture",
    [
        "mtd0: 00020000 00020000 spl\n",  # missing quotes
        "mtd0: 0x20000 00020000 \"spl\"\n",  # 0x prefix not kernel format
        "garbage\n",
        'mtd1: 00020000 00020000 "boot"\n',  # must start at mtd0
        'mtd0: 00020000 00020000 "boot"\nmtd2: 00020000 00020000 "cfg"\n',
        "",
    ],
)
def test_parse_proc_mtd_fail_closed(capture: str):
    with pytest.raises(ValueError):
        parse_proc_mtd(capture)


# --- the matcher --------------------------------------------------------------------


def test_match_bb_exact_capture_is_layout_match():
    report = match_stock_nand_map(_bb_capture(), FAMILY_BB_AM335X)
    assert report.verdict == VERDICT_LAYOUT_MATCH
    assert report.failures == ()
    assert report.unpinned == ()
    assert len(report.entries) == 12


def test_match_bb_tampered_label_size_and_count_fail():
    label = _bb_capture().replace('"nvdata"', '"nvdatta"')
    size = _bb_capture().replace("06000000", "05000000")
    count = "\n".join(_bb_capture().splitlines()[:11])
    for capture in (label, size, count):
        report = match_stock_nand_map(capture, "bb")
        assert report.verdict == VERDICT_LAYOUT_MISMATCH
        assert report.failures
    assert "nvdata" in match_stock_nand_map(label, "bb").failures[0]
    assert "size" in match_stock_nand_map(size, "bb").failures[0]
    assert "count" in match_stock_nand_map(count, "bb").failures[0].lower()


def test_match_malformed_capture_is_invalid_never_mismatch():
    report = match_stock_nand_map("not a capture", "bb")
    assert report.verdict == VERDICT_LAYOUT_CAPTURE_INVALID
    assert report.entries == ()


def test_match_xil_seven_rows_is_match_unpinned_with_runtime_pin_gate():
    report = match_stock_nand_map(_xil_capture(7), "xil")
    assert report.verdict == VERDICT_LAYOUT_MATCH_UNPINNED
    assert not report.failures
    # every row contributes a label + a size runtime-pin gate
    assert len(report.unpinned) == 14
    assert all("pin into the corpus" in note for note in report.unpinned)


def test_match_xil_wrong_count_is_mismatch():
    report = match_stock_nand_map(_xil_capture(8), "xil")
    assert report.verdict == VERDICT_LAYOUT_MISMATCH
    assert "8 != decoded 7" in report.failures[0]


def test_match_unknown_family_raises():
    with pytest.raises(ValueError, match="unknown stock NAND family"):
        match_stock_nand_map(_bb_capture(), "amlogic")


# --- the typed foothold ---------------------------------------------------------------


def test_foothold_pins_the_stock_22322_rail_both_families():
    blob = json.dumps(STOCK_ROOT_FOOTHOLD_22322)
    assert "127.0.0.1:22322" in blob
    assert "system() AS ROOT" in blob
    assert "Come On WUHAN" in blob
    assert "9,660 B" in blob and "7,240 B" in blob
    assert "update-daemon.c" in blob
    # closed by key names BOTH per-family digests
    assert "00b72c28" in blob and "bba5d1c4" in blob
    assert "operator-gated" in blob


# --- the writer contracts --------------------------------------------------------------


def test_xil_contract_orders_payload_first_boot_chain_last():
    contract = stock_first_install_writer_contract("xil")
    steps = contract["write_steps"]
    assert [s["order"] for s in steps] == [1, 2, 3, 4, 5]
    assert steps[0]["target"] == "mtd1 @ 0x0"
    assert steps[1]["target"] == "mtd3 @ 0x0 + 0x100000"
    assert steps[1]["role"] == "invalidate"
    assert steps[2]["target"] == "mtd0 @ 0x0 / 0x800000 / 0x1000000"
    assert steps[4]["target"] == "mtd0 @ 0x2000000"
    assert "mtd0 boot-chain writes" in contract["commit_point"]
    # preserved: config + log only
    assert any("mtd2" in p for p in contract["preserved"])
    assert any("mtd4" in p for p in contract["preserved"])


def test_xil_contract_names_the_atomicity_gap_honestly():
    contract = stock_first_install_writer_contract(FAMILY_XIL_ZYNQ7007)
    assert "single-shot" in contract["atomicity_model"]
    assert "CLOSED to a DCENT writer" in contract["atomicity_model"]
    assert "two-reboot" in contract["atomicity_model"]
    # env discipline survives into the rollback rail
    assert "fw_setenv ONLY" in contract["rollback"]


def test_bb_contract_nvdata_first_bootenv_commit_point_last():
    contract = stock_first_install_writer_contract("bb")
    steps = contract["write_steps"]
    assert len(steps) == 2
    assert steps[0]["target"] == "mtd11 nvdata @ 0x0"
    assert "still boots stock" in steps[0]["role"]
    assert steps[1]["target"] == "mtd5 bootenv @ 0x0"
    assert "COMMIT POINT" in steps[1]["role"]
    assert "mtd5 bootenv write" in contract["commit_point"]
    assert any("mtd8" in p for p in contract["preserved"])
    assert any("mtd9" in p for p in contract["preserved"])


def test_bb_contract_atomicity_beats_stock_and_keeps_the_env_exception():
    contract = stock_first_install_writer_contract(FAMILY_BB_AM335X)
    assert "strictly better than stock" in contract["atomicity_model"]
    assert "NO on-board fallback" in contract["atomicity_model"]
    assert "no fw_setenv" in contract["rollback"]
    assert "AM335x exception" in contract["rollback"]


@pytest.mark.parametrize("family", ["xil", "bb"])
def test_contracts_close_the_signed_lane_by_key_and_authorize_nothing(family):
    contract = stock_first_install_writer_contract(family)
    digest = (
        XIL_ROOT_PUBKEY_SHA256 if family == "xil" else BB_ROOT_PUBKEY_SHA256
    )
    assert digest in contract["closed_by_key"]
    assert "CLOSED BY KEY" in contract["closed_by_key"]
    assert contract["authorizes_execution"] is False
    assert contract["plan_only"] is True
    assert contract["persistent_write_authorized"] is False
    assert contract["live_executor"] == "not_built"
    assert contract["access"] == STOCK_ROOT_FOOTHOLD_22322


# --- the plan ladder -------------------------------------------------------------------


def test_plan_with_matching_bb_capture_green_layout_gate_still_blocks():
    plan = build_stock_first_install_writer_plan("bb", proc_mtd_text=_bb_capture())
    payload = plan.to_dict()
    assert payload["kind"] == "stock_nand_writer_plan"
    assert payload["layout"]["verdict"] == VERDICT_LAYOUT_MATCH
    assert payload["stages"][0]["state"] == VERDICT_LAYOUT_MATCH
    assert payload["stages"][0]["plan_command"].startswith(
        "dcent stock-nand-writer match"
    )
    # the BB capsule + SD cold-boot witness gates still order the lane
    assert any("bb-nand-first-install" in b for b in payload["blockers"])
    assert payload["authorizes_execution"] is False
    assert payload["execution_state"] == "plan_only"


def test_plan_without_capture_requires_the_runtime_capture():
    plan = build_stock_first_install_writer_plan("xil")
    assert plan.layout is None
    assert plan.stages[0].state == "capture_required"


def test_plan_mismatched_capture_blocks_hard():
    plan = build_stock_first_install_writer_plan(
        "bb", proc_mtd_text=_bb_capture().replace('"kernel"', '"kernl"')
    )
    assert plan.stages[0].state == VERDICT_LAYOUT_MISMATCH
    assert any("layout gate FAILED" in b for b in plan.blockers)


def test_plan_xil_unpinned_match_still_gates_on_runtime_pin():
    plan = build_stock_first_install_writer_plan("xil", proc_mtd_text=_xil_capture())
    assert plan.stages[0].state == VERDICT_LAYOUT_MATCH_UNPINNED
    assert any("pin the captured values" in b for b in plan.blockers)


@pytest.mark.parametrize("family", ["xil", "bb"])
@pytest.mark.parametrize("capture", [None, "synthetic"])
def test_plan_never_authorizes_execution(family, capture):
    text = _bb_capture() if (capture and family == "bb") else (
        _xil_capture() if capture else None
    )
    plan = build_stock_first_install_writer_plan(family, proc_mtd_text=text)
    assert plan.authorizes_execution is False
    assert plan.persistent_write_authorized is False
    assert plan.device_contact == "none"
    assert plan.live_executor == "not_built"
    assert plan.stages[-1].state == "operator_gated_executor_not_built"


# --- CLI ---------------------------------------------------------------------------------


def _args(**kwargs):
    defaults = {
        "mode": "plan",
        "family": "bb",
        "proc_mtd": None,
        "output_format": "json",
    }
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def test_cli_contract_json(capsys):
    assert cli.run(_args(mode="contract", family="xil")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "stock_nand_writer_contract"
    assert payload["family"] == FAMILY_XIL_ZYNQ7007
    assert payload["write_steps"]


def test_cli_contract_table_renders_commit_point(capsys):
    assert cli.run(_args(mode="contract", output_format="table")) == 0
    out = capsys.readouterr().out
    assert "COMMIT POINT" in out or "commit point" in out
    assert "closed by key" in out


def test_cli_contract_unknown_family_exits_2(capsys):
    assert cli.run(_args(mode="contract", family="cv")) == 2
    assert "unknown stock NAND family" in capsys.readouterr().err


def test_cli_match_exact_capture_exits_0(tmp_path: Path, capsys):
    capture = tmp_path / "mtd.txt"
    capture.write_text(_bb_capture(), encoding="utf-8")
    assert cli.run(_args(mode="match", proc_mtd=str(capture))) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == VERDICT_LAYOUT_MATCH
    assert len(payload["entries"]) == 12


def test_cli_match_tampered_capture_exits_1(tmp_path: Path, capsys):
    capture = tmp_path / "mtd.txt"
    capture.write_text(_bb_capture().replace('"fdt"', '"fdtx"'), encoding="utf-8")
    assert cli.run(_args(mode="match", proc_mtd=str(capture))) == 1
    assert json.loads(capsys.readouterr().out)["verdict"] == VERDICT_LAYOUT_MISMATCH


def test_cli_match_missing_file_exits_2(tmp_path: Path, capsys):
    assert (
        cli.run(_args(mode="match", proc_mtd=str(tmp_path / "nope.txt"))) == 2
    )
    assert "cannot read" in capsys.readouterr().err


def test_cli_plan_json_envelope(tmp_path: Path, capsys):
    capture = tmp_path / "mtd.txt"
    capture.write_text(_bb_capture(), encoding="utf-8")
    assert cli.run(_args(mode="plan", proc_mtd=str(capture))) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "stock_nand_writer_plan"
    assert payload["layout"]["verdict"] == VERDICT_LAYOUT_MATCH
    assert len(payload["stages"]) == 5


def test_cli_plan_table_renders_ladder(capsys):
    assert cli.run(_args(mode="plan", output_format="table")) == 0
    out = capsys.readouterr().out
    assert "Writer ladder" in out
    assert "capture_required" in out
    assert "authorizes_execution: False" in out


# --- doctrine corrections encoded ----------------------------------------------------------

def test_am2_stock_source_label_corrected_to_the_decoded_layout():
    from dcent_toolbox.core import am2_xil_first_install as a2

    spec = a2._SOURCES[a2.SOURCE_STOCK_3PART]
    joined = spec.label + spec.dialect_note
    assert "3-partition NAND" not in joined
    assert "7-partition" in joined
    assert "mtd0-mtd6" in joined
    assert "volatile ramdisk root" in joined
    assert "stock-nand-writer match" in spec.dialect_note


def test_am2_preflight_names_the_mechanical_matcher():
    from dcent_toolbox.core import am2_xil_first_install as a2

    assert any(
        "stock-nand-writer match --family xil" in row
        for row in a2._SOURCE_PREFLIGHT[a2.SOURCE_STOCK_3PART]
    )


def test_bb_lane_layout_expectation_is_now_dtb_pinned():
    from dcent_toolbox.core import am3_bb_nand_first_install as bfi

    spec = bfi._SOURCES[bfi.SOURCE_STOCK_BBCTRL]
    assert "dtb" in spec.dialect_note
    assert "0x280000" in spec.layout_expectation
    assert "0x800000" in spec.layout_expectation
    assert "0x2000000" in spec.layout_expectation
    assert "stock-nand-writer match --family bb" in spec.layout_expectation


def test_stock_signpost_notes_no_longer_claim_three_partitions():
    from dcent_toolbox.core.installer import iter_install_support_facts

    jpro = next(
        f
        for f in iter_install_support_facts()
        if f.route_id == "stock-am2-s19jpro-zynq-evidence-gap"
    )
    assert "7 partitions mtd0-mtd6" in jpro.notes
    pro = next(
        f
        for f in iter_install_support_facts()
        if f.route_id == "stock-am2-s19pro-evidence-gap"
    )
    assert "3-partition" not in pro.notes
    assert "do not assume" in pro.notes


def test_advisor_blocked_reason_no_longer_claims_three_partitions():
    from dcent_toolbox.core.board_install_advisor import FAMILY_XIL, _BLOCKED_LANES

    reasons = " ".join(lane.reason for lane in _BLOCKED_LANES[FAMILY_XIL])
    assert "3-partition" not in reasons
    assert "mtd0-mtd6" in reasons
    assert "stock-nand-writer" in reasons
