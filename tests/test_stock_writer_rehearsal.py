# SPDX-License-Identifier: GPL-3.0-only
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>

"""Tests for the nandsim rehearsal arms (``core/stock_writer_rehearsal.py``)
— the offline simulated-NAND engine that executes the decoded stock->DCENT
stage1 writer contracts, and the lab script emitter.

The engine is the mechanical proof that the 2026-08-15 writer contracts'
ordering claims hold as executable sequences: erase-before-write physics,
per-op readback, preserved partitions never drifting, the XIL marker block
never armed, every op-boundary power-loss cut classified against the
family's own atomicity model, and the rollback restoring pristine bytes.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
from pathlib import Path

import pytest

from dcent_toolbox.core.stock_nand_writer_contract import (
    BB_STOCK_MAP,
    XIL_STOCK_MAP,
)
from dcent_toolbox.core.stock_writer_rehearsal import (
    CLASS_POWER_LOSS_BEFORE_COMMIT,
    CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW,
    CLASS_REHEARSAL_COMPLETE,
    RehearsalOp,
    RehearsalProgramError,
    SIM_ERASE_BLOCK,
    SYNTHETIC_XIL_LAYOUT_NOTE,
    SYNTHETIC_XIL_SIZES,
    SimNandDevice,
    SimNandError,
    assert_program_matches_contract,
    build_rehearsal_bank,
    emit_nandsim_rehearsal_script,
    family_partition_bases,
    family_rehearsal_members,
    family_rehearsal_program,
    rehearse_fault_sweep,
    rehearse_stock_writer,
)
from dcent_toolbox.cli.commands import stock_nand_writer as cli

# --- geometry honesty -------------------------------------------------------------------


def test_sim_erase_block_divides_every_pinned_offset_and_size():
    for write in XIL_STOCK_MAP.sub_writes:
        assert write.offset % SIM_ERASE_BLOCK == 0
    for part in BB_STOCK_MAP.partitions:
        assert part.offset % SIM_ERASE_BLOCK == 0
        assert part.size % SIM_ERASE_BLOCK == 0


def test_xil_synthetic_layout_is_loud_and_accommodates_the_pinned_offsets():
    members = family_rehearsal_members("xil")
    for size in SYNTHETIC_XIL_SIZES.values():
        assert size % SIM_ERASE_BLOCK == 0
    # every pinned mtd0 sub-write end fits inside the synthetic mtd0
    mtd0 = SYNTHETIC_XIL_SIZES["mtd0"]
    assert 0x2000000 + members["dcent-uImage"] <= mtd0
    assert 0x1B00000 + SIM_ERASE_BLOCK <= mtd0  # marker block inside mtd0
    assert "NOT pinned" in SYNTHETIC_XIL_LAYOUT_NOTE
    assert "runtime gate" in SYNTHETIC_XIL_LAYOUT_NOTE
    bank = build_rehearsal_bank("xil")
    assert bank.layout_source.startswith("synthetic")
    assert bank.layout_note == SYNTHETIC_XIL_LAYOUT_NOTE


def test_bb_bank_uses_the_dtb_pinned_geometry_exactly():
    bank = build_rehearsal_bank("bb")
    assert bank.layout_source.startswith("dtb-pinned")
    assert bank.layout_note == ""
    for part in BB_STOCK_MAP.partitions:
        assert bank.devices[f"mtd{part.index}"].size == part.size


def test_family_partition_bases_match_their_sources():
    bb_bases = family_partition_bases("bb")
    assert bb_bases == {f"mtd{p.index}": p.offset for p in BB_STOCK_MAP.partitions}
    xil_bases = family_partition_bases("xil")
    assert xil_bases["mtd0"] == 0x0
    assert xil_bases["mtd1"] == SYNTHETIC_XIL_SIZES["mtd0"]
    # contiguous cumulative layout over the synthetic sizes
    cursor = 0
    for index in range(7):
        assert xil_bases[f"mtd{index}"] == cursor
        cursor += SYNTHETIC_XIL_SIZES[f"mtd{index}"]


# --- the typed programs -------------------------------------------------------------------


def test_xil_program_steps_commit_boundary_and_marker_never_written():
    program = family_rehearsal_program("xil")
    assert len(program) == 13
    assert sorted({o.step_order for o in program}) == [1, 2, 3, 4, 5]
    first_commit = next(o for o in program if o.commit)
    assert first_commit.step_order == 3  # the mtd0 boot-chain writes
    boot_offsets = [
        o.offset for o in program
        if o.op == "write" and o.member == "dcent-BOOT.bin"
    ]
    assert boot_offsets == [0x0, 0x800000, 0x1000000]
    # the stock two-reboot marker block is NEVER a program target
    assert all(o.offset != 0x1B00000 for o in program)


def test_bb_program_steps_and_commit_boundary():
    program = family_rehearsal_program("bb")
    assert len(program) == 4
    assert [o.step_order for o in program] == [1, 1, 2, 2]
    assert [o.partition for o in program] == ["mtd11", "mtd11", "mtd5", "mtd5"]
    assert [o.commit for o in program] == [False, False, True, True]


def test_assert_program_matches_contract_catches_drift():
    good = family_rehearsal_program("xil")
    assert_program_matches_contract("xil")  # the real table passes
    # dropped tail: a member is never written
    with pytest.raises(RehearsalProgramError, match="never written"):
        assert_program_matches_contract("xil", good[:12])
    # dropped erase: a write loses its covering erase
    no_erase = tuple(o for o in good if not (o.op == "erase" and o.partition == "mtd1"))
    with pytest.raises(RehearsalProgramError, match="covering erase"):
        assert_program_matches_contract("xil", no_erase)
    # wrong family program: step/partition drift
    with pytest.raises(RehearsalProgramError):
        assert_program_matches_contract("bb", good)
    # misaligned offset
    misaligned = (
        dataclasses.replace(good[0], offset=0x1234),
        *good[1:],
    )
    with pytest.raises(RehearsalProgramError, match="misaligned"):
        assert_program_matches_contract("xil", misaligned)
    # member length drift
    wrong_len = (dataclasses.replace(good[1], length=0x123), *good[2:])
    with pytest.raises(RehearsalProgramError, match="member table"):
        assert_program_matches_contract("xil", wrong_len)


# --- engine physics -------------------------------------------------------------------------


@pytest.mark.parametrize("payload", [b"\x00" * 4096, b"\xab\xcd" * 2048, b"\xff" * 4096])
def test_write_to_unerased_flash_fails_loudly(payload):
    device = SimNandDevice("mtdX", 0x400000)
    with pytest.raises(SimNandError, match="erase-before-write"):
        device.write(0x0, payload)


def test_erase_alignment_bounds_and_roundtrip():
    device = SimNandDevice("mtdX", 0x400000)
    with pytest.raises(SimNandError, match="not erase-block aligned"):
        device.erase(0x1234, 0x20000)
    with pytest.raises(SimNandError, match="exceeds size"):
        device.erase(0x400000, 0x20000)
    with pytest.raises(SimNandError, match="not erase-block aligned"):
        device.write(0x1000, b"\xab" * 16)
    device.erase(0x0, 0x40000)
    assert device.is_all_ff(0x0, 0x40000)
    assert not device.is_stock(0x0, 0x20000)
    assert device.is_stock(0x80000, 0x1000)  # untouched span stays stock
    device.write(0x0, b"\xab" * 0x1000)
    assert device.read(0x0, 0x1000) == b"\xab" * 0x1000
    device.write(0x20000, b"\xff" * 16)  # 0xFF over erased is a legal no-op


def test_stock_bytes_regenerates_the_pristine_tiling():
    device = SimNandDevice("mtdX", 0x400000)
    pristine = device.snapshot()
    for offset, length in ((0, 4096), (0x1ABCD, 1000), (0x3F0000, 0x10000)):
        assert device.stock_bytes(offset, length) == pristine[offset : offset + length]
    assert device.is_stock(0, device.size)


# --- happy-path rehearsals --------------------------------------------------------------------


def test_xil_rehearsal_completes_green():
    run = rehearse_stock_writer("xil", rollback_proof=True)
    payload = run.to_dict()
    assert payload["kind"] == "stock_writer_nandsim_rehearsal"
    assert payload["classification"] == CLASS_REHEARSAL_COMPLETE
    assert payload["program_length"] == 13
    assert payload["all_verifies_green"] is True
    assert all(op["verified"] for op in payload["ops"])
    # mtd2/4/5/6 are preserved (mtd5 update ramdisk + mtd6 staging are
    # Bitmain's rail, never the DCENT writer's targets)
    preserved = {p["partition"]: p["stock_byte_identical"] for p in payload["preserved_stock"]}
    assert preserved == {"mtd2": True, "mtd4": True, "mtd5": True, "mtd6": True}
    assert payload["marker_check"]["stock_byte_identical"] is True
    assert "NEVER written" in payload["marker_check"]["note"]
    assert payload["rollback"]["verdict"].startswith("rollback_verified")
    assert payload["authorizes_execution"] is False
    assert payload["device_contact"] == "none"
    assert payload["simulation"] is True


def test_bb_rehearsal_completes_green():
    run = rehearse_stock_writer("bb", rollback_proof=True)
    payload = run.to_dict()
    assert payload["classification"] == CLASS_REHEARSAL_COMPLETE
    assert payload["program_length"] == 4
    preserved = {p["partition"] for p in payload["preserved_stock"]}
    # everything except the two write targets (mtd11 window, mtd5 bootenv)
    assert preserved == {f"mtd{i}" for i in range(12)} - {"mtd5", "mtd11"}
    assert all(p["stock_byte_identical"] for p in payload["preserved_stock"])
    assert payload["marker_check"] is None  # BB has no marker rail
    assert payload["rollback"]["bank_matches_pristine"] is True
    assert [op["partition"] for op in payload["rollback"]["ops"]] == ["mtd11", "mtd5"]


def test_rollback_proof_covers_exactly_the_written_partitions():
    for family, expected in (("xil", ["mtd0", "mtd1", "mtd3"]), ("bb", ["mtd11", "mtd5"])):
        run = rehearse_stock_writer(family, rollback_proof=True)
        assert [op["partition"] for op in run.rollback["ops"]] == expected


# --- fault injection ---------------------------------------------------------------------------


def test_bb_fault_sweep_classifies_every_cut():
    entries = rehearse_fault_sweep("bb")
    assert len(entries) == 4
    assert [e["bucket"] for e in entries] == [
        CLASS_POWER_LOSS_BEFORE_COMMIT,
        CLASS_POWER_LOSS_BEFORE_COMMIT,
        CLASS_POWER_LOSS_BEFORE_COMMIT,
        CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW,
    ]
    assert all(e["preserved_all_stock"] for e in entries)
    assert all(e["marker_stock"] is None for e in entries)
    assert "nothing was written" in entries[0]["notes"][0]
    assert any("still boots stock" in n for n in entries[2]["notes"])
    assert any("/var/log/miner" in n for n in entries[2]["notes"])
    assert any("ENTIRE commit window" in n for n in entries[3]["notes"])


def test_xil_fault_sweep_classifies_every_cut():
    entries = rehearse_fault_sweep("xil")
    assert len(entries) == 13
    buckets = [e["bucket"] for e in entries]
    assert buckets == [CLASS_POWER_LOSS_BEFORE_COMMIT] * 4 + [
        CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW
    ] * 9
    assert all(e["preserved_all_stock"] for e in entries)
    assert all(e["marker_stock"] is True for e in entries)
    # XIL before-commit cuts never claim a still-boots-stock state
    for entry in entries[:4]:
        if entry["ops_executed"] >= 2:
            assert any("NOT a still-boots-stock claim" in n for n in entry["notes"])


def test_xil_inside_window_names_the_boot_copy_states():
    run = rehearse_stock_writer("xil", fault_after_ops=6)
    notes = run.to_dict()["notes"]
    assert "BOOT.bin copy 1 @ 0x0: dcent-bytes-verified" in notes
    assert "BOOT.bin copy 2 @ 0x800000: erased-not-written" in notes
    assert "BOOT.bin copy 3 @ 0x1000000: stock-bytes" in notes
    assert any("one-verified-copy-at-a-time" in n for n in notes)


def test_fault_after_ops_bounds_and_family_fail_closed():
    with pytest.raises(ValueError, match="within"):
        rehearse_stock_writer("bb", fault_after_ops=4)
    with pytest.raises(ValueError, match="within"):
        rehearse_stock_writer("bb", fault_after_ops=-1)
    with pytest.raises(ValueError, match="unknown stock NAND family"):
        rehearse_stock_writer("cv")


# --- the lab script emitter ------------------------------------------------------------------------


def test_emitted_scripts_are_fail_closed_and_carry_no_miner_target():
    for family, floor in (("bb", 134217728), ("xil", 0x5A00000)):
        script = emit_nandsim_rehearsal_script(family, "0x2c,0xda,0x90,0x95")
        assert script.startswith("#!/bin/sh")
        assert "set -eu" in script
        assert '[ "$name" = nandsim ]' in script
        assert '[ "$esz" -eq 131072 ]' in script
        assert f'-ge {floor} ]' in script
        assert "0x2c,0xda,0x90,0x95" in script  # the id hint is echoed
        assert "--restore" in script  # the rollback rehearsal mode
        assert "nanddump" in script  # the backup precedes everything
        assert "NEVER point it at miner hardware" in script
        assert "\\\\" not in script  # guards are single-line cmp || die
        assert "192.168" not in script
        assert "ssh " not in script


def test_emitted_write_order_matches_the_program_absolute_offsets():
    def call_sites(script: str) -> list[str]:
        return [
            line.split()[1]
            for line in script.splitlines()
            if line.startswith("write_member 0x")
        ]

    bb = emit_nandsim_rehearsal_script("bb", "0x2c,0xda,0x90,0x95")
    assert call_sites(bb) == ["0x2000000", "0x240000"]  # mtd11, then mtd5 bootenv
    xil = emit_nandsim_rehearsal_script("xil", "0x2c,0xdc,0x90,0x95")
    assert call_sites(xil) == [
        "0x2200000",  # mtd1 rootfs (synthetic base)
        "0x0", "0x800000", "0x1000000",  # BOOT.bin x3
        "0x1a00000",  # dtb
        "0x2000000",  # uImage
    ]
    # the marker block is never a write target and gets a cmp guard
    assert "write_member 0x1b00000" not in xil
    assert 'die "marker block changed' in xil
    # the BB script pins the dtb absolute bases in its erase lines
    assert 'flash_erase -q "$DEV" 0x2000000 768' in bb  # whole mtd11 window


def test_emitter_fails_closed_on_family():
    with pytest.raises(ValueError, match="unknown stock NAND family"):
        emit_nandsim_rehearsal_script("amlogic", "0x2c,0xda")


# --- contract + plan now name the rehearsal commands ---------------------------------------------------


@pytest.mark.parametrize("family", ["xil", "bb"])
def test_plan_stage4_names_the_rehearse_command(family):
    from dcent_toolbox.core.stock_nand_writer_contract import (
        build_stock_first_install_writer_plan,
        stock_first_install_writer_contract,
    )

    plan = build_stock_first_install_writer_plan(family)
    stage4 = plan.stages[3]
    assert stage4.state == "offline_sim_ready_bench_gated"
    assert stage4.plan_command.startswith("dcent stock-nand-writer rehearse")
    contract = stock_first_install_writer_contract(family)
    assert "rehearse --family" in contract["rehearsal"]
    assert "emit-rehearsal" in contract["rehearsal"]


# --- CLI -------------------------------------------------------------------------------------------------


def _args(**kwargs):
    defaults = {
        "mode": "rehearse",
        "family": "bb",
        "fault_after_ops": None,
        "sweep": False,
        "rollback_proof": False,
        "manifest": None,
        "payloads_dir": None,
        "nandsim_id": None,
        "output": None,
        "proc_mtd": None,
        "output_format": "json",
    }
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def test_cli_rehearse_json_green(capsys):
    assert cli.run(_args(family="bb", rollback_proof=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "stock_writer_nandsim_rehearsal"
    assert payload["classification"] == CLASS_REHEARSAL_COMPLETE
    assert len(payload["ops"]) == 4
    assert payload["rollback"]["verdict"].startswith("rollback_verified")


def test_cli_rehearse_fault_json_classified(capsys):
    assert cli.run(_args(family="bb", fault_after_ops=2)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["classification"] == CLASS_POWER_LOSS_BEFORE_COMMIT
    assert payload["fault_cut"] == 2
    assert len(payload["ops"]) == 2


def test_cli_rehearse_table_renders_ledger(capsys):
    assert cli.run(_args(family="xil", output_format="table")) == 0
    out = capsys.readouterr().out
    assert "op ledger" in out
    assert "classification: rehearsal_complete" in out
    assert "COMMIT" in out
    assert "marker block" in out


def test_cli_rehearse_bad_cut_and_family_exit_2(capsys):
    assert cli.run(_args(fault_after_ops=99)) == 2
    assert "within" in capsys.readouterr().err
    assert cli.run(_args(family="cv")) == 2
    assert "unknown stock NAND family" in capsys.readouterr().err


def test_cli_sweep_json(capsys):
    assert cli.run(_args(family="xil", sweep=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "stock_writer_fault_sweep"
    assert len(payload["entries"]) == 13
    assert payload["entries"][-1]["bucket"] == CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW


def test_cli_emit_rehearsal_stdout_and_file(tmp_path: Path, capsys):
    assert cli.run(
        _args(mode="emit-rehearsal", family="bb", nandsim_id="0x2c,0xda,0x90,0x95")
    ) == 0
    out = capsys.readouterr().out
    assert out.startswith("#!/bin/sh")
    assert '[ "$name" = nandsim ]' in out
    target = tmp_path / "rehearse_bb.sh"
    assert (
        cli.run(
            _args(
                mode="emit-rehearsal",
                family="bb",
                nandsim_id="0x2c,0xda,0x90,0x95",
                output=str(target),
            )
        )
        == 0
    )
    text = target.read_text(encoding="utf-8")
    assert text.startswith("#!/bin/sh")
    assert "\r" not in text  # LF endings for the lab host
    assert cli.run(_args(mode="emit-rehearsal", family="cv", nandsim_id="x")) == 2
