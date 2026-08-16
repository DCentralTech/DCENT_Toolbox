# SPDX-License-Identifier: GPL-3.0-only
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>

"""Tests for the capsule-member manifests (``core/stock_writer_manifest.py``)
— the sha256-pinned payload side of the two decoded stock->DCENT stage1
writer contracts, and its integration with the rehearsal arms (op lengths
driven by the manifest, real digest-verified member bytes, fault
classification over program-derived spans, lab-script digest pins).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import pytest

from dcent_toolbox.core.stock_nand_writer_contract import (
    FAMILY_BB_AM335X,
    FAMILY_XIL_ZYNQ7007,
    stock_first_install_writer_contract,
)
from dcent_toolbox.core.stock_writer_manifest import (
    MANIFEST_KIND,
    ManifestError,
    build_writer_manifest,
    emit_manifest_template,
    family_member_ceilings,
    load_member_bytes,
    load_writer_manifest,
    verify_member_bytes,
    writer_manifest_from_dict,
)
from dcent_toolbox.core.stock_writer_rehearsal import (
    CLASS_POWER_LOSS_BEFORE_COMMIT,
    CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW,
    CLASS_REHEARSAL_COMPLETE,
    SIM_ERASE_BLOCK,
    emit_nandsim_rehearsal_script,
    family_rehearsal_program,
    rehearse_fault_sweep,
    rehearse_stock_writer,
)
from dcent_toolbox.cli.commands import stock_nand_writer as cli

# --- fixtures ---------------------------------------------------------------------------


def _bb_dir(tmp_path: Path) -> Path:
    d = tmp_path / "bb-capsule"
    d.mkdir()
    (d / "dcent-nvdata-image").write_bytes(b"NVDATA-REAL-" + bytes(range(256)) * 3)
    (d / "dcent-bootenv.img").write_bytes(b"ENVIMG-REAL")
    return d


def _xil_dir(tmp_path: Path) -> Path:
    d = tmp_path / "xil-capsule"
    d.mkdir()
    for name, size in (
        ("dcent-rootfs.image.gz", 0x1000),
        ("dcent-BOOT.bin", 0x3000),
        ("dcent-devicetree.dtb", 0x800),
        ("dcent-uImage", 0x2000),
    ):
        (d / name).write_bytes(bytes([(i * 7 + 3) % 256 for i in range(size)]))
    return d


# --- ceilings: the pinned on-flash bounds -----------------------------------------------


def test_bb_bootenv_ceiling_is_exactly_one_erase_block():
    ceiling = family_member_ceilings("bb")["dcent-bootenv.img"]
    assert ceiling.max_flash_length == 0x20000 == SIM_ERASE_BLOCK
    assert (ceiling.partition, ceiling.base) == ("mtd5", 0x0)


def test_xil_dtb_ceiling_stops_at_the_marker_block():
    ceiling = family_member_ceilings("xil")["dcent-devicetree.dtb"]
    assert ceiling.base == 0x1A00000
    assert ceiling.max_flash_length == 0x1B00000 - 0x1A00000
    assert "marker" in ceiling.reason


def test_xil_boot_ceiling_is_the_pinned_copy_spacing():
    ceiling = family_member_ceilings("xil")["dcent-BOOT.bin"]
    assert ceiling.max_flash_length == 0x800000


def test_ceiling_anchors_are_program_targets():
    for family in ("xil", "bb"):
        program = family_rehearsal_program(family)
        written = {
            (op.partition, op.offset) for op in program if op.op == "write"
        }
        for ceiling in family_member_ceilings(family).values():
            assert (ceiling.partition, ceiling.base) in written


# --- building from real files -----------------------------------------------------------


def test_build_bb_manifest_pins_every_member(tmp_path: Path):
    d = _bb_dir(tmp_path)
    manifest = build_writer_manifest("bb", d)
    by_name = {m.name: m for m in manifest.members}
    assert set(by_name) == {"dcent-nvdata-image", "dcent-bootenv.img"}
    raw = (d / "dcent-bootenv.img").read_bytes()
    assert by_name["dcent-bootenv.img"].sha256 == hashlib.sha256(raw).hexdigest()
    assert by_name["dcent-bootenv.img"].size_bytes == len(raw)
    assert by_name["dcent-bootenv.img"].flash_length == 0x20000
    assert by_name["dcent-bootenv.img"].targets == (("mtd5", 0x0),)
    assert by_name["dcent-nvdata-image"].targets == (("mtd11", 0x0),)
    assert len(manifest.manifest_sha256) == 64
    payload = manifest.to_dict()
    assert payload["kind"] == MANIFEST_KIND
    assert payload["family"] == FAMILY_BB_AM335X
    assert payload["authorizes_execution"] is False
    assert any("one erase block" in g for g in payload["gates"])


def test_build_xil_manifest_carries_the_runtime_pin_gates(tmp_path: Path):
    manifest = build_writer_manifest("xil", _xil_dir(tmp_path))
    payload = manifest.to_dict()
    assert payload["family"] == FAMILY_XIL_ZYNQ7007
    assert payload["layout_basis"].startswith("synthetic-xil-unpinned")
    gates = " ".join(payload["gates"])
    assert "SYNTHETIC XIL geometry" in gates
    assert "0x1B00000" in gates
    boot = manifest.member("dcent-BOOT.bin")
    assert boot.flash_length == 0x20000  # 0x3000 rounds up to one block
    assert boot.targets == (
        ("mtd0", 0x0),
        ("mtd0", 0x800000),
        ("mtd0", 0x1000000),
    )


def test_manifest_json_round_trip_and_lf(tmp_path: Path):
    manifest = build_writer_manifest("bb", _bb_dir(tmp_path))
    text = manifest.to_json()
    assert text.endswith("\n") and "\r" not in text
    loaded = writer_manifest_from_dict(json.loads(text))
    assert loaded.manifest_sha256 == manifest.manifest_sha256
    assert loaded.flash_lengths() == manifest.flash_lengths()
    path = tmp_path / "m.json"
    path.write_text(text, encoding="utf-8", newline="\n")
    assert load_writer_manifest(path).manifest_sha256 == manifest.manifest_sha256


# --- fail-closed validation -------------------------------------------------------------


def test_tampered_member_digest_refused(tmp_path: Path):
    manifest = build_writer_manifest("bb", _bb_dir(tmp_path))
    payload = manifest.to_dict()
    payload["members"][0]["sha256"] = "0" * 64
    with pytest.raises(ManifestError, match="does not cover"):
        writer_manifest_from_dict(payload)


def test_tampered_size_refused(tmp_path: Path):
    manifest = build_writer_manifest("bb", _bb_dir(tmp_path))
    payload = manifest.to_dict()
    payload["members"][0]["size_bytes"] += 1
    with pytest.raises(ManifestError):
        writer_manifest_from_dict(payload)


def test_unknown_manifest_key_refused(tmp_path: Path):
    manifest = build_writer_manifest("bb", _bb_dir(tmp_path))
    payload = {**manifest.to_dict(), "sneaky": True}
    with pytest.raises(ManifestError, match="unknown manifest key"):
        writer_manifest_from_dict(payload)


def test_envelope_tamper_refused(tmp_path: Path):
    manifest = build_writer_manifest("bb", _bb_dir(tmp_path))
    payload = manifest.to_dict()
    payload["authorizes_execution"] = True
    with pytest.raises(ManifestError, match="authorizes_execution"):
        writer_manifest_from_dict(payload)


def test_missing_self_digest_refused(tmp_path: Path):
    manifest = build_writer_manifest("bb", _bb_dir(tmp_path))
    payload = {
        k: v for k, v in manifest.to_dict().items() if k != "manifest_sha256"
    }
    with pytest.raises(ManifestError, match="manifest_sha256 is required"):
        writer_manifest_from_dict(payload)


def test_member_set_drift_refused(tmp_path: Path):
    manifest = build_writer_manifest("bb", _bb_dir(tmp_path))
    payload = manifest.to_dict()
    payload["members"] = payload["members"][1:]
    with pytest.raises(ManifestError, match="missing"):
        writer_manifest_from_dict(payload)
    payload2 = manifest.to_dict()
    payload2["members"].append(
        {**payload2["members"][0], "name": "dcent-extra.img"}
    )
    with pytest.raises(ManifestError, match="unknown"):
        writer_manifest_from_dict(payload2)


def test_bad_sha256_format_refused(tmp_path: Path):
    manifest = build_writer_manifest("bb", _bb_dir(tmp_path))
    payload = manifest.to_dict()
    payload["members"][0]["sha256"] = "not-hex!"
    with pytest.raises(ManifestError, match="64 lowercase hex"):
        writer_manifest_from_dict(payload)


def test_bootenv_member_past_one_block_refused(tmp_path: Path):
    d = _bb_dir(tmp_path)
    (d / "dcent-bootenv.img").write_bytes(b"e" * (0x20000 + 1))
    with pytest.raises(ManifestError, match="exceeds the mtd5 ceiling"):
        build_writer_manifest("bb", d)


@pytest.mark.parametrize(
    "member,size",
    [
        ("dcent-devicetree.dtb", 0x100000 + 1),  # would reach the marker
        ("dcent-BOOT.bin", 0x800000 + 1),  # would overrun the next copy
        ("dcent-rootfs.image.gz", 0x800000 + 1),  # past synthetic mtd1
        ("dcent-uImage", 0x200000 + 1),  # past synthetic mtd0 end
    ],
)
def test_xil_ceiling_violations_refused(
    tmp_path: Path, member: str, size: int
):
    d = _xil_dir(tmp_path)
    (d / member).write_bytes(b"z" * size)
    with pytest.raises(ManifestError, match="exceeds the"):
        build_writer_manifest("xil", d)


def test_empty_or_missing_member_files_refused(tmp_path: Path):
    d = _bb_dir(tmp_path)
    (d / "dcent-bootenv.img").write_bytes(b"")
    with pytest.raises(ManifestError, match="empty"):
        build_writer_manifest("bb", d)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ManifestError, match="missing member file"):
        build_writer_manifest("bb", empty)


def test_verify_member_bytes_catches_drift(tmp_path: Path):
    d = _bb_dir(tmp_path)
    manifest = build_writer_manifest("bb", d)
    good = load_member_bytes(manifest, d)
    verify_member_bytes(manifest, good)
    bad = dict(good)
    bad["dcent-bootenv.img"] = b"MUTATED-ENV"
    with pytest.raises(ManifestError, match="!= the manifest pin"):
        verify_member_bytes(manifest, bad)
    with pytest.raises(ManifestError, match="does not pin"):
        verify_member_bytes(manifest, {**good, "dcent-extra.img": b"x"})
    with pytest.raises(ManifestError, match="missing member bytes"):
        verify_member_bytes(
            manifest, {"dcent-bootenv.img": b"ENVIMG-REAL"}
        )


def test_template_is_fill_in_and_loads_failed():
    for family in ("xil", "bb"):
        text = emit_manifest_template(family)
        assert "FILL ME" in text
        payload = json.loads(text)
        assert payload["source"] == "template"
        with pytest.raises(ManifestError):
            writer_manifest_from_dict(payload)


# --- rehearsal integration --------------------------------------------------------------


def test_bb_rehearsal_with_manifest_bytes_green(tmp_path: Path):
    d = _bb_dir(tmp_path)
    manifest = build_writer_manifest("bb", d)
    run = rehearse_stock_writer(
        "bb",
        rollback_proof=True,
        member_lengths=manifest.flash_lengths(),
        member_bytes=load_member_bytes(manifest, d),
        payload_provenance="manifest_bytes_sha256_verified",
    )
    assert run.classification == CLASS_REHEARSAL_COMPLETE
    assert run.all_verifies_green
    assert run.payload_provenance == "manifest_bytes_sha256_verified"
    assert run.rollback["bank_matches_pristine"]
    # whole-partition erases stay pinned; member writes take manifest lengths
    assert run.ops[0]["length"] == "0x6000000"
    assert run.ops[1]["length"] == hex(manifest.member("dcent-nvdata-image").flash_length)


def test_xil_rehearsal_boot_ops_track_manifest_lengths(tmp_path: Path):
    d = _xil_dir(tmp_path)
    manifest = build_writer_manifest("xil", d)
    run = rehearse_stock_writer(
        "xil",
        member_lengths=manifest.flash_lengths(),
        member_bytes=load_member_bytes(manifest, d),
        payload_provenance="manifest_bytes_sha256_verified",
    )
    assert run.classification == CLASS_REHEARSAL_COMPLETE
    boot_ops = [op for op in run.ops if op["member"] == "dcent-BOOT.bin"]
    assert [op["length"] for op in boot_ops] == ["0x20000"] * 3
    assert run.marker_check["stock_byte_identical"]
    assert all(p["stock_byte_identical"] for p in run.preserved_stock)


def test_program_member_lengths_override_and_unknown_refused():
    program = family_rehearsal_program("xil", {"dcent-uImage": 0x20000})
    uimage_ops = [o for o in program if o.member == "dcent-uImage"]
    assert all(o.length == 0x20000 for o in uimage_ops)
    with pytest.raises(Exception, match="not members this family writes"):
        family_rehearsal_program("xil", {"nope": 0x20000})


def test_member_bytes_mismatched_lengths_refused(tmp_path: Path):
    d = _bb_dir(tmp_path)
    manifest = build_writer_manifest("bb", d)
    member_bytes = load_member_bytes(manifest, d)
    with pytest.raises(ValueError, match="missing payload"):
        rehearse_stock_writer(
            "bb", member_lengths={"dcent-bootenv.img": 0x20000},
            member_bytes={"dcent-bootenv.img": b"x"},
        )
    # covering every member but one payload longer than its flash length
    with pytest.raises(ValueError, match="exceed the op flash length"):
        rehearse_stock_writer(
            "bb",
            member_lengths={"dcent-bootenv.img": 0x20000},
            member_bytes={
                "dcent-bootenv.img": b"x" * 0x30000,
                "dcent-nvdata-image": member_bytes["dcent-nvdata-image"],
            },
        )


@pytest.mark.parametrize("family,dir_factory", [("bb", _bb_dir), ("xil", _xil_dir)])
def test_sweep_with_manifest_classifies_every_cut_with_notes(
    tmp_path: Path, family: str, dir_factory
):
    d = dir_factory(tmp_path)
    manifest = build_writer_manifest(family, d)
    entries = rehearse_fault_sweep(
        family,
        member_lengths=manifest.flash_lengths(),
        member_bytes=load_member_bytes(manifest, d),
        payload_provenance="manifest_bytes_sha256_verified",
    )
    assert all(entry["notes"] for entry in entries)
    assert all(entry["preserved_all_stock"] for entry in entries)
    buckets = [entry["bucket"] for entry in entries]
    if family == "bb":
        assert buckets.count(CLASS_POWER_LOSS_BEFORE_COMMIT) == 3
        assert buckets.count(CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW) == 1
    else:
        assert buckets.count(CLASS_POWER_LOSS_BEFORE_COMMIT) == 4
        assert buckets.count(CLASS_POWER_LOSS_INSIDE_COMMIT_WINDOW) == 9


def test_xil_cut6_notes_read_program_spans_not_synthetic_sizes(tmp_path: Path):
    d = _xil_dir(tmp_path)
    manifest = build_writer_manifest("xil", d)
    entries = rehearse_fault_sweep(
        "xil",
        member_lengths=manifest.flash_lengths(),
        member_bytes=load_member_bytes(manifest, d),
        payload_provenance="manifest_bytes_sha256_verified",
    )
    notes = next(e for e in entries if e["cut"] == 6)["notes"]
    assert "BOOT.bin copy 1 @ 0x0: dcent-bytes-verified" in notes
    assert "BOOT.bin copy 2 @ 0x800000: erased-not-written" in notes
    assert "BOOT.bin copy 3 @ 0x1000000: stock-bytes" in notes


# --- lab script digest pins --------------------------------------------------------------


def test_emitted_script_pins_every_member_digest(tmp_path: Path):
    manifest = build_writer_manifest("bb", _bb_dir(tmp_path))
    script = emit_nandsim_rehearsal_script(
        "bb",
        "0x2c,0xdc,0x90,0x95",
        member_pins=manifest.payload_digest_pins(),
        manifest_sha256=manifest.manifest_sha256,
    )
    assert f"# capsule manifest sha256: {manifest.manifest_sha256}" in script
    pin_lines = [
        line for line in script.splitlines() if "manifest pin" in line
    ]
    assert len(pin_lines) == 2
    for member in manifest.members:
        assert member.sha256 in script
    # the pins sit BEFORE the program's first flash_erase (restore mode's
    # erase excepted — it only rewrites the just-taken backup)
    program_start = script.index('echo "step 1"')
    for line in pin_lines:
        assert script.index(line) < program_start
    assert "\\\\" not in script


def test_partial_pin_table_refused(tmp_path: Path):
    manifest = build_writer_manifest("bb", _bb_dir(tmp_path))
    with pytest.raises(ValueError, match="pin every member or none"):
        emit_nandsim_rehearsal_script(
            "bb",
            "0x1",
            member_pins={"dcent-bootenv.img": "0" * 64},
        )


def test_no_pins_no_pin_block(tmp_path):
    script = emit_nandsim_rehearsal_script("bb", "0x2c,0xdc,0x90,0x95")
    assert "capsule manifest pin" not in script


# --- the contract seam -------------------------------------------------------------------


@pytest.mark.parametrize("family", ["xil", "bb"])
def test_contract_names_the_manifest_seam(family: str):
    contract = stock_first_install_writer_contract(family)
    seam = contract["manifest"]
    assert "dcent stock-nand-writer manifest" in seam
    assert "sha256" in seam
    if family == "xil":
        assert "0x1B00000" in seam
    else:
        assert "one erase block" in seam


# --- CLI ----------------------------------------------------------------------------------


def _args(**kwargs):
    defaults = {
        "mode": "manifest",
        "family": "bb",
        "fault_after_ops": None,
        "sweep": False,
        "rollback_proof": False,
        "manifest": None,
        "payloads_dir": None,
        "proc_mtd": None,
        "output_format": "json",
        "nandsim_id": "0x2c,0xda,0x90,0x95",
        "output": None,
        "from_dir": None,
        "validate": None,
        "template": False,
    }
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def test_cli_manifest_build_and_validate(tmp_path: Path, capsys):
    d = _bb_dir(tmp_path)
    assert cli.run(_args(from_dir=str(d))) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == MANIFEST_KIND
    assert len(payload["manifest_sha256"]) == 64
    target = tmp_path / "bb-manifest.json"
    assert cli.run(_args(from_dir=str(d), output=str(target))) == 0
    assert b"\r" not in target.read_bytes()
    assert cli.run(_args(validate=str(target))) == 0
    payload2 = json.loads(capsys.readouterr().out)
    assert payload2["manifest_sha256"] == payload["manifest_sha256"]


def test_cli_manifest_table_and_template(tmp_path: Path, capsys):
    assert (
        cli.run(_args(from_dir=str(_bb_dir(tmp_path)), output_format="table"))
        == 0
    )
    out = capsys.readouterr().out
    assert "Capsule-member manifest" in out
    assert "dcent-bootenv.img" in out
    assert cli.run(_args(family="xil", template=True, output_format="table")) == 0
    assert "template" in capsys.readouterr().out


def test_cli_manifest_failures_exit_2(tmp_path: Path, capsys):
    d = _bb_dir(tmp_path)
    # tampered manifest file (built from the pristine dir first)
    good = build_writer_manifest("bb", d)
    payload = good.to_dict()
    payload["members"][0]["sha256"] = "0" * 64
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(payload))
    assert cli.run(_args(validate=str(bad))) == 2
    # oversized bootenv member
    (d / "dcent-bootenv.img").write_bytes(b"e" * (0x20000 + 1))
    assert cli.run(_args(from_dir=str(d))) == 2
    assert "ceiling" in capsys.readouterr().err
    # no action / multiple actions / unknown family
    assert cli.run(_args(from_dir=None)) == 2
    assert "exactly one" in capsys.readouterr().err
    assert cli.run(_args(from_dir=str(d), template=True)) == 2
    assert cli.run(_args(family="cv", template=True)) == 2
    assert "unknown stock NAND family" in capsys.readouterr().err


def test_cli_rehearse_manifest_payloads(tmp_path: Path, capsys):
    d = _bb_dir(tmp_path)
    mf = tmp_path / "m.json"
    mf.write_text(build_writer_manifest("bb", d).to_json())
    assert (
        cli.run(
            _args(
                mode="rehearse",
                manifest=str(mf),
                payloads_dir=str(d),
                rollback_proof=True,
            )
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["classification"] == CLASS_REHEARSAL_COMPLETE
    assert payload["payload_provenance"] == "manifest_bytes_sha256_verified"
    assert (
        cli.run(_args(mode="rehearse", manifest=str(mf), payloads_dir=str(d), sweep=True))
        == 0
    )
    sweep = json.loads(capsys.readouterr().out)
    assert sweep["payload_provenance"] == "manifest_bytes_sha256_verified"
    assert len(sweep["entries"]) == 4


def test_cli_rehearse_manifest_failures_exit_2(tmp_path: Path, capsys):
    d = _bb_dir(tmp_path)
    mf = tmp_path / "m.json"
    mf.write_text(build_writer_manifest("bb", d).to_json())
    # payloads-dir without manifest
    assert cli.run(_args(mode="rehearse", payloads_dir=str(d))) == 2
    assert "requires --manifest" in capsys.readouterr().err
    # mutated payload file vs the pins
    d2 = tmp_path / "mutated"
    d2.mkdir()
    for f in d.iterdir():
        (d2 / f.name).write_bytes(f.read_bytes())
    (d2 / "dcent-bootenv.img").write_bytes(b"MUTATED")
    assert (
        cli.run(_args(mode="rehearse", manifest=str(mf), payloads_dir=str(d2))) == 2
    )
    assert "manifest pin" in capsys.readouterr().err


def test_cli_emit_rehearsal_with_manifest_pins(tmp_path: Path, capsys):
    d = _bb_dir(tmp_path)
    manifest = build_writer_manifest("bb", d)
    mf = tmp_path / "m.json"
    mf.write_text(manifest.to_json())
    assert (
        cli.run(
            _args(
                mode="emit-rehearsal",
                manifest=str(mf),
            )
        )
        == 0
    )
    out = capsys.readouterr().out
    assert f"# capsule manifest sha256: {manifest.manifest_sha256}" in out
    assert manifest.member("dcent-bootenv.img").sha256 in out
    assert "capsule manifest pin" in out
