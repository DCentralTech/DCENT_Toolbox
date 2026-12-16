# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the AM2/XIL first-install capsule contract, verifier,
and staged plan (Wave 3).

Pins the typed contract, the fail-closed capsule verdicts (unsigned,
self-certified, contract-mismatched, tampered), and the honesty locks of
the staged plan (plan-only, no live executor, fw_setenv-only env policy).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import am2_xil_first_install as afi
from dcent_toolbox.core.am2_persistent_transaction import (
    LAYOUT_BRAIINS_DUAL_UBI,
    LAYOUT_DCENT_DUAL_UBI,
    LAYOUT_VNISH_XIL_ROOTFS,
)
from dcent_toolbox.cli.commands import am2_first_install as cli


# --- fixture: a signing authority + capsule builder ----------------------------


@pytest.fixture()
def release_key(tmp_path: Path, monkeypatch) -> tuple[Ed25519PrivateKey, Path]:
    key = Ed25519PrivateKey.generate()
    key_file = tmp_path / "release.pub"
    key_file.write_text(
        key.public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        .hex()
    )
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(key_file))
    return key, key_file


def _manifest(**overrides) -> dict:
    manifest = {
        "schema": afi.CAPSULE_SCHEMA,
        "package_type": afi.CAPSULE_PACKAGE_TYPE,
        "version": "v0.1.0-test",
        "board_target": "am2-s19jpro-zynq",
        "accepted_source_layouts": [LAYOUT_BRAIINS_DUAL_UBI],
        "transition_mechanism": afi.MECHANISM_INACTIVE_SLOT_WRITE,
        "post_install_artifact": "DCENTOS_XIL3_S19jPro_20260814.tar",
        "migration_scope": "/overlay -> /data namespace inventory + serial",
        "checksums": {},
    }
    manifest.update(overrides)
    return manifest


def _tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _signed_capsule(
    path: Path,
    manifest: dict,
    members: dict[str, bytes] | None = None,
    *,
    key: Ed25519PrivateKey,
    hex_sig: bool = False,
    with_sig: bool = True,
) -> bytes:
    members = members or {}
    checksums = dict(manifest.get("checksums") or {})
    for name, data in members.items():
        checksums.setdefault(name, hashlib.sha256(data).hexdigest())
    manifest = {**manifest, "checksums": checksums}
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    files: dict[str, bytes] = {"manifest.json": manifest_bytes, **members}
    if with_sig:
        sig = key.sign(manifest_bytes)
        files["MANIFEST.sig"] = sig.hex().encode() if hex_sig else sig
    raw = _tar(files)
    path.write_bytes(raw)
    return raw


def _boot_members() -> dict[str, bytes]:
    return {
        "transition/stage1.sh": b"#!/bin/sh\n# on-target transition (test)\n",
        "boot/boot.bin": b"BOOTCHAIN-TEST-BYTES" * 4,
    }


# --- the typed contract ---------------------------------------------------------


def test_contract_pins_schema_package_type_and_mechanisms():
    contract = afi.first_install_capsule_contract()
    assert contract["schema"] == "dcentos.am2_xil_first_install.v1"
    assert contract["package_type"] == "am2_first_install_transition"
    assert afi.MECHANISM_BOOT_CHAIN_REPARTITION in contract["required_members"]
    assert afi.MECHANISM_INACTIVE_SLOT_WRITE in contract["required_members"]
    # every known source layout is named in the accepted_source_layouts rule
    for layout in sorted(afi.SOURCE_LAYOUTS):
        assert layout in contract["manifest_fields"]["accepted_source_layouts"]
    # the historical precedent is recorded as precedent, never authority
    assert "authorize" in contract["precedent_not_authority"]


def test_source_mechanism_map_is_dialect_honest():
    # single-slot dialects cannot host DCENT in place -> repartition lane
    for layout in (afi.SOURCE_STOCK_3PART, LAYOUT_VNISH_XIL_ROOTFS):
        spec = afi._SOURCES[layout]
        assert spec.mechanism == afi.MECHANISM_BOOT_CHAIN_REPARTITION
        assert spec.can_host_dc_in_place is False
    # dual-UBI dialects host in place -> inactive-slot lane
    dual = afi._SOURCES[LAYOUT_BRAIINS_DUAL_UBI]
    assert dual.mechanism == afi.MECHANISM_INACTIVE_SLOT_WRITE
    assert dual.can_host_dc_in_place is True
    # LuxOS is registered but flagged unproven until field evidence lands
    luxos = afi._SOURCES[afi.SOURCE_LUXOS_DUAL_UBI]
    assert luxos.dialect_proven is False


# --- verifier: happy paths -------------------------------------------------------


def test_capsule_ready_dual_ubi(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), key=key)
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_ready"
    assert report.failures == ()
    assert report.board_target == "am2-s19jpro-zynq"
    assert report.version == "v0.1.0-test"
    assert report.accepted_source_layouts == (LAYOUT_BRAIINS_DUAL_UBI,)
    assert "pinned D-Central release key" in report.signature_state
    assert report.capsule_sha256
    assert report.persistent_write_authorized is False


def test_capsule_ready_boot_repartition_with_stage1(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        board_target="am2-s19pro",
        accepted_source_layouts=[afi.SOURCE_STOCK_3PART],
        transition_mechanism=afi.MECHANISM_BOOT_CHAIN_REPARTITION,
    )
    _signed_capsule(capsule, manifest, _boot_members(), key=key, hex_sig=True)
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_ready"
    assert report.board_target == "am2-s19pro"
    assert "transition/stage1.sh" in report.members


# --- verifier: signature failures -------------------------------------------------


def test_capsule_without_signature_is_untrusted(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), with_sig=False, key=key)
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_signature_untrusted"
    assert any("MANIFEST.sig" in f for f in report.failures)


def test_capsule_signed_by_wrong_key_is_untrusted(tmp_path: Path, release_key):
    _, key_file = release_key  # pin belongs to release_key's key
    capsule = tmp_path / "capsule.tar.gz"
    imposter = Ed25519PrivateKey.generate()
    _signed_capsule(capsule, _manifest(), key=imposter)
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_signature_untrusted"
    assert any("signature" in f.lower() for f in report.failures)


def test_capsule_self_certifying_embedded_key_rejected(tmp_path: Path, release_key):
    _, _key_file = release_key
    imposter = Ed25519PrivateKey.generate()
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        release_pubkey=imposter.public_key()
        .public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        .hex()
    )
    _signed_capsule(capsule, manifest, key=imposter)
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_signature_untrusted"


# --- verifier: contract mismatches -------------------------------------------------


def test_capsule_wrong_schema_and_package_type(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(schema="something.else.v9", package_type="sysupgrade")
    _signed_capsule(capsule, manifest, key=key)
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("schema" in f for f in report.failures)
    assert any("package_type" in f for f in report.failures)


def test_capsule_boot_mechanism_requires_stage1_member(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        board_target="am2-s19pro",
        accepted_source_layouts=[afi.SOURCE_STOCK_3PART],
        transition_mechanism=afi.MECHANISM_BOOT_CHAIN_REPARTITION,
    )
    _signed_capsule(capsule, manifest, key=key)  # no stage1.sh member
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("stage1.sh" in f for f in report.failures)


def test_capsule_refuses_mixed_storage_dialects(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        accepted_source_layouts=[afi.SOURCE_STOCK_3PART, LAYOUT_BRAIINS_DUAL_UBI],
        transition_mechanism=afi.MECHANISM_BOOT_CHAIN_REPARTITION,
    )
    _signed_capsule(capsule, manifest, key=key)
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("mixes single-slot and dual-UBI" in f for f in report.failures)


def test_capsule_mechanism_must_match_source_dialect(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        transition_mechanism=afi.MECHANISM_BOOT_CHAIN_REPARTITION
    )
    _signed_capsule(capsule, manifest, key=key)  # dual-UBI source, wrong lane
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("require transition_mechanism" in f for f in report.failures)


def test_capsule_rejects_already_dcent_source(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        accepted_source_layouts=[LAYOUT_DCENT_DUAL_UBI],
        transition_mechanism=afi.MECHANISM_INACTIVE_SLOT_WRITE,
    )
    _signed_capsule(capsule, manifest, key=key)
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("already DCENT_OS" in f for f in report.failures)


def test_capsule_missing_migration_scope_declaration(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest()
    del manifest["migration_scope"]
    _signed_capsule(capsule, manifest, key=key)
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("migration_scope" in f for f in report.failures)


def test_capsule_undeclared_member_rejected(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    stage1 = b"#!/bin/sh\n"
    # checksums declare stage1 only — smuggled.bin rides in undeclared
    manifest = _manifest(
        board_target="am2-s19pro",
        accepted_source_layouts=[afi.SOURCE_STOCK_3PART],
        transition_mechanism=afi.MECHANISM_BOOT_CHAIN_REPARTITION,
        checksums={"transition/stage1.sh": hashlib.sha256(stage1).hexdigest()},
    )
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    capsule.write_bytes(
        _tar(
            {
                "manifest.json": manifest_bytes,
                "MANIFEST.sig": key.sign(manifest_bytes),
                "transition/stage1.sh": stage1,
                "smuggled.bin": b"undeclared payload",
            }
        )
    )
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("undeclared archive members" in f for f in report.failures)


def test_capsule_declared_but_absent_member_rejected(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        board_target="am2-s19pro",
        accepted_source_layouts=[afi.SOURCE_STOCK_3PART],
        transition_mechanism=afi.MECHANISM_BOOT_CHAIN_REPARTITION,
        checksums={
            "transition/stage1.sh": hashlib.sha256(b"#!/bin/sh\n").hexdigest(),
            "boot/boot.bin": hashlib.sha256(b"missing-from-archive").hexdigest(),
        },
    )
    _signed_capsule(capsule, manifest, {"transition/stage1.sh": b"#!/bin/sh\n"}, key=key)
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("absent from the archive" in f for f in report.failures)


def test_capsule_tampered_member_is_checksum_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    original = _boot_members()
    # manifest checksums pin the ORIGINAL boot.bin bytes; the archive
    # carries tampered bytes with the same length
    tampered = {**original, "boot/boot.bin": b"BOOTCHAIN-TAMPERED!!" * 4}
    manifest = _manifest(
        board_target="am2-s19pro",
        accepted_source_layouts=[afi.SOURCE_STOCK_3PART],
        transition_mechanism=afi.MECHANISM_BOOT_CHAIN_REPARTITION,
        checksums={
            name: hashlib.sha256(data).hexdigest()
            for name, data in original.items()
        },
    )
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    capsule.write_bytes(
        _tar(
            {
                "manifest.json": manifest_bytes,
                "MANIFEST.sig": key.sign(manifest_bytes),
                **tampered,
            }
        )
    )
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_checksum_mismatch"
    assert any("boot/boot.bin" in f for f in report.failures)


# --- verifier: container safety ---------------------------------------------------


def test_capsule_missing_file(tmp_path: Path):
    report = afi.inspect_am2_first_install_capsule(tmp_path / "nope.tar.gz")
    assert report.verdict == "capsule_missing"


@pytest.mark.skipif(os.name == "nt", reason="os.symlink needs privileges on Windows")
def test_capsule_symlink_refused(tmp_path: Path):
    real = tmp_path / "real.tar.gz"
    real.write_bytes(b"x")
    link = tmp_path / "link.tar.gz"
    link.symlink_to(real)
    report = afi.inspect_am2_first_install_capsule(link)
    assert report.verdict == "capsule_missing"


def test_capsule_not_a_tar(tmp_path: Path):
    capsule = tmp_path / "capsule.tar.gz"
    capsule.write_bytes(b"definitely not a gzipped tar")
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_unreadable"


def test_capsule_traversal_member_refused(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest_bytes = json.dumps(_manifest()).encode()
    files = {
        "manifest.json": manifest_bytes,
        "MANIFEST.sig": key.sign(manifest_bytes),
        "../evil.sh": b"#!/bin/sh\n",
    }
    capsule.write_bytes(_tar(files))
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_unreadable"


def test_capsule_symlink_member_refused(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest_bytes = json.dumps(_manifest()).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in (
            ("manifest.json", manifest_bytes),
            ("MANIFEST.sig", key.sign(manifest_bytes)),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        evil = tarfile.TarInfo("etc/passwd")
        evil.type = tarfile.SYMTYPE
        evil.linkname = "/etc/passwd"
        tar.addfile(evil)
    capsule.write_bytes(buf.getvalue())
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_unreadable"


def test_capsule_manifest_not_json(tmp_path: Path):
    capsule = tmp_path / "capsule.tar.gz"
    capsule.write_bytes(_tar({"manifest.json": b"not json{"}))
    report = afi.inspect_am2_first_install_capsule(capsule)
    assert report.verdict == "capsule_manifest_invalid"


# --- planner: staged ladder + honesty locks -----------------------------------------


def test_plan_stock_single_slot_needs_repartition_lane():
    plan = afi.plan_am2_first_install("am2-s19pro", afi.SOURCE_STOCK_3PART)
    payload = plan.to_dict()
    assert payload["transition_mechanism"] == afi.MECHANISM_BOOT_CHAIN_REPARTITION
    assert payload["can_host_dc_in_place"] is False
    assert payload["capsule"] is None
    assert any("capsule_not_published" in b for b in payload["blockers"])
    stages = {s["name"]: s for s in payload["stages"]}
    assert len(payload["stages"]) == 5
    assert stages["capsule contract"]["state"].startswith("blocked")
    assert stages["recovery media in hand"]["plan_command"].startswith(
        "dcent recovery xilinx"
    )
    assert stages["full-NAND backup + readback"]["plan_command"].startswith(
        "dcent backup prepare-am2-persistent-lab"
    )
    assert stages["witnessed capstone"]["state"] == "operator_gated_executor_not_built"
    assert payload["env_flip_policy"].startswith("fw_setenv only")
    assert payload["live_executor"] == "not_built"


def test_plan_with_ready_capsule_satisfies_contract_but_authorizes_nothing(
    tmp_path: Path, release_key
):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(
            accepted_source_layouts=[LAYOUT_BRAIINS_DUAL_UBI],
        ),
        key=key,
    )
    plan = afi.plan_am2_first_install(
        "am2-s19jpro-zynq", LAYOUT_BRAIINS_DUAL_UBI, capsule_path=capsule
    )
    payload = plan.to_dict()
    assert payload["capsule"]["verdict"] == "capsule_ready"
    stages = {s["name"]: s for s in payload["stages"]}
    assert stages["capsule contract"]["state"] == "satisfied"
    assert stages["dry-run"]["state"] == "ready_for_operator"
    assert stages["witnessed capstone"]["state"] == "executor_inputs_incomplete"
    assert payload["live_executor"] == "dual_ubi_posix_ssh_v1"
    assert payload["authorizes_execution"] is False
    assert payload["persistent_write_authorized"] is False
    assert payload["device_contact"] == "none"


def test_plan_flags_capsule_board_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(board_target="am2-s19pro"),  # different board than the plan
        key=key,
    )
    plan = afi.plan_am2_first_install(
        "am2-s19jpro-zynq", LAYOUT_BRAIINS_DUAL_UBI, capsule_path=capsule
    )
    assert any("does not bind this target" in b for b in plan.blockers)


def test_plan_flags_capsule_source_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(accepted_source_layouts=[LAYOUT_BRAIINS_DUAL_UBI]),
        key=key,
    )
    plan = afi.plan_am2_first_install(
        "am2-s19jpro-zynq", afi.SOURCE_LUXOS_DUAL_UBI, capsule_path=capsule
    )
    assert any("does not accept this source layout" in b for b in plan.blockers)


def test_plan_luxos_source_is_dialect_unproven():
    plan = afi.plan_am2_first_install("am2-s19jpro", afi.SOURCE_LUXOS_DUAL_UBI)
    payload = plan.to_dict()
    assert payload["dialect_proven"] is False
    assert any("source dialect unproven" in b for b in payload["blockers"])
    assert payload["preflight"][0].startswith("CAPTURE exact LuxOS /proc/mtd")


def test_plan_target_and_source_aliases():
    assert (
        afi.plan_am2_first_install("am2-s19pro-zynq", afi.SOURCE_STOCK_3PART).board_target
        == "am2-s19pro"
    )
    assert (
        afi.plan_am2_first_install("AM2-S19JPRO", LAYOUT_VNISH_XIL_ROOTFS).board_target
        == "am2-s19jpro-zynq"
    )


def test_plan_fail_closed_on_unknown_and_dcent_sources():
    with pytest.raises(ValueError, match="unknown AM2 first-install board target"):
        afi.plan_am2_first_install("am2-s9", afi.SOURCE_STOCK_3PART)
    with pytest.raises(ValueError, match="unknown AM2 first-install source layout"):
        afi.plan_am2_first_install("am2-s19pro", "ios-image")
    with pytest.raises(ValueError, match="already DCENT_OS"):
        afi.plan_am2_first_install("am2-s19pro", LAYOUT_DCENT_DUAL_UBI)


@pytest.mark.parametrize(
    "board,source",
    [
        ("am2-s19pro", afi.SOURCE_STOCK_3PART),
        ("am2-s19jpro-zynq", LAYOUT_BRAIINS_DUAL_UBI),
        ("am2-s19jpro-zynq", LAYOUT_VNISH_XIL_ROOTFS),
        ("am2-s19pro", afi.SOURCE_LUXOS_DUAL_UBI),
    ],
)
def test_every_plan_is_plan_only(board, source):
    payload = afi.plan_am2_first_install(board, source).to_dict()
    assert payload["plan_only"] is True
    assert payload["authorizes_execution"] is False
    assert payload["persistent_write_authorized"] is False
    assert payload["device_contact"] == "none"
    assert payload["network_contact"] == "none"
    assert payload["execution_state"] == "plan_only"


# --- CLI -----------------------------------------------------------------------------


def _args(**kwargs):
    defaults = {
        "mode": "plan",
        "capsule": None,
        "board_target": None,
        "source": None,
        "output_format": "json",
    }
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def test_cli_contract_json(capsys):
    assert cli.run(_args(mode="contract")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "am2_xil_first_install_capsule_contract"
    assert payload["schema"] == afi.CAPSULE_SCHEMA


def test_cli_contract_table_renders_schema(capsys):
    assert cli.run(_args(mode="contract", output_format="table")) == 0
    assert "dcentos.am2_xil_first_install.v1" in capsys.readouterr().out


def test_cli_plan_json_envelope(capsys):
    assert (
        cli.run(
            _args(
                board_target="am2-s19pro",
                source=afi.SOURCE_STOCK_3PART,
            )
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "am2_xil_first_install_plan"
    assert len(payload["stages"]) == 5
    assert payload["authorizes_execution"] is False


def test_cli_plan_table_renders_stages_and_blockers(capsys):
    assert (
        cli.run(
            _args(
                board_target="am2-s19jpro-zynq",
                source=LAYOUT_BRAIINS_DUAL_UBI,
                output_format="table",
            )
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "witnessed capstone" in out
    assert "fw_setenv only" in out
    assert "capsule_not_published" in out


def test_cli_plan_unknown_target_exits_2(capsys):
    assert (
        cli.run(_args(board_target="bogus", source=afi.SOURCE_STOCK_3PART)) == 2
    )
    assert "unknown AM2 first-install board target" in capsys.readouterr().err


def test_cli_inspect_ready_exits_0(tmp_path: Path, release_key, capsys):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), key=key)
    assert cli.run(_args(mode="inspect", capsule=str(capsule))) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "capsule_ready"


def test_cli_inspect_missing_exits_1(capsys, tmp_path: Path):
    assert (
        cli.run(_args(mode="inspect", capsule=str(tmp_path / "nope.tar.gz"))) == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "capsule_missing"


# --- operator-challenge alternatives (2026-08-14): the capsule is one of several lanes


def test_plan_lists_alternative_lanes_without_authorizing_any():
    payload = afi.plan_am2_first_install(
        "am2-s19jpro-zynq", LAYOUT_BRAIINS_DUAL_UBI
    ).to_dict()
    lanes = {alt["lane"] for alt in payload["alternatives"]}
    assert lanes == {
        "s9-shaped-toolbox-driven-two-reboot",
        "braiinsos-intermediate-then-inactive-slot",
        "per-stock-label-bmu-first-install",
    }
    for alt in payload["alternatives"]:
        assert alt["shape"] and alt["missing"], alt["lane"]
    # listing an alternative never softens the plan's own honesty locks
    assert payload["authorizes_execution"] is False
    assert payload["persistent_write_authorized"] is False


# --- lane C1 (2026-10-11): per-unit hardware-health admission is on the route ---


@pytest.mark.parametrize(
    "source",
    sorted(afi.SOURCE_LAYOUTS),
)
def test_every_source_preflight_carries_unit_hardware_health_items(source):
    """The lab unit-class degraded-hardware gates are per-UNIT admissions.

    Lane C1 adjudication (internal development notes):
    the EEPROM 0x50-0x52 preamble gate and the dsPIC degraded-fw refusal are
    route-level health checks of the exact unit, never model properties, so
    EVERY storage dialect's staged plan must surface them (preflight[0]
    stays the source-specific capture item; health items are appended).
    """
    payload = afi.plan_am2_first_install("am2-s19jpro-zynq", source).to_dict()
    preflight = payload["preflight"]
    assert preflight, source
    assert any(
        "hashboard EEPROM health at 0x50-0x52" in item
        and "never a model property" in item
        for item in preflight
    ), source
    assert any(
        "dsPIC voltage-controller health" in item
        and "lab overrides are not part of this route" in item
        for item in preflight
    ), source
    # the shared items never replace the source-specific dialect preflight
    assert preflight[0] not in afi._UNIT_HARDWARE_HEALTH_PREFLIGHT


def test_unit_hardware_health_adjudication_dossier_exists_and_pins_verdict():
    """The C1 dossier is retained next to this lane and pins the verdict."""
    dossier = (
        Path(__file__).resolve().parents[1]
        / "docs"
        / "dev"
        / "2026-10-11-c1-am2-xil-first-install"
        / "README.md"
    )
    assert dossier.is_file(), dossier
    text = dossier.read_text(encoding="utf-8")
    assert "Verdict: the block is UNIT-level" in text
    assert "first_install_supported` stays false" in text
    assert "capsule_ready" in text
    assert "XIL25_PROTECTED" in text
