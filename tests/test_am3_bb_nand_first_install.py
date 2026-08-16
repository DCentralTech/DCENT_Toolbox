# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the AM335x BeagleBone S19j Pro NAND OTA first-install
typed lane (Wave 4): capsule contract, fail-closed verifier verdicts,
staged-plan honesty locks, the two installer signpost facts, and the CLI.

Pins the same discipline as ``test_am2_xil_first_install.py`` plus the
BB-specific invariants: the single nvdata-window mechanism, the mtd8
factory-recovery preservation, the SD cold-boot witness as stage 1, and
the documented AM335x exception to the AM2 fw_setenv-only env doctrine.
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

from dcent_toolbox.core import am3_bb_nand_first_install as bfi
from dcent_toolbox.core.installer import iter_install_support_facts
from dcent_toolbox.cli.commands import bb_nand_first_install as cli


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
        "schema": bfi.CAPSULE_SCHEMA,
        "package_type": bfi.CAPSULE_PACKAGE_TYPE,
        "version": "v0.1.0-test",
        "board_target": "am3-bb-s19jpro",
        "accepted_source_layouts": [bfi.SOURCE_STOCK_BBCTRL],
        "transition_mechanism": bfi.MECHANISM_NVDATA_KERNEL_WINDOW,
        "post_install_artifact": "dcentos-am3-bb-s19jpro-sdcard-20260814.tar",
        "migration_scope": "serial + pool config inventory",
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


def _transition_members() -> dict[str, bytes]:
    return {
        "transition/stage1.sh": b"#!/bin/sh\n# on-target nvdata-window transition (test)\n",
        "payload/uImage": b"UIMAGE-TEST-BYTES" * 8,
    }


# --- the typed contract ---------------------------------------------------------


def test_contract_pins_schema_package_type_and_mechanism():
    contract = bfi.bb_nand_first_install_contract()
    assert contract["schema"] == "dcentos.am3_bb_nand_first_install.v1"
    assert contract["package_type"] == "am3_bb_nand_transition"
    assert bfi.MECHANISM_NVDATA_KERNEL_WINDOW in contract["transition_mechanism"]
    # every known source layout is named in the accepted_source_layouts rule
    for layout in sorted(bfi.SOURCE_LAYOUTS):
        assert layout in contract["manifest_fields"]["accepted_source_layouts"]
    # the mtd8 factory-recovery preservation is part of the mechanism text
    assert "mtd8" in contract["transition_mechanism"]
    # the industry precedent is recorded as precedent, never authority
    assert "authorize" in contract["precedent_not_authority"]


def test_contract_documents_the_am335x_env_exception():
    contract = bfi.bb_nand_first_install_contract()
    policy = contract["boot_env_policy"]
    # BB ships no fw_setenv: full-partition env image + verified backup,
    # explicitly framed as the AM335x exception to the AM2 weak-ECC rule
    assert "fw_setenv" in policy
    assert "backup" in policy
    assert "AM335x exception" in policy


def test_source_dialect_map_preserves_recovery_rail():
    for layout in (bfi.SOURCE_STOCK_BBCTRL, bfi.SOURCE_LUXOS_NVDATA_ROOTFS):
        spec = bfi._SOURCES[layout]
        assert spec.dialect_proven is True
        assert spec.nvdata_mtd == "mtd11"
        assert "mtd7" in spec.preserved_mtds
        assert "mtd8" in spec.preserved_mtds
    # the LuxOS dialect is live-proven on lab unit and hosts the active rootfs
    luxos = bfi._SOURCES[bfi.SOURCE_LUXOS_NVDATA_ROOTFS]
    assert "ACTIVE LuxOS" in luxos.layout_expectation


# --- verifier: happy paths -------------------------------------------------------


def test_capsule_ready_stock_bbctrl(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=key)
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_ready"
    assert report.failures == ()
    assert report.board_target == "am3-bb-s19jpro"
    assert report.version == "v0.1.0-test"
    assert report.transition_mechanism == bfi.MECHANISM_NVDATA_KERNEL_WINDOW
    assert report.accepted_source_layouts == (bfi.SOURCE_STOCK_BBCTRL,)
    assert "pinned D-Central release key" in report.signature_state
    assert "transition/stage1.sh" in report.members
    assert report.capsule_sha256
    assert report.persistent_write_authorized is False


def test_capsule_ready_accepts_both_dialects_and_hex_sig(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        accepted_source_layouts=[
            bfi.SOURCE_STOCK_BBCTRL,
            bfi.SOURCE_LUXOS_NVDATA_ROOTFS,
        ],
    )
    _signed_capsule(capsule, manifest, _transition_members(), key=key, hex_sig=True)
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_ready"
    assert report.accepted_source_layouts == (
        bfi.SOURCE_STOCK_BBCTRL,
        bfi.SOURCE_LUXOS_NVDATA_ROOTFS,
    )


# --- verifier: signature failures -------------------------------------------------


def test_capsule_without_signature_is_untrusted(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), with_sig=False, key=key)
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_signature_untrusted"
    assert any("MANIFEST.sig" in f for f in report.failures)


def test_capsule_signed_by_wrong_key_is_untrusted(tmp_path: Path, release_key):
    _, key_file = release_key  # pin belongs to release_key's key
    capsule = tmp_path / "capsule.tar.gz"
    imposter = Ed25519PrivateKey.generate()
    _signed_capsule(capsule, _manifest(), key=imposter)
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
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
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_signature_untrusted"


# --- verifier: contract mismatches -------------------------------------------------


def test_capsule_wrong_schema_and_package_type(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(schema="something.else.v9", package_type="sysupgrade")
    _signed_capsule(capsule, manifest, key=key)
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("schema" in f for f in report.failures)
    assert any("package_type" in f for f in report.failures)


def test_capsule_only_accepts_the_nvdata_window_mechanism(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(transition_mechanism="uboot_env_flip_only")
    _signed_capsule(capsule, manifest, key=key)
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("transition_mechanism must be" in f for f in report.failures)


def test_capsule_rejects_unknown_source_layout(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(accepted_source_layouts=["sdcard-boot-dialect"])
    _signed_capsule(capsule, manifest, key=key)
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("unknown: 'sdcard-boot-dialect'" in f for f in report.failures)


def test_capsule_stage1_member_is_always_required(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), key=key)  # no members at all
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("stage1.sh" in f for f in report.failures)


def test_capsule_missing_migration_scope_declaration(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest()
    del manifest["migration_scope"]
    _signed_capsule(capsule, manifest, key=key)
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("migration_scope" in f for f in report.failures)


def test_capsule_undeclared_member_rejected(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    stage1 = b"#!/bin/sh\n"
    # checksums declare stage1 only — smuggled.bin rides in undeclared
    manifest = _manifest(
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
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("undeclared archive members" in f for f in report.failures)


def test_capsule_declared_but_absent_member_rejected(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        checksums={
            "transition/stage1.sh": hashlib.sha256(b"#!/bin/sh\n").hexdigest(),
            "payload/uImage": hashlib.sha256(b"missing-from-archive").hexdigest(),
        },
    )
    _signed_capsule(
        capsule, manifest, {"transition/stage1.sh": b"#!/bin/sh\n"}, key=key
    )
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("absent from the archive" in f for f in report.failures)


def test_capsule_tampered_payload_is_checksum_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    original = _transition_members()
    tampered = {**original, "payload/uImage": b"UIMAGE-TAMPERED!!" * 8}
    manifest = _manifest(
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
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_checksum_mismatch"
    assert any("payload/uImage" in f for f in report.failures)


# --- verifier: container safety ---------------------------------------------------


def test_capsule_missing_file(tmp_path: Path):
    report = bfi.inspect_am3_bb_nand_capsule(tmp_path / "nope.tar.gz")
    assert report.verdict == "capsule_missing"


@pytest.mark.skipif(os.name == "nt", reason="os.symlink needs privileges on Windows")
def test_capsule_symlink_refused(tmp_path: Path):
    real = tmp_path / "real.tar.gz"
    real.write_bytes(b"x")
    link = tmp_path / "link.tar.gz"
    link.symlink_to(real)
    report = bfi.inspect_am3_bb_nand_capsule(link)
    assert report.verdict == "capsule_missing"


def test_capsule_not_a_tar(tmp_path: Path):
    capsule = tmp_path / "capsule.tar.gz"
    capsule.write_bytes(b"definitely not a gzipped tar")
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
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
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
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
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_unreadable"


def test_capsule_manifest_not_json(tmp_path: Path):
    capsule = tmp_path / "capsule.tar.gz"
    capsule.write_bytes(_tar({"manifest.json": b"not json{"}))
    report = bfi.inspect_am3_bb_nand_capsule(capsule)
    assert report.verdict == "capsule_manifest_invalid"


# --- planner: staged ladder + honesty locks -----------------------------------------


def test_plan_puts_the_sd_cold_boot_witness_first_and_blocks():
    plan = bfi.plan_am3_bb_nand_first_install("am3-bb-s19jpro", bfi.SOURCE_STOCK_BBCTRL)
    payload = plan.to_dict()
    assert payload["transition_mechanism"] == bfi.MECHANISM_NVDATA_KERNEL_WINDOW
    assert payload["nvdata_mtd"] == "mtd11"
    assert "mtd7" in payload["preserved_mtds"]
    assert "mtd8" in payload["preserved_mtds"]
    assert payload["capsule"] is None
    stages = {s["name"]: s for s in payload["stages"]}
    assert len(payload["stages"]) == 6
    assert stages["SD cold-boot witness"]["order"] == 1
    assert stages["SD cold-boot witness"]["state"] == "blocked_until_witnessed"
    assert stages["capsule contract"]["state"].startswith("blocked")
    assert stages["full-NAND backup + restore proof"]["plan_command"].startswith(
        "dcent backup nand"
    )
    assert stages["witnessed capstone"]["state"] == "operator_gated_executor_not_built"
    # the blockers name the three real gates: no executor, no cold boot,
    # the persistent_update_allowed policy flip
    blockers = " ".join(payload["blockers"])
    assert "no live BB NAND executor" in blockers
    assert "NEVER cold-booted" in blockers
    assert "persistent_update_allowed" in blockers


def test_plan_luxos_dialect_names_active_rootfs_risk():
    plan = bfi.plan_am3_bb_nand_first_install(
        "am3-bb-s19jpro", bfi.SOURCE_LUXOS_NVDATA_ROOTFS
    )
    payload = plan.to_dict()
    assert payload["dialect_proven"] is True
    assert any("ACTIVE LuxOS rootfs" in p for p in payload["preflight"])
    assert any("mtd8" in p for p in payload["preflight"])


def test_plan_with_ready_capsule_satisfies_contract_but_authorizes_nothing(
    tmp_path: Path, release_key
):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(accepted_source_layouts=[bfi.SOURCE_LUXOS_NVDATA_ROOTFS]),
        _transition_members(),
        key=key,
    )
    plan = bfi.plan_am3_bb_nand_first_install(
        "am3-bb-s19jpro", bfi.SOURCE_LUXOS_NVDATA_ROOTFS, capsule_path=capsule
    )
    payload = plan.to_dict()
    assert payload["capsule"]["verdict"] == "capsule_ready"
    stages = {s["name"]: s for s in payload["stages"]}
    assert stages["capsule contract"]["state"] == "satisfied"
    assert stages["dry-run"]["state"] == "ready_for_operator"
    # the SD witness is NEVER satisfied by a capsule — metal proof only
    assert stages["SD cold-boot witness"]["state"] == "blocked_until_witnessed"
    assert stages["witnessed capstone"]["state"] == "operator_gated_executor_not_built"
    assert payload["authorizes_execution"] is False
    assert payload["persistent_write_authorized"] is False
    assert payload["device_contact"] == "none"


def test_plan_flags_capsule_source_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(accepted_source_layouts=[bfi.SOURCE_STOCK_BBCTRL]),
        _transition_members(),
        key=key,
    )
    plan = bfi.plan_am3_bb_nand_first_install(
        "am3-bb-s19jpro", bfi.SOURCE_LUXOS_NVDATA_ROOTFS, capsule_path=capsule
    )
    assert any("does not accept this source layout" in b for b in plan.blockers)


def test_plan_target_aliases_and_fail_closed():
    assert (
        bfi.plan_am3_bb_nand_first_install("am3-bb", bfi.SOURCE_STOCK_BBCTRL).board_target
        == "am3-bb-s19jpro"
    )
    assert (
        bfi.plan_am3_bb_nand_first_install(
            "s19jpro-bb", bfi.SOURCE_LUXOS_NVDATA_ROOTFS
        ).board_target
        == "am3-bb-s19jpro"
    )
    with pytest.raises(ValueError, match="unknown BB NAND first-install board target"):
        bfi.plan_am3_bb_nand_first_install("am2-s19jpro-zynq", bfi.SOURCE_STOCK_BBCTRL)
    with pytest.raises(ValueError, match="unknown BB NAND first-install source layout"):
        bfi.plan_am3_bb_nand_first_install("am3-bb-s19jpro", "nand-dd-everything")


@pytest.mark.parametrize(
    "source",
    [bfi.SOURCE_STOCK_BBCTRL, bfi.SOURCE_LUXOS_NVDATA_ROOTFS],
)
def test_every_plan_is_plan_only(source):
    payload = bfi.plan_am3_bb_nand_first_install("am3-bb-s19jpro", source).to_dict()
    assert payload["plan_only"] is True
    assert payload["authorizes_execution"] is False
    assert payload["persistent_write_authorized"] is False
    assert payload["device_contact"] == "none"
    assert payload["network_contact"] == "none"
    assert payload["execution_state"] == "plan_only"


def test_env_flip_policy_documents_the_am335x_exception():
    payload = bfi.plan_am3_bb_nand_first_install(
        "am3-bb-s19jpro", bfi.SOURCE_STOCK_BBCTRL
    ).to_dict()
    policy = payload["env_flip_policy"]
    assert "no fw_setenv" in policy
    assert "full-partition" in policy
    assert "AM335x exception" in policy


# --- installer signpost facts ------------------------------------------------------


def test_install_support_fact_stock_am3_bb_nand_first_install_lab():
    facts = {f.route_id: f for f in iter_install_support_facts()}
    fact = facts["stock-am3-bb-nand-first-install-lab"]
    assert fact.source_firmware == "stock"
    assert fact.board_family == "am3-bb"
    assert fact.board_target == "am3-bb-s19jpro"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""  # no executable writer is bound
    assert fact.proof_scope == "exact_target_lab_only"
    assert fact.product_family == ""  # am3-bb plans never carry a product hint
    assert "bb-nand-first-install" in fact.notes
    assert "bb-nand-first-install-capsule" in fact.required_capabilities


def test_install_support_fact_luxos_am3_bb_nand_first_install_lab():
    facts = {f.route_id: f for f in iter_install_support_facts()}
    fact = facts["luxos-am3-bb-nand-first-install-lab"]
    assert fact.source_firmware == "luxos"
    assert fact.board_family == "am3-bb"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert "luxos-bb-nvdata-rootfs" in fact.notes


def test_bb_nand_signposts_never_bind_an_install_method():
    """The BB NAND lane stays a typed gap: no fact carries a writer."""
    for fact in iter_install_support_facts():
        if fact.board_family != "am3-bb":
            continue
        assert fact.install_method == "", (
            f"am3-bb fact {fact.route_id} binds install_method "
            f"{fact.install_method!r} — persistent_update_allowed is false"
        )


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
    assert payload["kind"] == "am3_bb_nand_first_install_capsule_contract"
    assert payload["schema"] == bfi.CAPSULE_SCHEMA


def test_cli_contract_table_renders_schema(capsys):
    assert cli.run(_args(mode="contract", output_format="table")) == 0
    assert "dcentos.am3_bb_nand_first_install.v1" in capsys.readouterr().out


def test_cli_plan_json_envelope(capsys):
    assert (
        cli.run(
            _args(
                board_target="am3-bb-s19jpro",
                source=bfi.SOURCE_STOCK_BBCTRL,
            )
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "am3_bb_nand_first_install_plan"
    assert len(payload["stages"]) == 6
    assert payload["authorizes_execution"] is False


def test_cli_plan_table_renders_stages_and_blockers(capsys):
    assert (
        cli.run(
            _args(
                board_target="am3-bb-s19jpro",
                source=bfi.SOURCE_STOCK_BBCTRL,
                output_format="table",
            )
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "SD cold-boot witness" in out
    assert "witnessed capstone" in out
    assert "capsule_not_published" in out


def test_cli_plan_unknown_target_exits_2(capsys):
    assert (
        cli.run(_args(board_target="bogus", source=bfi.SOURCE_STOCK_BBCTRL)) == 2
    )
    assert "unknown BB NAND first-install board target" in capsys.readouterr().err


def test_cli_inspect_ready_exits_0(tmp_path: Path, release_key, capsys):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), _transition_members(), key=key)
    assert cli.run(_args(mode="inspect", capsule=str(capsule))) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "capsule_ready"


def test_cli_inspect_missing_exits_1(capsys, tmp_path: Path):
    assert (
        cli.run(_args(mode="inspect", capsule=str(tmp_path / "nope.tar.gz"))) == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "capsule_missing"


# --- operator-challenge alternatives (2026-08-14): sequencing, not access


def test_plan_lists_alternative_lanes_and_keeps_sd_first_policy():
    payload = bfi.plan_am3_bb_nand_first_install(
        "am3-bb-s19jpro", bfi.SOURCE_STOCK_BBCTRL
    ).to_dict()
    lanes = {alt["lane"] for alt in payload["alternatives"]}
    assert lanes == {"nand-first-cold-boot-witness", "stock-unlock-foothold-then-nand"}
    nand_first = next(
        alt for alt in payload["alternatives"] if alt["lane"] == "nand-first-cold-boot-witness"
    )
    # the NAND-first witness is documented as a POLICY option, not a gate bypass
    assert "policy" in nand_first["missing"]
    # the staged ladder itself still pins the SD witness at stage 1
    stages = {s["name"]: s for s in payload["stages"]}
    assert stages["SD cold-boot witness"]["state"] == "blocked_until_witnessed"
