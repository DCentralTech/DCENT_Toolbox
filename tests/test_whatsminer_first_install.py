# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the MicroBT Whatsminer CB6/H616 first-install typed
lane (W-WM3): capsule contract, fail-closed verifier verdicts, staged-
plan honesty locks, the alternative lanes, and the CLI.

Pins the same discipline as ``test_am3_bb_nand_first_install.py`` plus
the Whatsminer-specific invariants: the Phase-0 UART recon witness as
stage 1, the ONE-mechanism-per-capsule fork (SD CHIPSENIMA / SD
IMAGEWTY / API update_firmware) with the W-WM2 container-dialect
vocabulary bound to each mechanism, and the deliberate absence of an
on-target stage1 member (no shell exists on current CB6 stock).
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

from dcent_toolbox.core import whatsminer_first_install as wfi
from dcent_toolbox.core.whatsminer_source_dialect import (
    DIALECT_CHIPSENIMA_SD,
    DIALECT_IMAGEWTY_SD,
    DIALECT_STOCK_GEN2B,
)
from dcent_toolbox.cli.commands import whatsminer_first_install as cli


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
        "schema": wfi.CAPSULE_SCHEMA,
        "package_type": wfi.CAPSULE_PACKAGE_TYPE,
        "version": "v0.1.0-test",
        "board_target": "cb6-h616",
        "accepted_source_dialects": [wfi.SOURCE_STOCK_CB6],
        "install_mechanism": wfi.MECHANISM_SD_CHIPSENIMA,
        "container_dialects": [DIALECT_CHIPSENIMA_SD],
        "post_install_artifact": "dcentos-cb6-h616-sd-20260815.ima",
        "migration_scope": "none",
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


def _payload_members() -> dict[str, bytes]:
    # No transition/stage1.sh in this lane: the writers are host-side.
    return {
        "payload/rootfs.squashfs": b"hsqs-DCENT-H616-ROOTFS" * 64,
        "payload/boot0.bin": b"BOOT0-TEST-BYTES" * 16,
    }


# --- the typed contract ---------------------------------------------------------


def test_contract_pins_schema_package_type_and_mechanisms():
    contract = wfi.whatsminer_first_install_contract()
    assert contract["schema"] == "dcentos.whatsminer_first_install.v1"
    assert contract["package_type"] == "whatsminer_first_install"
    # every typed mechanism is documented with its facts
    assert set(contract["install_mechanisms"]) == set(wfi.MECHANISMS)
    # every known source dialect is named in the accepted_source_dialects rule
    for dialect in sorted(wfi.SOURCE_DIALECTS):
        assert dialect in contract["manifest_fields"]["accepted_source_dialects"]
    # one mechanism per capsule — the fork is a decision, not a runtime choice
    assert "ONE mechanism per capsule" in contract["mechanism_selection"]
    # there is deliberately no on-target stage1 in this lane
    assert "NO transition/stage1.sh" in contract["no_on_target_stage1"]
    # the industry precedent is recorded as precedent, never authority
    assert "authorize" in contract["precedent_not_authority"]
    assert "naming_convention" in contract


def test_contract_binds_each_mechanism_to_its_dialect_vocabulary():
    contract = wfi.whatsminer_first_install_contract()
    rule = contract["container_dialects_rule"]
    assert f"{wfi.MECHANISM_SD_CHIPSENIMA} -> {DIALECT_CHIPSENIMA_SD}" in rule
    assert f"{wfi.MECHANISM_SD_IMAGEWTY} -> {DIALECT_IMAGEWTY_SD}" in rule
    assert f"{wfi.MECHANISM_API_UPDATE_FIRMWARE} -> {DIALECT_STOCK_GEN2B}" in rule


def test_mechanism_facts_and_dialect_map():
    for mechanism in wfi.MECHANISMS:
        facts = wfi.whatsminer_install_mechanism_facts(mechanism)
        assert facts["mechanism"] == mechanism
        assert facts["label"] and facts["writer"] and facts["note"]
        dialects = wfi.mechanism_container_dialects(mechanism)
        assert dialects and set(dialects) == set(facts["container_dialects"])
    assert wfi.mechanism_container_dialects(wfi.MECHANISM_SD_CHIPSENIMA) == (
        DIALECT_CHIPSENIMA_SD,
    )
    assert wfi.mechanism_container_dialects(wfi.MECHANISM_API_UPDATE_FIRMWARE) == (
        DIALECT_STOCK_GEN2B,
    )
    with pytest.raises(ValueError, match="unknown Whatsminer first-install mechanism"):
        wfi.whatsminer_install_mechanism_facts("nand_dd_everything")


def test_source_dialect_map_pins_live_unit_honesty():
    for source in (wfi.SOURCE_STOCK_CB6, wfi.SOURCE_INCUMBENT_ASICDIP):
        spec = wfi._SOURCES[source]
        assert spec.dialect_proven is True
        assert spec.dialect_note and spec.access_note
    # stock: no shell foothold, the API is the only network rail
    stock = wfi._SOURCES[wfi.SOURCE_STOCK_CB6]
    assert "SSH removed" in stock.access_note
    # incumbent: plaintext rootfs + write API = the easiest first OTA candidate
    incumbent = wfi._SOURCES[wfi.SOURCE_INCUMBENT_ASICDIP]
    assert "easiest" in incumbent.access_note
    assert "precedent, never authority" in incumbent.dialect_note


# --- verifier: happy paths -------------------------------------------------------


def test_capsule_ready_stock_chipsenima(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), _payload_members(), key=key)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_ready"
    assert report.failures == ()
    assert report.board_target == "cb6-h616"
    assert report.version == "v0.1.0-test"
    assert report.install_mechanism == wfi.MECHANISM_SD_CHIPSENIMA
    assert report.container_dialects == (DIALECT_CHIPSENIMA_SD,)
    assert report.accepted_source_dialects == (wfi.SOURCE_STOCK_CB6,)
    assert "pinned D-Central release key" in report.signature_state
    assert "payload/rootfs.squashfs" in report.members
    assert "transition/stage1.sh" not in report.members
    assert report.capsule_sha256
    assert report.persistent_write_authorized is False


def test_capsule_ready_accepts_both_dialects_and_hex_sig(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        accepted_source_dialects=[
            wfi.SOURCE_STOCK_CB6,
            wfi.SOURCE_INCUMBENT_ASICDIP,
        ],
    )
    _signed_capsule(capsule, manifest, _payload_members(), key=key, hex_sig=True)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_ready"
    assert report.accepted_source_dialects == (
        wfi.SOURCE_STOCK_CB6,
        wfi.SOURCE_INCUMBENT_ASICDIP,
    )


def test_capsule_ready_api_mechanism_pins_gen2b_dialect(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(
        install_mechanism=wfi.MECHANISM_API_UPDATE_FIRMWARE,
        container_dialects=[DIALECT_STOCK_GEN2B],
        accepted_source_dialects=[wfi.SOURCE_INCUMBENT_ASICDIP],
    )
    _signed_capsule(capsule, manifest, _payload_members(), key=key)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_ready"
    assert report.install_mechanism == wfi.MECHANISM_API_UPDATE_FIRMWARE
    assert report.container_dialects == (DIALECT_STOCK_GEN2B,)


# --- verifier: signature failures -------------------------------------------------


def test_capsule_without_signature_is_untrusted(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), with_sig=False, key=key)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_signature_untrusted"
    assert any("MANIFEST.sig" in f for f in report.failures)


def test_capsule_signed_by_wrong_key_is_untrusted(tmp_path: Path, release_key):
    _, _key_file = release_key  # pin belongs to release_key's key
    capsule = tmp_path / "capsule.tar.gz"
    imposter = Ed25519PrivateKey.generate()
    _signed_capsule(capsule, _manifest(), key=imposter)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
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
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_signature_untrusted"


# --- verifier: contract mismatches -------------------------------------------------


def test_capsule_wrong_schema_and_package_type(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(schema="something.else.v9", package_type="sysupgrade")
    _signed_capsule(capsule, manifest, _payload_members(), key=key)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("schema" in f for f in report.failures)
    assert any("package_type" in f for f in report.failures)


def test_capsule_rejects_unknown_mechanism(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(install_mechanism="nand_dd_mtd4")
    _signed_capsule(capsule, manifest, _payload_members(), key=key)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("install_mechanism must be one of" in f for f in report.failures)


@pytest.mark.parametrize(
    "mechanism,dialects",
    [
        # api mechanism must NOT declare the SD burn-image dialect
        (wfi.MECHANISM_API_UPDATE_FIRMWARE, [DIALECT_CHIPSENIMA_SD]),
        # chipsenima mechanism must not claim the incumbent IMAGEWTY rail
        (wfi.MECHANISM_SD_CHIPSENIMA, [DIALECT_IMAGEWTY_SD, DIALECT_CHIPSENIMA_SD]),
    ],
)
def test_capsule_dialect_mechanism_mismatch(tmp_path: Path, release_key, mechanism, dialects):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(install_mechanism=mechanism, container_dialects=dialects)
    _signed_capsule(capsule, manifest, _payload_members(), key=key)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("container_dialects must be exactly" in f for f in report.failures)


def test_capsule_missing_container_dialects(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest()
    del manifest["container_dialects"]
    _signed_capsule(capsule, manifest, _payload_members(), key=key)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("container_dialects is missing" in f for f in report.failures)


def test_capsule_rejects_unknown_source_dialect(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest(accepted_source_dialects=["gen1-sd-dialect"])
    _signed_capsule(capsule, manifest, _payload_members(), key=key)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("unknown: 'gen1-sd-dialect'" in f for f in report.failures)


def test_capsule_requires_at_least_one_payload_member(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), key=key)  # manifest + sig only
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("no payload members" in f for f in report.failures)


def test_capsule_missing_migration_scope_declaration(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    manifest = _manifest()
    del manifest["migration_scope"]
    _signed_capsule(capsule, manifest, _payload_members(), key=key)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("migration_scope" in f for f in report.failures)


def test_capsule_undeclared_member_rejected(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    payload = _payload_members()
    # checksums declare one payload only — smuggled.bin rides in undeclared
    manifest = _manifest(
        checksums={
            "payload/rootfs.squashfs": hashlib.sha256(
                payload["payload/rootfs.squashfs"]
            ).hexdigest()
        },
    )
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    capsule.write_bytes(
        _tar(
            {
                "manifest.json": manifest_bytes,
                "MANIFEST.sig": key.sign(manifest_bytes),
                **payload,
                "smuggled.bin": b"undeclared payload",
            }
        )
    )
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("undeclared archive members" in f for f in report.failures)


def test_capsule_declared_but_absent_member_rejected(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    present = _payload_members()
    manifest = _manifest(
        checksums={
            name: hashlib.sha256(data).hexdigest() for name, data in present.items()
        },
    )
    manifest["checksums"]["payload/absent.img"] = hashlib.sha256(
        b"missing-from-archive"
    ).hexdigest()
    _signed_capsule(capsule, manifest, present, key=key)
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_contract_mismatch"
    assert any("absent from the archive" in f for f in report.failures)


def test_capsule_tampered_payload_is_checksum_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    original = _payload_members()
    tampered = {**original, "payload/rootfs.squashfs": b"hsqs-TAMPERED!!!!!!" * 64}
    manifest = _manifest(
        checksums={
            name: hashlib.sha256(data).hexdigest() for name, data in original.items()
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
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_checksum_mismatch"
    assert any("payload/rootfs.squashfs" in f for f in report.failures)


# --- verifier: container safety ---------------------------------------------------


def test_capsule_missing_file(tmp_path: Path):
    report = wfi.inspect_whatsminer_first_install_capsule(tmp_path / "nope.tar.gz")
    assert report.verdict == "capsule_missing"


@pytest.mark.skipif(os.name == "nt", reason="os.symlink needs privileges on Windows")
def test_capsule_symlink_refused(tmp_path: Path):
    real = tmp_path / "real.tar.gz"
    real.write_bytes(b"x")
    link = tmp_path / "link.tar.gz"
    link.symlink_to(real)
    report = wfi.inspect_whatsminer_first_install_capsule(link)
    assert report.verdict == "capsule_missing"


def test_capsule_not_a_tar(tmp_path: Path):
    capsule = tmp_path / "capsule.tar.gz"
    capsule.write_bytes(b"definitely not a gzipped tar")
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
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
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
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
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_unreadable"


def test_capsule_manifest_not_json(tmp_path: Path):
    capsule = tmp_path / "capsule.tar.gz"
    capsule.write_bytes(_tar({"manifest.json": b"not json{"}))
    report = wfi.inspect_whatsminer_first_install_capsule(capsule)
    assert report.verdict == "capsule_manifest_invalid"


# --- planner: staged ladder + honesty locks -----------------------------------------


def test_plan_puts_the_phase0_witness_first_and_blocks():
    plan = wfi.plan_whatsminer_first_install("cb6-h616", wfi.SOURCE_STOCK_CB6)
    payload = plan.to_dict()
    assert payload["board_target"] == "cb6-h616"
    assert payload["capsule"] is None
    stages = {s["name"]: s for s in payload["stages"]}
    assert len(payload["stages"]) == 7
    assert stages["Phase-0 UART recon witness"]["order"] == 1
    assert stages["Phase-0 UART recon witness"]["state"] == "blocked_until_witnessed"
    assert stages["container-strategy decision"]["state"] == "decision_pending_phase0"
    assert stages["capsule contract"]["state"].startswith("blocked")
    assert stages["DCENT_OS H616 build"]["state"] == "pending_firmware_phases"
    assert stages["bench SD cold-boot witness"]["state"] == "blocked_until_witnessed"
    assert stages["witnessed capstone"]["state"] == "operator_gated_executor_not_built"
    # the full mechanism menu rides every plan (one is chosen per capsule)
    assert {m["mechanism"] for m in payload["mechanisms"]} == set(wfi.MECHANISMS)
    # the blockers name the real gates: no executor, no Phase-0 witness,
    # no H616 build, no writer round-trip
    blockers = " ".join(payload["blockers"])
    assert "no live Whatsminer executor" in blockers
    assert "Phase-0 UART recon witness has never run" in blockers
    assert "no DCENT_OS H616 build exists" in blockers
    assert "round-trip proof does not exist" in blockers


def test_plan_stock_dialect_pins_the_api_rail_and_no_shell_honesty():
    payload = wfi.plan_whatsminer_first_install(
        "cb6-h616", wfi.SOURCE_STOCK_CB6
    ).to_dict()
    preflight = " ".join(payload["preflight"])
    assert "update_firmware is the write rail" in preflight
    assert "no shell foothold" in preflight
    assert "not-typeable-from-api-today" in preflight


def test_plan_incumbent_dialect_is_the_easiest_first_candidate():
    payload = wfi.plan_whatsminer_first_install(
        "cb6-h616", wfi.SOURCE_INCUMBENT_ASICDIP
    ).to_dict()
    assert payload["dialect_proven"] is True
    assert "easiest" in payload["access_note"]
    preflight = " ".join(payload["preflight"])
    assert "rootfs is plaintext" in preflight
    assert "precedent, not authority" in preflight


def test_plan_with_ready_capsule_satisfies_contract_but_authorizes_nothing(
    tmp_path: Path, release_key
):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(accepted_source_dialects=[wfi.SOURCE_INCUMBENT_ASICDIP]),
        _payload_members(),
        key=key,
    )
    plan = wfi.plan_whatsminer_first_install(
        "cb6-h616", wfi.SOURCE_INCUMBENT_ASICDIP, capsule_path=capsule
    )
    payload = plan.to_dict()
    assert payload["capsule"]["verdict"] == "capsule_ready"
    stages = {s["name"]: s for s in payload["stages"]}
    assert stages["capsule contract"]["state"] == "satisfied"
    # a capsule NEVER waives the metal witnesses — Phase 0 stays stage 1
    assert stages["Phase-0 UART recon witness"]["state"] == "blocked_until_witnessed"
    assert stages["bench SD cold-boot witness"]["state"] == "blocked_until_witnessed"
    assert stages["witnessed capstone"]["state"] == "operator_gated_executor_not_built"
    assert payload["authorizes_execution"] is False
    assert payload["persistent_write_authorized"] is False
    assert payload["device_contact"] == "none"


def test_plan_flags_capsule_source_mismatch(tmp_path: Path, release_key):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(
        capsule,
        _manifest(accepted_source_dialects=[wfi.SOURCE_STOCK_CB6]),
        _payload_members(),
        key=key,
    )
    plan = wfi.plan_whatsminer_first_install(
        "cb6-h616", wfi.SOURCE_INCUMBENT_ASICDIP, capsule_path=capsule
    )
    assert any("does not accept this source dialect" in b for b in plan.blockers)


def test_plan_target_aliases_and_fail_closed():
    assert (
        wfi.plan_whatsminer_first_install("cb6", wfi.SOURCE_STOCK_CB6).board_target
        == "cb6-h616"
    )
    assert (
        wfi.plan_whatsminer_first_install(
            "h616", wfi.SOURCE_INCUMBENT_ASICDIP
        ).board_target
        == "cb6-h616"
    )
    with pytest.raises(ValueError, match="unknown Whatsminer first-install board target"):
        wfi.plan_whatsminer_first_install("am3-bb-s19jpro", wfi.SOURCE_STOCK_CB6)
    with pytest.raises(ValueError, match="unknown Whatsminer first-install source dialect"):
        wfi.plan_whatsminer_first_install("cb6-h616", "luxos-bb-nvdata-rootfs")


@pytest.mark.parametrize(
    "source",
    [wfi.SOURCE_STOCK_CB6, wfi.SOURCE_INCUMBENT_ASICDIP],
)
def test_every_plan_is_plan_only(source):
    payload = wfi.plan_whatsminer_first_install("cb6-h616", source).to_dict()
    assert payload["plan_only"] is True
    assert payload["authorizes_execution"] is False
    assert payload["persistent_write_authorized"] is False
    assert payload["device_contact"] == "none"
    assert payload["network_contact"] == "none"
    assert payload["execution_state"] == "plan_only"


def test_plan_lists_alternative_lanes_and_keeps_phase0_first():
    payload = wfi.plan_whatsminer_first_install(
        "cb6-h616", wfi.SOURCE_STOCK_CB6
    ).to_dict()
    lanes = {alt["lane"] for alt in payload["alternatives"]}
    assert lanes == {"fel-usb-recovery-rail", "uart-console-first-install"}
    fel = next(
        alt for alt in payload["alternatives"] if alt["lane"] == "fel-usb-recovery-rail"
    )
    # the FEL answer is gated on the Phase-0 witness, not assumed
    assert "Phase 0" in fel["missing"]
    # the staged ladder itself still pins Phase 0 at stage 1
    stages = {s["name"]: s for s in payload["stages"]}
    assert stages["Phase-0 UART recon witness"]["state"] == "blocked_until_witnessed"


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
    assert payload["kind"] == "whatsminer_first_install_capsule_contract"
    assert payload["schema"] == wfi.CAPSULE_SCHEMA


def test_cli_contract_table_renders_schema(capsys):
    assert cli.run(_args(mode="contract", output_format="table")) == 0
    assert "dcentos.whatsminer_first_install.v1" in capsys.readouterr().out


def test_cli_plan_json_envelope(capsys):
    assert (
        cli.run(
            _args(
                board_target="cb6-h616",
                source=wfi.SOURCE_STOCK_CB6,
            )
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "whatsminer_first_install_plan"
    assert len(payload["stages"]) == 7
    assert payload["authorizes_execution"] is False


def test_cli_plan_table_renders_stages_and_blockers(capsys):
    assert (
        cli.run(
            _args(
                board_target="cb6-h616",
                source=wfi.SOURCE_STOCK_CB6,
                output_format="table",
            )
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "Phase-0 UART recon witness" in out
    assert "witnessed capstone" in out
    assert "capsule_not_published" in out


def test_cli_plan_unknown_target_exits_2(capsys):
    assert (
        cli.run(_args(board_target="bogus", source=wfi.SOURCE_STOCK_CB6)) == 2
    )
    assert "unknown Whatsminer first-install board target" in capsys.readouterr().err


def test_cli_inspect_ready_exits_0(tmp_path: Path, release_key, capsys):
    key, _ = release_key
    capsule = tmp_path / "capsule.tar.gz"
    _signed_capsule(capsule, _manifest(), _payload_members(), key=key)
    assert cli.run(_args(mode="inspect", capsule=str(capsule))) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "capsule_ready"


def test_cli_inspect_missing_exits_1(capsys, tmp_path: Path):
    assert (
        cli.run(_args(mode="inspect", capsule=str(tmp_path / "nope.tar.gz"))) == 1
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "capsule_missing"
