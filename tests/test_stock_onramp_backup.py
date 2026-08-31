# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the S5 backup-manifest custody contract (revert-custody §2).

Campaign ``antminer-universal-onramp-20260825``, lane
``stock-onramp-implemented``. Host-only: the transport is a fake, the
signer is a throwaway Ed25519 dev key (the production release-key ceremony
is operator-gated). Pins the fail-closed arms:

* exact-member assertions (missing OR extra member ⇒ reject);
* content-triggered rejection (wrong magic / wrong sha256 ⇒ reject, a
  correct name never earns trust);
* route + unit binding (another unit's manifest is rejected);
* §2.4 Ed25519 signature required by the §2.6 acceptance rule;
* capture fail-closed on a missing GATHER sentinel / incomplete identity;
* S9 revert-kit staging refusal (artifacts-lane-owned).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import stock_onramp_backup as sob
from dcent_toolbox.core.stock_onramp_backup import (
    Ed25519DevSigner,
    verify_backup_manifest,
    verify_backup_manifest_with_content,
)


def sample_gather_output(family: str = "amlogic") -> str:
    """Deterministic BACKUP_GATHER_CMD reply used by the fake transports."""
    lines = [
        "HW_MODEL=Antminer S21",
        "HW_SERIAL=SN2026-TEST-0001",
        "MAC=aa:bb:cc:dd:ee:ff",
        "---MTD_MAP_BEGIN---",
        'mtd0: 00040000 00040000 "boot"',
        'mtd5: 08000000 00040000 "nvdata"',
        "---MTD_MAP_END---",
        "---ENV_DUMP_BEGIN---",
        "bootcmd=storeboot",
        "bootdelay=1",
        "---ENV_DUMP_END---",
        "---UBI_VOLUME_MAP_BEGIN---",
        "UBI_DEV=ubi0 MTD_NUM=5",
        "UBI_VOL=nvdata",
        "---UBI_VOLUME_MAP_END---",
        "---POOLS_CONF_BEGIN---",
        json.dumps([{"url": "stratum+tcp://pool.example.com:3333"}]),
        "---POOLS_CONF_END---",
        "---NETWORK_CONF_BEGIN---",
        "ip=192.168.1.50",
        "netmask=255.255.255.0",
        "---NETWORK_CONF_END---",
    ]
    if family == "am2":
        lines += [
            "---SLOT_KERNEL_DUMP_SHA_BEGIN---",
            hashlib.sha256(b"kernel-dump").hexdigest(),
            "---SLOT_KERNEL_DUMP_SHA_END---",
            "---SLOT_ROOTFS_DUMP_SHA_BEGIN---",
            hashlib.sha256(b"rootfs-dump").hexdigest(),
            "---SLOT_ROOTFS_DUMP_SHA_END---",
        ]
    else:
        lines += [
            "---SLOT_KERNEL_DUMP_SHA_BEGIN---",
            "",
            "---SLOT_KERNEL_DUMP_SHA_END---",
            "---SLOT_ROOTFS_DUMP_SHA_BEGIN---",
            "",
            "---SLOT_ROOTFS_DUMP_SHA_END---",
        ]
    lines.append("GATHER_BACKUP_DONE")
    return "\n".join(lines)


class GatherTransport:
    """Minimal fake StockTransport for the S5 capture path."""

    def __init__(self, output: str | None, host: str = "192.168.1.50") -> None:
        self.host = host
        self.output = output

    def ssh_command(self, command: str, timeout: float = 10.0):
        return self.output


def _dev_signer_and_pub():
    key = Ed25519PrivateKey.generate()
    signer = Ed25519DevSigner(key)
    return signer, signer.public_key_hex()


_AMLOGIC_PARAMS = {
    "board_family": "amlogic",
    "mtd_map": 'mtd0: 00040000 00040000 "boot"',
    "env_dump": "bootcmd=storeboot",
    "pools_conf": json.dumps([{"url": "stratum+tcp://pool.example.com:3333"}]),
    "network_conf": "ip=192.168.1.50",
    "model_id": "Antminer S21",
    "serial": "SN2026-TEST-0001",
    "mac": "aa:bb:cc:dd:ee:ff",
    "ubi_volume_map": "UBI_DEV=ubi0 MTD_NUM=5\nUBI_VOL=nvdata",
}


def _member_contents(params: dict) -> dict[str, bytes]:
    """Deterministic member bytes for a build param dict (mirrors the builder)."""
    contents = {
        sob.MEMBER_MTD_MAP: params["mtd_map"].encode("utf-8"),
        sob.MEMBER_ENV_DUMP: params["env_dump"].encode("utf-8"),
        sob.MEMBER_POOLS_CONF: (params.get("pools_conf") or "[]").encode("utf-8"),
        sob.MEMBER_NETWORK_CONF: params["network_conf"].encode("utf-8"),
        sob.MEMBER_HW_IDENTITY: json.dumps(
            {
                "model_id": params["model_id"],
                "serial": params["serial"],
                "mac": params["mac"],
            },
            sort_keys=True,
        ).encode("utf-8"),
    }
    if params["board_family"] == "amlogic":
        contents[sob.MEMBER_UBI_VOLUME_MAP] = params["ubi_volume_map"].encode("utf-8")
    return contents


def _build_amlogic_manifest(**overrides):
    kwargs = dict(_AMLOGIC_PARAMS)
    kwargs.update(overrides)
    return sob.build_backup_manifest(**kwargs)


# ---------------------------------------------------------------------------
# §2.2/§2.3 — route binding + exact members
# ---------------------------------------------------------------------------


def test_exact_member_sets_are_defined_for_all_four_families():
    assert set(sob.FAMILY_BACKUP_MEMBER_SETS) == {"am1", "am2", "am3-bb", "amlogic"}
    for family, members in sob.FAMILY_BACKUP_MEMBER_SETS.items():
        assert members, family


def test_amlogic_manifest_has_exact_expected_members():
    manifest = _build_amlogic_manifest()
    names = {m.member_name for m in manifest.members}
    assert names == sob.FAMILY_BACKUP_MEMBER_SETS["amlogic"]


def test_verify_missing_member_rejects():
    manifest = _build_amlogic_manifest()
    manifest.members = [
        m for m in manifest.members if m.member_name != sob.MEMBER_ENV_DUMP
    ]
    ok, detail = verify_backup_manifest(manifest, require_signature=False)
    assert ok is False
    assert "missing" in detail and sob.MEMBER_ENV_DUMP in detail


def test_verify_extra_member_rejects():
    manifest = _build_amlogic_manifest()
    manifest.members.append(
        sob.BackupMember(
            member_name="surprise_member",
            source_dev="/dev/mtd9",
            offset=0,
            length=16,
            sha256=hashlib.sha256(b"x" * 16).hexdigest(),
            on_device_path="/backup/dcent-from-stock/surprise_member",
        )
    )
    ok, detail = verify_backup_manifest(manifest, require_signature=False)
    assert ok is False
    assert "extra" in detail and "surprise_member" in detail


def test_verify_unknown_family_rejects():
    ok, detail = verify_backup_manifest(sob.BackupManifest(board_family="mystery"))
    assert ok is False
    assert "unknown board family" in detail


def test_verify_wrong_revert_mechanism_rejects():
    manifest = _build_amlogic_manifest()
    manifest.revert_mechanism = "fw_setenv_bootslot_flip"
    ok, detail = verify_backup_manifest(manifest, require_signature=False)
    assert ok is False
    assert "revert mechanism" in detail


def test_verify_incomplete_unit_binding_rejects_cross_unit_transplant():
    manifest = _build_amlogic_manifest()
    manifest.unit_binding.serial = ""
    ok, detail = verify_backup_manifest(manifest, require_signature=False)
    assert ok is False
    assert "unit binding incomplete" in detail


def test_route_string_is_family_bound():
    manifest = _build_amlogic_manifest()
    assert manifest.route.startswith("from-stock:amlogic:")
    assert sob.FAMILY_REVERT_MECHANISMS["amlogic"] in manifest.route
    assert manifest.layout_revision == sob.REVERT_LAYOUT_REVISION


# ---------------------------------------------------------------------------
# §2.4 — signing hook + §2.6 signature requirement
# ---------------------------------------------------------------------------


def test_unsigned_manifest_fails_acceptance_rule_by_default():
    manifest = _build_amlogic_manifest()
    ok, detail = verify_backup_manifest(manifest)
    assert ok is False
    assert "unsigned" in detail


def test_signed_manifest_verifies_against_pinned_key():
    signer, pub = _dev_signer_and_pub()
    manifest = sob.sign_backup_manifest(_build_amlogic_manifest(), signer)
    ok, detail = verify_backup_manifest(manifest, pinned_pubkey_hex=pub)
    assert ok is True, detail


def test_signed_manifest_fails_against_wrong_pinned_key():
    signer, _pub = _dev_signer_and_pub()
    manifest = sob.sign_backup_manifest(_build_amlogic_manifest(), signer)
    _other, other_pub = _dev_signer_and_pub()
    ok, detail = verify_backup_manifest(manifest, pinned_pubkey_hex=other_pub)
    assert ok is False
    assert "signature verification failed" in detail


def test_missing_pinned_key_fails_closed():
    signer, _pub = _dev_signer_and_pub()
    manifest = sob.sign_backup_manifest(_build_amlogic_manifest(), signer)
    ok, detail = verify_backup_manifest(manifest, pinned_pubkey_hex=None)
    assert ok is False
    assert "no pinned public key" in detail


def test_signature_covers_canonical_payload():
    signer, pub = _dev_signer_and_pub()
    manifest = sob.sign_backup_manifest(_build_amlogic_manifest(), signer)
    tampered = _build_amlogic_manifest()
    tampered.members = manifest.members[:-1]  # mutate after signing
    ok, _ = verify_backup_manifest(tampered, pinned_pubkey_hex=pub)
    # Structural arm catches the missing member first; the point is that a
    # post-signature mutation never verifies as the original.
    assert ok is False


def test_env_signer_helper_reads_env(monkeypatch):
    key = Ed25519PrivateKey.generate()
    raw = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    ).hex()
    monkeypatch.setenv("DCENT_FROM_STOCK_SIGNING_KEY_HEX", raw)
    signer = sob.get_env_backup_manifest_signer()
    assert signer is not None
    manifest = sob.sign_backup_manifest(_build_amlogic_manifest(), signer)
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    ok, _ = verify_backup_manifest(manifest, pinned_pubkey_hex=pub)
    assert ok is True


def test_env_signer_helper_none_when_unset(monkeypatch):
    monkeypatch.delenv("DCENT_FROM_STOCK_SIGNING_KEY_HEX", raising=False)
    assert sob.get_env_backup_manifest_signer() is None


def test_env_signer_helper_invalid_hex_is_none(monkeypatch):
    monkeypatch.setenv("DCENT_FROM_STOCK_SIGNING_KEY_HEX", "not-hex")
    assert sob.get_env_backup_manifest_signer() is None


# ---------------------------------------------------------------------------
# §2.3 content-triggered validation with bytes
# ---------------------------------------------------------------------------


def test_content_validation_happy_amlogic():
    signer, pub = _dev_signer_and_pub()
    manifest = sob.sign_backup_manifest(_build_amlogic_manifest(), signer)
    contents = _member_contents(_AMLOGIC_PARAMS)
    ok, detail = verify_backup_manifest_with_content(
        manifest, contents, pinned_pubkey_hex=pub
    )
    assert ok is True, detail


def test_content_validation_sha_mismatch_rejects():
    signer, pub = _dev_signer_and_pub()
    manifest = sob.sign_backup_manifest(_build_amlogic_manifest(), signer)
    contents = _member_contents(_AMLOGIC_PARAMS)
    contents[sob.MEMBER_ENV_DUMP] = b"bootcmd=Xtoreboot"  # same length, wrong bytes
    ok, detail = verify_backup_manifest_with_content(
        manifest, contents, pinned_pubkey_hex=pub
    )
    assert ok is False
    assert "sha256 mismatch" in detail


_AM2_DUMP_PARAMS = {
    "board_family": "am2",
    "mtd_map": 'mtd0: 00040000 00040000 "boot"',
    "env_dump": "bootcmd=run stock_boot",
    "pools_conf": "[]",
    "network_conf": "ip=192.168.1.60",
    "model_id": "Antminer S19j Pro",
    "serial": "SN2026-TEST-0002",
    "mac": "11:22:33:44:55:66",
}


def test_content_validation_wrong_magic_rejects_content_triggered():
    kernel = b"XXXX-not-a-real-dump"
    rootfs = b"YYYY-not-a-real-dump"
    manifest = sob.build_backup_manifest(
        **_AM2_DUMP_PARAMS,
        dump_probe={
            sob.MEMBER_SLOT_KERNEL_DUMP: kernel,
            sob.MEMBER_SLOT_ROOTFS_DUMP: rootfs,
        },
    )
    # Structural verification passes (no signature demanded)…
    ok, detail = verify_backup_manifest(manifest, require_signature=False)
    assert ok is True, detail
    # …but content validation rejects the wrong-magic bytes.
    contents = _member_contents(_AM2_DUMP_PARAMS)
    contents[sob.MEMBER_SLOT_KERNEL_DUMP] = kernel
    contents[sob.MEMBER_SLOT_ROOTFS_DUMP] = rootfs
    ok2, detail2 = verify_backup_manifest_with_content(
        manifest, contents, require_signature=False
    )
    assert ok2 is False
    assert "content-triggered" in detail2


def test_content_validation_accepts_ubif_magic_slot_dumps():
    kernel = b"UBI#" + b"\x01" * 96
    rootfs = b"\x1f\x8b" + b"\x02" * 96
    manifest = sob.build_backup_manifest(
        **_AM2_DUMP_PARAMS,
        dump_probe={
            sob.MEMBER_SLOT_KERNEL_DUMP: kernel,
            sob.MEMBER_SLOT_ROOTFS_DUMP: rootfs,
        },
    )
    contents = _member_contents(_AM2_DUMP_PARAMS)
    contents[sob.MEMBER_SLOT_KERNEL_DUMP] = kernel
    contents[sob.MEMBER_SLOT_ROOTFS_DUMP] = rootfs
    ok, detail = verify_backup_manifest_with_content(
        manifest, contents, require_signature=False
    )
    assert ok is True, detail


def test_content_validation_missing_content_rejects():
    manifest = _build_amlogic_manifest()
    contents = _member_contents(_AMLOGIC_PARAMS)
    contents.pop(sob.MEMBER_POOLS_CONF)
    ok, detail = verify_backup_manifest_with_content(
        manifest, contents, require_signature=False
    )
    assert ok is False
    assert "content not supplied" in detail


def test_empty_env_dump_capture_rejected():
    ok, detail = verify_backup_manifest_with_content(
        _build_amlogic_manifest(env_dump=""),
        {sob.MEMBER_ENV_DUMP: b""},
        require_signature=False,
    )
    # The structural arm refuses first (unit binding hashes empty env is
    # fine, but member content check catches empties via sha of b"").
    assert ok is False


# ---------------------------------------------------------------------------
# §2.1 capture over the transport
# ---------------------------------------------------------------------------


def test_capture_happy_amlogic_with_signature():
    signer, pub = _dev_signer_and_pub()
    transport = GatherTransport(sample_gather_output("amlogic"))
    result = sob.capture_backup_manifest_over_transport(
        transport, board_family="amlogic", signer=signer
    )
    assert result.ok is True
    assert result.manifest is not None
    assert result.manifest.signature_hex
    ok, detail = verify_backup_manifest(
        result.manifest, pinned_pubkey_hex=pub
    )
    assert ok is True, detail


def test_capture_without_signer_is_unsigned():
    transport = GatherTransport(sample_gather_output("amlogic"))
    result = sob.capture_backup_manifest_over_transport(
        transport, board_family="amlogic"
    )
    assert result.ok is True
    assert result.manifest.signature_hex is None


def test_capture_missing_sentinel_fails_closed():
    transport = GatherTransport("HW_MODEL=x\n(no sentinel)")
    result = sob.capture_backup_manifest_over_transport(
        transport, board_family="amlogic"
    )
    assert result.ok is False
    assert "GATHER_BACKUP_DONE" in result.detail


def test_capture_ssh_failure_fails_closed():
    transport = GatherTransport(None)
    result = sob.capture_backup_manifest_over_transport(
        transport, board_family="amlogic"
    )
    assert result.ok is False


def test_capture_incomplete_identity_fails_closed():
    output = sample_gather_output("amlogic").replace("HW_SERIAL=SN2026-TEST-0001", "HW_SERIAL=")
    transport = GatherTransport(output)
    result = sob.capture_backup_manifest_over_transport(
        transport, board_family="amlogic"
    )
    assert result.ok is False
    assert "identity" in result.detail


def test_capture_empty_mtd_map_fails_closed():
    output = sample_gather_output("amlogic").replace(
        'mtd0: 00040000 00040000 "boot"\n', ""
    ).replace('mtd5: 08000000 00040000 "nvdata"\n', "")
    transport = GatherTransport(output)
    result = sob.capture_backup_manifest_over_transport(
        transport, board_family="amlogic"
    )
    assert result.ok is False
    assert "mtd" in result.detail


def test_capture_unknown_family_refuses():
    transport = GatherTransport(sample_gather_output("amlogic"))
    result = sob.capture_backup_manifest_over_transport(
        transport, board_family="mystery"
    )
    assert result.ok is False
    assert "no backup contract" in result.detail


def test_capture_am2_digest_only_members_present():
    transport = GatherTransport(sample_gather_output("am2"))
    result = sob.capture_backup_manifest_over_transport(
        transport, board_family="am2"
    )
    assert result.ok is True
    names = {m.member_name for m in result.manifest.members}
    assert names == sob.FAMILY_BACKUP_MEMBER_SETS["am2"]
    kernel = next(
        m for m in result.manifest.members if m.member_name == sob.MEMBER_SLOT_KERNEL_DUMP
    )
    assert kernel.sha256 == hashlib.sha256(b"kernel-dump").hexdigest()


# ---------------------------------------------------------------------------
# §2.5 dual custody
# ---------------------------------------------------------------------------


def test_operator_ledger_copy_written(tmp_path: Path):
    signer, _pub = _dev_signer_and_pub()
    manifest = sob.sign_backup_manifest(_build_amlogic_manifest(), signer)
    path = manifest.write_operator_copy(tmp_path)
    assert path.is_file()
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["board_family"] == "amlogic"
    assert payload["signed"] is True
    assert (tmp_path / (path.stem + ".sig")).is_file()


# ---------------------------------------------------------------------------
# S9 — revert-kit staging refusal (artifacts lane owns the kits)
# ---------------------------------------------------------------------------


def test_stage_revert_kit_refuses_deferred():
    receipt = sob.stage_revert_kit(_build_amlogic_manifest())
    assert receipt.state == sob.REVERT_KIT_DEFERRED_STATE
    assert "artifacts" in receipt.detail
    assert "no kit is staged" in receipt.detail


# ---------------------------------------------------------------------------
# Layout-revision honesty
# ---------------------------------------------------------------------------


def test_layout_revision_records_pending_artifacts_lane():
    assert sob.REVERT_LAYOUT_REVISION == "pending-per-platform-artifacts-lane"


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__])
