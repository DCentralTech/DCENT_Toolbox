# SPDX-License-Identifier: GPL-3.0-only
"""Exercise NoPIC model recovery extent selection and closed failure behavior."""

import hashlib
import json
import struct

import pytest

from dcent_toolbox.core import s19_nopic_model_media as recovery
from dcent_toolbox.core import s21_hydro_hv_model as hv
from dcent_toolbox.core import s21e_xp_h6_model as h6
from dcent_toolbox.core.zynq_stock_boot_inputs import S21_PLUS_HYDRO_HV, S21_PLUS_HYDRO_HV_FR123, S21_XP_HYDRO_HV


def test_plus_hv_legacy_fit_digest_is_bound_to_its_release():
    profile = hv.MODELS[S21_PLUS_HYDRO_HV.target]
    latest, retained = S21_PLUS_HYDRO_HV, S21_PLUS_HYDRO_HV_FR123
    latest_fit, retained_fit = profile.legacy_fit_digests

    assert profile.required_description(latest.source_pin, latest_fit) == hv.LEGACY_DESCRIPTION
    assert profile.required_description(retained.source_pin, retained_fit) == hv.LEGACY_DESCRIPTION
    required = profile.required_description(latest.source_pin, retained_fit)
    assert required == hv.fit_description(latest)
    assert latest.label in required and latest.source_sha256 in required
    with pytest.raises(ValueError, match="Exact authenticated S21 Hydro HV stock release"):
        profile.required_description(S21_XP_HYDRO_HV.source_pin, latest_fit)


def test_h6_data_identity_migration_is_reversible_and_refuses_a_shared_marker(tmp_path, monkeypatch):
    inode = 39 * 1024 + 256
    marker = 564 * 1024
    snapshot = bytearray(8 * 1024 * 1024)
    struct.pack_into("<I", snapshot, 1024 + 20, 1)
    struct.pack_into("<I", snapshot, 1024 + 32, 8192)
    snapshot[1128:1144] = h6.JANUARY.data_uuid.bytes
    struct.pack_into("<H", snapshot, inode, 0o100644)
    struct.pack_into("<I", snapshot, inode + 4, len(h6.JANUARY.marker))
    struct.pack_into("<HI", snapshot, inode + 26, 1, 2)
    struct.pack_into("<I", snapshot, inode + 40, 564)
    snapshot[marker:marker + len(h6.JANUARY.marker)] = h6.JANUARY.marker
    snapshot[777000:777013] = b"owner payload"
    def model_debugfs(_work, _debugfs, _flag, operation, _extent):
        if operation == "ls -p /":
            return b"/14/100664/0/0/model-tag/57/\n"
        assert operation == "imap <14>"
        return b"located at block 39, offset 0x0100\n"

    monkeypatch.setattr(recovery.layout, "_run", model_debugfs)

    forward, receipt = h6.migrate_data(tmp_path, bytes(snapshot), tmp_path / "data", h6.JANUARY, h6.FR156)
    assert receipt["source_data_sha256"] == hashlib.sha256(snapshot).hexdigest()
    assert forward[1128:1144] == h6.FR156.data_uuid.bytes
    assert forward[marker:marker + len(h6.FR156.marker)] == h6.FR156.marker
    assert forward[777000:777013] == b"owner payload"
    restored, _ = h6.migrate_data(tmp_path, forward, tmp_path / "forward", h6.FR156, h6.JANUARY)
    assert restored == snapshot

    struct.pack_into("<H", snapshot, inode + 26, 2)
    with pytest.raises(ValueError, match="singly linked"):
        h6.migrate_data(tmp_path, bytes(snapshot), tmp_path / "data", h6.JANUARY, h6.FR156)
    monkeypatch.setattr(recovery.layout, "_run", lambda *args: b"/14/120777/0/0/model-tag/57/\n")
    with pytest.raises(ValueError, match="direct regular model marker"):
        h6.migrate_data(tmp_path, bytes(snapshot), tmp_path / "data", h6.JANUARY, h6.FR156)


def test_s19k_reference_checks_provenance_and_the_exact_signed_runtime():
    profile = recovery.PROFILES["am2-s19kpro-bhb56903"]
    peer = recovery.PROFILES["am2-s19kpro-bhb56907"]
    model = profile.target.removeprefix("am2-")
    report = {
        "schema": f"dcentos.{model}-zynq-qemu-signed-idle-sd/v1",
        "state": "signed_s19_nopic_qemu_idle_media_prepared",
        "board_target": profile.target, "source_bmu": profile.source_pin, "stock_bundled_root": "s21-hyd",
        "required_model_configuration": f"{model}-model", "fit_required_key_verified": True,
        "model_only": True, "permits_hardware_publication": False, "resident_loader_admission_verified": False,
        "device_contact": "none", "network_contact": "none", "model_reference": profile.evidence,
        "fit_members": {
            "stock-kernel.zImage": recovery._S19K_PRO_KERNEL, "devicetree.dtb": recovery._STOCK_DTB,
            "runtime.ext2.gz": profile.runtime,
        },
        "files": {name: {"bytes": recovery.layout.CARD_BYTES if name == recovery.layout.IMAGE_NAME else 1,
                         "sha256": "1" * 64} for name in recovery.layout.OUTPUT_FILES},
    }
    recovery._package_roles(report, profile, allow_recovered=True)
    with pytest.raises(ValueError, match="controller input provenance"):
        recovery._package_roles({**report, "model_reference": peer.evidence}, profile, allow_recovered=True)
    report["fit_members"]["runtime.ext2.gz"] = peer.runtime
    with pytest.raises(ValueError, match="per-hashboard S19k Pro signed runtime"):
        recovery._package_roles(report, profile, allow_recovered=True)


@pytest.fixture
def ordinary_models(tmp_path, monkeypatch):
    layout = recovery.layout
    monkeypatch.setattr(layout, "CARD_BYTES", 16)
    monkeypatch.setattr(layout, "BOOT_OFFSET", 4)
    monkeypatch.setattr(layout, "DATA_OFFSET", 8)
    monkeypatch.setattr(recovery.media, "DATA_END", 12)
    current = tmp_path / "current"
    replacement = tmp_path / "replacement"
    destination = tmp_path / "owned"
    destination.mkdir(mode=0o700)
    used = tmp_path / "used.raw"
    used.write_bytes(b"MBR!old!usedtail")

    def stage(package, digest, profile, work, resources, *, allow_recovered=True, require_data=False):
        assert require_data and profile.target == "am2-s19j-126-nopic"
        assert allow_recovered is (package == current)
        fresh = package == replacement
        work.mkdir()
        files = {}
        for role in layout.OUTPUT_FILES:
            raw = (b"MBR!new!new?tail" if fresh else b"MBR!old!old?tail") if role == layout.IMAGE_NAME else role.encode()
            (work / role).write_bytes(raw)
            files[role] = layout._digest_file(work / role)
        return [], {"files": files, "fit": {"sha256": digest}, "board_target": profile.target}

    def check_data(work, raw, profile, filename):
        assert filename == "retained-data.ext2" and profile.target == "am2-s19j-126-nopic"
        if raw != b"used":
            raise ValueError("Foreign model DATA")
        return {"offset": 8, "bytes": 4, "sha256": hashlib.sha256(raw).hexdigest()}

    monkeypatch.setattr(recovery, "_stage_package", stage)
    monkeypatch.setattr(recovery, "_check_data", check_data)
    return {
        "board_target": "am2-s19j-126-nopic", "current_package": current,
        "current_receipt_sha256": "a" * 64, "replacement_package": replacement,
        "replacement_receipt_sha256": "b" * 64, "used_card": used, "output": destination / "recovered",
    }


def test_recovery_copies_verified_replacement_boot_and_keeps_every_used_data_byte(ordinary_models):
    result = recovery.recover_package(**ordinary_models)
    output = ordinary_models["output"]
    assert (output / recovery.layout.IMAGE_NAME).read_bytes() == b"MBR!new!usedtail"
    assert ordinary_models["used_card"].read_bytes() == b"MBR!old!usedtail"
    raw = (output / recovery.layout.RECEIPT_NAME).read_bytes()
    assert result["published_receipt_sha256"] == hashlib.sha256(raw).hexdigest()
    receipt = json.loads(raw)
    assert receipt["previous_boot_fit"]["sha256"] == "a" * 64
    assert receipt["fit"]["sha256"] == "b" * 64
    assert receipt["retained_data_byte_identical"] and result["output_readback_verified"]


@pytest.mark.parametrize(("used", "reason"), (
    (b"MBR!new!usedtail", "does not match the verified current MBR, gap and signed BOOT"),
    (b"MBR!old!usedbad!", "changed trailing extent"),
    (b"MBR!old!otherta", "Exact 128 MiB"),
    (b"MBR!old!bad!tail", "Foreign model DATA"),
))
def test_recovery_refuses_misbound_used_card_without_publishing(ordinary_models, used, reason):
    ordinary_models["used_card"].write_bytes(used)
    with pytest.raises(ValueError, match=reason):
        recovery.recover_package(**ordinary_models)
    assert ordinary_models["used_card"].read_bytes() == used
    assert not ordinary_models["output"].exists()
