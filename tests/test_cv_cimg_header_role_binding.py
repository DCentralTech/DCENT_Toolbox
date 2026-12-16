"""Exact CIMG header role/window binding; synthetic bytes, no device operations."""
from pathlib import Path
import struct
import zlib

import pytest

from dcent_toolbox.core import cv1835_emmc_install_transaction as tx

ROLES = ("kernel", "minerfs", "sig")
DESTINATION_LBAS = {"kernel": 8192, "minerfs": 43008, "sig": 108544}
CROSS_ROLES = (
    ("kernel", "minerfs"), ("kernel", "sig"),
    ("minerfs", "kernel"), ("minerfs", "sig"),
    ("sig", "kernel"), ("sig", "minerfs"),
)


def _framed(role):
    # Total512 bytes satisfy the existing artifact alignment contract. These
    # are synthetic framing data, not kernel/miner binaries or a live payload.
    inner = (b"synthetic-role:" + role.encode("ascii") + b";") * 32
    inner = inner[:384]
    header = bytearray(128)
    header[:4] = b"CIMG"
    struct.pack_into("<IIII", header, 4, 1, 64, 1, len(inner) + 64)
    label = role.encode("ascii")
    header[20:20 + len(label)] = label
    struct.pack_into("<IIII", header, 0x40, 1, len(inner),
                     DESTINATION_LBAS[role], zlib.crc32(inner) & 0xFFFFFFFF)
    data = bytes(header) + inner
    assert len(data) == 512
    return data


def _artifact(window, payload):
    return tx.build_cv_install_artifact(
        model_key="s19j-xp", board_targets=("cv1835-s19jpro",),
        subtype="CVCtrl", payloads={window: payload},
        expected_dcent_fingerprint="synthetic-role-regression",
    )


@pytest.mark.parametrize("role", ROLES)
def test_matching_cimg_header_role_keeps_exact_artifact_bytes(role):
    data = _framed(role)
    declared = tx.verify_cimg_framing(data, member=role)
    assert declared["image_name"] == role
    assert declared["destination_lba"] == DESTINATION_LBAS[role]
    artifact = _artifact(role, data)
    digest = artifact.manifest_sha256
    assert artifact.verified() is artifact
    assert artifact.payloads[role] == data
    assert artifact.payloads[role].startswith(b"CIMG")
    assert artifact.manifest_sha256 == digest  # no implicit unwrap/rewrite


@pytest.mark.parametrize("window,header_role", CROSS_ROLES)
def test_cross_role_cimg_refuses_valid_crc_and_its_declared_lba(window, header_role):
    data = _framed(header_role)
    # Framing is internally valid; the defect is the separate artifact binding.
    declared = tx.verify_cimg_framing(data, member=window)
    assert declared["image_name"] == header_role
    assert declared["destination_lba"] == DESTINATION_LBAS[header_role]
    assert declared["crc32"] == f"{zlib.crc32(data[128:]) & 0xFFFFFFFF:08x}"
    artifact = _artifact(window, data)
    with pytest.raises(tx.CvEmmcTransactionError, match="CIMG image role"):
        artifact.verified()


class _NoContactAdapter:
    def __getattr__(self, name):
        raise AssertionError("adapter access before artifact refusal: " + name)


@pytest.mark.parametrize("window,header_role", CROSS_ROLES)
def test_prepare_rejects_cross_role_before_authority_adapter_or_workspace(
        tmp_path, window, header_role):
    workspace = tmp_path / "transaction"
    artifact = _artifact(window, _framed(header_role))
    with pytest.raises(tx.CvEmmcTransactionError, match="CIMG image role"):
        tx.prepare_install_transaction(_NoContactAdapter(), artifact, workspace)
    assert not workspace.exists()


@pytest.mark.parametrize("role", ROLES)
def test_raw_role_payload_contract_is_unchanged(role):
    data = (b"raw-role:" + role.encode("ascii") + b";") * 64
    data = data[:512]
    assert len(data) == 512 and not data.startswith(b"CIMG")
    artifact = _artifact(role, data)
    assert artifact.verified() is artifact
    assert artifact.payloads[role] == data


@pytest.mark.parametrize("fault,error", (
    ("crc", "CRC32"), ("destination", "destination LBA"),
    ("reserved", "reserved"),
))
def test_existing_header_checks_precede_role_binding(fault, error):
    data = bytearray(_framed("kernel"))
    if fault == "crc":
        data[-1] ^= 1
    elif fault == "destination":
        struct.pack_into("<I", data, 0x48, DESTINATION_LBAS["minerfs"])
    else:
        data[0x50] = 1
    with pytest.raises(tx.CvEmmcTransactionError, match=error):
        _artifact("minerfs", bytes(data)).verified()


@pytest.mark.parametrize("role", ROLES)
def test_parser_member_label_remains_a_diagnostic_name(role):
    declared = tx.verify_cimg_framing(_framed(role), member="recovery/fixture.bin")
    assert declared["member"] == "recovery/fixture.bin"
    assert declared["image_name"] == role


def test_bundled_cv_install_authority_is_still_denied():
    matrix = Path(tx.__file__).resolve().parents[1] / "data/hardware_enablement_matrix.json"
    with pytest.raises(tx.CvInstallAuthorityRefused):
        tx.mint_cv_install_authority(matrix, "cv1835-s19jpro")
