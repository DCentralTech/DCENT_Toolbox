# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import binascii
import gzip
import io
from pathlib import Path
import struct
import tarfile

import pytest

from dcent_toolbox.core.am2_xilinx_payload_codec import (
    Am2XilinxPayloadCodecError,
    NORMALIZED_DECODED_BOOT_SHA256,
    decode_candidate_update,
    decode_vendor_update,
    encode_update_for_exact_boot,
)
from dcent_toolbox.core.am2_xilinx_recovery import (
    AM2_XILINX_RECOVERY_PROFILES,
    _fat16_files,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
CODEC_TARGETS = tuple(
    sorted(
        target
        for target, profile in AM2_XILINX_RECOVERY_PROFILES.items()
        if profile.source_form in {"raw-disk", "tar-gzip-raw-disk"}
        and (profile.source_relative or profile.default_raw_relative)
    )
)


def _raw_image(target: str) -> bytes:
    profile = AM2_XILINX_RECOVERY_PROFILES[target]
    path = REPO_ROOT / (profile.source_relative or profile.default_raw_relative)
    raw = path.read_bytes()
    if profile.source_form == "tar-gzip-raw-disk":
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            member = archive.getmembers()[0]
            extracted = archive.extractfile(member)
            assert extracted is not None
            return extracted.read()
    return raw


def _newc_entry(name: str, data: bytes, inode: int, mode: int = 0o100755) -> bytes:
    name_bytes = name.encode() + b"\0"
    values = (
        inode,
        mode,
        0,
        0,
        1,
        0,
        len(data),
        0,
        0,
        0,
        0,
        len(name_bytes),
        0,
    )
    header = b"070701" + b"".join(f"{value:08X}".encode() for value in values)
    result = header + name_bytes
    result += b"\0" * (-len(result) % 4)
    result += data
    result += b"\0" * (-len(result) % 4)
    return result


def _test_ramdisk() -> bytes:
    cpio = b"".join(
        (
            _newc_entry("etc/dcentos/board_target", b"am2-xil-test\n", 1, 0o100644),
            _newc_entry("usr/local/bin/dcentrald", b"test-arm-binary", 2),
            _newc_entry("TRAILER!!!", b"", 3, 0),
        )
    )
    compressed = gzip.compress(cpio, compresslevel=9, mtime=0)
    name = b"DCENT_OS Xilinx codec test".ljust(32, b"\0")
    header = struct.pack(
        ">7I4B32s",
        0x27051956,
        0,
        0,
        len(compressed),
        0,
        0,
        binascii.crc32(compressed) & 0xFFFFFFFF,
        5,
        2,
        3,
        1,
        name,
    )
    mutable = bytearray(header)
    struct.pack_into(">I", mutable, 4, binascii.crc32(mutable) & 0xFFFFFFFF)
    return bytes(mutable) + compressed


def test_codec_covers_every_locally_held_complete_xilinx_image() -> None:
    # 26 since am2-xil-s19jpro / am2-xil-s19pro joined the held complete
    # raw-disk profile set (their exact VNish donor images gained
    # source_relative with the xilinx-dcent media route); 24 before that via
    # the I01 variant-layout extension (am2-xil-s19a / am2-xil-s19apro /
    # am2-xil-s19i). Each target is independently roundtrip-proven by
    # test_real_payload_decodes_crc_checks_and_inverse_roundtrips.
    assert len(CODEC_TARGETS) == 26


@pytest.mark.parametrize("target", CODEC_TARGETS)
def test_real_payload_decodes_crc_checks_and_inverse_roundtrips(target: str) -> None:
    files = _fat16_files(_raw_image(target))
    decoded, analysis = decode_vendor_update(
        target=target,
        boot=files["BOOT.BIN"],
        encoded_update=files["update.image.gz"],
    )
    reencoded = encode_update_for_exact_boot(
        target=target,
        boot=files["BOOT.BIN"],
        exact_vendor_update=files["update.image.gz"],
        dcent_legacy_ramdisk=decoded,
    )

    assert decoded[:4] == bytes.fromhex("27051956")
    assert reencoded == files["update.image.gz"]
    assert analysis.normalized_decoded_boot_sha256 == NORMALIZED_DECODED_BOOT_SHA256
    assert analysis.rsa_bypass_behavior == (
        "runtime-patch-resident-rsa-verifier-to-success"
    )
    assert analysis.rsa_patch_precedes_payload_transform_and_boot is True
    assert analysis.decoded_ramdisk.cpio_entry_count > 100
    assert analysis.signature_trust_verified is False
    assert analysis.detached_signature_replacement_required is False
    assert analysis.media_write_authorized is False
    assert analysis.persistent_install_authorized is False


def test_new_dcent_ramdisk_encodes_to_exact_window_and_reads_back() -> None:
    target = "am2-xil-s19-88"
    files = _fat16_files(_raw_image(target))
    candidate = _test_ramdisk()

    encoded = encode_update_for_exact_boot(
        target=target,
        boot=files["BOOT.BIN"],
        exact_vendor_update=files["update.image.gz"],
        dcent_legacy_ramdisk=candidate,
    )
    readback, info = decode_candidate_update(
        target=target,
        boot=files["BOOT.BIN"],
        encoded_update=encoded,
    )

    assert len(encoded) == len(files["update.image.gz"])
    assert encoded[:4] == bytes.fromhex("27053956")
    assert readback == candidate
    assert info.name == "DCENT_OS Xilinx codec test"
    assert "etc/dcentos/board_target" in info.cpio_names
    assert "usr/local/bin/dcentrald" in info.cpio_names


def test_tampered_boot_and_payload_fail_closed() -> None:
    target = "am2-xil-s19-88"
    files = _fat16_files(_raw_image(target))
    bad_boot = bytearray(files["BOOT.BIN"])
    bad_boot[0x5000] ^= 1
    bad_update = bytearray(files["update.image.gz"])
    bad_update[-1] ^= 1

    with pytest.raises(Am2XilinxPayloadCodecError, match="BOOT.BIN hash"):
        decode_vendor_update(
            target=target,
            boot=bytes(bad_boot),
            encoded_update=files["update.image.gz"],
        )
    with pytest.raises(Am2XilinxPayloadCodecError, match="update.image.gz hash"):
        decode_vendor_update(
            target=target,
            boot=files["BOOT.BIN"],
            encoded_update=bytes(bad_update),
        )


def test_cross_target_boot_is_refused() -> None:
    source = _fat16_files(_raw_image("am2-xil-s19-88"))
    with pytest.raises(Am2XilinxPayloadCodecError, match="hash mismatch"):
        decode_vendor_update(
            target="am2-xil-s19a",
            boot=source["BOOT.BIN"],
            encoded_update=source["update.image.gz"],
        )
