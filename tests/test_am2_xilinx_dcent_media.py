# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import binascii
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys

import pytest

from dcent_toolbox.core.am2_xilinx_dcent_media import (
    Am2XilinxDcentMediaError,
    MANIFEST_SCHEMA,
    prepare_am2_xilinx_dcent_media,
)
from dcent_toolbox.core.am2_xilinx_payload_codec import (
    Am2XilinxPayloadCodecError,
    decode_candidate_update,
    validate_dcent_legacy_ramdisk,
)
from dcent_toolbox.core.am2_xilinx_recovery import _fat16_files


REPO_ROOT = Path(__file__).resolve().parents[3]
DCENTOS_ROOT = REPO_ROOT / "projects/dcentos"
ZYNQ_INIT_DIR = (
    DCENTOS_ROOT / "br2_external_dcentos/board/zynq/rootfs-overlay/etc/init.d"
)
BUILDROOT_BUSYBOX_DIR = DCENTOS_ROOT / "buildroot/package/busybox"
S19PRO_SOURCE = REPO_ROOT / (
    "research/extractions/vnish-farm/s19pro/awesome-1.2.6-xil-sd-install/"
    "awesome-s19pro-xil-sd-v1.2.6-install.img"
)
RAMDISK_PRODUCER_PATH = REPO_ROOT / "projects/dcentos/scripts/build_am2_xilinx_legacy_ramdisk.py"
PRODUCER_SPEC = importlib.util.spec_from_file_location(
    "test_am2_xilinx_legacy_ramdisk_producer", RAMDISK_PRODUCER_PATH
)
assert PRODUCER_SPEC is not None and PRODUCER_SPEC.loader is not None
RAMDISK_PRODUCER = importlib.util.module_from_spec(PRODUCER_SPEC)
sys.modules[PRODUCER_SPEC.name] = RAMDISK_PRODUCER
PRODUCER_SPEC.loader.exec_module(RAMDISK_PRODUCER)


def _newc_entry(name: str, data: bytes, inode: int, mode: int = 0o100755) -> bytes:
    name_bytes = name.encode() + b"\0"
    values = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name_bytes), 0)
    result = b"070701" + b"".join(f"{value:08X}".encode() for value in values)
    result += name_bytes
    result += b"\0" * (-len(result) % 4)
    result += data
    result += b"\0" * (-len(result) % 4)
    return result


def _arm_elf(tag: bytes) -> bytes:
    header = bytearray(116)
    header[:16] = b"\x7fELF\x01\x01\x01" + b"\0" * 9
    struct.pack_into("<HHI", header, 16, 2, 40, 1)
    struct.pack_into("<II", header, 24, 0x10000, 52)
    struct.pack_into("<HHH", header, 40, 52, 32, 1)
    struct.pack_into("<8I", header, 52, 1, 84, 0x10000, 0x10000, 32, 32, 5, 4)
    header[84 : 84 + min(32, len(tag))] = tag[:32]
    return bytes(header)


def _target_config(board_target: str) -> bytes:
    variant = "s19jpro" if board_target == "am2-s19j" else "s19pro"
    return (
        "BOARD_FAMILY=am2\n"
        f"BOARD_TARGET={board_target}\n"
        "PLATFORM=zynq-bm3-am2\nSOC=zynq-7000\nARCH=armv7\n"
        f"VARIANT={variant}\n"
    ).encode()


def _rootfs_cpio(board_target: str, *, init_shim: bytes | None = None) -> bytes:
    init_binary = _arm_elf(b"init")
    members = {
        "bin/busybox": _arm_elf(b"busybox"),
        "init": b"sbin/init",
        "sbin/init": init_binary,
        "usr/sbin/dropbear": _arm_elf(b"dropbear"),
        "usr/local/bin/dcentrald": _arm_elf(b"dcentrald"),
        "etc/dcentos/board_target": f"{board_target}\n".encode(),
        "etc/dcentos/board_family": b"am2\n",
        "etc/dcentos/platform": b"zynq-bm3-am2\n",
        "etc/dcentos/dcentos-init.sha256": (
            hashlib.sha256(init_binary).hexdigest() + "\n"
        ).encode(),
        "etc/dcentos/first-boot-grace": b"first-boot-only\n",
        "etc/default/dropbear": (
            DCENTOS_ROOT
            / "br2_external_dcentos/board/zynq/rootfs-overlay/etc/default/dropbear"
        ).read_bytes(),
        "etc/dcentrald-target.conf": _target_config(board_target),
        "etc/dcentrald.toml": (
            b"[mining]\nenabled = false\n[pool]\nurl = \"\"\nworker = \"\"\n"
            b"[hash_on_disconnect]\nenabled = false\n"
        ),
        "etc/dcentos-early-init.sh": (
            b"#!/bin/sh\n"
            b". /usr/libexec/dcentos/zynq-external-media-ephemeral.sh\n"
            b"EXTERNAL_MEDIA_EPHEMERAL=1\n"
            b"echo 'MTD/UBI device-node creation suppressed'\n"
            b"elif mount -t ubifs ubi0:rootfs_data /data; then :; fi\n"
            b"echo 'External-media identity is absent or unsafe'\n"
            b"echo 'hardware writes suppressed'\n"
            b"test 1 = 2 && exit 82\n"
        ),
        "usr/libexec/dcentos/zynq-external-media-ephemeral.sh": (
            b"#!/bin/sh\ndcent_external_media_prepare_ephemeral_root() {\n"
            b"mount -t tmpfs -o size=16m,mode=0755,nosuid,nodev,noexec tmpfs /data\n"
            b"dcent_external_media_data_is_ephemeral\n"
            b"touch /run/dcentos/external-media-ephemeral-ready\n}\n"
        ),
        "etc/init.d/rcS": (ZYNQ_INIT_DIR / "rcS").read_bytes(),
        "etc/init.d/rcK": (ZYNQ_INIT_DIR / "rcK").read_bytes(),
        "etc/init.d/S01syslogd": (BUILDROOT_BUSYBOX_DIR / "S01syslogd").read_bytes(),
        "etc/init.d/S02klogd": (BUILDROOT_BUSYBOX_DIR / "S02klogd").read_bytes(),
        "etc/init.d/S40network": (ZYNQ_INIT_DIR / "S40network").read_bytes(),
        "etc/init.d/S41ntp": (ZYNQ_INIT_DIR / "S41ntp").read_bytes(),
        "etc/init.d/S43logrotate": (ZYNQ_INIT_DIR / "S43logrotate").read_bytes(),
        "etc/init.d/S45persistent": (ZYNQ_INIT_DIR / "S45persistent").read_bytes(),
        "etc/init.d/S50dropbear": (ZYNQ_INIT_DIR / "S50dropbear").read_bytes(),
        "etc/init.d/S82dcentrald": (
            b"#!/bin/sh\nDCENTOS_EXTERNAL_MEDIA_MARKER=/etc/dcentos/external-media-ephemeral-root\n"
            b"echo '[SKIP] dcentrald hardware owner: external-media boot remains "
            b"safe-idle/management-only'\n"
        ),
        "etc/init.d/S99upgrade": (
            b"#!/bin/sh\necho 'U-Boot environment commit is disabled'\n"
        ),
    }
    if board_target == "am2-s19j":
        members["etc/dcentrald/xil_override.toml"] = members["etc/dcentrald.toml"]
        members["etc/init.d/S81dcentos-xil25-seed"] = (
            b"#!/bin/sh\nDCENTOS_EXTERNAL_MEDIA_MARKER=marker\n"
            b"echo 'External-media posture: XIL lab unit persistent mining seed is disabled'\n"
        )
    if init_shim is not None:
        members["init"] = init_shim
    cpio = b""
    for inode, (name, data) in enumerate(members.items(), 1):
        if name == "init":
            mode = 0o120777 if init_shim is None else 0o100755
        elif name == "usr/libexec/dcentos/zynq-external-media-ephemeral.sh":
            mode = 0o100644
        else:
            mode = 0o100755
        cpio += _newc_entry(name, data, inode, mode)
    cpio += _newc_entry("TRAILER!!!", b"", len(members) + 1, 0)
    return cpio


def _write_payload(tmp_path: Path, board_target: str = "am2-s19pro", *, init_shim: bytes | None = None) -> Path:
    source = tmp_path / f"{board_target}-rootfs.cpio.gz"
    source.write_bytes(gzip.compress(_rootfs_cpio(board_target, init_shim=init_shim), compresslevel=9, mtime=0))
    payload = tmp_path / f"dcent-{board_target}-ramdisk.uimg"
    RAMDISK_PRODUCER.prepare_legacy_ramdisk(
        board_target,
        source,
        payload,
        source_date_epoch=0,
        execute=True,
    )
    return payload


def _legacy_from_cpio(cpio: bytes, name: bytes = b"DCENT_OS am2-s19pro") -> bytes:
    compressed = gzip.compress(cpio, compresslevel=9, mtime=0)
    header = bytearray(
        struct.pack(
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
            name.ljust(32, b"\0"),
        )
    )
    struct.pack_into(">I", header, 4, binascii.crc32(header) & 0xFFFFFFFF)
    return bytes(header) + compressed


def _insert_before_trailer(cpio: bytes, name: str, payload: bytes) -> bytes:
    analysis = RAMDISK_PRODUCER._analyze_newc(cpio)
    return (
        cpio[: analysis.trailer_offset]
        + _newc_entry(name, payload, analysis.maximum_inode + 1)
        + cpio[analysis.trailer_offset :]
    )


@pytest.mark.parametrize("target", ("am2-s19j", "am2-s19pro"))
def test_exact_real_buildroot_shim_survives_packaging_and_independent_inspection(tmp_path: Path, target: str) -> None:
    shim = (DCENTOS_ROOT / "scripts/tests/fixtures/legacy-ramdisk/Buildroot-init-b2b964a5.fixture").read_bytes()
    assert (len(shim), hashlib.sha256(shim).hexdigest()) == (
        462, "b2b964a5b67f90fece2c83dad0986ae44189fc1b7128c5ed9a38c0ca38e89c90"
    )
    image = _write_payload(tmp_path, target, init_shim=shim).read_bytes()
    info = validate_dcent_legacy_ramdisk(image, expected_board_target=target)
    assert info.image_sha256 == hashlib.sha256(image).hexdigest()


@pytest.mark.parametrize("variant", ("extra-prelude", "extra-tail", "comment-change", "added-comment", "indentation", "line-endings", "missing-newline"))
def test_independent_reader_rejects_unreviewed_regular_shim_in_valid_container(tmp_path: Path, variant: str) -> None:
    shim = (DCENTOS_ROOT / "scripts/tests/fixtures/legacy-ramdisk/Buildroot-init-b2b964a5.fixture").read_bytes()
    changes = {
        "extra-prelude": shim.replace(b"/bin/mount", b"unreviewed_preinit_command\n/bin/mount", 1),
        "extra-tail": shim + b"unreviewed_tail_command\n",
        "comment-change": shim.replace(b"devtmpfs does", b"devtmpfs Does", 1),
        "added-comment": shim.replace(b"/bin/mount", b"# alternate comment\n/bin/mount", 1),
        "indentation": shim.replace(b"    exec", b"\texec", 1),
        "line-endings": shim.replace(b"\n", b"\r\n"),
        "missing-newline": shim[:-1],
    }
    image = _write_payload(tmp_path, init_shim=shim).read_bytes()
    cpio = gzip.decompress(image[64:])
    analysis = RAMDISK_PRODUCER._analyze_newc(cpio)
    start, end = analysis.member_spans["init"]
    replacement = _newc_entry("init", changes[variant], int(cpio[start + 6:start + 14], 16), 0o100755)
    changed_image = _legacy_from_cpio(cpio[:start] + replacement + cpio[end:])
    with pytest.raises(Am2XilinxPayloadCodecError, match="canonical Buildroot"):
        validate_dcent_legacy_ramdisk(changed_image, expected_board_target="am2-s19pro")


@pytest.mark.parametrize("target", ("am2-s19j", "am2-s19pro"))
@pytest.mark.parametrize("generation", ("current", "05124af24", "45c432fd5"))
def test_exact_current_and_historical_network_services_remain_inspectable(
    tmp_path: Path, target: str, generation: str,
) -> None:
    payload = _write_payload(tmp_path, target)
    image = payload.read_bytes()
    if generation != "current":
        cpio = gzip.decompress(image[64:])
        analysis = RAMDISK_PRODUCER._analyze_newc(cpio)
        name = "etc/init.d/S40network"
        start, end = analysis.member_spans[name]
        historical = (
            DCENTOS_ROOT / "scripts/tests/fixtures/legacy-ramdisk"
            / f"S40network-{generation}.fixture"
        ).read_bytes()
        inode = int(cpio[start + 6:start + 14], 16)
        replacement = _newc_entry(name, historical, inode, analysis.member_modes[name])
        image = _legacy_from_cpio(cpio[:start] + replacement + cpio[end:], f"DCENT_OS {target}".encode())
    before = hashlib.sha256(image).hexdigest()
    info = validate_dcent_legacy_ramdisk(image, expected_board_target=target)
    assert info.image_sha256 == before == hashlib.sha256(image).hexdigest()


def test_unreviewed_network_service_is_rejected_even_in_valid_legacy_container(tmp_path: Path) -> None:
    image = _write_payload(tmp_path).read_bytes()
    cpio = gzip.decompress(image[64:])
    analysis = RAMDISK_PRODUCER._analyze_newc(cpio)
    name = "etc/init.d/S40network"
    start, end = analysis.member_spans[name]
    changed = analysis.selected[name][1] + b"\necho unreviewed-network-code\n"
    replacement = _newc_entry(name, changed, int(cpio[start + 6:start + 14], 16), analysis.member_modes[name])
    tampered = _legacy_from_cpio(cpio[:start] + replacement + cpio[end:])
    with pytest.raises(Am2XilinxPayloadCodecError, match="startup member hash mismatch"):
        validate_dcent_legacy_ramdisk(tampered, expected_board_target="am2-s19pro")


def test_plan_and_ack_refusal_create_no_output(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    output = tmp_path / "dcent-s19pro.img"

    plan = prepare_am2_xilinx_dcent_media(
        "am2-xil-s19pro", S19PRO_SOURCE, payload, output
    )
    refused = prepare_am2_xilinx_dcent_media(
        "am2-xil-s19pro", S19PRO_SOURCE, payload, output, execute=True
    )

    assert plan.state == "experimental-plan-ready-no-output"
    assert plan.success is True
    assert plan.host_artifact_materialization_authorized is True
    assert plan.pid1_binary_self_hash_binding_verified is True
    assert plan.pid1_external_media_gate_release_attested is False
    assert plan.ramdisk_provenance_verified is False
    assert plan.external_media_policy_contract_verified is False
    assert plan.experimental_external_media_write_authorized is False
    assert refused.state == "experimental-boot-acknowledgement-required"
    assert refused.success is False
    assert not output.exists()
    assert not Path(f"{output}.manifest.json").exists()
    assert not Path(f"{output}.sha256").exists()


def test_materialized_image_decodes_to_exact_dcent_payload(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    payload_bytes = payload.read_bytes()
    output = tmp_path / "dcent-s19pro.img"

    result = prepare_am2_xilinx_dcent_media(
        "am2-xil-s19pro",
        S19PRO_SOURCE,
        payload,
        output,
        execute=True,
        acknowledge_experimental_boot=True,
        observed_hardware_target="am2-xil-s19pro",
    )

    assert result.state == "experimental-host-artifact-generated-readback-verified"
    assert result.success is True
    assert result.experimental_external_media_write_authorized is True
    assert result.experimental_operator_boot_authorized is False
    assert result.vendor_nand_execution_authorized is False
    assert result.persistent_storage_write_authorized is False
    assert result.cold_boot_witnessed is False
    assert output.stat().st_size == 52_429_312
    files = _fat16_files(output.read_bytes())
    decoded, info = decode_candidate_update(
        target="am2-xil-s19pro",
        boot=files["BOOT.BIN"],
        encoded_update=files["update.image.gz"],
    )
    assert decoded == payload_bytes
    assert info.name == "DCENT_OS am2-s19pro"

    manifest = json.loads(Path(result.manifest_path).read_text())
    assert manifest["schema"] == MANIFEST_SCHEMA
    assert manifest["source_lineage"] == "exact-held-third-party-xilinx-sd-installer"
    assert manifest["experimental_external_media_write_authorized"] is True
    assert manifest["vendor_nand_execution_authorized"] is False
    assert manifest["persistent_storage_write_authorized"] is False
    assert manifest["cold_boot_witnessed"] is False
    assert manifest["ramdisk_provenance_verified"] is False
    assert manifest["external_media_policy_contract_verified"] is False
    assert "stale" in manifest["detached_signature_state"]
    assert Path(result.sha256_path).read_text().split()[0] == result.output_image_sha256


def test_stale_output_is_refused_in_plan_and_preserved(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    output = tmp_path / "stale.img"
    output.write_bytes(b"operator-data")

    with pytest.raises(Am2XilinxDcentMediaError, match="stale output"):
        prepare_am2_xilinx_dcent_media(
            "am2-xil-s19pro", S19PRO_SOURCE, payload, output
        )

    assert output.read_bytes() == b"operator-data"


def test_payload_target_mismatch_is_refused(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path, "am2-s19j")
    with pytest.raises(Am2XilinxDcentMediaError, match="manifest build_target mismatch"):
        prepare_am2_xilinx_dcent_media(
            "am2-xil-s19pro", S19PRO_SOURCE, payload, tmp_path / "wrong.img"
        )


def test_payload_target_override_cannot_relabel_profile(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    with pytest.raises(Am2XilinxDcentMediaError, match="profile-declared"):
        prepare_am2_xilinx_dcent_media(
            "am2-xil-s19pro",
            S19PRO_SOURCE,
            payload,
            tmp_path / "wrong-label.img",
            payload_board_target="am2-s19j",
        )


def test_profile_without_registered_dcent_target_is_refused(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    with pytest.raises(Am2XilinxDcentMediaError, match="no registered DCENT build target"):
        prepare_am2_xilinx_dcent_media(
            "am2-xil-s19-88",
            S19PRO_SOURCE,
            payload,
            tmp_path / "unsupported.img",
        )


def test_missing_and_tampered_producer_manifest_are_refused(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    producer_manifest = Path(f"{payload}.manifest.json")
    original = producer_manifest.read_bytes()
    producer_manifest.unlink()
    with pytest.raises(Am2XilinxDcentMediaError, match="protected input"):
        prepare_am2_xilinx_dcent_media(
            "am2-xil-s19pro", S19PRO_SOURCE, payload, tmp_path / "missing.img"
        )

    producer_manifest.write_bytes(original)
    document = json.loads(original)
    document["build_target"] = "am2-s19j"
    producer_manifest.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(Am2XilinxDcentMediaError, match="manifest build_target mismatch"):
        prepare_am2_xilinx_dcent_media(
            "am2-xil-s19pro", S19PRO_SOURCE, payload, tmp_path / "tampered.img"
        )


def test_execute_requires_exact_hardware_target_binding(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    output = tmp_path / "identity-required.img"
    result = prepare_am2_xilinx_dcent_media(
        "am2-xil-s19pro",
        S19PRO_SOURCE,
        payload,
        output,
        execute=True,
        acknowledge_experimental_boot=True,
    )

    assert result.success is False
    assert result.state == "exact-hardware-target-observation-required"
    assert result.experimental_external_media_write_authorized is False
    assert result.experimental_operator_boot_authorized is False
    assert not output.exists()


def test_ramdisk_validator_rejects_placeholder_arm_binary(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    cpio = gzip.decompress(payload.read_bytes()[64:])
    old = _arm_elf(b"dcentrald")
    assert cpio.count(old) == 1
    malformed = cpio.replace(old, b"not-an-arm-elf".ljust(len(old), b"!"), 1)

    with pytest.raises(Am2XilinxPayloadCodecError, match="ARM32 ELF"):
        validate_dcent_legacy_ramdisk(
            _legacy_from_cpio(malformed), expected_board_target="am2-s19pro"
        )


def test_ramdisk_validator_rejects_pid1_self_hash_mismatch(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    cpio = gzip.decompress(payload.read_bytes()[64:])
    exact = (hashlib.sha256(_arm_elf(b"init")).hexdigest() + "\n").encode()
    assert cpio.count(exact) == 1
    malformed = cpio.replace(exact, b"0" * 64 + b"\n", 1)

    with pytest.raises(Am2XilinxPayloadCodecError, match="self-hash"):
        validate_dcent_legacy_ramdisk(
            _legacy_from_cpio(malformed), expected_board_target="am2-s19pro"
        )


def test_ramdisk_validator_rejects_missing_ephemeral_policy_token(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    cpio = gzip.decompress(payload.read_bytes()[64:])
    token = b"restricted shutdown allowlist active"
    assert cpio.count(token) == 1
    malformed = cpio.replace(token, b"X" * len(token), 1)

    with pytest.raises(Am2XilinxPayloadCodecError, match="policy contract is incomplete"):
        validate_dcent_legacy_ramdisk(
            _legacy_from_cpio(malformed), expected_board_target="am2-s19pro"
        )


@pytest.mark.parametrize(
    ("name", "payload", "error"),
    (
        (
            "etc/init.d/S46evil",
            b"#!/bin/sh\nfw_setenv firmware 2\nubiupdatevol /dev/ubi0_1 /evil\n",
            "exact admitted allowlist",
        ),
        (
            "etc/network/static",
            b"fw_setenv firmware 2\n",
            "root-sourced config",
        ),
        ("dev/mtd0", b"placeholder", "device nodes"),
    ),
)
def test_ramdisk_validator_independently_rejects_init_surface_bypasses(
    tmp_path: Path, name: str, payload: bytes, error: str
) -> None:
    built = _write_payload(tmp_path)
    cpio = gzip.decompress(built.read_bytes()[64:])
    malformed = _insert_before_trailer(cpio, name, payload)

    with pytest.raises(Am2XilinxPayloadCodecError, match=error):
        validate_dcent_legacy_ramdisk(
            _legacy_from_cpio(malformed), expected_board_target="am2-s19pro"
        )


def test_source_as_output_is_refused_without_changing_source(tmp_path: Path) -> None:
    source = tmp_path / "source.img"
    shutil.copyfile(S19PRO_SOURCE, source)
    before = source.read_bytes()
    payload = _write_payload(tmp_path, "am2-s19pro")

    with pytest.raises(Am2XilinxDcentMediaError, match="alias|stale output"):
        prepare_am2_xilinx_dcent_media(
            "am2-xil-s19pro", source, payload, source
        )

    assert source.read_bytes() == before


def test_payload_hardlink_is_refused(tmp_path: Path) -> None:
    payload = _write_payload(tmp_path)
    alias = tmp_path / "payload-alias.uimg"
    try:
        os_link = getattr(Path, "hardlink_to")
        os_link(alias, payload)
    except (AttributeError, OSError):
        pytest.skip("hard links unavailable on this host")

    with pytest.raises(Am2XilinxDcentMediaError, match="one hard link"):
        prepare_am2_xilinx_dcent_media(
            "am2-xil-s19pro", S19PRO_SOURCE, payload, tmp_path / "out.img"
        )
