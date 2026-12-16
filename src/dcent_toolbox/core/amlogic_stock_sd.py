# SPDX-License-Identifier: GPL-3.0-only
"""Exact Bitmain AXG vendor recovery archive analyzer and host materializer.

The archive is complete; software strings identify an S19-XP build. Neither a
shared AXG controller nor that string proves every S19/S21 hashboard target.
Output is the original vendor burn-tool input, never a claimed bootable .img,
an authorized device write, or a replacement for signed DCENT native media.
S19 XP card composition checks the physical model, revision and erase consent
separately in amlogic_sd_burn_card.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import zipfile
import zlib


class AmlogicStockSdError(ValueError):
    pass


@dataclass(frozen=True)
class VendorSdProfile:
    key: str
    archive_size: int
    archive_sha256: str
    members: tuple[tuple[str, int, str], ...]


BITMAIN_AXG_RECOVERY = VendorSdProfile(
    "bitmain-axg-stock-recovery-1f15f0f5", 25534852,
    "1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad",
    (
        ("aml_sdc_burn.ini", 602,
         "a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744"),
        ("aml_sdc_burn.UBOOT.ENC", 818688,
         "5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691"),
        ("aml_upgrade_package_enc.img", 25188536,
         "3279fe28bbec1a23264175515663795f69ec4e68922420673ed5e9fc3d256819"),
    ),
)
_KINDS = (
    ("USB", "DDR"), ("USB", "DDR_ENC"), ("USB", "UBOOT"), ("USB", "UBOOT_ENC"),
    ("PARTITION", "_aml_dtb"), ("VERIFY", "_aml_dtb"), ("UBOOT", "aml_sdc_burn"),
    ("UBOOT.ENC", "aml_sdc_burn"), ("ini", "aml_sdc_burn"), ("PARTITION", "boot"),
    ("VERIFY", "boot"), ("PARTITION", "bootloader"), ("VERIFY", "bootloader"),
    ("conf", "keys"), ("dtb", "meson1"), ("dtb", "meson1_ENC"),
    ("conf", "platform"), ("PARTITION", "recovery"), ("VERIFY", "recovery"),
)


def _regular(path: Path, maximum: int) -> bytes:
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or getattr(before, "st_file_attributes", 0) & 0x400
            or not 0 < before.st_size <= maximum):
        raise AmlogicStockSdError("bounded, singly linked regular source required")
    with path.open("rb") as handle:
        opened = os.fstat(handle.fileno())
        data = handle.read(maximum + 1)
        after = os.fstat(handle.fileno())
    identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
    if (not identity(before) == identity(opened) == identity(after) == identity(path.lstat())
            or len(data) != before.st_size):
        raise AmlogicStockSdError("source changed during bounded read")
    return data


def inspect_image_pack(data: bytes, *, expected_alignment: int = 8) -> dict:
    """Decode the held v2 table; no decompression or vendor code execution."""
    if len(data) < 64:
        raise AmlogicStockSdError("truncated AmlImagePack")
    crc, version, magic, size, alignment, count = struct.unpack_from("<IIIQII", data)
    if (expected_alignment not in (4, 8)
            or (version, magic, size, alignment, count) != (2, 0x27B51956, len(data), expected_alignment, 19)
            or crc != zlib.crc32(data[4:]) ^ 0xFFFFFFFF):
        raise AmlogicStockSdError("AmlImagePack v2 header/CRC differs")
    items = []
    payloads = {}
    for index, expected in enumerate(_KINDS):
        start = 64 + index * 576
        record = data[start:start + 576]
        if len(record) != 576:
            raise AmlogicStockSdError("truncated item table")
        number, kind, reserved, offset, length = struct.unpack_from("<IIQQQ", record)
        try:
            names = tuple(record[a:a + 256].split(b"\0", 1)[0].decode("ascii") for a in (32, 288))
        except UnicodeDecodeError as error:
            raise AmlogicStockSdError("non-ASCII image item") from error
        if (number != index or kind != 0 or reserved != 0 or names != expected
                or offset < 64 + 19 * 576 or offset % alignment or length <= 0
                or offset + length > len(data)):
            raise AmlogicStockSdError("exact image item identity/bounds differ")
        # The held encrypted DT is intentionally referenced twice (items 4/15).
        for previous in items:
            if offset < previous["offset"] + previous["size"] and previous["offset"] < offset + length:
                if not (index == 15 and previous["index"] == 4
                        and (offset, length) == (previous["offset"], previous["size"])):
                    raise AmlogicStockSdError("unexpected overlapping image items")
        payload = data[offset:offset + length]
        payloads[names] = payload
        items.append({"index": index, "type": names[0], "name": names[1],
                      "offset": offset, "size": length, "sha256": hashlib.sha256(payload).hexdigest()})
    return {"items": items, "payloads": payloads}


def _admit(source: Path, *, target: str | None = None) -> tuple[dict, dict[str, bytes]]:
    if target is not None and target != "am3-s19xp":
        from dcent_toolbox.core.amlogic_stock_recovery_profiles import admit_stock_recovery

        return admit_stock_recovery(source, target)
    profile = BITMAIN_AXG_RECOVERY
    raw = _regular(Path(source), profile.archive_size)
    if len(raw) != profile.archive_size or hashlib.sha256(raw).hexdigest() != profile.archive_sha256:
        raise AmlogicStockSdError("unrecognized vendor archive; exact reviewed SHA-256 required")
    expected = {"downgrade/" + name: (size, digest) for name, size, digest in profile.members}
    payloads = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = [item.filename for item in archive.infolist()]
            if len(names) != len(set(names)) or set(names) != {"downgrade/", *expected}:
                raise AmlogicStockSdError("vendor ZIP member closure differs")
            for item in archive.infolist():
                if item.filename == "downgrade/":
                    if not item.is_dir() or item.file_size:
                        raise AmlogicStockSdError("invalid vendor root directory")
                    continue
                size, digest = expected[item.filename]
                mode = item.external_attr >> 16
                if (item.is_dir() or (stat.S_IFMT(mode) not in (0, stat.S_IFREG))
                        or item.flag_bits & 1 or item.file_size != size):
                    raise AmlogicStockSdError("invalid vendor ZIP member type/size")
                data = archive.read(item)
                if hashlib.sha256(data).hexdigest() != digest or data.startswith(b"version https://git-lfs"):
                    raise AmlogicStockSdError("incomplete or altered vendor payload")
                payloads[item.filename.removeprefix("downgrade/")] = data
    except (zipfile.BadZipFile, RuntimeError) as error:
        raise AmlogicStockSdError("vendor archive failed integrity check") from error
    pack = inspect_image_pack(payloads["aml_upgrade_package_enc.img"])
    if (pack["payloads"][("UBOOT.ENC", "aml_sdc_burn")] != payloads["aml_sdc_burn.UBOOT.ENC"]
            or hashlib.sha256(pack["payloads"][("ini", "aml_sdc_burn")]).hexdigest()
            != "786e37377baf0e618957e8614c970f0be4ef1da612c7a982e83feefffd0f0def"):
        raise AmlogicStockSdError("external burn inputs differ from internal image items")
    analysis = {
        "schema": "dcent-toolbox.amlogic-stock-vendor-sd/v1", "profile": profile.key,
        "source_sha256": profile.archive_sha256, "bundle_complete": True,
        "state": "vendor_burn_inputs_verified", "items": pack["items"],
        "vendor": "Bitmain", "software_build_hint": "Antminer S19-XP / BHB56XXX",
        "exact_physical_model_proven": False, "bootable_card_produced": False,
        "external_media_write_authorized": False, "vendor_execution_performed": False,
        "device_contact": "none", "network_contact": "none",
        "burn_effects": {"erase_bootloader": True, "erase_flash": True, "automatic_reboot": False},
        "burn_configuration_note": (
            "The outer INI selects aml_upgrade_package_enc.img; the internal INI uses "
            "aml_upgrade_package.img. Both held recipes request erase=1 and reboot=0. "
            "Keep the outer INI and all encrypted payloads byte-exact."
        ),
        "owner_next_step": (
            "Retain the unit-specific verified backup. Match this vendor image to the exact "
            "controller and hashboard revision using vendor recovery documentation before "
            "using the vendor SD-card maker. These extracted files alone are not a bootable card. "
            "An interrupted burn requires the same exact vendor recovery route; do not boot "
            "a sibling model image or claim stock restoration from network reachability."
        ),
    }
    return analysis, payloads


def analyze_amlogic_stock_sd(source: Path) -> dict:
    return _admit(source)[0]


def read_verified_stock_loader(source: Path) -> bytes:
    """Read the exact public loader object after existing full stock admission.

    This does not qualify another model or grant boot/install authority.
    """
    _analysis, payloads = _admit(Path(source))
    return payloads["aml_sdc_burn.UBOOT.ENC"]


def materialize_amlogic_stock_sd(source: Path, output: Path, *, confirmed: bool = False) -> dict:
    analysis, payloads = _admit(source)
    if not confirmed:
        return {**analysis, "state": "vendor_inputs_verified_plan", "output_created": False}
    output = Path(output)
    # New ordinary host directory only. Refuse existing destinations and linked
    # parent chains; no mounted medium/device selection exists in this API.
    parent = output.parent
    for item in (parent, *parent.parents):
        value = item.lstat()
        if not stat.S_ISDIR(value.st_mode) or getattr(value, "st_file_attributes", 0) & 0x400:
            raise AmlogicStockSdError("linked or non-directory output parent")
    output.mkdir(mode=0o700)
    for name, data in payloads.items():
        path = output / name
        with path.open("xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if _regular(path, len(data)) != data:
            raise AmlogicStockSdError("materialized vendor bytes failed independent readback")
    result = {**analysis, "state": "vendor_burn_inputs_materialized", "output_created": True,
              "output_directory": str(output)}
    with (output / "dcent-vendor-inputs.json").open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    return result
