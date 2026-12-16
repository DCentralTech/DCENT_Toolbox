# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Exact S21-family archive profiles for offline inspection and vendor recovery.

The original archive's own three outer burn inputs are indivisible. In the
T21 and S21 Pro kits the outer loader differs from the image pack's embedded
burn loader; both identities are explicit here, without replacing either.
These inputs restore stock and automatically reboot. They contain no DCENT_OS
payload and establish no physical-board, mining or installed-stock SSH proof.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
from pathlib import Path
import stat
import zipfile


@dataclass(frozen=True)
class StockRecoveryProfile:
    target: str
    key: str
    relative_path: str
    archive_bytes: int
    archive_sha256: str
    root: str
    alignment: int
    members: tuple[tuple[str, int, str], ...]
    embedded_loader_sha256: str


_PREFIX = "research/firmware-archive/vnish-farm-2026-05-01/stock/x21/"
_INI = ("aml_sdc_burn.ini", 602, "23026acac61ff4144e0e70521a91f7d527fd3bb8c31d22efce980900ebf2c5f0")
_NEW_LOADER = ("aml_sdc_burn.UBOOT.ENC", 818688,
               "3f97b14c19aafba6e708683f537e63f357adca0e004634deac056dc6e4daa631")
PROFILES = (
    StockRecoveryProfile(
        "am3-s21", "bitmain-s21-aml-stock-recovery-53e72bb4",
        _PREFIX + "s21/unlock_S21_aml.zip", 25699253,
        "53e72bb4083c66103f27c93c2a553a5486619e9945dab0d27ef25d81ea4f5ac8",
        "unlock_S21_aml/", 8,
        (_INI, ("aml_sdc_burn.UBOOT.ENC", 818688,
                "1743104b76a64c0e9d549ed65c752d92f9deb11788878fdb8bb88aac0c1ba7d1"),
         ("aml_upgrade_package_enc.img", 25352376,
          "d1311315a4b48628e6ec47766626fbfcb71e3d559c437868f3885dd9dc118560")),
        "1743104b76a64c0e9d549ed65c752d92f9deb11788878fdb8bb88aac0c1ba7d1",
    ),
    StockRecoveryProfile(
        "am3-t21", "bitmain-t21-aml-stock-recovery-6abb642d",
        _PREFIX + "t21/unlock_T21_aml.zip", 25685615,
        "6abb642df4a352a8d293399c7d17b91c9416c0501d3f359177f4e8497632a74a",
        "unlock_T21_aml/", 4,
        (_INI, _NEW_LOADER, ("aml_upgrade_package_enc.img", 25340080,
         "257889dde2fa5da4992ef7c4a6b63c8172e2d77024f2b73b610deb9326662d21")),
        "8636973c57da9d5585e0e17db06e38f5e66d950298a13184283fd9bbcbf2df72",
    ),
    StockRecoveryProfile(
        "am3-s21pro", "bitmain-s21pro-aml-stock-recovery-84954bb6",
        _PREFIX + "S21pro/S21Pro_AML.zip", 26507390,
        "84954bb62b4644446ed1bcd51315879c44d1bac0e82bc8d2df1b3034298b273b",
        "S21_pro_AML\u2510\u00bf\u2566\u00f3\u2591\u207f/", 8,
        (_INI, _NEW_LOADER, ("aml_upgrade_package_enc.img", 26169528,
         "3f22960b1a34a1b1589ee787ce481bd4f958f88b07b58d185b1d0ee61cb6b913")),
        "ebb8bd20dd858af502f8dc86209d9e5fe63b6ac7da331021ba2af2d640cefaeb",
    ),
)
T21_OEM_PROFILE = StockRecoveryProfile(
    "am3-t21", "bitmain-t21-aml-oem-20240328-6bb0d805",
    _PREFIX + "t21/t21-flash-card-aml.zip", 25678678,
    "6bb0d80519a505f3d3fe1936d8ddbbeaef8ef798152d16aedb477f88188e448d",
    "aml卡刷包/", 8,
    (_INI, _NEW_LOADER, ("aml_upgrade_package_enc.img", 25340088,
     "5ae435a2d6b4e54245482d671fd39fd620dc357c6fe165c69fa6b3f4dc0d7e0b")),
    "8636973c57da9d5585e0e17db06e38f5e66d950298a13184283fd9bbcbf2df72",
)


def profile_for_target(target: str) -> StockRecoveryProfile:
    """Return the default corpus archive for an exact target."""
    from dcent_toolbox.core.amlogic_stock_sd import AmlogicStockSdError

    for profile in PROFILES:
        if profile.target == target:
            return profile
    raise AmlogicStockSdError("no exact registered stock recovery tuple for target")


def admit_stock_recovery(source: Path, target: str) -> tuple[dict, dict[str, bytes]]:
    from dcent_toolbox.core import amlogic_stock_sd as stock

    candidates = tuple(profile for profile in (*PROFILES, T21_OEM_PROFILE) if profile.target == target)
    if not candidates:
        raise stock.AmlogicStockSdError("no exact registered stock recovery tuple for target")
    raw = stock._regular(Path(source), max(profile.archive_bytes for profile in candidates))
    digest = hashlib.sha256(raw).hexdigest()
    profile = next((item for item in candidates if (len(raw), digest) == (item.archive_bytes, item.archive_sha256)), None)
    if profile is None:
        raise stock.AmlogicStockSdError("target's exact stock recovery archive size/SHA256 differs")
    expected = {profile.root + name: (size, digest) for name, size, digest in profile.members}
    payloads = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()
            names = [item.filename for item in infos]
            if len(names) != len(set(names)) or set(names) != {profile.root, *expected}:
                raise stock.AmlogicStockSdError("target stock ZIP member closure differs")
            for item in infos:
                if item.filename == profile.root:
                    if not item.is_dir() or item.file_size:
                        raise stock.AmlogicStockSdError("invalid target stock root directory")
                    continue
                count, digest = expected[item.filename]
                if (item.is_dir() or item.flag_bits & 1 or item.file_size != count
                        or stat.S_IFMT(item.external_attr >> 16) not in (0, stat.S_IFREG)):
                    raise stock.AmlogicStockSdError("target stock member type/size differs")
                with archive.open(item) as member:
                    body = member.read(count + 1)
                if len(body) != count or hashlib.sha256(body).hexdigest() != digest:
                    raise stock.AmlogicStockSdError("target stock member bytes differ")
                payloads[item.filename[len(profile.root):]] = body
    except (zipfile.BadZipFile, RuntimeError) as error:
        raise stock.AmlogicStockSdError("target stock ZIP integrity failed") from error
    pack = stock.inspect_image_pack(payloads["aml_upgrade_package_enc.img"], expected_alignment=profile.alignment)
    embedded_loader = pack["payloads"][("UBOOT.ENC", "aml_sdc_burn")]
    if (hashlib.sha256(embedded_loader).hexdigest() != profile.embedded_loader_sha256
            or hashlib.sha256(pack["payloads"][("ini", "aml_sdc_burn")]).hexdigest()
            != "786e37377baf0e618957e8614c970f0be4ef1da612c7a982e83feefffd0f0def"
            or hashlib.sha256(pack["payloads"][("conf", "platform")]).hexdigest()
            != "15f18fe3868bf36d87569b898172c4544a00a225bef3c29a6aa585b46dc766dc"):
        raise stock.AmlogicStockSdError("target embedded burn loader/INI/platform differs")
    return {
        "schema": "dcent-toolbox.amlogic-stock-vendor-sd/v2",
        "profile": profile.key, "canonical_target": profile.target,
        "source_sha256": profile.archive_sha256, "bundle_complete": True,
        "state": "vendor_burn_inputs_verified", "items": pack["items"], "vendor": "Bitmain",
        "software_build_hint": "Held " + profile.target + " AML stock recovery archive identity",
        "exact_physical_model_proven": False, "bootable_card_produced": False,
        "external_media_write_authorized": False, "vendor_execution_performed": False,
        "device_contact": "none", "network_contact": "none",
        "burn_effects": {"erase_bootloader": True, "erase_flash": True, "automatic_reboot": True},
        "outer_loader_matches_embedded_loader": payloads["aml_sdc_burn.UBOOT.ENC"] == embedded_loader,
        "embedded_loader_sha256": profile.embedded_loader_sha256,
        "image_pack_alignment": profile.alignment,
        "platform_boot_addresses": pack["payloads"][("conf", "platform")].decode("ascii"),
        "burn_configuration_note": "Original outer INI requests full erase and automatic reboot; all three outer inputs are preserved byte-exact.",
    }, payloads
