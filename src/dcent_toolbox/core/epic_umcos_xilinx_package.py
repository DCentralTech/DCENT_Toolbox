# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline inspection of the held ePIC stock Xilinx NAND update ZIP."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path

from .epic_powerplay_swu_package import (
    PowerplaySwuError,
    PowerplaySwuProfile,
    PowerplaySwuZipMember,
    _extract_pinned_swu,
    _read_pinned_source,
    parse_swupdate_container,
)
from .fit_image import FitEmbeddedImageEvidence, inspect_single_role_fit

PRODUCT = "antminer-xilinx-umcos-bms-nand"
COMPATIBILITY = PRODUCT + "-r1"


def _profile(version: str, suffix: str, *, zip_bytes: int, zip_sha256: str, swu_bytes: int,
             swu_crc: int, swu_sha256: str, manifest: str, kernel: str, rootfs: str) -> PowerplaySwuProfile:
    asset = f"powerplay-xilinx-epic-antminer-update-v{version}-{suffix}"
    return PowerplaySwuProfile(
        rail="stock-xilinx", release=version, evidence_target=f"held-epic-umcos-xilinx-v{version}-swu",
        zip_name=asset + ".zip", zip_size_bytes=zip_bytes, zip_sha256=zip_sha256, held_hints=(),
        zip_member=PowerplaySwuZipMember(
            name=asset + ".swu", size_bytes=swu_bytes, crc32=swu_crc, sha256=swu_sha256,
        ),
        payload_sha256={"sw-description": manifest, "kernel.itb": kernel, "rootfs.itb": rootfs},
    )


PROFILES = (
    _profile(
        "1.20.4", "297ddfd7", zip_bytes=35_801_302, swu_bytes=35_801_088, swu_crc=0x38A0D086,
        zip_sha256="e2160aa43132e997c3afd7887cd5ac1ab3bd36eded19cca13ce8bf0600966eeb",
        swu_sha256="d117d3760f8b8d6abcf295fbfad6ddb3d36eb26a49868798e319618c16db58b8",
        manifest="4f8a1e67bd5e44be89fc118b513fb7dee3bf0a421264a31faa61aaaa28a350a4",
        kernel="5c625d1c0146e872636717687abc89e625b70af45dd046bccbe34825cccac0b9",
        rootfs="69025996e340642e737a4d7c3531b10a9796c0419a2adb9842adcfb41b76e51a",
    ),
    _profile(
        "1.22.0", "28830069", zip_bytes=35_955_926, swu_bytes=35_955_712, swu_crc=0xCD2C9B8D,
        zip_sha256="22415942ff2f34eeaebd03ffb4cd830a7dc06e5234675963ab80a2618028fb77",
        swu_sha256="493e80c93327586bca9bdfb968997024c05e31e5edb4e3b0d428e76d72ffce1d",
        manifest="beba5215dcad0113938cfcf2827521d980ee2da795e1a864f4a3146de7ee92c5",
        kernel="109ba40c88c3fec22bef43c5ca0d24c72af023c10cd9e8d8b880b88adc0dc8c5",
        rootfs="8ecde61ef52d9eb0259130e82b0403c879bb528fff4f1ace09107eb4c81de46c",
    ),
    _profile(
        "1.24.0", "f7feb46c", zip_bytes=36_068_566, swu_bytes=36_068_352, swu_crc=0x6BCFD857,
        zip_sha256="95eea05e3b60e6f6e997a24c3b52a3a0d2cd35cdfa236a3bf8f85ef4a4bad871",
        swu_sha256="c3b085611f78db4427f56878b0433eda6f018f975f47a753dc8731d486565517",
        manifest="0cc5e6ebc61c9685d77d15e0fca714fcfd890ee0135a6c85357de2406dcffbc8",
        kernel="47c07fb3668b873814be557bff4de44d5864530aeb6eb0c06cbd5d68284a7026",
        rootfs="f9654ce7b6349f992a98a0623e08a8397541baaa96e7c8f9a92fc7331d036033",
    ),
    _profile(
        "1.28.4", "68fe0042", zip_bytes=36_725_462, swu_bytes=36_725_248, swu_crc=0xB4A10D22,
        zip_sha256="b1407a6191b363040093b9372814b671e32151fb9e109322b7c6d7715f38b476",
        swu_sha256="dc711a1651b338f964b5813abdfdb351ac90b581496498578c7dda62c7f1fbab",
        manifest="cf8ae7d026aaced276addb88bd69e0d6c978df8fb71f2431c35d1fe648edf68a",
        kernel="39fd744ecf668b6a5476237f57d5aef1df518871ee0ec42717091ec64b1e9867",
        rootfs="56132a65ccdd7c47bf38b5a1d9cbf723a38920d2222c182bee139378a4b69262",
    ),
)
_PROFILES_BY_NAME = {profile.zip_name: profile for profile in PROFILES}


@dataclass(frozen=True)
class XilinxUpdateImage:
    filename: str
    fit_sha256: str
    fit_bytes: int
    manifest_device: str
    manifest_offset: int
    embedded_image: FitEmbeddedImageEvidence


@dataclass(frozen=True)
class XilinxUpdateAnalysis:
    profile: str
    release: str
    source_sha256: str
    swu_sha256: str
    images: tuple[XilinxUpdateImage, ...]


def analyze_epic_umcos_xilinx_package(source: Path) -> XilinxUpdateAnalysis:
    """Bind the declared update destinations to the exact held FIT bytes."""
    profile = _PROFILES_BY_NAME.get(source.name)
    if profile is None:
        raise PowerplaySwuError("Source name does not match a held ePIC Xilinx update", "source-name")
    zip_bytes = _read_pinned_source(
        source, profile.zip_name, profile.zip_size_bytes, profile.zip_sha256, keep_bytes=True,
    )
    assert zip_bytes is not None
    swu = parse_swupdate_container(_extract_pinned_swu(zip_bytes, profile))
    members = tuple(member for member in swu.members if member.name != "TRAILER!!!")
    if swu.magic != "070702" or tuple(member.name for member in members) != tuple(profile.payload_sha256):
        raise PowerplaySwuError("Expected the three stock Xilinx CRC-newc members", "xilinx-members")
    if any(member.sha256 != profile.payload_sha256[member.name] for member in members):
        raise PowerplaySwuError("Stock Xilinx SWU member digest differs", "xilinx-member-sha256")

    destinations = (
        ("kernel", "/dev/mtd0", "0x02000000"),
        ("ramdisk", "/dev/mtd1", "0x0"),
    )
    manifest_images = [
        {"filename": member.name, "sha256": member.sha256, "type": "flash", "device": device, "offset": offset}
        for member, (_, device, offset) in zip(members[1:], destinations)
    ]
    manifest = json.loads(swu.payload("sw-description"))
    if manifest != {"software": {
        "version": profile.release,
        PRODUCT: {"version": profile.release, "hardware-compatibility": [COMPATIBILITY], "images": manifest_images},
    }}:
        raise PowerplaySwuError("Stock Xilinx updater manifest differs", "xilinx-manifest")

    images = tuple(
        XilinxUpdateImage(
            filename=member.name, fit_sha256=member.sha256, fit_bytes=member.size_bytes,
            manifest_device=device, manifest_offset=int(offset, 16),
            embedded_image=inspect_single_role_fit(swu.payload(member.name), role),
        )
        for member, (role, device, offset) in zip(members[1:], destinations)
    )
    return XilinxUpdateAnalysis(profile.evidence_target, profile.release, profile.zip_sha256,
                                profile.zip_member.sha256, images)
