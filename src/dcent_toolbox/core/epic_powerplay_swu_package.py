# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Host-only decoder of the held ePIC powerplay SWUpdate A/B eMMC rail.

The ePIC "powerplay-antminer" update packages target ePIC's own UMC board
(STM32MP153A, SOM+carrier, Buildroot) -- a sibling of the Braiins BCB100
STM32MP157C board inside one SoC family class, *not* the same board (see
internal development notes). This
module decodes the vendor's frozen update contract as family-class
evidence for a future DCENT stm32mp15 rail; it registers nothing.

The contract, proven from the held bytes of v1.24.0 (acquired 2026-08-25)
and the three v1.28.4 update assets (acquired 2026-11-05):

* the distribution ZIP carries exactly one STORED ``.swu`` member;
* the ``.swu`` is a CRC-newc (``070702``) CPIO padded to a 512-byte
  boundary whose members are exactly ``sw-description``,
  ``rootfs.ext2.gz``, ``fip.bin``, ``tf-a.stm32``,
  ``emmc_post_install_script.sh`` and ``emmc_pre_install_script.sh``;
* ``sw-description`` is board-neutral JSON (no product key, no
  ``hardware-compatibility``) with an embedded Lua ``select_device`` hook
  that reads the booted root mount, inverts rootfs partition 2<->3, and
  substitutes ``:blknum:``/``:partnum:`` placeholders into each image's
  device template;
* the manifest pins NOTHING: zero ``sha256`` fields, no ``ivt`` fields,
  no ``sw-description.sig`` member, and a ``version`` frozen at
  ``"0.1.0"`` that never tracks the shipped release version;
* ``tf-a.stm32`` is written to eMMC boot0 AND boot1, ``fip.bin`` to
  partition p1, and the zlib-compressed rootfs to the *inactive* A/B
  partition -- the A/B mechanics (``sw-description`` + both emmc scripts)
  are byte-identical from v1.24.0 through all three v1.28.4 variants.

The v1.28.4 SD-recovery asset materializes the same A/B slot inventory as
a GPT image (fsbl1/fsbl2 512K + fip 2M + rootfs/rootfs2 256M, exactly one
bootable rootfs); its header layout is decoded here as corroborating
evidence, streaming only the header sectors.

This module parses local regular-file bytes, never extracts or
materializes members, never executes the retained scripts, never contacts
a device or network, and never authorizes a write, flash, reboot, install
or recovery.  The planner it exposes is analysis-only: it computes the
logical A/B slot assignment the vendor contract implies and refuses to
resolve concrete device paths or execution.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
from typing import Any, Final, Optional
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo

__all__ = [
    "FROZEN_AB_MECHANICS_SHA256",
    "FROZEN_AB_MECHANICS_SINCE",
    "POWERPLAY_MEMBER_ORDER",
    "POWERPLAY_V1240_ANTMINER",
    "POWERPLAY_V1284_ANTMINER",
    "POWERPLAY_V1284_DUAL",
    "POWERPLAY_V1284_LEGACY_S19",
    "POWERPLAY_V1284_SDRECOVERY",
    "PowerplayGptPartition",
    "PowerplayImageEntry",
    "PowerplayScriptEntry",
    "PowerplaySwDescription",
    "PowerplaySwuAnalysis",
    "PowerplaySwuError",
    "PowerplaySwuProfile",
    "PowerplaySwuZipMember",
    "SdRecoveryGptLayout",
    "SwupdateApplyPlan",
    "SwupdateCpioMember",
    "SwupdateContainer",
    "SwupdatePlannedWrite",
    "analyze_powerplay_sdrecovery",
    "analyze_powerplay_swu",
    "held_powerplay_zip",
    "join_powerplay_members",
    "parse_powerplay_sw_description",
    "parse_swupdate_container",
    "plan_swupdate_apply",
    "read_held_swu_bytes",
]


MAX_SWU_BYTES: Final = 64 * 1024 * 1024
MAX_UPDATE_ZIP_BYTES: Final = 96 * 1024 * 1024
MAX_SDRECOVERY_MEMBER_BYTES: Final = 1024 * 1024 * 1024
MAX_GPT_READ_BYTES: Final = 64 * 1024
MAX_CPIO_MEMBERS: Final = 16
MAX_CPIO_NAME_BYTES: Final = 128
MAX_IMAGES: Final = 16
MAX_SCRIPTS: Final = 8
_CPIO_HEADER_SIZE: Final = 110
_CPIO_MAGIC_NEWC: Final = b"070701"
_CPIO_MAGIC_CRC: Final = b"070702"
_CPIO_TRAILER_NAME: Final = "TRAILER!!!"
_HEX_UPPER: Final = frozenset(b"0123456789ABCDEF")
_SECTOR_BYTES: Final = 512

#: The A/B mechanics are frozen since the v1.24.0 build (mtime 2026-08-05).
FROZEN_AB_MECHANICS_SINCE: Final = "2026-08-05"

#: Byte-identical across v1.24.0 and every v1.28.4 variant held.
FROZEN_AB_MECHANICS_SHA256: Final = {
    "sw-description": "c51f031157852a23458e728e45fa39c8fd4da85f20a0e4daecc82f0b9fd586b3",
    "emmc_pre_install_script.sh": (
        "9fee778d887d13920f7c64ccf5a513d8ce8dd24197e8fa28d58ce5c080066b31"
    ),
    "emmc_post_install_script.sh": (
        "cc0e5d1f3af3cffc8302a1606b6cf7e94f74ebf14ed95e39f44b6dd78e7916c0"
    ),
}

#: Member order shared by every held powerplay update .swu (trailer excluded).
POWERPLAY_MEMBER_ORDER: Final = (
    "sw-description",
    "rootfs.ext2.gz",
    "fip.bin",
    "tf-a.stm32",
    "emmc_post_install_script.sh",
    "emmc_pre_install_script.sh",
)

_V1240_ACQ_DIR: Final = "research/firmware-archive/epic-umcos/v1.24.0"
_V1284_ACQ_DIR: Final = "/var/tmp/dcent-epic-acq-20261105/downloads"


class PowerplaySwuError(ValueError):
    """A named fail-closed refusal of the powerplay SWU decoder."""

    def __init__(self, message: str, refusal: str) -> None:
        super().__init__(f"{message} [refusal: {refusal}]")
        self.refusal = refusal
        self.message = message


def raise_if(condition: bool, message: str, refusal: str) -> None:
    if condition:
        raise PowerplaySwuError(message, refusal)


# ---------------------------------------------------------------------------
# Typed evidence records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PowerplaySwuZipMember:
    """Exact identity of the single STORED .swu member inside the ZIP."""

    name: str
    size_bytes: int
    crc32: int
    sha256: str


@dataclass(frozen=True)
class SwupdateCpioMember:
    """Exact member identity and geometry."""

    index: int
    header_offset: int
    data_offset: int
    name: str
    inode: int
    mode: int
    uid: int
    gid: int
    nlink: int
    mtime: int
    size_bytes: int
    device_major: int
    device_minor: int
    checksum: int
    sha256: str


@dataclass(frozen=True)
class SwupdateContainer:
    """Decoded CPIO container: members, payloads, and pad geometry."""

    magic: str
    members: tuple[SwupdateCpioMember, ...]
    tail_zero_bytes: int
    total_bytes: int
    _payload_bytes: tuple[bytes, ...] = ()

    def payload(self, name: str) -> bytes:
        """Return the in-memory payload of one member (never materialized)."""

        member = self.member(name)
        raise_if(member is None, f"unknown CPIO member: {name}", "unknown-member")
        assert member is not None  # narrowed by raise_if above
        return self._payload_bytes[member.index]

    def member(self, name: str) -> Optional[SwupdateCpioMember]:
        for member in self.members:
            if member.name == name:
                return member
        return None

    @property
    def member_names(self) -> tuple[str, ...]:
        return tuple(member.name for member in self.members)

    def member_sha256(self) -> dict[str, str]:
        return {
            member.name: member.sha256
            for member in self.members
            if member.name != _CPIO_TRAILER_NAME
        }


@dataclass(frozen=True)
class SlotInversionLaw:
    """The decoded Lua slot-inversion law of ``select_device``.

    ADV-S20-06: the law is lawful only when the decode PROVED that the
    inversion branch's variable and the value actually substituted into
    ``:partnum:`` are one and the same Lua local (the recorded verified
    pair).  A branch that claims one law while the gsub writes another
    value is refused at parse; the planner separately refuses a law whose
    pair was never verified, so the slot assignment can only ever be
    derived from the verified pair.
    """

    booted_partition_a: str
    booted_partition_b: str
    written_partition_when_booted_a: str
    written_partition_when_booted_b: str
    #: The Lua local the inversion branch mutates (decoded, then verified).
    inversion_variable: str = ""
    #: The Lua local actually substituted into ``:partnum:`` by the script.
    partnum_gsub_argument: str = ""

    @property
    def gsub_binding_verified(self) -> bool:
        """True only when branch variable == the ``:partnum:`` gsub argument."""

        return bool(self.inversion_variable) and (
            self.inversion_variable == self.partnum_gsub_argument
        )

    def invert(self, booted_partition: str) -> str:
        """Apply the decoded inversion; anything else is a named refusal."""

        if booted_partition == self.booted_partition_a:
            return self.written_partition_when_booted_a
        if booted_partition == self.booted_partition_b:
            return self.written_partition_when_booted_b
        raise PowerplaySwuError(
            "select_device refuses roots outside the decoded A/B pair "
            f"({'/'.join((self.booted_partition_a, self.booted_partition_b))})",
            "slot-inversion-requires-rootfs-a-or-b-slot",
        )


@dataclass(frozen=True)
class PowerplayImageEntry:
    """One decoded ``images[]`` entry of the powerplay sw-description."""

    filename: str
    device_template: str
    hook: str
    compressed: Optional[str]
    sha256: Optional[str]
    ivt: Optional[str]


@dataclass(frozen=True)
class PowerplayScriptEntry:
    """One decoded ``scripts[]`` entry of the powerplay sw-description."""

    filename: str
    script_type: str
    sha256: Optional[str]


@dataclass(frozen=True)
class PowerplaySwDescription:
    """The decoded board-neutral powerplay SWUpdate contract."""

    version: str
    reboot: bool
    embedded_script_sha256: str
    inversion: SlotInversionLaw
    images: tuple[PowerplayImageEntry, ...]
    scripts: tuple[PowerplayScriptEntry, ...]

    @property
    def sha256_pin_count(self) -> int:
        return sum(1 for image in self.images if image.sha256 is not None) + sum(
            1 for script in self.scripts if script.sha256 is not None
        )

    @property
    def ivt_pin_count(self) -> int:
        return sum(1 for image in self.images if image.ivt is not None)

    @property
    def referenced_filenames(self) -> tuple[str, ...]:
        names: list[str] = []
        for image in self.images:
            if image.filename not in names:
                names.append(image.filename)
        for script in self.scripts:
            if script.filename not in names:
                names.append(script.filename)
        return tuple(names)


@dataclass(frozen=True)
class PowerplaySwuProfile:
    """Pinned identity of one held powerplay update asset."""

    rail: str
    release: str
    evidence_target: str
    zip_name: str
    zip_size_bytes: int
    zip_sha256: str
    zip_member: PowerplaySwuZipMember
    held_hints: tuple[str, ...]
    payload_sha256: dict[str, str]


def _update_profile(
    rail: str,
    release: str,
    zip_name: str,
    zip_size: int,
    zip_sha: str,
    member_name: str,
    member_size: int,
    member_crc: int,
    member_sha: str,
    hints: tuple[str, ...],
    payloads: dict[str, str],
) -> PowerplaySwuProfile:
    return PowerplaySwuProfile(
        rail=rail,
        release=release,
        evidence_target=f"held-epic-powerplay-{rail}-{release}-swu",
        zip_name=zip_name,
        zip_size_bytes=zip_size,
        zip_sha256=zip_sha,
        zip_member=PowerplaySwuZipMember(
            name=member_name,
            size_bytes=member_size,
            crc32=member_crc,
            sha256=member_sha,
        ),
        held_hints=hints,
        payload_sha256={
            **FROZEN_AB_MECHANICS_SHA256,
            **payloads,
        },
    )


POWERPLAY_V1240_ANTMINER: Final = _update_profile(
    rail="antminer",
    release="v1.24.0",
    zip_name="powerplay-antminer-update-v1.24.0-f7feb46c.zip",
    zip_size=43_831_998,
    zip_sha="833784cf9d00a905264798a6293665ab394a9fa4f3577be9bbb309080d5acab4",
    member_name="powerplay-antminer-update-v1.24.0-f7feb46c.swu",
    member_size=43_831_808,
    member_crc=0x15582A32,
    member_sha="c209a02a8fac7d75bbf2374e9143f1f97f95147ef4a9bbfd16a4b88ea6252b73",
    hints=(f"{_V1240_ACQ_DIR}/powerplay-antminer-update-v1.24.0-f7feb46c.zip",),
    payloads={
        "tf-a.stm32": "4285968e514e4bb61b1267695c1f08c3461e48ed74ad85b32e69d610c121a8f4",
        "fip.bin": "3397916fed1cb459f2de6e3bf886606bd5dca0997348f5a662afdfa21e6751f0",
        "rootfs.ext2.gz": "269e464d1c84787591532cea8af84bc2089725457151ac9814d06f71489d3324",
    },
)

POWERPLAY_V1284_ANTMINER: Final = _update_profile(
    rail="antminer",
    release="v1.28.4",
    zip_name="powerplay-antminer-update-v1.28.4.zip",
    zip_size=44_444_350,
    zip_sha="d86bdd2371c324c694fd719e663f1339f6ae567ba9e81feea54952f56c85f003",
    member_name="powerplay-antminer-update-v1.28.4-68fe0042.swu",
    member_size=44_444_160,
    member_crc=0x7077F954,
    member_sha="6e79e3f5e24539ef2e902689510196d6bed52230330a92f7ae8744034671a001",
    hints=(f"{_V1284_ACQ_DIR}/powerplay-antminer-update-v1.28.4.zip",),
    payloads={
        "tf-a.stm32": "418193e4e69ed46dbd66c9e4416595422b4f20fd58a12dbbd8d0b409187c9901",
        "fip.bin": "1e52a341122d3679c32df86425673328fe248ca4733423799213366ace90cb34",
        "rootfs.ext2.gz": "94f7a1629cd592d3be3900beb746a4ddd9ab1a6671857205031dae9091909e87",
    },
)

POWERPLAY_V1284_LEGACY_S19: Final = _update_profile(
    rail="legacy-s19",
    release="v1.28.4",
    zip_name="powerplay-antminer-legacy-s19-update-v1.28.4.zip",
    zip_size=43_827_412,
    zip_sha="b26fb436fba391aa4a44e861417e15a20547f47b889230b7029fee628b2a45d7",
    member_name="powerplay-antminer-legacy-s19-update-v1.28.4-f3666758.swu",
    member_size=43_827_200,
    member_crc=0x7D1C9B90,
    member_sha="0ca08da562460454e29697897e26119476382485ac90562e77934a390c796e73",
    hints=(f"{_V1284_ACQ_DIR}/powerplay-antminer-legacy-s19-update-v1.28.4.zip",),
    payloads={
        "tf-a.stm32": "2f9310de6b03b4aa619fe898399a0cdbfe25de9cbe2028ce3bba4306662b5e68",
        "fip.bin": "3234fd594da793b153fa73e5094a75baef075b5d2faf70b914fc24958ee79aa9",
        "rootfs.ext2.gz": "8f7b4092237212a3c53d65d5357b114ad90c54c897c1a66ff977bbf10cfa3508",
    },
)

POWERPLAY_V1284_DUAL: Final = _update_profile(
    rail="dual",
    release="v1.28.4",
    zip_name="powerplay-dual-antminer-update-v1.28.4.zip",
    zip_size=44_445_896,
    zip_sha="fa66d9d1a26b72eda4d02b1b2ed51f463da204286997db420b70421032374cb5",
    member_name="powerplay-dual-antminer-update-v1.28.4-68fe0042.swu",
    member_size=44_445_696,
    member_crc=0x7D5E1F21,
    member_sha="453028d749eacbb951286d1adccc0c82ff8a220e31e209ff20e8bd6048f5400b",
    hints=(f"{_V1284_ACQ_DIR}/powerplay-dual-antminer-update-v1.28.4.zip",),
    payloads={
        "tf-a.stm32": "9602c0ab51dbb1d69d5ccdc694be4c7b7cee23fbc11b0175a8338c2cfbd1af7c",
        "fip.bin": "a3a710aafbf3bfcdaa05a63e4fa1c5451fb11ed7dc08efd9dd10134632c9398d",
        "rootfs.ext2.gz": "7274f9c364f2042a7d71c0761f5b647223ac3db95d72d42681b091df73386ec6",
    },
)


@dataclass(frozen=True)
class PowerplaySdRecoveryProfile:
    """Pinned identity of the held v1.28.4 whole-image SD recovery asset."""

    rail: str = "antminer"
    release: str = "v1.28.4"
    zip_name: str = "powerplay-antminer-sdrecovery-v1.28.4.zip"
    zip_size_bytes: int = 540_053_702
    zip_sha256: str = "7736a99f14398cf8a6b07d0867fd363667b2407419b0d1b95f0e9281e7839c62"
    member_name: str = "powerplay-antminer-sdrecovery-v1.28.4-68fe0042.img"
    member_size_bytes: int = 540_053_504
    member_crc32: int = 0xF3AFF886
    member_sha256: str = "b22ae11e1e35a0299e858cad3b20bc13f69e0c55c9b92b0e536b4fe5a94418b2"
    held_hints: tuple[str, ...] = (
        f"{_V1284_ACQ_DIR}/powerplay-antminer-sdrecovery-v1.28.4.zip",
    )


POWERPLAY_V1284_SDRECOVERY: Final = PowerplaySdRecoveryProfile()


# ---------------------------------------------------------------------------
# Layer 1 -- strict bounded CPIO container parser
# ---------------------------------------------------------------------------


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _hex_field(raw: bytes, label: str) -> int:
    if len(raw) != 8 or any(byte not in _HEX_UPPER for byte in raw):
        raise PowerplaySwuError(
            f"CPIO {label} is not canonical uppercase hex", "cpio-header-field"
        )
    return int(raw, 16)


def parse_swupdate_container(
    data: bytes, *, max_bytes: int = MAX_SWU_BYTES
) -> SwupdateContainer:
    """Parse a SWUpdate CPIO container strictly, in memory.

    Bounded sizes, canonical headers, NUL-terminated flat member names,
    0644 regular members, zero alignment padding, enforced CRC-newc
    checksums, a required trailer, and a zero tail that pads the archive
    to a 512-byte boundary.  Unknown shapes fail closed with named
    refusals.
    """

    raise_if(
        not data or len(data) > max_bytes,
        f"CPIO container must be 1..{max_bytes} bytes",
        "container-too-large",
    )
    raise_if(
        len(data) % _SECTOR_BYTES != 0,
        "CPIO container is not padded to a 512-byte boundary",
        "cpio-tail",
    )

    members: list[SwupdateCpioMember] = []
    payloads: list[bytes] = []
    names: set[str] = set()
    offset = 0
    trailer_seen = False
    magic = _CPIO_MAGIC_CRC

    for index in range(MAX_CPIO_MEMBERS):
        if offset + _CPIO_HEADER_SIZE > len(data):
            raise PowerplaySwuError("CPIO header is truncated", "cpio-header-truncated")
        header = data[offset : offset + _CPIO_HEADER_SIZE]
        if header[:6] == _CPIO_MAGIC_CRC:
            magic = _CPIO_MAGIC_CRC
        elif header[:6] == _CPIO_MAGIC_NEWC:
            magic = _CPIO_MAGIC_NEWC
        else:
            raise PowerplaySwuError(
                "CPIO member must use newc (070701) or CRC-newc (070702) magic",
                "cpio-magic",
            )
        fields = [
            _hex_field(header[6 + i * 8 : 14 + i * 8], "header field") for i in range(13)
        ]
        (
            inode,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            size,
            device_major,
            device_minor,
            rdevice_major,
            rdevice_minor,
            name_size,
            checksum,
        ) = fields
        if rdevice_major != 0 or rdevice_minor != 0:
            raise PowerplaySwuError(
                "CPIO special-device metadata is not admitted", "cpio-special-device"
            )
        raise_if(
            not 1 < name_size <= MAX_CPIO_NAME_BYTES,
            "CPIO name size is out of bounds",
            "cpio-name-size",
        )
        name_end = offset + _CPIO_HEADER_SIZE + name_size
        raise_if(name_end > len(data), "CPIO name is truncated", "cpio-name-truncated")
        raw_name = data[offset + _CPIO_HEADER_SIZE : name_end]
        if raw_name[-1:] != b"\0" or b"\0" in raw_name[:-1]:
            raise PowerplaySwuError(
                "CPIO member name is not canonical NUL-terminated", "cpio-name-canonical"
            )
        try:
            name = raw_name[:-1].decode("ascii")
        except UnicodeDecodeError as exc:
            raise PowerplaySwuError(
                "CPIO member name is not ASCII", "cpio-name-canonical"
            ) from exc
        raise_if(
            not name
            or name != Path(name).name
            or "/" in name
            or "\\" in name
            or ":" in name
            or name in {".", ".."},
            f"CPIO member name is not a flat basename: {name!r}",
            "cpio-member-name",
        )

        if name == _CPIO_TRAILER_NAME:
            raise_if(
                size != 0 or name_size != 11 or mode != 0,
                "CPIO trailer geometry is not exact",
                "cpio-trailer",
            )
            members.append(
                SwupdateCpioMember(
                    index=index,
                    header_offset=offset,
                    data_offset=_align4(name_end),
                    name=name,
                    inode=inode,
                    mode=mode,
                    uid=uid,
                    gid=gid,
                    nlink=nlink,
                    mtime=mtime,
                    size_bytes=0,
                    device_major=device_major,
                    device_minor=device_minor,
                    checksum=checksum,
                    sha256=hashlib.sha256(b"").hexdigest(),
                )
            )
            offset = _align4(name_end)
            trailer_seen = True
            break

        raise_if(
            name in names, f"CPIO duplicate member name: {name!r}", "cpio-member-name"
        )
        raise_if(
            not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o644,
            f"CPIO member is not a 0644 regular file: {name!r}",
            "cpio-member-mode",
        )
        data_offset = _align4(name_end)
        if any(data[name_end:data_offset]):
            raise PowerplaySwuError(
                "CPIO name alignment padding is nonzero", "cpio-name-padding"
            )
        data_end = data_offset + size
        aligned_end = _align4(data_end)
        raise_if(
            size > max_bytes or data_end > len(data) or aligned_end > len(data),
            "CPIO member payload is out of bounds",
            "cpio-payload-oob",
        )
        if any(data[data_end:aligned_end]):
            raise PowerplaySwuError(
                "CPIO data alignment padding is nonzero", "cpio-data-padding"
            )
        payload = data[data_offset:data_end]
        if magic == _CPIO_MAGIC_CRC:
            raise_if(
                sum(payload) & 0xFFFFFFFF != checksum,
                f"CPIO CRC-newc additive checksum mismatch: {name!r}",
                "cpio-checksum",
            )
        else:
            raise_if(
                checksum != 0, "CPIO newc checksum field must be zero", "cpio-checksum"
            )
        names.add(name)
        members.append(
            SwupdateCpioMember(
                index=index,
                header_offset=offset,
                data_offset=data_offset,
                name=name,
                inode=inode,
                mode=mode,
                uid=uid,
                gid=gid,
                nlink=nlink,
                mtime=mtime,
                size_bytes=size,
                device_major=device_major,
                device_minor=device_minor,
                checksum=checksum,
                sha256=hashlib.sha256(payload).hexdigest(),
            )
        )
        payloads.append(payload)
        offset = aligned_end
    else:
        raise PowerplaySwuError(
            "CPIO trailer missing before the member ceiling", "cpio-trailer-missing"
        )

    raise_if(not trailer_seen, "CPIO trailer missing", "cpio-trailer-missing")
    tail = data[offset:]
    raise_if(any(tail), "CPIO archive tail is not the exact zero pad", "cpio-tail")
    raise_if(
        len(tail) >= _SECTOR_BYTES,
        "CPIO zero tail exceeds one 512-byte pad block",
        "cpio-tail",
    )
    raise_if(
        members[0].name != "sw-description",
        "first CPIO member must be sw-description",
        "cpio-first-member",
    )
    return SwupdateContainer(
        magic=magic.decode("ascii"),
        members=tuple(members),
        tail_zero_bytes=len(tail),
        total_bytes=len(data),
        _payload_bytes=tuple(payloads),
    )


# ---------------------------------------------------------------------------
# Layer 2 -- the powerplay sw-description contract decoder
# ---------------------------------------------------------------------------

_ALLOWED_SW_KEYS: Final = {"embedded-script", "version", "reboot", "images", "scripts"}
_ALLOWED_IMAGE_KEYS: Final = {
    "filename",
    "device",
    "hook",
    "compressed",
    "sha256",
    "ivt",
}
_ALLOWED_SCRIPT_KEYS: Final = {"filename", "type", "sha256"}
_ALLOWED_COMPRESSION: Final = {"zlib", "zstd"}
_ALLOWED_SCRIPT_TYPES: Final = {"preinstall", "postinstall"}

# The law decode keys on load-bearing literals (the mountpoint probe, the
# mmcblk match pattern, the exact inversion branch shape, the two device
# placeholders) and stays agnostic about cosmetic local-variable names.
#
# ADV-S20-06: agnostic about NAMES does not mean unbound.  The decode must
# prove the chain -- the boot probe's partition capture, the inversion
# branch variable, and the argument actually substituted into ':partnum:'
# are ONE variable (and the ':blknum:' substitution consumes the probe's
# mmcblk capture) -- because the device's write target is what the GSUB
# substitutes, not what the branch claims.  A mutated script whose branch
# says 2<->3 while the gsub writes a hardcoded literal, the blk device
# variable, or a decoy local would otherwise decode as the held law while
# writing a different slot than the decoded SlotInversionLaw describes.
_LUA_SELECT_DEVICE_DEF: Final = re.compile(r"function\s+select_device\s*\(\s*\w+\s*\)")
_LUA_MOUNTPOINT_PROBE: Final = re.compile(r"execute_command\('mountpoint -n /'\)")
# The probe's captures, bound by name: local <blk>, <part> = ...:match(...)
_LUA_CAPTURE_BIND: Final = re.compile(
    r"local\s+(?P<blk>\w+)\s*,\s*(?P<part>\w+)\s*=\s*"
    r"\w+:match\('/dev/mmcblk\(%d\+\)p\(%d\+\)'\)"
)
_LUA_INVERSION: Final = re.compile(
    r"if\s+(?P<var>\w+)\s*==\s*'(?P<a>\d+)'\s*then\s*\n"
    r"\s*(?P=var)\s*=\s*'(?P<b>\d+)'\s*\n"
    r"\s*elseif\s+(?P=var)\s*==\s*'(?P<c>\d+)'\s*then\s*\n"
    r"\s*(?P=var)\s*=\s*'(?P<d>\d+)'\s*\n"
    r"\s*else\s*\n\s*return\s+false\s*,\s*nil"
)
# Every substitution call, with its FULL argument (a quoted literal like
# '2' matches [^)]* and is then compared by identity, so hardcoded values
# refuse instead of hiding outside \w+).
_LUA_GSUB_BLKNUM: Final = re.compile(r":gsub\(':blknum:',\s*(?P<arg>[^)]*)\)")
_LUA_GSUB_PARTNUM: Final = re.compile(r":gsub\(':partnum:',\s*(?P<arg>[^)]*)\)")

_DEVICE_TEMPLATE: Final = re.compile(r"^/dev/mmcblk:blknum:(?P<slot>[a-z0-9:]+)$")
_FIXED_SLOT_SUFFIXES: Final = frozenset({"boot0", "boot1", "p1"})
_INVERTED_SLOT_SUFFIX: Final = "p:partnum:"


def _decode_image_entry(entry: Any, position: int) -> PowerplayImageEntry:
    raise_if(
        not isinstance(entry, dict),
        f"images[{position}] is not an object",
        "sw-description-shape",
    )
    unknown = sorted(set(entry) - _ALLOWED_IMAGE_KEYS)
    raise_if(
        bool(unknown),
        f"images[{position}] carries unknown fields: {unknown}",
        "unknown-image-field",
    )
    filename = entry.get("filename")
    device = entry.get("device")
    raise_if(
        not isinstance(filename, str) or not filename,
        f"images[{position}].filename must be a non-empty string",
        "sw-description-shape",
    )
    raise_if(
        not isinstance(device, str) or not device,
        f"images[{position}].device must be a non-empty string",
        "sw-description-shape",
    )
    hook = entry.get("hook")
    raise_if(
        hook != "select_device",
        f"images[{position}] must use the select_device hook (got {hook!r})",
        "unknown-image-hook",
    )
    compressed = entry.get("compressed")
    raise_if(
        compressed is not None and compressed not in _ALLOWED_COMPRESSION,
        f"images[{position}] names an unknown compression: {compressed!r}",
        "unknown-compression",
    )
    sha256 = entry.get("sha256")
    ivt = entry.get("ivt")
    for field_name, value in (("sha256", sha256), ("ivt", ivt)):
        raise_if(
            value is not None and not isinstance(value, str),
            f"images[{position}].{field_name} must be a string",
            "sw-description-shape",
        )
    match = _DEVICE_TEMPLATE.match(device)
    suffix = match.group("slot") if match else None
    raise_if(
        suffix is None
        or (suffix not in _FIXED_SLOT_SUFFIXES and suffix != _INVERTED_SLOT_SUFFIX),
        f"images[{position}].device is not a powerplay device template: {device!r}",
        "unknown-device-template",
    )
    return PowerplayImageEntry(
        filename=filename,
        device_template=device,
        hook=hook,
        compressed=compressed,
        sha256=sha256,
        ivt=ivt,
    )


def _decode_inversion(script: str) -> SlotInversionLaw:
    raise_if(
        _LUA_SELECT_DEVICE_DEF.search(script) is None,
        "embedded-script does not define function select_device(img)",
        "unknown-slot-inversion-script",
    )
    raise_if(
        _LUA_MOUNTPOINT_PROBE.search(script) is None,
        "embedded-script does not probe the booted /dev/mmcblkNpN root",
        "unknown-slot-inversion-script",
    )
    capture = _LUA_CAPTURE_BIND.search(script)
    raise_if(
        capture is None,
        "embedded-script does not bind the boot probe's captures "
        "(local <blk>, <part> = ...:match('/dev/mmcblk(%d+)p(%d+)'))",
        "slot-inversion-capture-unbound",
    )
    match = _LUA_INVERSION.search(script)
    raise_if(
        match is None,
        "embedded-script does not carry the exact partition-inversion branch",
        "unknown-slot-inversion-script",
    )
    a, b, c, d = (
        match.group("a"),
        match.group("b"),
        match.group("c"),
        match.group("d"),
    )
    raise_if(
        a != d or b != c or a == b,
        "embedded-script inversion is not a disjoint two-slot swap",
        "unknown-slot-inversion-script",
    )
    raise_if(
        {a, b} != {"2", "3"},
        "slot-inversion pair is not the held rootfs p2/p3 law",
        "unknown-slot-inversion-script",
    )
    # ADV-S20-06: bind the decoded law to what the script actually writes.
    # The device's write target is the value the ':partnum:' gsub
    # substitutes; the branch above only CLAIMS a law.  Refuse the decode
    # unless the branch variable is the probe's partition capture AND every
    # ':partnum:' substitution consumes that same variable (and every
    # ':blknum:' substitution consumes the probe's mmcblk capture) -- a
    # swapped gsub target, a hardcoded literal, or a decoy second gsub
    # must refuse instead of decoding as the held law.
    assert capture is not None and match is not None  # narrowed by raise_if
    var = match.group("var")
    raise_if(
        var != capture.group("part"),
        "the inversion branch mutates a variable other than the boot probe's "
        f"partition capture ({var!r} != {capture.group('part')!r})",
        "slot-inversion-gsub-unbound",
    )
    partnum_args = [
        found.group("arg").strip()
        for found in _LUA_GSUB_PARTNUM.finditer(script)
    ]
    raise_if(
        not partnum_args or any(arg != var for arg in partnum_args),
        "the ':partnum:' substitution does not consume the inversion "
        f"variable {var!r} on every call (observed arguments: {partnum_args}) "
        "-- the script would write a slot the decoded law does not describe",
        "slot-inversion-gsub-unbound",
    )
    blknum_args = [
        found.group("arg").strip()
        for found in _LUA_GSUB_BLKNUM.finditer(script)
    ]
    raise_if(
        not blknum_args
        or any(arg != capture.group("blk") for arg in blknum_args),
        "the ':blknum:' substitution does not consume the boot probe's mmcblk "
        f"capture {capture.group('blk')!r} on every call "
        f"(observed arguments: {blknum_args})",
        "slot-inversion-gsub-unbound",
    )
    return SlotInversionLaw(
        booted_partition_a=a,
        booted_partition_b=b,
        written_partition_when_booted_a=b,
        written_partition_when_booted_b=a,
        inversion_variable=var,
        partnum_gsub_argument=partnum_args[0],
    )


def parse_powerplay_sw_description(data: bytes) -> PowerplaySwDescription:
    """Decode the board-neutral powerplay sw-description strictly.

    Refuses unknown shapes with named refusals: product-scoped manifests
    (the umcos sibling shape), unknown keys, images without the
    select_device hook, unknown hooks, unknown compressions, unknown
    device templates, and any embedded script that is not the exact
    select_device slot-inversion law.  Declared ``sha256``/``ivt`` pins
    are decoded and counted (the held rail declares none).
    """

    try:
        # strict=False: SWUpdate emits the embedded Lua with literal
        # (unescaped) newlines inside the JSON string -- legal to json-c
        # on the device, illegal to strict RFC 8259 parsers.  The held
        # bytes are pinned to that dialect (a strict decode of the real
        # manifest fails; see the test vector).
        document = json.loads(data.decode("utf-8"), strict=False)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PowerplaySwuError(
            f"sw-description is not JSON: {exc}", "sw-description-json"
        ) from exc
    raise_if(
        not isinstance(document, dict) or set(document) != {"software"},
        "sw-description top level must be exactly {'software': ...}",
        "sw-description-top-level",
    )
    software = document["software"]
    raise_if(
        not isinstance(software, dict),
        "sw-description software collection is not an object",
        "sw-description-shape",
    )
    unknown = sorted(set(software) - _ALLOWED_SW_KEYS)
    if "hardware-compatibility" in software:
        raise PowerplaySwuError(
            "product-scoped sw-description (hardware-compatibility) is the umcos "
            "sibling shape, not the board-neutral powerplay shape",
            "product-scoped-sw-description-not-powerplay-shape",
        )
    raise_if(
        bool(unknown),
        f"sw-description carries unknown keys: {unknown}",
        "unknown-sw-description-key",
    )
    missing = sorted(_ALLOWED_SW_KEYS - set(software))
    raise_if(
        bool(missing),
        f"sw-description is missing required keys: {missing}",
        "sw-description-shape",
    )

    version = software["version"]
    raise_if(
        not isinstance(version, str) or not version,
        "sw-description version must be a non-empty string",
        "sw-description-version-type",
    )
    raise_if(
        version != "0.1.0",
        f"sw-description version {version!r} is not the frozen powerplay 0.1.0 "
        "(the manifest version never tracks the shipped release; a different "
        "value is an unknown contract shape)",
        "sw-description-version",
    )
    reboot = software["reboot"]
    raise_if(
        not isinstance(reboot, bool),
        "sw-description reboot must be a boolean",
        "sw-description-reboot-type",
    )
    script = software["embedded-script"]
    raise_if(
        not isinstance(script, str) or not script,
        "sw-description embedded-script must be a non-empty string",
        "sw-description-shape",
    )
    inversion = _decode_inversion(script)

    raw_images = software["images"]
    raise_if(
        not isinstance(raw_images, list) or not 1 <= len(raw_images) <= MAX_IMAGES,
        f"sw-description images must be a 1..{MAX_IMAGES} entry list",
        "sw-description-shape",
    )
    images = tuple(
        _decode_image_entry(entry, position)
        for position, entry in enumerate(raw_images)
    )
    inverted = [image for image in images if ":partnum:" in image.device_template]
    raise_if(
        len(inverted) != 1,
        "the powerplay contract writes exactly one inverted-slot image",
        "sw-description-shape",
    )

    raw_scripts = software["scripts"]
    raise_if(
        not isinstance(raw_scripts, list) or not 1 <= len(raw_scripts) <= MAX_SCRIPTS,
        f"sw-description scripts must be a 1..{MAX_SCRIPTS} entry list",
        "sw-description-shape",
    )
    scripts: list[PowerplayScriptEntry] = []
    for position, entry in enumerate(raw_scripts):
        raise_if(
            not isinstance(entry, dict) or set(entry) - _ALLOWED_SCRIPT_KEYS,
            f"scripts[{position}] is not a script object",
            "sw-description-shape",
        )
        filename = entry.get("filename")
        script_type = entry.get("type")
        sha256 = entry.get("sha256")
        raise_if(
            not isinstance(filename, str) or not filename,
            f"scripts[{position}].filename must be a non-empty string",
            "sw-description-shape",
        )
        raise_if(
            script_type not in _ALLOWED_SCRIPT_TYPES,
            f"scripts[{position}] names an unknown type: {script_type!r}",
            "unknown-script-type",
        )
        raise_if(
            sha256 is not None and not isinstance(sha256, str),
            f"scripts[{position}].sha256 must be a string",
            "sw-description-shape",
        )
        scripts.append(
            PowerplayScriptEntry(
                filename=filename, script_type=script_type, sha256=sha256
            )
        )

    return PowerplaySwDescription(
        version=version,
        reboot=reboot,
        embedded_script_sha256=hashlib.sha256(data).hexdigest(),
        inversion=inversion,
        images=images,
        scripts=tuple(scripts),
    )


def join_powerplay_members(
    description: PowerplaySwDescription, container: SwupdateContainer
) -> None:
    """Join the manifest against the container or refuse, named.

    Every referenced filename must exist as a CPIO member; every member
    except ``sw-description`` must be referenced; and every manifest
    ``sha256`` pin (the held rail declares none) must match the member's
    actual SHA-256.
    """

    referenced = set(description.referenced_filenames)
    held_members = set(container.member_names) - {
        "sw-description",
        _CPIO_TRAILER_NAME,
    }
    raise_if(
        referenced != held_members,
        "CPIO members and sw-description references do not join exactly "
        f"(missing={sorted(referenced - held_members)}, "
        f"unreferenced={sorted(held_members - referenced)})",
        "member-inventory",
    )
    for image in description.images:
        if image.sha256 is not None:
            member = container.member(image.filename)
            raise_if(
                member is None or member.sha256 != image.sha256,
                f"manifest sha256 pin does not match the member bytes: "
                f"{image.filename}",
                "manifest-sha256-mismatch",
            )
    for script in description.scripts:
        if script.sha256 is not None:
            member = container.member(script.filename)
            raise_if(
                member is None or member.sha256 != script.sha256,
                f"manifest sha256 pin does not match the member bytes: "
                f"{script.filename}",
                "manifest-sha256-mismatch",
            )


# ---------------------------------------------------------------------------
# Layer 3 -- held-source discovery and exact ZIP admission
# ---------------------------------------------------------------------------


def _workspace_roots(repo_root: Optional[Path] = None) -> tuple[Path, ...]:
    """Candidate workspace roots, widest first.

    An operator override (``DCENT_EPIC_POWERPLAY_HELD_DIR``) is
    exclusive when set; otherwise the given root, the module's own
    workspace, and -- for linked worktrees -- the main production
    checkout that owns the git-ignored firmware archive.
    """

    roots: list[Path] = []
    override = os.environ.get("DCENT_EPIC_POWERPLAY_HELD_DIR")
    if override:
        return (Path(override),)
    if repo_root is not None:
        roots.append(Path(repo_root))
    here = Path(__file__).resolve()
    for candidate in (Path.cwd(), *here.parents):
        if (candidate / "knowledge-base").is_dir() and (
            candidate / "projects/dcent-toolbox"
        ).is_dir():
            roots.append(candidate)
            git_marker = candidate / ".git"
            if git_marker.is_file():
                text = git_marker.read_text(encoding="ascii").strip()
                if text.startswith("gitdir:"):
                    # <main>/.git/worktrees/<name> -> <main>
                    main_git_dir = Path(text[len("gitdir:") :].strip()).resolve()
                    main_root = main_git_dir.parent.parent.parent
                    if (main_root / "knowledge-base").is_dir():
                        roots.append(main_root)
            break
    ordered: list[Path] = []
    for root in roots:
        if root not in ordered:
            ordered.append(root)
    return tuple(ordered)


def held_powerplay_zip(
    profile: Any, *, repo_root: Optional[Path] = None
) -> Optional[Path]:
    """Locate a held powerplay asset read-only; None when not held here.

    Hints are relative to each workspace root; absolute hints are tried
    as-is.  The v1.24.0 asset lives in the git-ignored knowledge-base
    firmware archive of the main checkout; the v1.28.4 assets live in
    the 2026-11-05 session acquisition directory.  Absence is a
    skip-reason, never a failure.
    """

    for root in _workspace_roots(repo_root):
        for hint in profile.held_hints:
            candidate = Path(hint)
            if not candidate.is_absolute():
                candidate = root / candidate
            if candidate.name == profile.zip_name and candidate.is_file():
                return candidate
    return None


def _pinned_source_identity(source: Path, name: str, size: int) -> tuple:
    """Lstat-verify one pinned source and return its stat identity."""

    if source.name != name:
        raise PowerplaySwuError(
            "source basename does not match the pinned asset name", "source-name"
        )
    try:
        before = source.lstat()
    except OSError as exc:
        raise PowerplaySwuError(
            f"source is unavailable: {exc}", "source-unavailable"
        ) from exc
    if stat.S_ISLNK(before.st_mode):
        raise PowerplaySwuError("source symlink refused", "source-symlink")
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise PowerplaySwuError(
            "source must be one singly-linked regular file", "source-not-regular"
        )
    raise_if(
        before.st_size != size,
        "source size does not match the pinned profile",
        "source-size",
    )
    return (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_size,
        before.st_nlink,
    )


def _read_pinned_source(
    source: Path, name: str, size: int, sha256: str, *, keep_bytes: bool
) -> Optional[bytes]:
    """Stream-verify one pinned source; optionally retain its bytes."""

    before = _pinned_source_identity(source, name, size)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise PowerplaySwuError(
            f"source open failed closed: {exc}", "source-unavailable"
        ) from exc
    try:
        opened = os.fstat(descriptor)
        raise_if(
            (
                opened.st_dev,
                opened.st_ino,
                opened.st_mode,
                opened.st_size,
                opened.st_nlink,
            )
            != before,
            "source identity changed while opening",
            "source-not-regular",
        )
        remaining = opened.st_size
        digest = hashlib.sha256()
        chunks: list[bytes] = []
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise PowerplaySwuError(
                    "source was truncated while reading", "source-size"
                )
            digest.update(chunk)
            if keep_bytes:
                chunks.append(chunk)
            remaining -= len(chunk)
        raise_if(
            digest.hexdigest() != sha256,
            "source SHA256 does not match the pinned profile",
            "source-sha256",
        )
        return b"".join(chunks) if keep_bytes else None
    finally:
        os.close(descriptor)


def _zip_member_is_exact(info: ZipInfo, name: str, size: int, crc: int) -> bool:
    return (
        info.filename == name
        and info.filename == Path(info.filename).name
        and not info.is_dir()
        and info.file_size == size
        and info.compress_size == size
        and info.CRC == crc
        and info.compress_type == ZIP_STORED
        and info.flag_bits == 0
        and info.create_system == 3
        and info.create_version == 30
        and info.extract_version == 10
        and info.external_attr == 0x81A40000
        and info.internal_attr == 0
        and info.extra == b""
        and info.comment == b""
        and info.volume == 0
    )


def _extract_pinned_swu(zip_bytes: bytes, profile: PowerplaySwuProfile) -> bytes:
    """Read the one exact STORED .swu member in memory."""

    raise_if(
        len(zip_bytes) > MAX_UPDATE_ZIP_BYTES,
        "update ZIP exceeds the parser admission ceiling",
        "container-too-large",
    )
    contract = profile.zip_member
    try:
        with ZipFile(io.BytesIO(zip_bytes), mode="r") as archive:
            if archive.comment:
                raise PowerplaySwuError(
                    "ZIP archive comment is not admitted", "zip-comment"
                )
            infos = archive.infolist()
            if len(infos) != 1 or not _zip_member_is_exact(
                infos[0], contract.name, contract.size_bytes, contract.crc32
            ):
                raise PowerplaySwuError(
                    "ZIP member identity/structure is not exact", "zip-member-identity"
                )
            swu = archive.read(infos[0])
    except PowerplaySwuError:
        raise
    except (BadZipFile, EOFError, OSError, RuntimeError) as exc:
        raise PowerplaySwuError(f"invalid exact ZIP source: {exc}", "zip-open") from exc
    raise_if(
        len(swu) != contract.size_bytes,
        "SWU size changed while reading",
        "zip-member-identity",
    )
    raise_if(
        hashlib.sha256(swu).hexdigest() != contract.sha256,
        "SWU SHA256 does not match the pinned profile",
        "zip-member-sha256",
    )
    return swu


def read_held_swu_bytes(
    profile: PowerplaySwuProfile, *, repo_root: Optional[Path] = None
) -> bytes:
    """Discover, verify, and return the held .swu bytes for one profile."""

    source = held_powerplay_zip(profile, repo_root=repo_root)
    if source is None:
        raise PowerplaySwuError(
            "held powerplay asset was not found in any candidate root "
            "(skip-with-reason fixture)",
            "held-source-absent",
        )
    zip_bytes = _read_pinned_source(
        source, profile.zip_name, profile.zip_size_bytes, profile.zip_sha256,
        keep_bytes=True,
    )
    assert zip_bytes is not None  # keep_bytes=True always retains bytes
    return _extract_pinned_swu(zip_bytes, profile)


# ---------------------------------------------------------------------------
# Layer 4 -- full analysis of one held update package
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PowerplaySwuAnalysis:
    """Machine-readable proof ceiling for one held powerplay update."""

    evidence_target: str
    rail: str
    release: str
    source_path: str
    source_sha256: str
    swu_sha256: str
    cpio_format: str
    member_names: tuple[str, ...]
    member_sha256: dict[str, str]
    tail_zero_bytes: int
    version: str
    reboot_commanded: bool
    inversion: SlotInversionLaw
    images: tuple[PowerplayImageEntry, ...]
    scripts: tuple[PowerplayScriptEntry, ...]
    sha256_pin_count: int
    ivt_pin_count: int
    signed_sw_description_present: bool
    frozen_mechanics_member_sha256: dict[str, str]
    frozen_mechanics_confirmed: bool
    manifest_version_tracks_release: bool
    integrity_state: str
    authentication_state: str
    evidence_only_state: str
    device_contact: str
    network_contact: str
    authorizes_execution: bool = field(default=False, init=False)
    device_write_authorized: bool = field(default=False, init=False)
    recovery_execution_authorized: bool = field(default=False, init=False)
    install_authorized: bool = field(default=False, init=False)

    @property
    def description(self) -> PowerplaySwDescription:
        """The decoded contract this analysis evidences."""

        return PowerplaySwDescription(
            version=self.version,
            reboot=self.reboot_commanded,
            embedded_script_sha256=self.member_sha256.get("sw-description", ""),
            inversion=self.inversion,
            images=self.images,
            scripts=self.scripts,
        )


def analyze_powerplay_swu(
    profile: PowerplaySwuProfile, *, repo_root: Optional[Path] = None
) -> PowerplaySwuAnalysis:
    """Decode one held powerplay update package to its typed evidence."""

    source = held_powerplay_zip(profile, repo_root=repo_root)
    if source is None:
        raise PowerplaySwuError(
            f"held powerplay asset {profile.zip_name} was not found in any "
            "candidate root (skip-with-reason fixture)",
            "held-source-absent",
        )
    zip_bytes = _read_pinned_source(
        source, profile.zip_name, profile.zip_size_bytes, profile.zip_sha256,
        keep_bytes=True,
    )
    assert zip_bytes is not None
    swu = _extract_pinned_swu(zip_bytes, profile)
    container = parse_swupdate_container(swu)
    raise_if(
        container.member_names != POWERPLAY_MEMBER_ORDER + (_CPIO_TRAILER_NAME,),
        "CPIO member inventory does not match the powerplay rail",
        "member-inventory",
    )

    description = parse_powerplay_sw_description(container.payload("sw-description"))
    join_powerplay_members(description, container)
    for name, pinned in profile.payload_sha256.items():
        member = container.member(name)
        raise_if(member is None, f"pinned member absent: {name}", "member-inventory")
        raise_if(
            member is not None and member.sha256 != pinned,
            f"member SHA256 does not match the pinned profile: {name}",
            "member-sha256",
        )

    member_sha = container.member_sha256()
    frozen_confirmed = all(
        member_sha.get(name) == pinned
        for name, pinned in FROZEN_AB_MECHANICS_SHA256.items()
    )
    return PowerplaySwuAnalysis(
        evidence_target=profile.evidence_target,
        rail=profile.rail,
        release=profile.release,
        source_path=str(source),
        source_sha256=profile.zip_sha256,
        swu_sha256=profile.zip_member.sha256,
        cpio_format=(
            f"{container.magic} {'CRC-newc' if container.magic == '070702' else 'newc'}"
        ),
        member_names=container.member_names,
        member_sha256=member_sha,
        tail_zero_bytes=container.tail_zero_bytes,
        version=description.version,
        reboot_commanded=description.reboot,
        inversion=description.inversion,
        images=description.images,
        scripts=description.scripts,
        sha256_pin_count=description.sha256_pin_count,
        ivt_pin_count=description.ivt_pin_count,
        signed_sw_description_present=(
            container.member("sw-description.sig") is not None
        ),
        frozen_mechanics_member_sha256=dict(FROZEN_AB_MECHANICS_SHA256),
        frozen_mechanics_confirmed=frozen_confirmed,
        manifest_version_tracks_release=False,
        integrity_state=(
            "zip-stored-member-sha256-cpio-newc-checksums-our-hash-pins; "
            "in-manifest verification absent (0 sha256/ivt pins, no .sig)"
        ),
        authentication_state="absent; unsigned channel",
        evidence_only_state=(
            "competitor-family-class-evidence-only; no DCENT rail, no writer, "
            "no boot claim (UpdateMechanism stays None by charter)"
        ),
        device_contact="none",
        network_contact="none",
    )


# ---------------------------------------------------------------------------
# Layer 5 -- the sdrecovery GPT layout (the A/B rail as a recovery image)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PowerplayGptPartition:
    name: str
    first_lba: int
    last_lba: int
    size_bytes: int
    attributes: int


@dataclass(frozen=True)
class SdRecoveryGptLayout:
    """The decoded 5-partition GPT slot inventory of the recovery image."""

    partitions: tuple[PowerplayGptPartition, ...]
    bootable_partition: str

    @property
    def matches_frozen_ab_rail(self) -> bool:
        return (
            tuple(partition.name for partition in self.partitions)
            == ("fsbl1", "fsbl2", "fip", "rootfs", "rootfs2")
            and tuple(partition.size_bytes for partition in self.partitions)
            == (
                512 * 1024,
                512 * 1024,
                2 * 1024 * 1024,
                256 * 1024 * 1024,
                256 * 1024 * 1024,
            )
        )


def analyze_powerplay_sdrecovery(
    profile: PowerplaySdRecoveryProfile = POWERPLAY_V1284_SDRECOVERY,
    *,
    repo_root: Optional[Path] = None,
) -> SdRecoveryGptLayout:
    """Decode the held SD recovery image's GPT slot inventory, bounded.

    Verifies the pinned ZIP by streaming digest (bytes never retained),
    then reads only the header and partition-entry sectors out of the
    STORED member (never more than ``MAX_GPT_READ_BYTES``).  No payload
    sector is read and nothing is materialized.
    """

    source = held_powerplay_zip(profile, repo_root=repo_root)
    if source is None:
        raise PowerplaySwuError(
            f"held powerplay asset {profile.zip_name} was not found in any "
            "candidate root (skip-with-reason fixture)",
            "held-source-absent",
        )
    _read_pinned_source(
        source, profile.zip_name, profile.zip_size_bytes, profile.zip_sha256,
        keep_bytes=False,
    )
    try:
        with ZipFile(source, mode="r") as archive:
            if archive.comment:
                raise PowerplaySwuError(
                    "ZIP archive comment is not admitted", "zip-comment"
                )
            infos = archive.infolist()
            if len(infos) != 1 or not _zip_member_is_exact(
                infos[0],
                profile.member_name,
                profile.member_size_bytes,
                profile.member_crc32,
            ):
                raise PowerplaySwuError(
                    "ZIP member identity/structure is not exact", "zip-member-identity"
                )
            raise_if(
                infos[0].file_size > MAX_SDRECOVERY_MEMBER_BYTES,
                "recovery image exceeds the inspection ceiling",
                "container-too-large",
            )
            with archive.open(infos[0]) as member:
                head = member.read(MAX_GPT_READ_BYTES)
    except PowerplaySwuError:
        raise
    except (BadZipFile, EOFError, OSError, RuntimeError) as exc:
        raise PowerplaySwuError(f"invalid exact ZIP source: {exc}", "zip-open") from exc

    return _decode_sdrecovery_head(head)


def _decode_sdrecovery_head(head: bytes) -> SdRecoveryGptLayout:
    raise_if(
        len(head) < 3 * _SECTOR_BYTES,
        "recovery image header region is truncated",
        "gpt-header-truncated",
    )
    header = head[_SECTOR_BYTES : 2 * _SECTOR_BYTES]
    if header[:8] != b"EFI PART":
        raise PowerplaySwuError(
            "recovery image has no GPT signature at LBA1", "gpt-signature"
        )
    (
        _signature,
        _revision,
        _header_size,
        _header_crc,
        _reserved,
        _current_lba,
        _backup_lba,
        _first_usable,
        _last_usable,
        _disk_guid,
        entries_lba,
        entry_count,
        entry_size,
        _entries_crc,
    ) = struct.unpack("<8sIII I QQQQ16sQIII", header[:92])
    raise_if(
        entries_lba != 2 or entry_size != 128 or not 1 <= entry_count <= 128,
        "GPT partition-entry array geometry is not the expected layout",
        "gpt-entries-geometry",
    )
    entries_base = entries_lba * _SECTOR_BYTES
    partitions: list[PowerplayGptPartition] = []
    bootable: list[str] = []
    for index in range(min(entry_count, 8)):
        start = entries_base + index * entry_size
        entry = head[start : start + entry_size]
        if len(entry) < 128:
            raise PowerplaySwuError(
                "GPT partition entry is truncated", "gpt-entry-truncated"
            )
        _type_guid, _unique_guid, first_lba, last_lba, attributes = struct.unpack(
            "<16s16sQQQ", entry[:56]
        )
        if first_lba == 0 and last_lba == 0:
            break
        name = entry[56:128].decode("utf-16-le").rstrip("\x00")
        raise_if(
            not name or name != Path(name).name,
            f"GPT partition name is not a flat label: {name!r}",
            "gpt-partition-name",
        )
        if attributes & 0x4:
            bootable.append(name)
        partitions.append(
            PowerplayGptPartition(
                name=name,
                first_lba=first_lba,
                last_lba=last_lba,
                size_bytes=(last_lba - first_lba + 1) * _SECTOR_BYTES,
                attributes=attributes,
            )
        )
    raise_if(
        len(partitions) != 5,
        f"recovery image does not carry the 5-slot A/B inventory ({len(partitions)})",
        "gpt-slot-inventory",
    )
    raise_if(
        len(bootable) != 1,
        "exactly one A/B rootfs must carry the bootable attribute",
        "gpt-bootable-flip",
    )
    layout = SdRecoveryGptLayout(
        partitions=tuple(partitions), bootable_partition=bootable[0]
    )
    raise_if(
        not layout.matches_frozen_ab_rail,
        "recovery GPT geometry does not match the frozen A/B rail",
        "gpt-geometry",
    )
    return layout


# ---------------------------------------------------------------------------
# Layer 6 -- the analysis-only apply planner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SwupdatePlannedWrite:
    """One planned image write: logical target only, never a device path."""

    order: int
    filename: str
    member_sha256: str
    target_slot: str
    device_template: str
    compressed: Optional[str]


@dataclass(frozen=True)
class SwupdateApplyPlan:
    """Typed no-execution plan for the powerplay A/B update contract.

    The planner computes which member would be written to which logical
    slot under the vendor's slot-inversion law.  It never emits a
    concrete device node: device-path resolution and execution are
    refused by construction.
    """

    contract_version: str
    slot_inversion: SlotInversionLaw
    preinstall_scripts: tuple[str, ...]
    postinstall_scripts: tuple[str, ...]
    writes: tuple[SwupdatePlannedWrite, ...]
    reboot_commanded: bool
    sha256_pin_count: int
    integrity_posture: str
    authorizes_execution: bool = field(default=False, init=False)
    device_write_authorized: bool = field(default=False, init=False)

    def resolve_device_paths(self, *_args: Any, **_kwargs: Any) -> dict[str, str]:
        """Refused by construction: the planner is analysis-only."""

        raise PowerplaySwuError(
            "the SWUpdate planner never resolves concrete device paths; "
            "apply authority belongs to a future, separately gated rail",
            "device-path-resolution-refused-planner-is-analysis-only",
        )

    def slot_assignment(self, booted_root_partition: str) -> tuple[tuple[str, str], ...]:
        """Map each planned write to its logical slot for one booted root.

        ``booted_root_partition`` is the partition number of the root
        filesystem the device currently mounts (the Lua hook reads it
        from ``mountpoint -n /``).  Any value outside the decoded A/B
        pair is a named refusal, mirroring the hook's ``return false``.
        Returns one ``(filename, slot)`` pair per planned write, in
        manifest order -- ``tf-a.stm32`` appears twice (boot0 AND boot1).
        """

        inverted = self.slot_inversion.invert(booted_root_partition)
        assignment: list[tuple[str, str]] = []
        for write in self.writes:
            if ":partnum:" in write.device_template:
                assignment.append((write.filename, f"p{inverted}"))
            else:
                assignment.append((write.filename, write.target_slot))
        return tuple(assignment)

    def to_json(self) -> str:
        return json.dumps(
            {
                "contract_version": self.contract_version,
                "authorizes_execution": self.authorizes_execution,
                "device_write_authorized": self.device_write_authorized,
                "device_path_resolution": "refused-planner-is-analysis-only",
                "reboot_commanded": self.reboot_commanded,
                "integrity_posture": self.integrity_posture,
                "slot_inversion": {
                    "booted_a": self.slot_inversion.booted_partition_a,
                    "booted_b": self.slot_inversion.booted_partition_b,
                    "write_when_booted_a": (
                        self.slot_inversion.written_partition_when_booted_a
                    ),
                    "write_when_booted_b": (
                        self.slot_inversion.written_partition_when_booted_b
                    ),
                },
                "preinstall_scripts": list(self.preinstall_scripts),
                "postinstall_scripts": list(self.postinstall_scripts),
                "writes": [
                    {
                        "order": write.order,
                        "filename": write.filename,
                        "member_sha256": write.member_sha256,
                        "target_slot": write.target_slot,
                        "device_template": write.device_template,
                        "compressed": write.compressed,
                    }
                    for write in self.writes
                ],
            },
            indent=2,
            sort_keys=True,
        )


def plan_swupdate_apply(
    package: Any, *, container: Optional[SwupdateContainer] = None
) -> SwupdateApplyPlan:
    """Produce the typed no-execution apply plan for a parsed package.

    ``package`` is a :class:`PowerplaySwDescription` (or an analysis
    carrying one under ``description``).  When a container is supplied
    (or the package carries ``member_sha256``), each planned write
    carries our own SHA-256 pin of the member bytes -- the pin the
    vendor manifest omits.
    """

    description: Optional[PowerplaySwDescription] = None
    if isinstance(package, PowerplaySwDescription):
        description = package
    else:
        for attribute in ("description", "contract"):
            candidate = getattr(package, attribute, None)
            if isinstance(candidate, PowerplaySwDescription):
                description = candidate
                break
    raise_if(
        description is None,
        "plan_swupdate_apply requires a parsed powerplay sw-description",
        "plan-requires-powerplay-contract",
    )
    assert description is not None
    # ADV-S20-06: the slot assignment derives ONLY from a law whose
    # branch/gsub pair the decode verified.  A law read independently of
    # the embedded script (hand-constructed or mutated after parse) can
    # claim any inversion; the planner refuses it instead of planning
    # writes against an unverified reading.
    raise_if(
        not description.inversion.gsub_binding_verified,
        "the slot-inversion law's branch/gsub binding was never verified -- "
        "the planner derives slot assignments only from the verified pair",
        "plan-requires-verified-slot-binding",
    )

    member_sha: dict[str, str] = {}
    if container is not None:
        member_sha = container.member_sha256()
    elif isinstance(getattr(package, "member_sha256", None), dict):
        member_sha = dict(package.member_sha256)

    writes: list[SwupdatePlannedWrite] = []
    for position, image in enumerate(description.images):
        match = _DEVICE_TEMPLATE.match(image.device_template)
        raise_if(
            match is None,
            f"image device template is not parseable: {image.device_template!r}",
            "unknown-device-template",
        )
        assert match is not None
        slot_suffix = match.group("slot")
        if slot_suffix == _INVERTED_SLOT_SUFFIX:
            target_slot = (
                f"p{description.inversion.booted_partition_a}"
                f"-or-p{description.inversion.booted_partition_b}"
            )
        else:
            target_slot = slot_suffix
        writes.append(
            SwupdatePlannedWrite(
                order=position,
                filename=image.filename,
                member_sha256=member_sha.get(image.filename, ""),
                target_slot=target_slot,
                device_template=image.device_template,
                compressed=image.compressed,
            )
        )

    preinstall = tuple(
        script.filename
        for script in description.scripts
        if script.script_type == "preinstall"
    )
    postinstall = tuple(
        script.filename
        for script in description.scripts
        if script.script_type == "postinstall"
    )
    return SwupdateApplyPlan(
        contract_version=description.version,
        slot_inversion=description.inversion,
        preinstall_scripts=preinstall,
        postinstall_scripts=postinstall,
        writes=tuple(writes),
        reboot_commanded=description.reboot,
        sha256_pin_count=description.sha256_pin_count,
        integrity_posture=(
            "no-in-manifest-verification"
            if description.sha256_pin_count == 0 and description.ivt_pin_count == 0
            else "in-manifest-pins-present"
        ),
    )
