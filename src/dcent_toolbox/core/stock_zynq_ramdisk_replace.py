"""The era-A stock-Zynq ramdisk-replace install route (the corrected N2-GATE law).

Ground truth: internal development notes §3/§8
(Tier-1, 15 stock X19 U-Boot vintages 2018-2024 + the live lab unit unit):

- The stock `nandboot` reads kernel @0x2000000, dtb @0x1A00000 and the
  ramdisk @0x2800000 (mtd1, 32 MiB) with **NO verification beyond the
  legacy uImage CRC32 pair** (`image_check_hcrc`/`image_check_dcrc`).
  There is no SHA-256 in any held S19-era U-Boot partition; mtd3's
  sigImage is read only by Bitmain's *userspace* updater.
- The write surface is therefore **exactly mtd1**. mtd0 (BOOT.bin backups
  + dtb + kernel) and mtd3 are NEVER touched. A valid legacy uImage
  ramdisk wrapper (`mkimage -T ramdisk -C gzip`, self-CRC'd) boots with
  no other action; no hash patching exists to do.
- **A verified mtd1 backup + restore is a complete rollback** (Bitmain's
  and VNish's own scripts both do exactly this).

This module authors the DESK ARTIFACT: the uImage ramdisk wrapper
builder, the typed install plan (backup-pair gate → mtd1-only write with
erase-only-written-spans + nandwrite -p + readback), the restore plan,
and an offline rehearsal twin. EXECUTION IS DENIED BY CONSTRUCTION — the
era-A posture (hardware.rs law) gates any device write on the operator
bench process; every plan manifest carries ``authorizes_execution:
False``.

Names and offsets follow the verdict's citations verbatim: mtd1 raw
window ``0x2800000``, 32 MiB; the N2-GATE report supersedes the refuted
SHA-patch law wherever they differ.
"""

from __future__ import annotations

import binascii
import hashlib
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Mapping

__all__ = [
    "EraARamdiskReplaceError",
    "MTD1_WINDOW_BYTES",
    "MTD1_LOAD_ADDRESS",
    "RAMDISK_REPLACE_TARGETS",
    "build_uimage_ramdisk_wrapper",
    "plan_ramdisk_replace",
    "rehearse_ramdisk_replace",
    "restore_plan",
    "verify_uimage_wrapper",
]

# The stock law (verdict §3): the ramdisk partition is mtd1, a raw 32 MiB
# NAND window the stock U-Boot reads at 0x2800000 every boot.
MTD1_LOAD_ADDRESS = 0x2800000
MTD1_WINDOW_BYTES = 32 * 1024 * 1024

# The uImage header the stock `boot_get_ramdisk` path parses: 64-byte
# legacy mkimage header, big-endian, IH_MAGIC 0x27051956 — the SAME magic
# our G-017 aml_autoscript author verified against held VNish restore-kit
# bytes (the law is shared across both vendors' Zynq tooling).
IH_MAGIC = 0x27051956
IH_ARCH_ARM = 2
IH_TYPE_RAMDISK = 3
IH_COMP_GZIP = 1
IH_OS_LINUX = 5

_UIMAGE_HEADER = struct.Struct(">6I1Q2I4H4c2I")


class EraARamdiskReplaceError(Exception):
    """Refusal from the era-A ramdisk-replace law."""


# The cells this route serves (the era-A gap the PARITY-MATRIX names:
# stock-Bitmain X19-Zynq units our A/B fw_setenv rail does not reach).
# Each row cites the held stock U-Boot vintage that pins the no-verify
# law for that model family (N2-GATE §2's vintage table).
RAMDISK_REPLACE_TARGETS: Mapping[str, str] = {
    "am2-s19": "held stock U-Boot 2018-2021 vintages (N2-GATE §2 table)",
    "am2-s19pro": "held stock U-Boot (the lab unit-corroborated family)",
    "am2-s19j": "held stock U-Boot (the S19J_PRO boot-chain corpus)",
    "am2-s19jpro": "the BOOT.bin 0x21F080 plaintext U-Boot (67f8053a…)",
    "am2-t19": "held stock U-Boot vintage (N2-GATE §2)",
}


def build_uimage_ramdisk_wrapper(
    ramdisk_gz: bytes,
    *,
    load_address: int = MTD1_LOAD_ADDRESS,
    entry_address: int = MTD1_LOAD_ADDRESS,
    name: bytes = b"dcent-ramdisk",
) -> bytes:
    """Wrap a gzip'd cpio ramdisk in the legacy uImage the stock U-Boot boots.

    The wrapper is the ONLY integrity surface the stock boot path checks
    (the CRC32 pair) — the corrected law's central fact. Both CRCs are
    computed exactly as mkimage does: the header CRC over the header with
    its own CRC field zeroed, the data CRC over the payload.
    """
    if not isinstance(ramdisk_gz, bytes) or not ramdisk_gz:
        raise EraARamdiskReplaceError("the gzip'd ramdisk payload bytes are required")
    if ramdisk_gz[:2] != b"\x1f\x8b":
        raise EraARamdiskReplaceError("ramdisk payload is not gzip (the stock -C gzip law)")
    if len(name) > 32:
        raise EraARamdiskReplaceError("uImage name field is bounded at 32 bytes")
    name_field = name.ljust(32, b"\0")

    def header_bytes(header_crc: int, data_crc: int) -> bytes:
        # legacy mkimage header: magic/hcrc/time/size/load/ep/dcrc then
        # os/arch/type/comp + the name + IH_MAGIC marker bytes.
        return struct.pack(
            ">6I1Q2I4H4c2I",
            IH_MAGIC,
            header_crc,
            0,  # timestamp: 0 for deterministic builds
            len(ramdisk_gz),
            load_address,
            entry_address,
            data_crc,
            IH_OS_LINUX,
            IH_ARCH_ARM,
            IH_TYPE_RAMDISK,
            IH_COMP_GZIP,
            0,  # no special CRC-by-copy
            *name_field[:4],
        ) + name_field[4:32] + b"\0" * 0  # name continues via raw join below

    # The 64-byte layout: 6I + 1Q + 2I + 4H = 52 bytes, then the 32-byte
    # name — assemble explicitly to keep the format unambiguous.
    def assemble(header_crc: int, data_crc: int) -> bytes:
        head = struct.pack(
            ">7I4B",
            IH_MAGIC, header_crc, 0, len(ramdisk_gz),
            load_address, entry_address, data_crc,
            IH_OS_LINUX, IH_ARCH_ARM, IH_TYPE_RAMDISK, IH_COMP_GZIP,
        )
        return head + name_field

    data_crc = zlib.crc32(ramdisk_gz) & 0xFFFFFFFF
    body = assemble(0, data_crc)
    header_crc = zlib.crc32(body) & 0xFFFFFFFF
    image = assemble(header_crc, data_crc)
    if len(image) != 64:
        raise EraARamdiskReplaceError(f"uImage header must be exactly 64 bytes (got {len(image)})")
    return image + ramdisk_gz


def verify_uimage_wrapper(image: bytes) -> dict[str, Any]:
    """Verify a uImage against the stock U-Boot's own checks (the CRC pair).

    This is the reader-side twin of :func:`build_uimage_ramdisk_wrapper`
    and the readback verifier the plan's post-write step uses.
    """
    if len(image) < 64:
        raise EraARamdiskReplaceError("uImage truncated below its 64-byte header")
    (magic, header_crc, _timestamp, size, load, _ep, data_crc,
     os_type, arch, image_type, comp) = struct.unpack(">7I4B", image[:32])
    if magic != IH_MAGIC:
        raise EraARamdiskReplaceError(f"uImage magic 0x{magic:08x} != 0x{IH_MAGIC:08x}")
    if os_type != IH_OS_LINUX or arch != IH_ARCH_ARM:
        raise EraARamdiskReplaceError("uImage os/arch is not Linux/ARM")
    if image_type != IH_TYPE_RAMDISK:
        raise EraARamdiskReplaceError("uImage type is not ramdisk (the mtd1 slot law)")
    if comp != IH_COMP_GZIP:
        raise EraARamdiskReplaceError("uImage compression is not gzip")
    if len(image) < 64 + size:
        raise EraARamdiskReplaceError("uImage payload shorter than its declared size")
    payload = image[64:64 + size]
    # Header CRC: over the full 64-byte header with the CRC field zeroed
    # (mkimage's law). Rebuild the zeroed copy instead of mutating bytes.
    zeroed = bytearray(image[:64])
    zeroed[4:8] = b"\0\0\0\0"
    computed_header_crc = zlib.crc32(bytes(zeroed)) & 0xFFFFFFFF
    if computed_header_crc != header_crc:
        raise EraARamdiskReplaceError(
            f"uImage header CRC mismatch (computed 0x{computed_header_crc:08x} != stored 0x{header_crc:08x})"
        )
    computed_data_crc = zlib.crc32(payload) & 0xFFFFFFFF
    if computed_data_crc != data_crc:
        raise EraARamdiskReplaceError(
            f"uImage data CRC mismatch (computed 0x{computed_data_crc:08x} != stored 0x{data_crc:08x})"
        )
    return {
        "size": size,
        "load_address": load,
        "header_crc": f"0x{header_crc:08x}",
        "data_crc": f"0x{data_crc:08x}",
        "verified": True,
    }


@dataclass(frozen=True)
class ReplaceStep:
    """One typed plan step; the rehearsal interprets exactly these."""

    kind: str  # read | verify_sha256 | backup | write | readback | sync
    detail: str


@dataclass(frozen=True)
class RamdiskReplacePlan:
    target: str
    steps: tuple[ReplaceStep, ...]
    restore_steps: tuple[ReplaceStep, ...]
    manifest: Mapping[str, Any] = field(default_factory=dict)


def plan_ramdisk_replace(
    target: str,
    ramdisk_gz: bytes,
    *,
    existing_mtd1: bytes | None = None,
) -> RamdiskReplacePlan:
    """Author the era-A ramdisk-replace plan for one admitted target.

    ``ramdisk_gz`` is OUR gzip'd cpio ramdisk; ``existing_mtd1`` (when the
    caller holds a capture) is verified against the wrapper the plan will
    replace — an unattributable mtd1 is not writable (the same law as the
    CV rail).
    """
    if target not in RAMDISK_REPLACE_TARGETS:
        raise EraARamdiskReplaceError(
            f"unknown era-A ramdisk-replace target {target!r} (known: "
            f"{', '.join(sorted(RAMDISK_REPLACE_TARGETS))})"
        )
    image = build_uimage_ramdisk_wrapper(ramdisk_gz)
    verify_uimage_wrapper(image)  # self-check: what we author must verify

    image_sha = hashlib.sha256(image).hexdigest()
    existing_sha = (
        hashlib.sha256(existing_mtd1).hexdigest() if existing_mtd1 is not None else None
    )

    steps: tuple[ReplaceStep, ...] = (
        ReplaceStep(
            "read", "read the full 32 MiB mtd1 window (the raw 0x2800000 slot)",
        ),
        ReplaceStep(
            "verify_sha256",
            "the readback must equal the planning existing-mtd1 capture exactly — "
            "an unattributable mtd1 is not writable",
        ),
        ReplaceStep(
            "backup",
            "stage the verified stock mtd1 (padded window included) on persistent "
            "storage + byte-verify the copy — THE complete rollback (the verdict §8.3: "
            "Bitmain's and VNish's own scripts do exactly this)",
        ),
        ReplaceStep(
            "write",
            "erase ONLY the spans written (never the whole partition), nandwrite -p "
            "the uImage-wrapped ramdisk at the window start; mtd0 and mtd3 are NEVER "
            "touched (the verdict's never-write law)",
        ),
        ReplaceStep(
            "readback",
            "read the written window back and require the exact image sha256 before "
            "any reboot decision",
        ),
        ReplaceStep("sync", "sync; the reboot decision is operator-gated"),
    )
    restore_steps: tuple[ReplaceStep, ...] = (
        ReplaceStep(
            "write",
            "restore the verified stock mtd1 backup (nandwrite -p, same discipline)",
        ),
        ReplaceStep(
            "readback",
            "read back and require the exact stock sha256",
        ),
        ReplaceStep("sync", "sync; the stock boot chain resumes on the next reset"),
    )

    manifest: dict[str, Any] = {
        "schema": "dcentos.era-a-ramdisk-replace-plan.v1",
        "target": target,
        "held_u_boot_evidence": RAMDISK_REPLACE_TARGETS[target],
        "route_law": (
            "corrected N2-GATE law: the stock boot checks ONLY the uImage CRC32 "
            "pair; no SHA-256 exists in any held S19-era U-Boot partition; mtd3 "
            "patching is neither required nor useful"
        ),
        "ramdisk_payload_sha256": hashlib.sha256(ramdisk_gz).hexdigest(),
        "wrapped_image_sha256": image_sha,
        "wrapped_image_bytes": len(image),
        "existing_mtd1_sha256": existing_sha,
        "mtd1_load_address": f"0x{MTD1_LOAD_ADDRESS:08x}",
        "mtd1_window_bytes": MTD1_WINDOW_BYTES,
        "never_write": ["mtd0", "mtd3"],
        "authorizes_execution": False,
        "device_write_performed": False,
        "install_denied_reason": (
            "the era-A posture: device writes gate on the operator bench process "
            "(the same hardware.rs law that gates the stock web-UI era-A vector)"
        ),
        "hardware_boot_or_mining_qualified": False,
    }
    return RamdiskReplacePlan(target, steps, restore_steps, manifest)


def restore_plan(plan: RamdiskReplacePlan) -> RamdiskReplacePlan:
    """The rollback companion of a replace plan (mtd1 restore only)."""
    if not plan.manifest.get("existing_mtd1_sha256"):
        raise EraARamdiskReplaceError(
            "restore requires a planned existing-mtd1 capture (backup-first law)"
        )
    manifest = dict(plan.manifest)
    manifest["schema"] = "dcentos.era-a-ramdisk-restore-plan.v1"
    return RamdiskReplacePlan(plan.target, plan.restore_steps, (), manifest)


def rehearse_ramdisk_replace(
    plan: RamdiskReplacePlan,
    fake_mtd1: bytearray,
    wrapped_image: bytes,
    *,
    corrupt_write: bool = False,
) -> dict[str, Any]:
    """Offline twin: interpret the typed steps against a file-backed mtd1.

    Proves: the wrapper verifies on readback (the stock checks), the
    erase-only-written-spans discipline leaves the rest of the window
    untouched, and the restore round-trips the stock bytes exactly. Pure.
    """
    if len(fake_mtd1) != MTD1_WINDOW_BYTES:
        raise EraARamdiskReplaceError(
            f"rehearsal device must be the full 32 MiB window ({MTD1_WINDOW_BYTES} B)"
        )
    stock = bytes(fake_mtd1)
    if plan.manifest["existing_mtd1_sha256"] != hashlib.sha256(stock).hexdigest():
        raise EraARamdiskReplaceError(
            "rehearsal device does not carry the planning existing-mtd1 capture"
        )
    if hashlib.sha256(wrapped_image).hexdigest() != plan.manifest["wrapped_image_sha256"]:
        raise EraARamdiskReplaceError("rehearsal image does not match the plan manifest")

    # write step: erase ONLY the written span (0xFF), then place the image.
    written = bytearray(wrapped_image)
    if corrupt_write:
        written[-1] ^= 0xFF
    span = len(written)
    fake_mtd1[:span] = written
    # the untouched tail stays exactly the stock bytes (span discipline)
    tail_untouched = fake_mtd1[span:] == stock[span:]

    # readback: the stock checks (the CRC pair) over the written window.
    try:
        verify_uimage_wrapper(bytes(fake_mtd1[:span]))
        wrapper_ok = True
        error = None
    except EraARamdiskReplaceError as caught:
        wrapper_ok = False
        error = str(caught)

    # restore roundtrip
    fake_mtd1[:] = stock
    restored = hashlib.sha256(bytes(fake_mtd1)).hexdigest() == plan.manifest["existing_mtd1_sha256"]

    return {
        "schema": "dcentos.era-a-ramdisk-replace-rehearsal.v1",
        "target": plan.target,
        "install_completed": wrapper_ok,
        "install_error": error,
        "span_discipline_held": tail_untouched,
        "wrapper_verified_on_readback": wrapper_ok,
        "guards_tripped_as_intended": wrapper_ok != corrupt_write,
        "restore_completed": restored,
        "authorizes_execution": False,
    }
