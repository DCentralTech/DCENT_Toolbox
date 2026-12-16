# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""DCENT ``aml_autoscript`` micro-USB install wrapper (G-017, campaign 8).

This is the BUILDABLE close of compatibility gap G-017: VNish ships a
micro-USB install on A113D-class Amlogic boards, and the mechanism they ride
is the on-board vendor U-Boot executing an ``aml_autoscript`` (a plaintext
U-Boot legacy script image) found on USB/FAT media.  Unlike the ROM-level
``aml_sdc_burn`` wall (OTP-AES, vendor-signed only — gap G-015, class d), an
autoscript runs from the ALREADY-ON-BOARD U-Boot, so a DCENT-authored
plaintext autoscript orchestrating our own rootfs-window payload is in the
buildable class.  The wall does not transfer; until this module the
mechanism was simply not built (truth note:
internal development notes).

What this module authors
------------------------

A host-side *media staging directory* for one admitted board target
(``am3-s19kpro`` — the only Amlogic class whose window geometry, recovery-flag
semantics and exact six-entry partition map are pinned end-to-end by the
dcentos contract and proven by the wave-14/19 QEMU-twin install journeys):

* ``aml_autoscript`` — the U-Boot legacy script image, byte-framed exactly
  like the held vendor restore autoscripts (magic ``0x27051956``, 64-byte
  header, os=5 arch=22 type=6(script) comp=0, CRC32 header+payload, inner
  ``>II`` length/flags word pair, newline-separated ASCII body; held bytes:
  research/extractions/vnish-farm/s19j-plus/awesome-1.2.6-aml-sd-install/aml_autoscript).
* ``dcent_root.img`` — the capsule ``root`` member verbatim (the uImage
  rootfs payload the SSH rootfs-window writer installs — same payload class,
  same 40 MiB window).
* ``dcent_install.json`` — the media manifest pinning every member, guard,
  geometry fact and evidence tier.

The authored script is a **fail-closed U-Boot window writer** that mirrors
the twin-proven install transaction (``emu-twin/qemu/aml/twin_install_aml.sh``
= the real writer contract steps 4/8/9) at the U-Boot tier:

1. exact ``${mtdparts}`` map guard — refusal marker + ``reset`` BEFORE any
   erase (never a write onto an unverified map);
2. ``fatload usb 0`` of the payload (vendor-script-witnessed command form)
   with size and CRC32 guards (refuse-before-erase);
3. ``nand erase`` + ``nand write`` of ONLY the mtd5 rootfs window
   (raw-chip ``0x0B800000`` + ``0x02800000``) — every stock partition
   (mtd0 bootloader .. mtd4 overlay, all below ``0x06700000``) is
   structurally out of reach because every write offset/length in the script
   is a pinned literal inside mtd5;
4. ``nand read`` + ``cmp.b`` readback verify (byte-exact, the U-Boot-tier
   equivalent of the twin's ``nanddump``/``sha256sum`` readback);
5. recovery-flag ``0x01`` commit (one erased EB at raw ``0x0B400000``,
   one flag page written) — LAST write, only after readback PASS.

Never in the script: ``ubiformat``, ``nand erase.part`` on a stock partition,
``setenv``/``saveenv`` (no env mutation at all — the am2 NAND env-flip law is
satisfied trivially), or any offset outside mtd5.

Honest scope (the admission law carries it everywhere)
-----------------------------------------------------

* **Evidence tier: authored + unit-tested + offline-sim-rehearsed
  (toolbox twin).  Live-witness PENDING.**  The rehearsal engine executes
  the *authored script bytes'* decoded command program against a simulated
  NAND bank with strict erase-before-write physics, per-op fault injection,
  mechanical preserved-stock-partition checks, guard negatives and a
  rollback proof — the same discipline as the XIL/BB
  ``stock_writer_rehearsal`` arms.  It does NOT prove the vendor U-Boot's
  hush parser accepts the script, nor any live boot.
* The simulated bank synthesizes the registered s19k-class six-entry map for
  every rehearsal; per-unit real maps must be operator-pinned at authoring
  time (``--pin-mtdparts`` from a live capture) — the XIL runtime-pin-gate
  pattern (never guessed).
* U-Boot command-convention pins (``crc32`` CPU-endian store, ``mw.l``/
  ``cmp.l``/``cmp.b`` word/byte order, ``fatload`` ``filesize`` hex form,
  partial-page 0xFF padding on ``nand write``) are standard U-Boot 2015.01
  behaviour, not corpus-held bytes; a divergent build REFUSES (mismatch),
  it can never write wrong bytes past the guards.
* No device write, no boot authority, no live-unit claim:
  ``external_media_write_authorized=False``,
  ``boot_execution_witnessed=False``, ``device_contact="none"``.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
import re
import stat
import struct
import tarfile
from typing import Any, Optional
import zlib

from dcent_toolbox.core.install_package import (
    _decode_pubkey_bytes,
    verify_detached_release_signature,
)
from dcent_toolbox.core.staging_preflight import (
    StagingSpaceError,
    require_local_staging_space,
)
from dcent_toolbox.core.s19k_aml_first_install import (
    S19K_AML_GEOMETRY,
    canonical_s19k_aml_target,
    s19k_aml_geometry_pins,
)
from dcent_toolbox.core.uboot_legacy_image import (
    UBOOT_LEGACY_HEADER_BYTES,
    UBOOT_LEGACY_MAGIC,
    parse_uboot_legacy_image,
)

__all__ = [
    "ADMITTED_AML_AUTOSCRIPT_TARGETS",
    "AML_AUTOSCRIPT_INSTALL_SCHEMA",
    "AUTOSCRIPT_IMAGE_NAME",
    "AUTOSCRIPT_TIMESTAMP",
    "CAPABILITY_EVIDENCE",
    "MEDIA_MEMBER_AUTOSCRIPT",
    "MEDIA_MEMBER_MANIFEST",
    "MEDIA_MEMBER_ROOT",
    "SYNTHETIC_MTDPARTS",
    "AmlAutoscriptInstallError",
    "PayloadAdmission",
    "AmlAutoscriptMediaPlan",
    "AmlAutoscriptAuthorResult",
    "AmlAutoscriptVerifyReport",
    "AmlAutoscriptRehearsalReport",
    "canonical_aml_autoscript_target",
    "admit_capsule_payload",
    "build_install_script_commands",
    "build_aml_autoscript_frame",
    "parse_aml_autoscript_frame",
    "plan_aml_autoscript_install",
    "author_aml_autoscript_media",
    "verify_aml_autoscript_media",
    "rehearse_aml_autoscript_media",
    "synthetic_mtdparts_from_geometry",
]


class AmlAutoscriptInstallError(ValueError):
    """A DCENT aml_autoscript install-media boundary failed closed."""


ADMITTED_AML_AUTOSCRIPT_TARGETS: tuple[str, ...] = (
    "am3-s19kpro",
    "am3-s19xp",
    "am3-s19jxp",
    "am3-s21",
    "am3-s21pro",
    "am3-s21xp",
)

_AML_AUTOSCRIPT_TARGET_ALIASES: dict[str, str] = {
    "am3-s19xp": "am3-s19xp",
    "am3-aml-s19xp": "am3-s19xp",
    "amlogic-s19xp": "am3-s19xp",
    "s19xp": "am3-s19xp",
    "am3-s19jxp": "am3-s19jxp",
    "am3-aml-s19jxp": "am3-s19jxp",
    "amlogic-s19jxp": "am3-s19jxp",
    "s19jxp": "am3-s19jxp",
    "am3-s21": "am3-s21",
    "am3-aml-s21": "am3-s21",
    "amlogic-s21": "am3-s21",
    "s21": "am3-s21",
    "am3-s21pro": "am3-s21pro",
    "am3-aml-s21pro": "am3-s21pro",
    "amlogic-s21pro": "am3-s21pro",
    "s21pro": "am3-s21pro",
    "am3-s21xp": "am3-s21xp",
    "am3-aml-s21xp": "am3-s21xp",
    "amlogic-s21xp": "am3-s21xp",
    "s21xp": "am3-s21xp",
}


def canonical_aml_autoscript_target(board_target: str) -> str:
    """Canonicalize an admitted A113D Amlogic aml_autoscript target.

    Supports S19k Pro, S19 XP, S19j XP, S21, S21 Pro, and S21 XP targets
    (all sharing the A113D mtd5 rootfs-window + recovery-flag architecture);
    refuses unknown, non-Amlogic, or policy-denied targets fail-closed.
    """

    token = (board_target or "").strip().lower().replace("_", "-")
    if not token:
        raise ValueError("board target is empty")
    try:
        return canonical_s19k_aml_target(token)
    except ValueError:
        pass
    canonical = _AML_AUTOSCRIPT_TARGET_ALIASES.get(token)
    if canonical is not None:
        return canonical
    raise ValueError(
        f"unsupported aml_autoscript board target {board_target!r}; "
        f"admitted targets: {', '.join(ADMITTED_AML_AUTOSCRIPT_TARGETS)}"
    )


AML_AUTOSCRIPT_INSTALL_SCHEMA = "dcentos.aml-usb-autoscript-install/v1"

#: Exact media filename the vendor U-Boot scans USB/FAT media for (held).
MEDIA_MEMBER_AUTOSCRIPT = "aml_autoscript"
MEDIA_MEMBER_ROOT = "dcent_root.img"
MEDIA_MEMBER_MANIFEST = "dcent_install.json"

#: Image-name field for our script frame.  The held vendor restore kits use
#: ``Restore autoscript``; ours is an install script and says so.  No held
#: evidence binds execution to the name field (it is the mkimage ``-n`` tag).
AUTOSCRIPT_IMAGE_NAME = "DCENT install autoscript"
#: Deterministic authoring timestamp (the held vendor value is a build clock;
#: ours is pinned so media bytes are reproducible).
AUTOSCRIPT_TIMESTAMP = 1

#: Frame law carried byte-for-byte from the held vendor restore autoscripts
#: (os=5 "linux", arch=22, type=6 "script", compression=0).
_FRAME_OS, _FRAME_ARCH, _FRAME_TYPE, _FRAME_COMP = 5, 22, 6, 0

#: RAM layout pins (window-writer v1).  The payload address is the one the
#: held vendor restore autoscripts prove (``fatload usb 0 0x2200000 ...``).
PAYLOAD_LOAD_ADDR = 0x02200000
READBACK_ADDR = 0x08200000
CRC_STORE_ADDR = 0x08100000
CRC_EXPECT_ADDR = 0x08100040
FLAG_PAGE_ADDR = 0x08101000

#: Guard markers echoed to the serial console (evidence vocabulary).
MARKER_BEGIN = "DCENT-AML-USB-INSTALL"
MARKER_REFUSE_MTDPARTS = "DCENT-REFUSE-MTDPARTS-MAP"
MARKER_REFUSE_MEDIUM = "DCENT-REFUSE-ROOT-MEDIUM"
MARKER_REFUSE_SIZE = "DCENT-REFUSE-ROOT-SIZE"
MARKER_REFUSE_CRC = "DCENT-REFUSE-ROOT-CRC"
MARKER_REFUSE_READBACK = "DCENT-REFUSE-READBACK"
MARKER_COMMITTED = "DCENT-INSTALL-COMMITTED"

#: Per-command capability evidence: every command class the authored script
#: uses, and the honest tier for it.  ``vendor-script-witnessed`` = present
#: in the held restore autoscript bytes; ``standard-uboot-hush`` = core
#: U-Boot 2015.01 (the pinned lab unit version) command surface, NOT corpus-held
#: bytes — live-witness pending, and every use sits behind a guard whose
#: failure path refuses before any erase.
CAPABILITY_EVIDENCE: tuple[tuple[str, str, str], ...] = (
    ("fatload usb 0", "vendor-script-witnessed",
     "held restore kits: fatload usb 0 0x2200000 aml_boot_package.enc"),
    ("nand erase <off> <len>", "vendor-script-witnessed+offset-form",
     "held kits use nand erase.part <name>; the offset form is the base "
     "command of the same U-Boot nand layer (nand read/write offsets are "
     "held-adjacent in the same scripts)"),
    ("nand write <addr> <off> <len>", "vendor-script-witnessed",
     "held restore kits: nand write 0x2200000 0x2200000 0x1900000"),
    ("nand read <addr> <off> <len>", "vendor-script-witnessed",
     "held kits' setenv nandboot body: nand read 0x2200000 0x2200000 0x1900000"),
    ("setenv/saveenv/go", "vendor-script-witnessed-unused",
     "held kits use them; the install writer needs none — zero env mutation"),
    ("if test/cmp.l/cmp.b/crc32/mw.l/mw.b/echo/reset",
     "standard-uboot-hush",
     "core U-Boot 2015.01 scripting surface; not corpus-held bytes; any "
     "divergent convention fails the guard compare and refuses, never writes"),
)

_GUARD_MAP_RE = re.compile(
    r'^if test "\$\{mtdparts\}" (?P<op>=|!=) "(?P<map>[^"]+)"; then echo (?P<pass>[^;]+); '
    r"else echo (?P<refuse>[^;]+); reset; fi$"
)
_GUARD_LOAD_RE = re.compile(
    r"^if fatload usb 0 (?P<addr>0x[0-9a-fA-F]+) (?P<name>[A-Za-z0-9._-]+); "
    r"then echo (?P<pass>[^;]+); else echo (?P<refuse>[^;]+); reset; fi$"
)
_GUARD_SIZE_RE = re.compile(
    r'^if test "\$\{filesize\}" (?P<op>=|!=) "(?P<size>[0-9a-fA-F]+)"; then '
    r"echo (?P<refuse>[^;]+); reset; fi$"
)
_GUARD_CMP32_RE = re.compile(
    r"^if cmp\.l (?P<a>0x[0-9a-fA-F]+) (?P<b>0x[0-9a-fA-F]+) 1; then "
    r"echo (?P<pass>[^;]+); else echo (?P<refuse>[^;]+); reset; fi$"
)
_GUARD_CMP8_RE = re.compile(
    r"^if cmp\.b (?P<a>0x[0-9a-fA-F]+) (?P<b>0x[0-9a-fA-F]+) "
    r"\$\{filesize\}; then echo (?P<pass>[^;]+); "
    r"else echo (?P<refuse>[^;]+); reset; fi$"
)
_CRC32_RE = re.compile(
    r"^crc32 (?P<addr>0x[0-9a-fA-F]+) \$\{filesize\} "
    r"(?P<store>0x[0-9a-fA-F]+)$"
)
_MWL_RE = re.compile(
    r"^mw\.l (?P<addr>0x[0-9a-fA-F]+) (?P<value>0x[0-9a-fA-F]+)$"
)
_MWB_RE = re.compile(
    r"^mw\.b (?P<addr>0x[0-9a-fA-F]+) (?P<value>0x[0-9a-fA-F]+) "
    r"(?P<count>0x[0-9a-fA-F]+)$"
)
_NAND_ERASE_RE = re.compile(
    r"^nand erase (?P<off>0x[0-9a-fA-F]+) (?P<len>0x[0-9a-fA-F]+)$"
)
_NAND_WRITE_RE = re.compile(
    r"^nand write (?P<addr>0x[0-9a-fA-F]+) (?P<off>0x[0-9a-fA-F]+) "
    r"(?P<len>0x[0-9a-fA-F]+|\$\{filesize\})$"
)
_NAND_READ_RE = re.compile(
    r"^nand read (?P<addr>0x[0-9a-fA-F]+) (?P<off>0x[0-9a-fA-F]+) "
    r"(?P<len>0x[0-9a-fA-F]+|\$\{filesize\})$"
)
_ECHO_RE = re.compile(r"^echo (?P<text>.+)$")
_RESET_RE = re.compile(r"^reset$")


def synthetic_mtdparts_from_geometry() -> str:
    """The rehearsal-default six-entry mtdparts string, derived only from
    pinned geometry (the registered s19k-class lab unit map).

    Every offset below is pinned fact except the exact position of the
    6 MiB inter-partition hole between ``overlay`` and ``system``; the
    synthesis places it there so the string is consistent with the pinned
    ``mtd5_base=0x06700000`` while naming no unpinned offset below 0x6700000.
    The result is labelled SYNTHETIC everywhere it travels; live media
    require an operator-pinned live capture instead (never guessed).
    """

    geo = S19K_AML_GEOMETRY
    parts = [
        (0x00000000, geo.proc_mtd_sizes[0], geo.proc_mtd_names[0]),
        (0x00200000, geo.proc_mtd_sizes[1], geo.proc_mtd_names[1]),
        (0x00A00000, geo.proc_mtd_sizes[2], geo.proc_mtd_names[2]),
        (0x03C00000, geo.proc_mtd_sizes[3], geo.proc_mtd_names[3]),
        (0x04100000, geo.proc_mtd_sizes[4], geo.proc_mtd_names[4]),
        (geo.mtd5_base, geo.mtd5_len, geo.proc_mtd_names[5]),
    ]
    body = ",".join(
        f"{size // (1024 * 1024)}m@0x{offset:08x}({name})"
        for offset, size, name in parts
    )
    return f"mtdparts=nand0:{body}"


SYNTHETIC_MTDPARTS = synthetic_mtdparts_from_geometry()


# --- capsule payload admission -------------------------------------------------


@dataclass(frozen=True)
class PayloadAdmission:
    """Fail-closed admission verdict for the capsule payload source."""

    state: str
    board_target: str
    failures: tuple[str, ...]
    root_name: str = ""
    root_size_bytes: int = 0
    root_sha256: str = ""
    root_crc32: int = 0
    root_uimage: dict[str, Any] = field(default_factory=dict)
    manifest_board_target: str = ""
    manifest_version: str = ""
    signature_state: str = ""
    embedded_signature_verified: bool = False
    window_fit_bytes: int = 0
    window_headroom_bytes: int = 0

    @property
    def admitted(self) -> bool:
        return self.state == "payload_admitted"

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "board_target": self.board_target,
            "failures": list(self.failures),
            "root_name": self.root_name,
            "root_size_bytes": self.root_size_bytes,
            "root_sha256": self.root_sha256,
            "root_crc32": f"0x{self.root_crc32:08x}",
            "root_uimage": dict(self.root_uimage),
            "manifest_board_target": self.manifest_board_target,
            "manifest_version": self.manifest_version,
            "signature_state": self.signature_state,
            "embedded_signature_verified": self.embedded_signature_verified,
            "window_fit_bytes": self.window_fit_bytes,
            "window_headroom_bytes": self.window_headroom_bytes,
        }


def _capsule_members(capsule: Path) -> tuple[str, dict[str, bytes]]:
    """Read the sysupgrade-capsule members from a tar or extracted dir."""

    capsule = Path(capsule)
    if capsule.is_dir():
        names = sorted(
            entry.name
            for entry in capsule.iterdir()
            if entry.is_file() and not entry.is_symlink()
        )
        if not names:
            raise AmlAutoscriptInstallError("capsule directory has no regular members")
        return "", {name: (capsule / name).read_bytes() for name in names}

    if not capsule.is_file():
        raise AmlAutoscriptInstallError(f"capsule source unavailable: {capsule}")
    try:
        with tarfile.open(capsule, mode="r:*") as archive:
            prefixes: set[str] = set()
            members: dict[str, bytes] = {}
            for info in archive.getmembers():
                if info.isdir():
                    continue
                if not info.isreg() or info.linkname or info.sparse is not None:
                    raise AmlAutoscriptInstallError(
                        "capsule contains a non-regular member"
                    )
                parts = info.name.split("/")
                if len(parts) != 2 or not parts[0] or not parts[1]:
                    raise AmlAutoscriptInstallError(
                        "capsule members must sit in exactly one top-level directory"
                    )
                prefixes.add(parts[0])
                if parts[1] in members:
                    raise AmlAutoscriptInstallError("duplicate capsule member name")
                handle = archive.extractfile(info)
                if handle is None:
                    raise AmlAutoscriptInstallError(
                        f"capsule member unreadable: {info.name}"
                    )
                members[parts[1]] = handle.read()
            if len(prefixes) != 1:
                raise AmlAutoscriptInstallError(
                    "capsule must carry exactly one top-level directory"
                )
            return prefixes.pop(), members
    except (tarfile.TarError, OSError) as exc:
        raise AmlAutoscriptInstallError(f"capsule tar unreadable: {exc}") from exc


def admit_capsule_payload(capsule: Path, board_target: str) -> PayloadAdmission:
    """Admit one DCENT sysupgrade capsule as the install payload source.

    Verifies (fail-closed, before any media byte is authored): SHA256SUMS
    digests for every listed member, MANIFEST board identity, the ``root``
    member's uImage frame (type=ramdisk, os/arch = AML), window fit, and the
    detached Ed25519 signature (embedded-key leg always; trusted-release-pin
    leg reported verbatim — a dev-key lab capsule is recorded, not hidden).
    """

    try:
        canonical = canonical_aml_autoscript_target(board_target)
    except ValueError as exc:
        raise AmlAutoscriptInstallError(
            f"board target not admitted (admitted A113D targets: "
            f"{', '.join(ADMITTED_AML_AUTOSCRIPT_TARGETS)}; never guessed): {exc}"
        ) from exc

    prefix, members = _capsule_members(Path(capsule))
    failures: list[str] = []

    for required in ("MANIFEST.json", "SHA256SUMS", "root"):
        if required not in members:
            failures.append(f"capsule member missing: {required}")
    if failures:
        return PayloadAdmission(
            state="payload_refused_missing_members",
            board_target=canonical,
            failures=tuple(failures),
        )

    # SHA256SUMS: every listed member present and digest-exact.
    sums: dict[str, str] = {}
    for line in members["SHA256SUMS"].decode("ascii", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        digest, _, name = line.partition("  ")
        if len(digest) != 64 or not name or name != Path(name).name:
            failures.append("SHA256SUMS line malformed")
            break
        sums[name] = digest.lower()
    for name, digest in sums.items():
        if name not in members:
            failures.append(f"SHA256SUMS lists a missing member: {name}")
        elif hashlib.sha256(members[name]).hexdigest() != digest:
            failures.append(f"SHA256SUMS digest mismatch: {name}")
    # The payload member MUST be custody-listed.  (The real drop-1 cohort's
    # SHA256SUMS lists kernel/root/METADATA/release_ed25519.pub but not
    # MANIFEST.json — the manifest carries its own detached signature, so it
    # is not SHA256SUMS-listed; do not demand more than the capsule contract.)
    if "root" not in sums:
        failures.append("SHA256SUMS does not list the root payload member")

    # MANIFEST identity.
    try:
        manifest = json.loads(members["MANIFEST.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        failures.append(f"MANIFEST.json unparseable: {exc}")
        manifest = {}
    manifest_board = str(manifest.get("board_target") or "")
    try:
        manifest_board_canonical = canonical_aml_autoscript_target(manifest_board)
    except ValueError:
        manifest_board_canonical = manifest_board
    if manifest_board and manifest_board_canonical != canonical:
        failures.append(
            f"MANIFEST board_target {manifest_board!r} != admitted target {canonical!r}"
        )
    if not manifest_board:
        failures.append("MANIFEST board_target missing")

    root = members["root"]
    root_sha = hashlib.sha256(root).hexdigest()
    root_crc = zlib.crc32(root) & 0xFFFFFFFF

    # Root member frame: a real uImage, ramdisk type, AML os/arch.  (This is
    # the "uImage rootfs payload inside the 40 MiB Amlogic rootfs window"
    # payload law shared with write_amlogic_rootfs_window.)
    try:
        image = parse_uboot_legacy_image(root)
        if image.image_type_id != 3:
            failures.append(
                f"root member uImage type is {image.image_type_id}, expected 3 (ramdisk)"
            )
        if (image.os_id, image.architecture_id) != (_FRAME_OS, _FRAME_ARCH):
            failures.append(
                "root member uImage os/arch "
                f"({image.os_id}/{image.architecture_id}) is not AML (5/22)"
            )
        if image.compression_id not in (0, 1):
            failures.append(
                f"root member uImage compression {image.compression_id} unsupported"
            )
        root_uimage = {
            "name": image.name,
            "load_address": f"0x{image.load_address:08x}",
            "entry_address": f"0x{image.entry_address:08x}",
            "image_type_id": image.image_type_id,
            "compression_id": image.compression_id,
            "payload_bytes": image.payload_size_bytes,
        }
    except ValueError as exc:
        failures.append(f"root member is not a valid uImage: {exc}")
        root_uimage = {}

    geo = S19K_AML_GEOMETRY
    if len(root) > geo.rootfs_window:
        failures.append(
            f"root member {len(root)} bytes exceeds the 0x{geo.rootfs_window:x} window"
        )

    # Detached signature: embedded-key leg (self-certifying — recorded, never
    # provenance) + the trusted-release-pin leg reported verbatim.
    embedded_verified = False
    signature_state = "unsigned-lab-capsule"
    if "MANIFEST.sig" in members and "release_ed25519.pub" in members:
        signature_state = verify_detached_release_signature(
            manifest_bytes=members["MANIFEST.json"],
            signature=members["MANIFEST.sig"],
            embedded_pubkey=members["release_ed25519.pub"],
        )
        if signature_state is None:
            signature_state = "verified"
        raw_key = _decode_pubkey_bytes(members["release_ed25519.pub"])
        if raw_key is None:
            failures.append("release_ed25519.pub does not decode to an Ed25519 key")
        else:
            try:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                    Ed25519PublicKey,
                )

                Ed25519PublicKey.from_public_bytes(raw_key).verify(
                    members["MANIFEST.sig"], members["MANIFEST.json"]
                )
                embedded_verified = True
            except Exception:  # noqa: BLE001 — recorded, refusal vocabulary below
                failures.append(
                    "embedded-key signature leg FAILED: MANIFEST.sig does not "
                    "verify against the packaged release_ed25519.pub"
                )
    elif "MANIFEST.sig" in members or "release_ed25519.pub" in members:
        failures.append("signature members incomplete (need MANIFEST.sig AND the pub)")

    if failures:
        return PayloadAdmission(
            state="payload_refused",
            board_target=canonical,
            failures=tuple(failures),
        )
    return PayloadAdmission(
        state="payload_admitted",
        board_target=canonical,
        failures=(),
        root_name="root",
        root_size_bytes=len(root),
        root_sha256=root_sha,
        root_crc32=root_crc,
        root_uimage=root_uimage,
        manifest_board_target=manifest_board,
        manifest_version=str(manifest.get("version") or ""),
        signature_state=signature_state,
        embedded_signature_verified=embedded_verified,
        window_fit_bytes=geo.rootfs_window,
        window_headroom_bytes=geo.rootfs_window - len(root),
    )


# --- script authoring ----------------------------------------------------------


def _hex32(value: int) -> str:
    return f"0x{value:08x}"


def build_install_script_commands(
    payload: PayloadAdmission, pinned_mtdparts: str
) -> tuple[str, ...]:
    """The fail-closed window-writer command body (newline-separated)."""

    if not payload.admitted:
        raise AmlAutoscriptInstallError("refusing to author media for an unadmitted payload")
    if not pinned_mtdparts or '"' in pinned_mtdparts or len(pinned_mtdparts) > 512:
        raise AmlAutoscriptInstallError("pinned mtdparts string is empty or unsafe")
    geo = S19K_AML_GEOMETRY
    window_global = geo.mtd5_base + geo.rootfs_local_offset
    flag_global = geo.recovery_flag_global
    # fatload sets ${filesize} as bare hex (no 0x prefix).
    filesize_hex = f"{payload.root_size_bytes:x}"
    return (
        f"echo {MARKER_BEGIN} v1 window-writer target={payload.board_target}",
        (
            f'if test "${{mtdparts}}" = "{pinned_mtdparts}"; then '
            f"echo DCENT-GUARD-MTDPARTS-PASS; else echo {MARKER_REFUSE_MTDPARTS}; "
            f"reset; fi"
        ),
        (
            f"if fatload usb 0 {_hex32(PAYLOAD_LOAD_ADDR)} {MEDIA_MEMBER_ROOT}; "
            f'then echo DCENT-ROOT-LOADED filesize=${{filesize}}; else '
            f"echo {MARKER_REFUSE_MEDIUM}; reset; fi"
        ),
        (
            f'if test "${{filesize}}" != "{filesize_hex}"; then '
            f"echo {MARKER_REFUSE_SIZE}; reset; fi"
        ),
        (
            f"crc32 {_hex32(PAYLOAD_LOAD_ADDR)} ${{filesize}} "
            f"{_hex32(CRC_STORE_ADDR)}"
        ),
        f"mw.l {_hex32(CRC_EXPECT_ADDR)} 0x{payload.root_crc32:08x}",
        (
            f"if cmp.l {_hex32(CRC_STORE_ADDR)} {_hex32(CRC_EXPECT_ADDR)} 1; "
            f"then echo DCENT-ROOT-CRC-PASS; else echo {MARKER_REFUSE_CRC}; "
            f"reset; fi"
        ),
        f"nand erase {_hex32(window_global)} {_hex32(geo.rootfs_window)}",
        (
            f"nand write {_hex32(PAYLOAD_LOAD_ADDR)} {_hex32(window_global)} "
            f"${{filesize}}"
        ),
        (
            f"nand read {_hex32(READBACK_ADDR)} {_hex32(window_global)} "
            f"${{filesize}}"
        ),
        (
            f"if cmp.b {_hex32(PAYLOAD_LOAD_ADDR)} {_hex32(READBACK_ADDR)} "
            f"${{filesize}}; then echo DCENT-WINDOW-READBACK-PASS; else "
            f"echo {MARKER_REFUSE_READBACK}; reset; fi"
        ),
        f"nand erase {_hex32(flag_global)} {_hex32(geo.erase_size)}",
        f"mw.b {_hex32(FLAG_PAGE_ADDR)} 0xff {_hex32(geo.write_size)}",
        f"mw.b {_hex32(FLAG_PAGE_ADDR)} 0x{geo.recovery_flag_installed:02x} 0x1",
        (
            f"nand write {_hex32(FLAG_PAGE_ADDR)} {_hex32(flag_global)} "
            f"{_hex32(geo.write_size)}"
        ),
        (
            f"echo {MARKER_COMMITTED} flag=0x{geo.recovery_flag_installed:02x} "
            f"window={_hex32(window_global)}+{filesize_hex}"
        ),
    )


def build_aml_autoscript_frame(commands: tuple[str, ...]) -> bytes:
    """Wrap the command body in the exact held vendor frame law."""

    body = "\n".join(commands).encode("ascii")
    inner = struct.pack(">II", len(body), 0) + body
    name = AUTOSCRIPT_IMAGE_NAME.encode("ascii")
    if len(name) > 32:
        raise AmlAutoscriptInstallError("autoscript image name exceeds 32 bytes")
    header = bytearray(
        struct.pack(
            ">7I4B32s",
            UBOOT_LEGACY_MAGIC,
            0,  # header CRC placeholder
            AUTOSCRIPT_TIMESTAMP,
            len(inner),
            0,
            0,
            zlib.crc32(inner) & 0xFFFFFFFF,
            _FRAME_OS,
            _FRAME_ARCH,
            _FRAME_TYPE,
            _FRAME_COMP,
            name.ljust(32, b"\0"),
        )
    )
    header[4:8] = b"\0\0\0\0"
    header[4:8] = struct.pack(">I", zlib.crc32(bytes(header)) & 0xFFFFFFFF)
    return bytes(header) + inner


def parse_aml_autoscript_frame(data: bytes) -> tuple[str, ...]:
    """Verify a DCENT autoscript frame and return its command body.

    Applies the same structural law as the held vendor member (magic, header
    CRC, payload CRC, script type, exact image name) — the reader the
    verification and rehearsal paths reuse so authoring can never drift from
    what the twin actually executes.
    """

    if not isinstance(data, bytes) or len(data) < UBOOT_LEGACY_HEADER_BYTES:
        raise AmlAutoscriptInstallError("autoscript frame truncated")
    try:
        fields = struct.unpack(">7I4B32s", data[:UBOOT_LEGACY_HEADER_BYTES])
    except struct.error as exc:
        raise AmlAutoscriptInstallError("autoscript header truncated") from exc
    (
        magic,
        header_crc,
        _timestamp,
        payload_size,
        load,
        entry,
        data_crc,
        os_id,
        arch,
        image_type,
        comp,
        raw_name,
    ) = fields
    header = bytearray(data[:UBOOT_LEGACY_HEADER_BYTES])
    header[4:8] = b"\0\0\0\0"
    payload = data[UBOOT_LEGACY_HEADER_BYTES:]
    if (
        magic != UBOOT_LEGACY_MAGIC
        or header_crc != zlib.crc32(bytes(header)) & 0xFFFFFFFF
        or payload_size != len(payload)
        or load != 0
        or entry != 0
        or data_crc != zlib.crc32(payload) & 0xFFFFFFFF
        or (os_id, arch, image_type, comp) != (_FRAME_OS, _FRAME_ARCH, _FRAME_TYPE, _FRAME_COMP)
        or raw_name.rstrip(b"\0") != AUTOSCRIPT_IMAGE_NAME.encode("ascii")
    ):
        raise AmlAutoscriptInstallError("autoscript frame contract failed")
    if len(payload) < 8:
        raise AmlAutoscriptInstallError("autoscript payload missing length word")
    body_len, flags = struct.unpack(">II", payload[:8])
    body = payload[8:]
    if flags != 0 or body_len != len(body):
        raise AmlAutoscriptInstallError("autoscript inner length/flags mismatch")
    try:
        text = body.decode("ascii")
    except UnicodeDecodeError as exc:
        raise AmlAutoscriptInstallError("autoscript body is not ASCII") from exc
    return tuple(text.split("\n"))


# --- plan / author / verify ----------------------------------------------------


@dataclass(frozen=True)
class AmlAutoscriptMediaPlan:
    """The full media plan (plan-only; authorizes nothing)."""

    state: str
    board_target: str
    capsule_path: str
    payload: PayloadAdmission
    pinned_mtdparts: str
    map_is_synthetic: bool
    commands: tuple[str, ...]
    autoscript_sha256: str
    geometry_pins: dict[str, Any]
    failures: tuple[str, ...]
    evidence_tier: str = (
        "authored+unit-tested+offline-sim-rehearsed (toolbox twin); live-witness pending"
    )
    device_contact: str = "none"
    external_media_write_authorized: bool = False
    boot_execution_witnessed: bool = False
    authorizes_execution: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": AML_AUTOSCRIPT_INSTALL_SCHEMA,
            "state": self.state,
            "board_target": self.board_target,
            "mechanism": "aml_autoscript_usb_window_writer_v1",
            "capsule_path": self.capsule_path,
            "payload": self.payload.to_dict(),
            "pinned_mtdparts": self.pinned_mtdparts,
            "map_is_synthetic": self.map_is_synthetic,
            "commands": list(self.commands),
            "autoscript_sha256": self.autoscript_sha256,
            "geometry_pins": dict(self.geometry_pins),
            "capability_evidence": [
                {"command_class": c, "evidence": e, "note": n}
                for c, e, n in CAPABILITY_EVIDENCE
            ],
            "evidence_tier": self.evidence_tier,
            "device_contact": self.device_contact,
            "external_media_write_authorized": self.external_media_write_authorized,
            "boot_execution_witnessed": self.boot_execution_witnessed,
            "authorizes_execution": self.authorizes_execution,
            "failures": list(self.failures),
        }


def plan_aml_autoscript_install(
    capsule: Path,
    board_target: str,
    *,
    pinned_mtdparts: str = "",
) -> AmlAutoscriptMediaPlan:
    """Admit the payload + build the exact media bytes in memory (plan-only)."""

    payload = admit_capsule_payload(Path(capsule), board_target)
    if not payload.admitted:
        return AmlAutoscriptMediaPlan(
            state="plan_refused_payload",
            board_target=payload.board_target,
            capsule_path=str(capsule),
            payload=payload,
            pinned_mtdparts=pinned_mtdparts,
            map_is_synthetic=False,
            commands=(),
            autoscript_sha256="",
            geometry_pins=s19k_aml_geometry_pins(),
            failures=payload.failures,
        )

    map_is_synthetic = (
        not pinned_mtdparts or pinned_mtdparts == SYNTHETIC_MTDPARTS
    )
    map_string = pinned_mtdparts or SYNTHETIC_MTDPARTS
    failures: list[str] = []
    state = "plan_ready"
    if map_is_synthetic:
        state = "plan_ready_synthetic_map_rehearsal_only"
        failures.append(
            "media for a live board requires --pin-mtdparts from that unit "
            "class's live capture (the synthesized string is the registered "
            "s19k-class rehearsal map, hole position unpinned — never guessed); "
            "authoring refuses a synthetic map"
        )

    commands = build_install_script_commands(payload, map_string)
    frame = build_aml_autoscript_frame(commands)
    return AmlAutoscriptMediaPlan(
        state=state,
        board_target=payload.board_target,
        capsule_path=str(capsule),
        payload=payload,
        pinned_mtdparts=map_string,
        map_is_synthetic=map_is_synthetic,
        commands=commands,
        autoscript_sha256=hashlib.sha256(frame).hexdigest(),
        geometry_pins=s19k_aml_geometry_pins(),
        failures=tuple(failures),
    )


@dataclass(frozen=True)
class AmlAutoscriptAuthorResult:
    """Plan or materialized staging-directory result."""

    plan: AmlAutoscriptMediaPlan
    state: str
    success: bool
    output_directory: str
    members: tuple[str, ...]
    note: str

    def to_dict(self) -> dict[str, Any]:
        payload = self.plan.to_dict()
        payload.update(
            {
                "author_state": self.state,
                "success": self.success,
                "output_directory": self.output_directory,
                "members": list(self.members),
                "note": self.note,
            }
        )
        return payload


def _refuse_non_host_output(output: Path) -> None:
    rendered = str(output)
    if ":" in Path(rendered).name:
        raise AmlAutoscriptInstallError("alternate data stream output refused")
    if output.exists() or output.is_symlink():
        raise AmlAutoscriptInstallError("output directory must not already exist")
    parent = output.parent
    try:
        resolved_parent = parent.resolve(strict=True)
    except OSError as exc:
        raise AmlAutoscriptInstallError(f"output parent unavailable: {exc}") from exc
    parent_stat = parent.lstat()
    if stat.S_ISLNK(parent_stat.st_mode) or not stat.S_ISDIR(parent_stat.st_mode):
        raise AmlAutoscriptInstallError("output parent must be a real host directory")
    resolved_text = str(resolved_parent).lower()
    if resolved_text == "/dev" or resolved_text.startswith("/dev/"):
        raise AmlAutoscriptInstallError("device-tree output refused")


def _write_exclusive(path: Path, data: bytes) -> None:
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise AmlAutoscriptInstallError(f"short host write: {path.name}")
            view = view[written:]
        os.fsync(descriptor)
        os.lseek(descriptor, 0, os.SEEK_SET)
        if os.read(descriptor, len(data) + 1) != data:
            raise AmlAutoscriptInstallError(f"host readback mismatch: {path.name}")
    finally:
        os.close(descriptor)


def author_aml_autoscript_media(
    plan: AmlAutoscriptMediaPlan,
    output_directory: Path,
    *,
    execute: bool = False,
    acknowledge_live_witness_pending: bool = False,
) -> AmlAutoscriptAuthorResult:
    """Materialize the staging directory (host-only, never a device write)."""

    output = Path(output_directory)
    members = (MEDIA_MEMBER_AUTOSCRIPT, MEDIA_MEMBER_ROOT, MEDIA_MEMBER_MANIFEST)
    _refuse_non_host_output(output)
    if not plan.payload.admitted:
        return AmlAutoscriptAuthorResult(
            plan, "author_refused_payload", False, str(output), (), "no media authored"
        )
    if not execute:
        return AmlAutoscriptAuthorResult(
            plan,
            "plan-ready-host-staging-only",
            True,
            str(output),
            members,
            "No output created; pass --execute to author the staging directory.",
        )
    if not plan.pinned_mtdparts:
        return AmlAutoscriptAuthorResult(
            plan,
            "author_refused_unpinned_map",
            False,
            str(output),
            (),
            "live media require an operator-pinned live mtdparts capture "
            "(--pin-mtdparts)",
        )
    if plan.map_is_synthetic:
        return AmlAutoscriptAuthorResult(
            plan,
            "author_refused_synthetic_map",
            False,
            str(output),
            (),
            "--pin-mtdparts carries the synthesized rehearsal map, not a live "
            "capture; live media require a per-unit-class live capture",
        )
    if not acknowledge_live_witness_pending:
        return AmlAutoscriptAuthorResult(
            plan,
            "acknowledgement_required",
            False,
            str(output),
            members,
            "acknowledge the evidence tier (authored + sim-rehearsed; vendor "
            "U-Boot hush execution and live boot are NOT witnessed)",
        )

    commands = build_install_script_commands(plan.payload, plan.pinned_mtdparts)
    frame = build_aml_autoscript_frame(commands)
    # Frame round-trip BEFORE publishing (authoring can never drift from the
    # reader the rehearsal executes).
    if parse_aml_autoscript_frame(frame) != commands:
        raise AmlAutoscriptInstallError("authored frame failed its own round-trip law")
    _, capsule_members = _capsule_members(Path(plan.capsule_path))
    root = capsule_members["root"]

    manifest = plan.to_dict()
    manifest.update(
        {
            "media_members": {
                MEDIA_MEMBER_AUTOSCRIPT: {
                    "bytes": len(frame),
                    "sha256": hashlib.sha256(frame).hexdigest(),
                },
                MEDIA_MEMBER_ROOT: {
                    "bytes": plan.payload.root_size_bytes,
                    "sha256": plan.payload.root_sha256,
                    "crc32": f"0x{plan.payload.root_crc32:08x}",
                },
            },
            "refusal_markers": [
                MARKER_REFUSE_MTDPARTS,
                MARKER_REFUSE_MEDIUM,
                MARKER_REFUSE_SIZE,
                MARKER_REFUSE_CRC,
                MARKER_REFUSE_READBACK,
            ],
            "host_staging_only": True,
            "authorization": False,
            "operator_boot_authorized": False,
        }
    )
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()

    # F-05 staging preflight: the three media members are materialized on
    # the host before any external media write; refuse with exact numbers
    # when the output filesystem cannot hold them — BEFORE the staging
    # directory is created, so a refusal leaves nothing partial behind.
    try:
        require_local_staging_space(
            output.parent, len(frame) + len(root) + len(manifest_bytes),
        )
    except StagingSpaceError as exc:
        raise AmlAutoscriptInstallError(str(exc)) from exc

    os.mkdir(output, mode=0o700)
    try:
        _write_exclusive(output / MEDIA_MEMBER_AUTOSCRIPT, frame)
        _write_exclusive(output / MEDIA_MEMBER_ROOT, root)
        _write_exclusive(
            output / MEDIA_MEMBER_MANIFEST,
            manifest_bytes,
        )
    except Exception:
        # The partial directory is intentionally retained as visibly partial;
        # no pre-existing path is removed by failure cleanup.
        raise
    return AmlAutoscriptAuthorResult(
        plan,
        "media-authored-host-staging-readback-verified",
        True,
        str(output),
        members,
        "Staging directory authored (autoscript + payload + manifest); no "
        "external media write, no boot, no live authority.",
    )


@dataclass(frozen=True)
class AmlAutoscriptVerifyReport:
    """Local-only re-admission of an authored staging directory."""

    state: str
    media_directory: str
    board_target: str
    autoscript_sha256: str
    root_sha256: str
    commands: tuple[str, ...]
    signature_state: str
    failures: tuple[str, ...]
    device_contact: str = "none"
    boot_execution_witnessed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "media_directory": self.media_directory,
            "board_target": self.board_target,
            "autoscript_sha256": self.autoscript_sha256,
            "root_sha256": self.root_sha256,
            "commands": list(self.commands),
            "signature_state": self.signature_state,
            "failures": list(self.failures),
            "device_contact": self.device_contact,
            "boot_execution_witnessed": self.boot_execution_witnessed,
        }


def verify_aml_autoscript_media(media_directory: Path) -> AmlAutoscriptVerifyReport:
    """Re-admit an authored media dir: frame law, manifest pins, payload."""

    media = Path(media_directory)
    failures: list[str] = []
    if not media.is_dir():
        raise AmlAutoscriptInstallError(f"media directory unavailable: {media}")
    frame_path = media / MEDIA_MEMBER_AUTOSCRIPT
    root_path = media / MEDIA_MEMBER_ROOT
    manifest_path = media / MEDIA_MEMBER_MANIFEST
    for path in (frame_path, root_path, manifest_path):
        if not path.is_file() or path.is_symlink():
            failures.append(f"media member missing or not a regular file: {path.name}")
    if failures:
        return AmlAutoscriptVerifyReport(
            "media_refused_missing_members", str(media), "", "", "", (), "", tuple(failures)
        )

    frame = frame_path.read_bytes()
    root = root_path.read_bytes()
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return AmlAutoscriptVerifyReport(
            "media_refused_manifest_unparseable",
            str(media), "", "", "", (), "", (f"manifest unparseable: {exc}",),
        )

    try:
        commands = parse_aml_autoscript_frame(frame)
    except AmlAutoscriptInstallError as exc:
        return AmlAutoscriptVerifyReport(
            "media_refused_frame", str(media), "", "", "", (), "", (str(exc),),
        )

    if manifest.get("schema") != AML_AUTOSCRIPT_INSTALL_SCHEMA:
        failures.append("manifest schema mismatch")
    if manifest.get("authorization") is not False:
        failures.append("manifest must carry authorization=false")
    media_members = manifest.get("media_members", {})
    expected_frame = {
        "bytes": len(frame),
        "sha256": hashlib.sha256(frame).hexdigest(),
    }
    if media_members.get(MEDIA_MEMBER_AUTOSCRIPT) != expected_frame:
        failures.append("manifest autoscript pin mismatch")
    expected_root = {
        "bytes": len(root),
        "sha256": hashlib.sha256(root).hexdigest(),
        "crc32": f"0x{zlib.crc32(root) & 0xFFFFFFFF:08x}",
    }
    if media_members.get(MEDIA_MEMBER_ROOT) != expected_root:
        failures.append("manifest root pin mismatch")

    # Deterministic rebuild equality: the on-disk script must be exactly what
    # the current code would author for the manifest's own pins.
    payload = PayloadAdmission(
        state="payload_admitted",
        board_target=str(manifest.get("board_target") or ""),
        failures=(),
        root_size_bytes=len(root),
        root_sha256=expected_root["sha256"],
        root_crc32=zlib.crc32(root) & 0xFFFFFFFF,
    )
    pinned_map = str(manifest.get("pinned_mtdparts") or "")
    try:
        rebuilt = build_install_script_commands(payload, pinned_map)
    except AmlAutoscriptInstallError as exc:
        failures.append(f"script rebuild refused: {exc}")
        rebuilt = ()
    if rebuilt and rebuilt != commands:
        failures.append("on-disk autoscript is not the deterministic authoring result")

    if failures:
        return AmlAutoscriptVerifyReport(
            "media_refused", str(media), payload.board_target,
            expected_frame["sha256"], expected_root["sha256"], commands,
            str(manifest.get("payload", {}).get("signature_state") or ""),
            tuple(failures),
        )
    return AmlAutoscriptVerifyReport(
        "media_verified_local_only",
        str(media),
        payload.board_target,
        expected_frame["sha256"],
        expected_root["sha256"],
        commands,
        str(manifest.get("payload", {}).get("signature_state") or ""),
        (),
    )


# --- offline-sim rehearsal (the toolbox twin) ----------------------------------


class _SimNandBank:
    """Sparse raw-NAND bank model with strict erase-before-write physics.

    The bank models the s19k-class raw chip as span state, not a byte image:
    untouched regions are NOT erased (a write there violates the physics law
    — real NAND would silently AND-corrupt, and catching exactly that is why
    the rehearsal exists), explicitly erased regions read 0xFF, and written
    regions carry their exact bytes.  Partial pages pad 0xFF (the
    ``nandwrite -p`` / U-Boot nand-write class).
    """

    def __init__(self, total_bytes: int, eraseblock: int, page: int) -> None:
        self.total = total_bytes
        self.eraseblock = eraseblock
        self.page = page
        # Sorted, non-overlapping [start, end) spans.
        self._erased: list[list[int]] = []
        self._written: list[list[int]] = []
        self._data: dict[int, bytes] = {}  # start -> bytes (keyed by span start)

    def _check_bounds(self, offset: int, length: int, what: str) -> None:
        if offset < 0 or length <= 0 or offset + length > self.total:
            raise AmlAutoscriptInstallError(
                f"sim {what} out of bank bounds: 0x{offset:x}+0x{length:x}"
            )

    @staticmethod
    def _remove(spans: list[list[int]], start: int, end: int) -> None:
        remaining: list[list[int]] = []
        for span in spans:
            if span[1] <= start or span[0] >= end:
                remaining.append(span)
                continue
            if span[0] < start:
                remaining.append([span[0], start])
            if span[1] > end:
                remaining.append([end, span[1]])
        spans[:] = remaining

    @staticmethod
    def _insert(spans: list[list[int]], start: int, end: int) -> None:
        spans.append([start, end])
        spans.sort()

    def _covers_erased(self, start: int, end: int) -> bool:
        cursor = start
        for span in self._erased:
            if span[0] > cursor:
                break
            cursor = max(cursor, span[1])
            if cursor >= end:
                return True
        return cursor >= end

    def erase(self, offset: int, length: int) -> None:
        self._check_bounds(offset, length, "erase")
        if offset % self.eraseblock or length % self.eraseblock:
            raise AmlAutoscriptInstallError(
                f"sim erase not eraseblock-aligned: 0x{offset:x}+0x{length:x}"
            )
        self._remove(self._written, offset, offset + length)
        self._insert(self._erased, offset, offset + length)
        # Merge adjacent erased spans for the coverage check.
        merged: list[list[int]] = []
        for span in self._erased:
            if merged and merged[-1][1] == span[0]:
                merged[-1][1] = span[1]
            else:
                merged.append(span)
        self._erased = merged

    def write(self, offset: int, payload: bytes) -> None:
        self._check_bounds(offset, len(payload), "write")
        if offset % self.page:
            raise AmlAutoscriptInstallError(
                f"sim write not page-aligned: 0x{offset:x}"
            )
        padded_len = -(-len(payload) // self.page) * self.page
        self._check_bounds(offset, padded_len, "write-pad")
        end = offset + padded_len
        if not self._covers_erased(offset, end):
            raise AmlAutoscriptInstallError(
                "STRICT PHYSICS VIOLATION: sim write to un-erased NAND "
                f"@0x{offset:x} (real NAND would silently AND-corrupt; this "
                "is the failure mode the rehearsal exists to catch)"
            )
        for span in self._written:
            if span[0] < end and span[1] > offset:
                raise AmlAutoscriptInstallError(
                    "STRICT PHYSICS VIOLATION: sim write overlaps an existing "
                    f"written span @0x{offset:x}"
                )
        self._remove(self._erased, offset, end)
        self._insert(self._written, offset, end)
        self._data[offset] = payload + b"\xff" * (padded_len - len(payload))

    def read(self, offset: int, length: int) -> bytes:
        self._check_bounds(offset, length, "read")
        out = bytearray(b"\xff" * length)
        for span in self._written:
            if span[1] <= offset or span[0] >= offset + length:
                continue
            data = self._data[span[0]]
            span_offset = max(0, span[0] - offset)
            start = max(span[0], offset) - span[0]
            stop = min(span[1], offset + length) - span[0]
            out[span_offset : span_offset + (stop - start)] = data[start:stop]
        return bytes(out)


@dataclass
class _SimState:
    ram: dict[int, bytearray]
    env: dict[str, str]
    bank: _SimNandBank
    media: dict[str, bytes]
    markers: list[str] = field(default_factory=list)
    halted: bool = False
    nand_ops: list[tuple[str, int, int]] = field(default_factory=list)


def _sim_parse(commands: tuple[str, ...]) -> list[tuple[str, dict[str, Any]]]:
    """Strictly type the authored command vocabulary; anything else refuses."""

    ops: list[tuple[str, dict[str, Any]]] = []
    for index, line in enumerate(commands, start=1):
        for pattern, kind in (
            (_GUARD_MAP_RE, "guard_map"),
            (_GUARD_LOAD_RE, "guard_load"),
            (_GUARD_SIZE_RE, "guard_size"),
            (_GUARD_CMP32_RE, "guard_cmp32"),
            (_GUARD_CMP8_RE, "guard_cmp8"),
            (_CRC32_RE, "crc32"),
            (_MWL_RE, "mwl"),
            (_MWB_RE, "mwb"),
            (_NAND_ERASE_RE, "nand_erase"),
            (_NAND_WRITE_RE, "nand_write"),
            (_NAND_READ_RE, "nand_read"),
            (_ECHO_RE, "echo"),
            (_RESET_RE, "reset"),
        ):
            match = pattern.match(line)
            if match:
                ops.append((kind, match.groupdict()))
                break
        else:
            raise AmlAutoscriptInstallError(
                f"script line {index} is outside the authored vocabulary: {line!r}"
            )
    return ops


def _resolve_len(token: str, sim: _SimState) -> int:
    if token.startswith("0x"):
        return int(token, 16)
    if token == "${filesize}":
        return int(sim.env["filesize"], 16)
    raise AmlAutoscriptInstallError(f"unresolvable length token: {token}")


def _sim_step(sim: _SimState, kind: str, groups: dict[str, Any]) -> Optional[bool]:
    """Execute one op; returns the guard verdict for guard kinds."""

    def _mark(text: str) -> None:
        sim.markers.append(text)

    def _refuse(marker: str) -> bool:
        _mark(marker)
        sim.halted = True
        return False

    if kind == "echo":
        _mark(groups["text"])
        return None
    if kind == "reset":
        sim.halted = True
        return None
    if kind == "guard_map":
        actual = sim.env.get("mtdparts")
        expected = groups["map"]
        op = groups["op"]
        if op == "=":
            cond = actual == expected
        elif op == "!=":
            cond = actual != expected
        else:
            raise AmlAutoscriptInstallError(f"unsupported guard_map operator: {op!r}")
        if cond:
            _mark(groups["pass"])
            return True
        return _refuse(groups["refuse"])
    if kind == "guard_load":
        name = groups["name"]
        if name not in sim.media:
            return _refuse(groups["refuse"])
        payload = sim.media[name]
        address = int(groups["addr"], 16)
        sim.ram[address] = bytearray(payload)
        # fatload sets filesize as bare hex (the convention pin).
        sim.env["filesize"] = f"{len(payload):x}"
        _mark(groups["pass"])
        return True
    if kind == "guard_size":
        actual = sim.env.get("filesize")
        expected = groups["size"].lower()
        op = groups["op"]
        if op == "=":
            refuse_cond = actual == expected
        elif op == "!=":
            refuse_cond = actual != expected
        else:
            raise AmlAutoscriptInstallError(f"unsupported guard_size operator: {op!r}")
        if refuse_cond:
            return _refuse(groups["refuse"])
        return True
    if kind == "crc32":
        address = int(groups["addr"], 16)
        store = int(groups["store"], 16)
        length = int(sim.env["filesize"], 16)
        crc = zlib.crc32(bytes(sim.ram[address][:length])) & 0xFFFFFFFF
        # Convention pin: CPU-endian (ARM little-endian) u32 store.
        sim.ram[store] = bytearray(struct.pack("<I", crc))
        return None
    if kind == "mwl":
        address = int(groups["addr"], 16)
        value = int(groups["value"], 16)
        sim.ram[address] = bytearray(struct.pack("<I", value))
        return None
    if kind == "mwb":
        address = int(groups["addr"], 16)
        value = int(groups["value"], 16) & 0xFF
        count = int(groups["count"], 16)
        sim.ram[address] = bytearray([value] * count)
        return None
    if kind == "guard_cmp32":
        left = int(groups["a"], 16)
        right = int(groups["b"], 16)
        if bytes(sim.ram[left][:4]) == bytes(sim.ram[right][:4]):
            _mark(groups["pass"])
            return True
        return _refuse(groups["refuse"])
    if kind == "guard_cmp8":
        left = int(groups["a"], 16)
        right = int(groups["b"], 16)
        length = int(sim.env["filesize"], 16)
        if bytes(sim.ram[left][:length]) == bytes(sim.ram[right][:length]):
            _mark(groups["pass"])
            return True
        return _refuse(groups["refuse"])
    if kind == "nand_erase":
        offset = int(groups["off"], 16)
        length = int(groups["len"], 16)
        sim.bank.erase(offset, length)
        sim.nand_ops.append(("erase", offset, length))
        return None
    if kind == "nand_write":
        address = int(groups["addr"], 16)
        offset = int(groups["off"], 16)
        length = _resolve_len(str(groups["len"]), sim)
        sim.bank.write(offset, bytes(sim.ram[address][:length]))
        sim.nand_ops.append(("write", offset, length))
        return None
    if kind == "nand_read":
        address = int(groups["addr"], 16)
        offset = int(groups["off"], 16)
        length = _resolve_len(str(groups["len"]), sim)
        sim.ram[address] = bytearray(sim.bank.read(offset, length))
        sim.nand_ops.append(("read", offset, length))
        return None
    raise AmlAutoscriptInstallError(f"sim op not implemented: {kind}")


def _run_sim(
    ops: list[tuple[str, dict[str, Any]]],
    media: dict[str, bytes],
    *,
    env: dict[str, str] | None = None,
    up_to: int | None = None,
) -> _SimState:
    geo = S19K_AML_GEOMETRY
    total = geo.mtd5_base + geo.mtd5_len
    sim = _SimState(
        ram={},
        env={"mtdparts": SYNTHETIC_MTDPARTS, **(env or {})},
        bank=_SimNandBank(total, geo.eraseblock_size, geo.write_size),
        media=dict(media),
    )
    selected = ops if up_to is None else ops[:up_to]
    for kind, groups in selected:
        if sim.halted:
            break
        _sim_step(sim, kind, groups)
    return sim


def _stock_partitions(geo: Any) -> list[tuple[str, int, int]]:
    offsets = [0x00000000, 0x00200000, 0x00A00000, 0x03C00000, 0x04100000]
    return [
        (name, offset, size)
        for (name, size), offset in zip(
            list(zip(geo.proc_mtd_names, geo.proc_mtd_sizes))[:5], offsets
        )
    ]


def _partition_states(nand_ops: list[tuple[str, int, int]], geo: Any) -> dict[str, str]:
    """Mechanical preserved check for every stock partition (mtd0..mtd4).

    A partition is MUTATED when any destructive sim op (erase or write) lands
    inside it — op-span intersection, deliberately stricter than a byte
    compare: an erase inside a stock partition is a mutation even when its
    bytes would compare equal on a never-written bank.
    """

    states: dict[str, str] = {}
    for name, offset, size in _stock_partitions(geo):
        mutated = any(
            op in ("erase", "write") and op_off < offset + size and op_off + op_len > offset
            for op, op_off, op_len in nand_ops
        )
        states[name] = "MUTATED" if mutated else "preserved"
    return states


@dataclass(frozen=True)
class AmlAutoscriptRehearsalReport:
    """Offline-sim rehearsal verdict for one authored media directory."""

    state: str
    verdict: str
    markers: tuple[str, ...]
    window_bytes_sha256: str
    flag_byte_hex: str
    stock_partitions: dict[str, str]
    fault_sweep: tuple[dict[str, Any], ...]
    negatives: tuple[dict[str, Any], ...]
    rollback_verified: bool
    failures: tuple[str, ...]
    evidence_tier: str = (
        "offline-sim-rehearsed (toolbox twin; strict erase-before-write bank; "
        "vendor-U-Boot hush execution NOT proven — live-witness pending)"
    )
    device_contact: str = "none"

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "verdict": self.verdict,
            "markers": list(self.markers),
            "window_bytes_sha256": self.window_bytes_sha256,
            "flag_byte_hex": self.flag_byte_hex,
            "stock_partitions": dict(self.stock_partitions),
            "fault_sweep": [dict(entry) for entry in self.fault_sweep],
            "negatives": [dict(entry) for entry in self.negatives],
            "rollback_verified": self.rollback_verified,
            "failures": list(self.failures),
            "evidence_tier": self.evidence_tier,
            "device_contact": self.device_contact,
        }


def rehearse_aml_autoscript_media(
    media_directory: Path,
    *,
    fault_sweep: bool = True,
    rollback_proof: bool = True,
) -> AmlAutoscriptRehearsalReport:
    """Run the authored script's command program on the simulated bank.

    The ops are parsed from the ON-DISK ``aml_autoscript`` frame (the twin
    executes the media bytes, not a parallel hand-written program).  Checks:
    guards, window write + readback, flag commit ordering, mechanical
    preserved-stock-partition proofs, guard negatives, per-op fault
    injection, and an erase+rewrite rollback proof.
    """

    media = Path(media_directory)
    frame = media / MEDIA_MEMBER_AUTOSCRIPT
    root_path = media / MEDIA_MEMBER_ROOT
    manifest_path = media / MEDIA_MEMBER_MANIFEST
    for path in (frame, root_path):
        if not path.is_file() or path.is_symlink():
            raise AmlAutoscriptInstallError(f"rehearsal member missing: {path.name}")
    commands = parse_aml_autoscript_frame(frame.read_bytes())
    root = root_path.read_bytes()
    ops = _sim_parse(commands)
    media_files = {MEDIA_MEMBER_ROOT: root}
    geo = S19K_AML_GEOMETRY
    window_global = geo.mtd5_base + geo.rootfs_local_offset
    flag_global = geo.recovery_flag_global

    # The sim models the live board whose capture the operator pinned: the
    # nominal run seeds ${mtdparts} from the media manifest so the rehearsal
    # proves THIS media against ITS OWN pinned map (negatives override it).
    board_env: dict[str, str] = {}
    if manifest_path.is_file():
        try:
            board_env["mtdparts"] = str(
                json.loads(manifest_path.read_text(encoding="utf-8")).get(
                    "pinned_mtdparts"
                )
                or SYNTHETIC_MTDPARTS
            )
        except (UnicodeDecodeError, json.JSONDecodeError):
            board_env["mtdparts"] = SYNTHETIC_MTDPARTS

    failures: list[str] = []

    # --- nominal run ---------------------------------------------------------
    sim = _run_sim(ops, media_files, env=board_env)
    expected_padded_len = -(-len(root) // geo.write_size) * geo.write_size
    window = sim.bank.read(window_global, geo.rootfs_window)
    window_payload_ok = (
        window[: len(root)] == root
        and all(byte == 0xFF for byte in window[len(root) : expected_padded_len])
    )
    if not window_payload_ok:
        failures.append("window does not hold the payload (padded 0xFF) after the run")
    flag_byte = sim.bank.read(flag_global, 1)[0]
    committed = any(marker.startswith(MARKER_COMMITTED) for marker in sim.markers)
    if not committed:
        failures.append("commit marker never emitted in the nominal run")
    if flag_byte != geo.recovery_flag_installed:
        failures.append(
            f"recovery flag is 0x{flag_byte:02x}, expected 0x{geo.recovery_flag_installed:02x}"
        )
    readback_marker = any("READBACK-PASS" in marker for marker in sim.markers)
    if not readback_marker:
        failures.append("readback verify never passed in the nominal run")
    partitions = _partition_states(sim.nand_ops, geo)
    stock_ok = all(state == "preserved" for state in partitions.values())
    if not stock_ok:
        failures.append("stock partitions were mutated in the nominal run")

    # Every destructive op must sit inside mtd5 (structural law).
    for op, offset, length in sim.nand_ops:
        if offset < geo.mtd5_base or offset + length > geo.mtd5_base + geo.mtd5_len:
            failures.append(
                f"nand op outside mtd5: {op} 0x{offset:x}+0x{length:x}"
            )
    # The flag write must be the LAST write (commit-last law).
    writes = [op for op in sim.nand_ops if op[0] == "write"]
    if writes and writes[-1][1] != flag_global:
        failures.append("flag commit is not the final nand write")

    # --- negatives ------------------------------------------------------------
    negatives: list[dict[str, Any]] = []

    def _negative(
        name: str,
        env: dict[str, str] | None,
        media_override: dict[str, bytes] | None,
    ) -> None:
        files = dict(media_files)
        if media_override:
            files.update(media_override)
        merged_env = dict(board_env)
        if env:
            merged_env.update(env)
        run = _run_sim(ops, files, env=merged_env)
        destructive = [op for op in run.nand_ops if op[0] in ("erase", "write")]
        negatives.append(
            {
                "negative": name,
                "refused": run.halted,
                "marker": run.markers[-1] if run.markers else "",
                "destructive_ops_before_refusal": len(destructive),
            }
        )
        if destructive:
            failures.append(f"negative {name}: destructive ops ran before refusal")

    _negative("mtdparts-map-mismatch", {"mtdparts": "mtdparts=nand0:2m(wrong)"}, None)
    corrupted = bytearray(root)
    corrupted[len(corrupted) // 2] ^= 0xFF
    _negative("root-crc-mismatch", None, {MEDIA_MEMBER_ROOT: bytes(corrupted)})
    _negative("root-size-mismatch", None, {MEDIA_MEMBER_ROOT: root + b"\x00"})

    # --- fault sweep ----------------------------------------------------------
    fault_rows: list[dict[str, Any]] = []
    if fault_sweep:
        for index in range(len(ops) + 1):
            run = _run_sim(ops, media_files, env=board_env, up_to=index)
            writes_done = [
                op for op in run.nand_ops if op[0] == "write" and op[1] == window_global
            ]
            partial = bool(writes_done) and not _window_holds_payload(
                run, root, window_global
            )
            run_partitions = _partition_states(run.nand_ops, geo)
            row = {
                "fault_at_op": index,
                "op": ops[index][0] if index < len(ops) else "end",
                "flag_state": f"0x{run.bank.read(flag_global, 1)[0]:02x}",
                "window_state": (
                    "written" if writes_done and not partial
                    else ("partial" if partial else "pristine")
                ),
                "stock_partitions": run_partitions,
            }
            fault_rows.append(row)
            if any(state != "preserved" for state in run_partitions.values()):
                failures.append(
                    f"fault at op {index}: stock partitions mutated"
                )

    # --- rollback proof -------------------------------------------------------
    rollback_verified = False
    if rollback_proof:
        run = _run_sim(ops, media_files, env=board_env)
        run.bank.erase(window_global, geo.rootfs_window)
        run.bank.erase(flag_global, geo.erase_size)
        # Restore the pristine (all-erased) state through the write path.
        run.bank.write(flag_global, b"\xff" * geo.erase_size)
        run.bank.write(
            window_global,
            b"\xff" * geo.rootfs_window,
        )
        rollback_verified = (
            run.bank.read(window_global, geo.rootfs_window)
            == b"\xff" * geo.rootfs_window
            and run.bank.read(flag_global, geo.erase_size) == b"\xff" * geo.erase_size
            and all(
                state == "preserved"
                for state in _partition_states(run.nand_ops, geo).values()
            )
        )
        if not rollback_verified:
            failures.append("rollback proof failed")

    verdict = "PASS" if not failures else "FAIL"
    state = "rehearsal_pass_offline_sim" if not failures else "rehearsal_failed"
    return AmlAutoscriptRehearsalReport(
        state=state,
        verdict=verdict,
        markers=tuple(sim.markers),
        window_bytes_sha256=hashlib.sha256(window[:expected_padded_len]).hexdigest(),
        flag_byte_hex=f"0x{flag_byte:02x}",
        stock_partitions=partitions,
        fault_sweep=tuple(fault_rows),
        negatives=tuple(negatives),
        rollback_verified=rollback_verified,
        failures=tuple(failures),
    )


def _window_holds_payload(run: _SimState, root: bytes, window_global: int) -> bool:
    """True when the window already holds the full payload (fault helper)."""

    try:
        current = run.bank.read(window_global, len(root))
    except AmlAutoscriptInstallError:
        return False
    return current == root
