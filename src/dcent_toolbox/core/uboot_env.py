# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""U-Boot environment binary builder.

Ported from dcentos/scripts/switch_firmware.py CRC32 logic.
Handles standard (4-byte CRC header) and redundant (5-byte: CRC + flags) formats.

S9 U-Boot env lives on mtd4 (512K), but only 128KB is used per environment copy.

LADDER LAW (RESCUE-PHASE-1, 2026-11-05): every env this module authors that
carries a NAND boot script carries the stock ``auto_recovery`` auto-revert
ladder, byte-shaped after the held stock receipts (see AUTO_RECOVERY_SCRIPT),
and every bootargs string WE author carries ``panic=5`` (a panicking kernel
re-enters U-Boot, where the armed ladder reverts the trial slot). Env
rebuilds of existing (possibly pre-law) envs go through
:func:`migrate_env_ladder`, which exact-match-splices our known pre-law
texts and REFUSES unknown boot-script shapes. Design:
internal development notes §2.2/§3.1.
"""

from __future__ import annotations

import hashlib
import shlex
import struct
import textwrap

from dcent_toolbox.core.nand_layout import S9_UBOOT_ENV_SIZE

# U-Boot env size (128KB — standard for S9/S17/S19 Zynq). Canonical value lives
# in core.nand_layout so it can't drift from the install/backup path.
ENV_SIZE = S9_UBOOT_ENV_SIZE


def _build_crc32_table() -> list[int]:
    """Build CRC32 lookup table (computed once at module load)."""
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            if c & 1:
                c = 0xEDB88320 ^ (c >> 1)
            else:
                c = c >> 1
        table.append(c)
    return table


_CRC32_TABLE = _build_crc32_table()


def _crc32(data: bytes) -> int:
    """CRC32 matching U-Boot's crc32 implementation."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _CRC32_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def parse_uboot_env(raw: bytes) -> tuple[dict[str, str], int]:
    """Parse a U-Boot environment binary.

    Args:
        raw: Raw bytes from NAND (at least ENV_SIZE bytes).

    Returns:
        (env_vars dict, header_size) where header_size is 4 (standard) or 5 (redundant).

    Raises:
        ValueError: If a complete copy is missing or CRC doesn't match either format.
    """
    if len(raw) < ENV_SIZE:
        raise ValueError(f"Environment data too small: {len(raw)} bytes")

    stored_crc = struct.unpack("<I", raw[:4])[0]

    # Try standard format: CRC32(4) + data
    env_data = raw[4:ENV_SIZE]
    calc_crc = _crc32(env_data)
    header_size = 4

    if stored_crc != calc_crc:
        # Try redundant format: CRC32(4) + flags(1) + data
        env_data = raw[5:ENV_SIZE]
        calc_crc = _crc32(env_data)
        if stored_crc != calc_crc:
            raise ValueError(
                f"CRC mismatch: stored=0x{stored_crc:08X}, "
                f"calc_std=0x{_crc32(raw[4:ENV_SIZE]):08X}, "
                f"calc_red=0x{calc_crc:08X}"
            )
        header_size = 5

    # Parse null-terminated key=value pairs (double-null terminates)
    end_idx = env_data.find(b"\x00\x00")
    if end_idx < 0:
        end_idx = len(env_data)
    env_str = env_data[:end_idx + 1]
    vars_raw = [v for v in env_str.split(b"\x00") if v]

    env_vars: dict[str, str] = {}
    for v in vars_raw:
        v_str = v.decode("ascii", errors="replace")
        eq_pos = v_str.find("=")
        if eq_pos > 0:
            env_vars[v_str[:eq_pos]] = v_str[eq_pos + 1:]

    return env_vars, header_size


# ── The stock auto_recovery ladder (byte-pinned from held receipts) ─────────
#
# LAW (RESCUE-PHASE-1, 2026-11-05): every U-Boot environment this module
# AUTHORS that carries a NAND boot script must carry the stock auto-revert
# ladder — the `auto_recovery` script key, the `firmware_select` script key,
# and a `run firmware_select && run auto_recovery` call inside the NAND boot
# script ahead of the kernel load. Design:
# internal development notes §2.2/§3.1.
#
# Both constants below are byte-pinned to the held receipts and verified
# byte-identical across three artifacts (desk check, 2026-11-05):
#   am1: research/extractions/s9/mtd1_uboot.bin — the UBI-era 2016.03
#        default-env blob @0x64A9E / @0x649C0
#        (sha256 69d9a257…ed681; S9-UBOOT-LADDER-RE.md §3.1), and the same
#        script in the S9i saved env research/extractions/s9/
#        mtd4_uboot_env.bin copy1 (sha256 572f92a6…b720; S9-UBOOT-LADDER-RE
#        §3.3);
#   am2: research/extractions/s19j-am2-139/uboot_env.txt (the held
#        lab unit S19j Pro saved env) — byte-identical script text.
# No stock Bitmain U-Boot in the held corpus has bootcount/altbootcmd
# (OTA2-RESCUE-DESIGN §2.1) — this env-resident script is the one
# unattended bad-boot fallback; a unit whose env lacks it has NO auto-revert.
AUTO_RECOVERY_SCRIPT = (
    "if test x${upgrade_stage} = x0; then "
    "echo Trying to boot system after upgrade... && "
    "setenv upgrade_stage 1 && saveenv; "
    "elif test x${upgrade_stage} = x1; then "
    "echo Revert to previous firmware after unsuccessful upgrade... && "
    "if test x${firmware} = x1; then setenv firmware 2; else setenv firmware 1; fi; "
    "setenv upgrade_stage && setenv first_boot && saveenv && reset; "
    "else exit 0; fi"
)

FIRMWARE_SELECT_SCRIPT = (
    "if test x${firmware} = x1; then "
    "setenv bitstream fpga1 && setenv firmware_name firmware1 && setenv firmware_mtd 7; "
    "else setenv bitstream fpga2 && setenv firmware_name firmware2 && "
    "setenv firmware_mtd 8; fi"
)

# The stock call shape spliced into a NAND boot script (receipt: the lab unit
# saved-env `nandboot`, which contains exactly this once, ahead of
# `setenv bootargs`). Byte shape, not cosmetic: `run firmware_select` first
# (derives bitstream/firmware_name/firmware_mtd from the slot), then
# `run auto_recovery` (the ladder: stage 0 -> bump+saveenv BEFORE bootm;
# stage 1 on any later pass -> flip slot, delete markers, reset; absent ->
# exit 0 committed — S9-UBOOT-LADDER-RE §4).
LADDER_CALL = "run firmware_select && run auto_recovery"

# panic law (OTA2-RESCUE-DESIGN §3.1(a)): a panicking kernel must reboot in
# 5 s so it re-enters U-Boot, where the armed ladder reverts the trial slot.
# Applied wherever WE author bootargs; never to stock-preserved env values.
PANIC_BOOTARG = "panic=5"


def ladder_bootargs_guard(bootargs: str) -> str:
    """Append the panic=5 reboot law to a bootargs string WE author.

    An existing ``panic=`` policy of any value is preserved (never fight an
    authored policy we did not set); only its absence is filled.
    """
    if not isinstance(bootargs, str) or not bootargs:
        raise ValueError("authored bootargs must be a non-empty string")
    if "panic=" in bootargs:
        return bootargs
    return f"{bootargs} {PANIC_BOOTARG}"


def require_ladder_capable_mtdparts(mtdparts: str) -> None:
    """REFUSE (ValueError) an mtdparts layout the ladder cannot ride.

    The ladder's revert flips the ``firmware`` slot pointer (and
    ``firmware_select`` derives the fpga1/fpga2 bitstream pair from it), so a
    layout without both firmware slots and both fpga partitions makes the
    ladder inert decoration. An env-authoring path handed such a vintage must
    refuse rather than silently omit the net (RESCUE-PHASE-1 law).
    """
    if not isinstance(mtdparts, str) or not mtdparts:
        raise ValueError("ladder law: an mtdparts definition is required")
    for partition in ("(firmware1)", "(firmware2)", "(fpga1)", "(fpga2)"):
        if partition not in mtdparts:
            raise ValueError(
                f"ladder law: mtdparts lacks the A/B ladder geometry "
                f"(missing {partition}): {mtdparts}"
            )


def build_uboot_env(
    env_vars: dict[str, str],
    header_size: int = 4,
    env_size: int = ENV_SIZE,
    flags_byte: bytes = b"\x00",
) -> bytes:
    """Build a U-Boot environment binary from key=value pairs.

    Args:
        env_vars: Environment variables to encode.
        header_size: 4 for standard, 5 for redundant format.
        env_size: Total env size (default 128KB).
        flags_byte: Flags byte for redundant format (preserved from original).

    Returns:
        Complete env binary (env_size bytes) with correct CRC32.
    """
    # Build null-separated key=value data with double-null terminator
    env_data = b""
    for key in sorted(env_vars.keys()):
        env_data += f"{key}={env_vars[key]}\x00".encode("ascii")
    env_data += b"\x00"

    # Pad to fill remaining space (0xFF = erased NAND)
    pad_size = env_size - header_size
    if len(env_data) > pad_size:
        raise ValueError(
            f"Environment data too large: {len(env_data)} bytes "
            f"(max {pad_size} for header_size={header_size})"
        )
    env_data = env_data + b"\xff" * (pad_size - len(env_data))

    # Compute CRC and build header
    crc = _crc32(env_data)
    if header_size == 5:
        return struct.pack("<I", crc) + flags_byte[:1] + env_data
    else:
        return struct.pack("<I", crc) + env_data


def build_install_env(
    firmware_slot: int,
    mac: str | None = None,
    hwid: str | None = None,
    existing_env: bytes | None = None,
    *,
    recovery_fit_size: int | None = None,
    recovery_fit_sha256: str | None = None,
) -> bytes:
    """Build a U-Boot env binary for a fresh DCENTos install.

    If existing_env is provided, patches it (preserving all existing vars).
    Otherwise builds a minimal env from scratch.

    Args:
        firmware_slot: 1 (mtd7) or 2 (mtd8).
        mac: MAC address to preserve (optional).
        hwid: Hardware ID to preserve (optional).
        existing_env: Raw env binary to patch (from nanddump of mtd4).

    Returns:
        Complete env binary ready to flash to mtd4.
    """
    if type(firmware_slot) is not int or firmware_slot not in (1, 2):
        raise ValueError("install firmware must be exact slot 1 or 2")
    if existing_env is not None:
        env_vars, header_size = parse_uboot_env(existing_env)
        # For redundant format, increment flags byte so U-Boot treats this
        # copy as newer than the stale copy (U-Boot uses highest flags value).
        if header_size == 5:
            flags_byte = bytes([(existing_env[4] + 1) & 0xFF])
        else:
            flags_byte = b"\x00"
        # LADDER LAW (RESCUE-PHASE-1, 2026-11-05): this rebuild re-authors the
        # whole env binary, so the env we WRITE must carry the ladder. A
        # boot script that is neither ladder-bearing nor one of our known
        # pre-law texts REFUSES here — never silently re-emit a ladderless
        # boot path. See migrate_env_ladder().
        env_vars = migrate_env_ladder(env_vars)
    else:
        if (
            type(recovery_fit_size) is not int
            or recovery_fit_size != S9_FIRST_INSTALL_RECOVERY_FIT_SIZE
            or recovery_fit_sha256 != S9_FIRST_INSTALL_RECOVERY_FIT_SHA256
        ):
            raise ValueError("fresh install requires the exact admitted phase-1 recovery FIT size/digest")
        # Build minimal bootable env from scratch.
        # MUST include bootcmd/bootargs or U-Boot won't know how to boot.
        # LADDER LAW: carries the stock auto-revert ladder (script keys +
        # the call inside the boot script) and the panic=5 kernel-reboot law
        # in the authored bootargs — a bad first boot of the new slot then
        # auto-reverts on the next reset instead of hanging for serial.
        # This env is the PERSISTENT post-install env of the S9 two-reboot
        # flow (stock_installer phase 2 writes it to mtd4); before
        # 2026-11-05 it was authored ladderless — the exact exposure
        # OTA2-RESCUE-DESIGN §2.2 pinned as "ladderless by our own hand".
        env_vars = {
            "bootcmd": "run nand_boot",
            "auto_recovery": AUTO_RECOVERY_SCRIPT,
            "firmware_select": FIRMWARE_SELECT_SCRIPT,
            "nand_boot": MINIMAL_NAND_BOOT,
            "bootargs": minimal_runtime_bootargs(firmware_slot),
            "mtdids": "nand0=pl35x-nand",
            "mtdparts": BRAIINS_MTDPARTS,
            "dcent_s9_first_install_recovery": S9_FIRST_INSTALL_RECOVERY,
            # Provenance from phase-1 SHA256 readback, NOT a runtime SHA
            # claim: this held U-Boot has iminfo but no hash command.
            "dcent_s9_recovery_fit_expected_sha256": recovery_fit_sha256,
            "ethact": "Gem.e000b000",
        }
        # Exact 22.08.1 donor uboot_env.bin uses CRC32(data[5:]) + flag01.
        # A standard four-byte header is not readable by that redundant ABI.
        header_size = 5
        flags_byte = b"\x01"

    # Set firmware slot
    env_vars["firmware"] = str(firmware_slot)

    # Enable auto-recovery for the first boot into the new slot. The target
    # firmware becomes permanent only after S99upgrade confirms a healthy boot.
    env_vars["upgrade_stage"] = "0"
    # S99upgrade commits only the complete armed tuple. Omitting first_boot
    # makes a healthy fresh install uncommittable and the next reset reverts
    # it through auto_recovery (possibly into a never-installed other slot).
    env_vars["first_boot"] = "yes"
    env_vars.pop("sd_boot", None)

    # Preserve identity data if provided
    if mac is not None:
        env_vars["ethaddr"] = mac
    if hwid is not None:
        env_vars["miner_hwid"] = hwid

    return build_uboot_env(env_vars, header_size, flags_byte=flags_byte)


# BraiinsOS 10-partition NAND layout for S9 Zynq
# Source: BraiinsOS stage1.sh CONTROL file + uboot_env.config
BRAIINS_MTDPARTS = (
    "mtdparts=pl35x-nand:"
    "512k(boot),"
    "2560k(uboot),"
    "2m(fpga1),"
    "2m(fpga2),"
    "512k(uboot_env),"
    "512k(miner_cfg),"
    "22m(recovery),"
    "95m(firmware1),"
    "95m(firmware2),"
    "36m(factory)"
)
# The ladder rides this map (firmware1/2 + fpga1/2 A/B pairs). Pinned at
# authorship so a future edit to the map cannot silently strand the ladder.
require_ladder_capable_mtdparts(BRAIINS_MTDPARTS)

# Full bootcmd chain from BraiinsOS uboot_env.config
_BRAIINS_BOOTCMD = (
    "run set_bootargs && run load_fpga && "
    "nand read ${load_addr} ${kernel_off} ${kernel_size} && "
    "bootm ${load_addr}"
)

_BRAIINS_BOOTARGS = (
    "console=ttyPS0,115200 root=/dev/ram0 r rootfstype=squashfs "
    "${mtdparts},256m@0x0(nand) earlyprintk"
)

# panic law applied to the authored transition bootargs (RESCUE-PHASE-1).
_TRANSITION_BOOTARGS = ladder_bootargs_guard(_BRAIINS_BOOTARGS)
# Fresh first-party stock installs never stage the vendor's automatic stage2
# archive. Its historical whole-chip alias creates an eleventh MTD device,
# contradicting our phase2 exact ten-row gate. Keep the historical constants
# above for receipt/migration recognition; new transitions emit only our map.
S9_STOCK_TRANSITION_BOOTARGS = ladder_bootargs_guard(
    _BRAIINS_BOOTARGS.replace(",256m@0x0(nand)", "")
)

# ── Rescue-env migration table (RESCUE-PHASE-1, 2026-11-05) ────────────────
#
# Exact-match splices for the pre-law (ladderless) boot texts this module and
# its siblings authored before the ladder law, plus the am2 vendor nandboot
# vintage (the lab unit saved-env text with the ladder call stripped — the shape
# a Bitmain/VNish-era am2 env writer could leave behind; OTA2-RESCUE-DESIGN
# §2.2: on am2 the ladder survives only while the saved env that carries it
# survives). Every LEGACY_* text below is byte-pinned to the source that
# emitted it; migration swaps in the ladder-bearing counterpart and never
# guesses at a foreign boot path (unknown shape -> ValueError).

# (a) The minimal install env this module authored pre-law (the persistent
# post-two-reboot env written to mtd4 by stock_installer phase 2).
LEGACY_MINIMAL_NAND_BOOT = (
    "ubi part firmware${firmware} && "
    "ubi read 0x3000000 kernel && "
    "bootm 0x3000000"
)
LEGACY_LADDER_MINIMAL_NAND_BOOT = f"{LADDER_CALL} && {LEGACY_MINIMAL_NAND_BOOT}"
# The phase-2 writer creates kernel=UBI volume0, rootfs.squashfs=volume1,
# rootfs_data=volume2. Its pinned donor kernel has UBI_BLOCK + SQUASHFS_XZ.
# U-Boot passes getenv("bootargs") verbatim: variables stored inside that
# value are not recursively expanded. Construct the real args on EVERY boot
# after firmware_select chooses mtd7/8, including after a selector revert.
# noinitrd prevents the donor FIT's legacy Squashfs ramdisk taking custody.
MINIMAL_BOOTARGS_TEMPLATE = (
    "console=ttyPS0,115200 noinitrd ubi.mtd=${firmware_mtd} ubi.block=0,1 "
    "root=/dev/ubiblock0_1 ro rootfstype=squashfs rootwait ${mtdparts} earlyprintk panic=5"
)
S9_FIRST_INSTALL_RECOVERY_FIT_SIZE = 5888772
S9_FIRST_INSTALL_RECOVERY_FIT_SHA256 = (
    "ecd346bc2944666b77d689358c338c781e46625fb5546b2919cff1d071ed0767"
)
# Phase 1 readback-verifies this exact FIT at absolute 0x0b000000. The
# independent stock partition map puts it inside future firmware2, NOT mtd6
# (which our phase-1 32MiB erase leaves blank). No new rescue partition is
# written here. On a failed first install slot2 is unproved/blank; this
# read-only RAM bootstrap is its backstop. After a healthy first boot the
# next OTA may retire those raw bytes while provisioning slot2.
S9_FPGA_GZIP_SIZE = 164570
S9_FPGA_LOAD_TEMPLATE = (
    f"nand read 0x3000000 ${{bitstream}} 0x{S9_FPGA_GZIP_SIZE:x} && "
    "unzip 0x3000000 0x100000 && fpga loadb 0 0x100000 ${filesize}"
)
S9_FIRST_INSTALL_RECOVERY = (
    f"{S9_FPGA_LOAD_TEMPLATE.replace('${bitstream}', 'fpga1')} && "
    "setenv bootargs console=ttyPS0,115200 root=/dev/ram0 r rootfstype=squashfs "
    "${mtdparts} earlyprintk panic=5 && "
    f"nand read 0x3000000 0xb000000 0x{S9_FIRST_INSTALL_RECOVERY_FIT_SIZE:x} && "
    "iminfo 0x3000000 && bootm 0x3000000"
)
# The first OTA relocates the pinned FIT to dedicated mtd6 and verifies
# BOTH redundant env copies before it may initialize firmware2. Preserve
# the exact loader except for its named NAND source; never restore the
# retired absolute firmware2 address during a later ladder migration.
S9_PARTITION_RECOVERY = S9_FIRST_INSTALL_RECOVERY.replace("0xb000000", "recovery")
MINIMAL_NAND_BOOT = (
    f"if {LADDER_CALL} && {S9_FPGA_LOAD_TEMPLATE} && "
    f"setenv bootargs {MINIMAL_BOOTARGS_TEMPLATE} && "
    "ubi part firmware${firmware} && ubi read 0x3000000 kernel; "
    "then bootm 0x3000000; fi; run auto_recovery; "
    "run dcent_s9_first_install_recovery"
)


def minimal_runtime_bootargs(firmware_slot: int) -> str:
    if type(firmware_slot) is not int or firmware_slot not in (1, 2):
        raise ValueError("minimal bootargs require exact slot 1 or 2")
    return MINIMAL_BOOTARGS_TEMPLATE.replace(
        "${firmware_mtd}", str(6 + firmware_slot)
    ).replace("${mtdparts}", BRAIINS_MTDPARTS)


LEGACY_MINIMAL_BOOTARGS = (
    "console=ttyPS0,115200 "
    "root=ubi0:rootfs rootfstype=squashfs "
    "ubi.mtd=firmware${firmware}"
)

# (b) The S9 stock-transition env this module authored pre-law (the phase-1
# env copies at mtd0+0x700000/0x720000).
LEGACY_TRANSITION_NANDBOOT = (
    "echo Copying FIT from NAND flash to RAM... && "
    "run uenv_load; "
    "test x${sd_boot} = xyes && run sdboot; "
    "run set_bootargs && run load_fpga && "
    "nand read ${load_addr} ${kernel_off} ${kernel_size} && "
    "bootm ${load_addr}"
)
# Splice point mirrors the stock receipt: the ladder call sits between the
# sdboot gate and the bootargs construction (the lab unit nandboot has exactly
# `run firmware_select && run auto_recovery && setenv bootargs …` there).
TRANSITION_NANDBOOT = (
    "echo Copying FIT from NAND flash to RAM... && "
    "run uenv_load; "
    "test x${sd_boot} = xyes && run sdboot; "
    f"{LADDER_CALL} && "
    "run set_bootargs && run load_fpga && "
    "nand read ${load_addr} ${kernel_off} ${kernel_size} && "
    "bootm ${load_addr}"
)
LEGACY_TRANSITION_SET_BOOTARGS = f"setenv bootargs {_BRAIINS_BOOTARGS}"

# (c) The am2 vendor nandboot vintage: the held lab unit saved-env text with the
# single ladder call removed. Migrating it back inserts the call at the exact
# stock position, so migrate(strip(lab unit)) reproduces the lab unit nandboot
# byte-for-byte (the desk oracle in tests/test_uboot_ladder_law.py).
AM2_VENDOR_LADDER_CALL = f"{LADDER_CALL} && "
# Byte-pinned receipt values; tests assert these against
# research/extractions/s19j-am2-139/uboot_env.txt (read-only citation).
AM2_VENDOR_NANDBOOT_RECEIPT = (
    "echo Copying FIT from NAND flash to RAM... && "
    "if test x${recovery} = xyes; then recovery=${recovery}; "
    "recovery_mtdparts=${recovery_mtdparts}; env set recovery; "
    "env set recovery_mtdparts; saveenv; fi; "
    "test x${first_boot} != xyes && run uenv_load; "
    "test x${factory_reset} = xyes && run uenv_reset; "
    "test x${sd_boot} = xyes && run sdboot; "
    "test x${recovery} = xyes && run nandboot_recovery; "
    "run firmware_select && run auto_recovery && "
    "setenv bootargs console=ttyPS0,115200 noinitrd ubi.mtd=${firmware_mtd} "
    "ubi.block=0,1 root=/dev/ubiblock0_1 r rootfstype=squashfs rootwait "
    "${mtdparts} earlyprintk && "
    "mw.l 0xF8000008 0x0000DF0D && mw.l 0xF8000170 0x00400400 && "
    "mw.l 0xF8000004 0x0000767B && "
    "nand read ${load_addr} ${bitstream} ${bitstream_size} && "
    "unzip ${load_addr} ${bitstream_addr} && "
    "fpga loadb 0 ${bitstream_addr} ${bitstream_size} && "
    "run nandboot_mode_select && "
    "ubi part ${firmware_name} && ubi read ${load_addr} kernel && "
    "gpio set ${led_green}; bootm ${load_addr}"
)
LEGACY_AM2_VENDOR_NANDBOOT = AM2_VENDOR_NANDBOOT_RECEIPT.replace(
    AM2_VENDOR_LADDER_CALL, "", 1
)

# The held S9 saved/default env has the same ladder path without AM2's
# register-unlock triplet. This exact derivation is checked against both raw
# S9 receipts; a substring occurrence is never recovery authority.
S9_VENDOR_NANDBOOT_RECEIPT = AM2_VENDOR_NANDBOOT_RECEIPT.replace(
    "mw.l 0xF8000008 0x0000DF0D && mw.l 0xF8000170 0x00400400 && "
    "mw.l 0xF8000004 0x0000767B && ",
    "",
    1,
)
LEGACY_S9_VENDOR_NANDBOOT = S9_VENDOR_NANDBOOT_RECEIPT.replace(
    AM2_VENDOR_LADDER_CALL, "", 1
)

# bootargs-guard table: keys whose value WE authored pre-law, migrated to the
# panic=5 form. Foreign bootargs values are preserved verbatim (stock envs
# are never edited for panic policy — OTA2-RESCUE-DESIGN §3.1(a)).
_LEGACY_BOOTARGS_FORMS = {
    "bootargs": (LEGACY_MINIMAL_BOOTARGS, ladder_bootargs_guard(LEGACY_MINIMAL_BOOTARGS)),
    "set_bootargs": (
        LEGACY_TRANSITION_SET_BOOTARGS,
        f"setenv bootargs {_TRANSITION_BOOTARGS}",
    ),
}

# Legacy->ladder-bearing boot-script table for migrate_env_ladder().
_LADDER_BOOT_SCRIPT_FORMS = (
    ("nand_boot", LEGACY_MINIMAL_NAND_BOOT, MINIMAL_NAND_BOOT),
    ("nand_boot", LEGACY_LADDER_MINIMAL_NAND_BOOT, MINIMAL_NAND_BOOT),
    ("nandboot", LEGACY_TRANSITION_NANDBOOT, TRANSITION_NANDBOOT),
    ("nandboot", LEGACY_AM2_VENDOR_NANDBOOT, AM2_VENDOR_NANDBOOT_RECEIPT),
    ("nandboot", LEGACY_S9_VENDOR_NANDBOOT, S9_VENDOR_NANDBOOT_RECEIPT),
)


def _operative_ladder_boot_key(env_vars: dict[str, str]) -> str:
    """Resolve only proven direct/stock NAND dispatch, never infer reachability.

    Stock U-Boot supplies modeboot from the boot strap, so an absent saved
    modeboot is valid for its exact dynamic bootcmd. A present foreign value
    is not. Unknown dispatchers require their own byte-exact proof (the native
    AM2 helper provides that separately).
    """
    if any(
        not isinstance(key, str) or not isinstance(value, str)
        or any(c in key + value for c in "\r\n\0")
        for key, value in env_vars.items()
    ):
        raise ValueError("ladder law: malformed environment snapshot")
    cmd = env_vars.get("bootcmd")
    if cmd == "run nandboot":
        key = "nandboot"
    elif cmd == "run nand_boot":
        key = "nand_boot"
    elif cmd in ("run $modeboot", "run ${modeboot}") and env_vars.get(
        "modeboot", "nandboot"
    ) == "nandboot":
        key = "nandboot"
    else:
        raise ValueError("ladder law: unknown or unreachable NAND boot dispatch")
    if not env_vars.get(key):
        raise ValueError("ladder law: missing operative NAND boot script")
    return key


def env_has_stock_ladder(env_vars: dict[str, str]) -> bool:
    """Prove exact stock recovery semantics on the operative NAND boot path."""
    try:
        key = _operative_ladder_boot_key(env_vars)
    except ValueError:
        return False
    if env_vars.get(key) in (AM2_VENDOR_NANDBOOT_RECEIPT, S9_VENDOR_NANDBOOT_RECEIPT) and any(
        env_vars.get(flag) == "yes" for flag in ("sd_boot", "recovery", "factory_reset")
    ):
        # On the armed trial first_boot=yes skips uenv_load, but these three
        # exact stock predicates still execute before firmware_select/ladder.
        # In particular recovery is retained as a hush local after env delete.
        return False
    return (
        env_vars.get("auto_recovery") == AUTO_RECOVERY_SCRIPT
        and env_vars.get("firmware_select") == FIRMWARE_SELECT_SCRIPT
        and (key != "nand_boot" or (
            env_vars.get("mtdparts") == BRAIINS_MTDPARTS
            and env_vars.get("mtdids") == "nand0=pl35x-nand"
            and env_vars.get("dcent_s9_first_install_recovery") in (
                S9_FIRST_INSTALL_RECOVERY, S9_PARTITION_RECOVERY)
        ))
        and any(
            key == boot_key and env_vars.get(key) == bearing
            and bearing != TRANSITION_NANDBOOT
            for boot_key, _legacy, bearing in _LADDER_BOOT_SCRIPT_FORMS
        )
    )


def stock_ladder_shell() -> str:
    """Return the POSIX device admission over the receipt-pinned boot table.

    The installed shell copy is byte-pinned to this renderer and the underlying
    tables to held S9/lab unit receipts. The bounded fleet probe hashes the same
    exact bytes. No snapshot content is ever evaluated.
    """
    table = {
        "_LADDER_AUTO_RECOVERY": AUTO_RECOVERY_SCRIPT,
        "_LADDER_FIRMWARE_SELECT": FIRMWARE_SELECT_SCRIPT,
        "_LADDER_PREFIX": f"{LADDER_CALL} && ",
        "_LEGACY_TRANSITION_NANDBOOT": LEGACY_TRANSITION_NANDBOOT,
        "_MIG_TRANSITION_NANDBOOT": TRANSITION_NANDBOOT,
        "_LEGACY_AM2_VENDOR_NANDBOOT": LEGACY_AM2_VENDOR_NANDBOOT,
        "_MIG_AM2_VENDOR_NANDBOOT": AM2_VENDOR_NANDBOOT_RECEIPT,
        "_LEGACY_S9_VENDOR_NANDBOOT": LEGACY_S9_VENDOR_NANDBOOT,
        "_MIG_S9_VENDOR_NANDBOOT": S9_VENDOR_NANDBOOT_RECEIPT,
        "_LEGACY_MINIMAL_NAND_BOOT": LEGACY_MINIMAL_NAND_BOOT,
        "_LEGACY_LADDER_MINIMAL_NAND_BOOT": LEGACY_LADDER_MINIMAL_NAND_BOOT,
        "_MIG_MINIMAL_NAND_BOOT": MINIMAL_NAND_BOOT,
        "_MINIMAL_MTDPARTS": BRAIINS_MTDPARTS,
        "_MINIMAL_MTDIDS": "nand0=pl35x-nand",
        "_MINIMAL_RECOVERY": S9_FIRST_INSTALL_RECOVERY,
        "_PARTITION_RECOVERY": S9_PARTITION_RECOVERY,
        "_LEGACY_MINIMAL_BOOTARGS": LEGACY_MINIMAL_BOOTARGS,
        "_MIG_MINIMAL_BOOTARGS": ladder_bootargs_guard(LEGACY_MINIMAL_BOOTARGS),
        "_LEGACY_TRANSITION_SET_BOOTARGS": LEGACY_TRANSITION_SET_BOOTARGS,
        "_MIG_TRANSITION_SET_BOOTARGS": f"setenv bootargs {_TRANSITION_BOOTARGS}",
    }
    declarations = "\n".join(f"{key}={shlex.quote(value)}" for key, value in table.items())
    return declarations + "\n_LADDER_TABLE_END=1\n" + textwrap.dedent(r'''
        _dcent_ladder_classify() {
            _LC_NAND_OK=0
            _LC_SCRIPT_OK=0
            _LC_BOOT_ROUTE_OK=0
            _LC_VENDOR_BYPASS=0
            _LC_BOOT_KEY=
            _lc_boot=
            # Reject ambiguous full snapshots before selecting any script.
            if ! printf '%s\n' "$1" | awk '
                index($0, "=") < 2 { exit 1 }
                { name = substr($0, 1, index($0, "=") - 1); if (seen[name]++) exit 1 }
            '; then
                return 0
            fi
            _lc_cmd=$(printf '%s\n' "$1" | sed -n 's/^bootcmd=//p')
            _lc_mode=$(printf '%s\n' "$1" | sed -n 's/^modeboot=//p')
            case "$_lc_cmd" in
                'run nandboot') _LC_BOOT_KEY=nandboot ;;
                'run nand_boot') _LC_BOOT_KEY=nand_boot ;;
                'run $modeboot'|'run ${modeboot}')
                    case "$_lc_mode" in
                        nandboot) _LC_BOOT_KEY=nandboot ;;
                        '')
                            [ -z "$(printf '%s\n' "$1" | sed -n '/^modeboot=/p')" ] || return 0
                            _LC_BOOT_KEY=nandboot ;;
                        *) return 0 ;;
                    esac ;;
                *) return 0 ;;
            esac
            case "$_LC_BOOT_KEY" in
                nandboot) _lc_boot=$(printf '%s\n' "$1" | sed -n 's/^nandboot=//p') ;;
                nand_boot) _lc_boot=$(printf '%s\n' "$1" | sed -n 's/^nand_boot=//p') ;;
            esac
            [ -n "$_lc_boot" ] || return 0
            _LC_BOOT_ROUTE_OK=1
            # Only these exact vendor paths consume these flags before the
            # ladder. Minimal/native scripts may retain dormant stock flags.
            case "$_LC_BOOT_KEY:$_lc_boot" in
                "nandboot:$_MIG_AM2_VENDOR_NANDBOOT"|"nandboot:$_MIG_S9_VENDOR_NANDBOOT"|\
                "nandboot:$_LEGACY_AM2_VENDOR_NANDBOOT"|"nandboot:$_LEGACY_S9_VENDOR_NANDBOOT")
                    for _lc_flag in sd_boot recovery factory_reset; do
                        if [ "$(printf '%s\n' "$1" | sed -n "s/^$_lc_flag=//p")" = yes ]; then
                            _LC_VENDOR_BYPASS=1
                        fi
                    done ;;
            esac
            if { [ "$_LC_BOOT_KEY" = nand_boot ] && [ "$_lc_boot" = "$_MIG_MINIMAL_NAND_BOOT" ] &&
                 [ "$(printf '%s\n' "$1" | sed -n 's/^mtdparts=//p')" = "$_MINIMAL_MTDPARTS" ] &&
                 [ "$(printf '%s\n' "$1" | sed -n 's/^mtdids=//p')" = "$_MINIMAL_MTDIDS" ] &&
                 { [ "$(printf '%s\n' "$1" | sed -n 's/^dcent_s9_first_install_recovery=//p')" = "$_MINIMAL_RECOVERY" ] ||
                   [ "$(printf '%s\n' "$1" | sed -n 's/^dcent_s9_first_install_recovery=//p')" = "$_PARTITION_RECOVERY" ]; }; } ||
               { [ "$_LC_BOOT_KEY" = nandboot ] && {
                   [ "$_lc_boot" = "$_MIG_AM2_VENDOR_NANDBOOT" ] ||
                   [ "$_lc_boot" = "$_MIG_S9_VENDOR_NANDBOOT" ]; }; }; then
                [ "$_LC_VENDOR_BYPASS" = 1 ] || _LC_NAND_OK=1
            fi
            _lc_script=$(printf '%s\n' "$1" | sed -n 's/^auto_recovery=//p')
            _lc_select=$(printf '%s\n' "$1" | sed -n 's/^firmware_select=//p')
            if [ "$_lc_script" = "$_LADDER_AUTO_RECOVERY" ] &&
               [ "$_lc_select" = "$_LADDER_FIRMWARE_SELECT" ]; then
                _LC_SCRIPT_OK=1
            fi
        }
    ''').lstrip()


def stock_ladder_probe_command() -> str:
    """Bounded read-only SSH proof for stock Dropbear's 2048-byte command rail.

    Hashes compare the exact same receipt bytes as local shell admission,
    without transmitting several kilobytes of boot-script literals. Missing
    sha256sum refuses; only the installed native AM2 path uses Python.
    """
    command = r'''o(){ printf 'DCENT_LADDER_POSTURE=%s\n' "$1"; }
x(){ o unknown; exit 0; }
command -v fw_printenv >/dev/null 2>&1 || x
e=$(fw_printenv -c /etc/fw_env.config 2>&1) || x
case "$e" in *"Bad CRC"*|*"bad CRC"*|*"using default environment"*) x;; esac
printf '%s\n' "$e" | awk 'index($0,"=")<2{exit 1}{n=substr($0,1,index($0,"=")-1);if(s[n]++)exit 1}' || x
if [ -r /usr/libexec/dcentos/am2_ota_boot.py ] && command -v python3 >/dev/null 2>&1 && printf '%s\n' "$e" | python3 /usr/libexec/dcentos/am2_ota_boot.py recovery-posture --environment - >/dev/null 2>&1; then o ladder_present; exit 0; fi
command -v sha256sum >/dev/null 2>&1 || x
v(){ printf '%s\n' "$e" | sed -n "s/^$1=//p"; }
h(){ printf %s "$1" | sha256sum | cut -d' ' -f1; }
k=
case "$(v bootcmd)" in
'run nandboot') k=nandboot;;
'run nand_boot') k=nand_boot;;
'run $modeboot'|'run ${modeboot}')
case "$(v modeboot)" in nandboot) k=nandboot;; '') [ -z "$(printf '%s\n' "$e" | sed -n '/^modeboot=/p')" ] && k=nandboot;; esac;;
esac
p=ladderless
case "$k:$(h "$(v "$k")")" in
nand_boot:@MINIMAL@)
if [ "$(h "$(v mtdparts)")" = @MAP@ ] && [ "$(v mtdids)" = nand0=pl35x-nand ]; then
case "$(h "$(v dcent_s9_first_install_recovery)")" in @RESCUE@|@PARTITION_RESCUE@) p=stock;; esac; fi;;
nandboot:@AM2@|nandboot:@S9@)
p=stock
for f in sd_boot recovery factory_reset; do [ "$(v "$f")" != yes ] || p=ladderless; done;;
esac
if [ "$p" = stock ]; then
p=ladderless
if [ "$(h "$(v auto_recovery)")" = @AUTO@ ] && [ "$(h "$(v firmware_select)")" = @SELECT@ ]; then p=ladder_present; fi
fi
o "$p"
exit 0'''
    for marker, script in {
        "MINIMAL": MINIMAL_NAND_BOOT,
        "AM2": AM2_VENDOR_NANDBOOT_RECEIPT,
        "S9": S9_VENDOR_NANDBOOT_RECEIPT,
        "AUTO": AUTO_RECOVERY_SCRIPT,
        "SELECT": FIRMWARE_SELECT_SCRIPT,
        "MAP": BRAIINS_MTDPARTS,
        "RESCUE": S9_FIRST_INSTALL_RECOVERY,
        "PARTITION_RESCUE": S9_PARTITION_RECOVERY,
    }.items():
        command = command.replace(f"@{marker}@", hashlib.sha256(script.encode("ascii")).hexdigest())
    if len(command.encode("ascii")) >= 2048:
        raise ValueError("recovery probe exceeds the stock Dropbear command limit")
    return command


def migrate_env_ladder(env_vars: dict[str, str]) -> dict[str, str]:
    """Return a ladder-law-conformant copy of ``env_vars`` (pure function).

    LAW (RESCUE-PHASE-1): an env this toolbox writes that carries a NAND boot
    script (stock key ``nandboot`` or our authored key ``nand_boot``) must
    carry the auto-revert ladder: the two script keys byte-shaped after the
    stock receipts plus the ladder call inside the boot script.

    * boot script matches an exact known ladder-bearing form -> the two script keys are pinned
      to the receipt bytes (a nandboot that calls ``run auto_recovery`` with
      a missing/garbled script key is a broken ladder, not a present one);
    * boot script matches a known pre-law text -> exact-match splice to its
      ladder-bearing counterpart;
    * anything else -> ValueError (REFUSE — never guess at a foreign boot
      path; the operator path is serial/SD per the design's §4).

    Authored bootargs in the migration path additionally gain the panic=5
    law (known legacy texts only; foreign values preserved verbatim). The
    fixed-offset transition form remains first-install scaffolding: it is
    deliberately NOT admitted as protected A/B OTA by env_has_stock_ladder.
    """
    migrated = dict(env_vars)
    if "nandboot" in migrated or "nand_boot" in migrated:
        boot_key = _operative_ladder_boot_key(migrated)
        boot_value = migrated[boot_key]
        did_splice = False
        for key, legacy, bearing in _LADDER_BOOT_SCRIPT_FORMS:
            if key == boot_key:
                if boot_value == legacy:
                    boot_value = bearing
                    did_splice = True
                    break
                if boot_value == bearing:
                    break
        else:
            raise ValueError(
                f"ladder law: refusing to re-author an env whose "
                f"{boot_key} is not a known ladder-bearing or migratable "
                f"text (unknown boot-script shape)"
            )
        if did_splice:
            migrated[boot_key] = boot_value
        if boot_value in (AM2_VENDOR_NANDBOOT_RECEIPT, S9_VENDOR_NANDBOOT_RECEIPT) and any(
            migrated.get(flag) == "yes" for flag in ("sd_boot", "recovery", "factory_reset")
        ):
            raise ValueError("ladder law: active stock pre-ladder boot bypass")
        if boot_key == "nand_boot":
            for name, expected in (
                ("mtdparts", BRAIINS_MTDPARTS),
                ("mtdids", "nand0=pl35x-nand"),
            ):
                if name in migrated and migrated[name] != expected:
                    raise ValueError(f"ladder law: unknown minimal {name} geometry")
                migrated[name] = expected
            if migrated.get("dcent_s9_first_install_recovery") != S9_PARTITION_RECOVERY:
                migrated["dcent_s9_first_install_recovery"] = S9_FIRST_INSTALL_RECOVERY
        # A nandboot that runs the ladder is only a present ladder if the
        # script keys it calls exist with the stock law — pin both to the
        # receipt bytes.
        migrated["auto_recovery"] = AUTO_RECOVERY_SCRIPT
        migrated["firmware_select"] = FIRMWARE_SELECT_SCRIPT
        # panic=5 guard on the bootargs this module authored (known pre-law
        # forms only). A foreign bootargs value alongside an ALREADY
        # ladder-bearing boot script is stock-preserved — left verbatim; a
        # foreign value alongside a MIGRATED boot script means a hand-mixed
        # env we cannot reason about — refuse rather than half-author it.
        for args_key, (legacy, guarded) in _LEGACY_BOOTARGS_FORMS.items():
            value = migrated.get(args_key)
            if value is None or "panic=" in value:
                continue
            if value == legacy:
                migrated[args_key] = guarded
            elif did_splice:
                raise ValueError(
                    f"ladder law: refusing to migrate an env with an unknown "
                    f"{args_key} shape (exact-match splice only)"
                )
    return migrated


def build_stock_transition_env(
    mac: str,
    hwid: str = "",
    miner_model: str = "Antminer S9",
    firmware_slot: int = 1,
    bitstream_off: int = 0x300000,
    bitstream_size: int = 0x282da,
    kernel_off: int = 0xB000000,
    kernel_size: int = 0x59db04,
    stage2_off: int | None = None,
    stage2_size: int | None = None,
) -> bytes:
    """Build a complete U-Boot env for transitioning stock S9 to 10-partition layout.

    This env is written to the NAND at offsets 0x700000 and 0x720000 within
    the stock mtd0 partition. On reboot, the new U-Boot reads this env and
    boots with the 10-partition mtdparts= layout.

    LADDER LAW (RESCUE-PHASE-1, 2026-11-05): the transition env carries the
    auto-revert ladder (script keys + the call inside ``nandboot``) and the
    panic=5 law in the authored ``set_bootargs``. Before 2026-11-05 this
    builder authored a LADDERLESS nandboot — the gap OTA2-RESCUE-DESIGN §2.2
    pinned as "ladderless by our own hand". The ladder is INERT in this env
    (no upgrade_stage is authored here — phase-2's final env and the OTA flip
    are the stage writers), but the boot path is shaped so any later armed
    trial rides it; on this fixed-offset phase-1 path the flip only selects
    a slot once the UBI layout exists.

    Args:
        mac: MAC address (e.g. "00:37:27:f9:5c:09"). MUST be preserved.
        hwid: Hardware ID string (usually same as MAC).
        miner_model: Model string (e.g. "Antminer S9").
        firmware_slot: Boot slot (1=mtd7, 2=mtd8).
        bitstream_off: FPGA bitstream offset in NAND.
        bitstream_size: FPGA bitstream size (will be updated by caller with real value).
        kernel_off: Kernel offset in NAND.
        kernel_size: Kernel size (will be updated by caller with real value).
        stage2_off: Rejected legacy vendor-stage2 request; not staged by this route.
        stage2_size: Rejected legacy vendor-stage2 request; not staged by this route.

    Returns:
        128KB env binary with CRC32 header, ready to nandwrite.
    """
    # Ladder-capability is pinned to the authored map (refuses a future
    # non-A/B vintage rather than silently omitting the net).
    require_ladder_capable_mtdparts(BRAIINS_MTDPARTS)
    if stage2_off is not None or stage2_size is not None:
        raise ValueError("first-party stock transition does not stage or authorize vendor stage2")
    env_vars = {
        # Boot command chain
        "bootcmd": "run $modeboot",
        "modeboot": "nandboot",
        "auto_recovery": AUTO_RECOVERY_SCRIPT,
        "firmware_select": FIRMWARE_SELECT_SCRIPT,
        "set_bootargs": f"setenv bootargs {S9_STOCK_TRANSITION_BOOTARGS}",
        "load_fpga": (
            "nand read ${load_addr} ${bitstream_off} ${bitstream_size} && "
            "unzip ${load_addr} ${bitstream_addr} && "
            "fpga loadb 0 ${bitstream_addr} ${filesize}"  # filesize set by unzip
        ),
        "nandboot": TRANSITION_NANDBOOT,
        "sdboot": (
            "echo Copying FIT from SD to RAM... && "
            "run set_bootargs && run uenv_load; "
            "load mmc 0 ${load_addr} fit.itb && "
            "bootm ${load_addr}"
        ),
        "uenv_load": (
            "load mmc 0 ${load_addr} ${bootenv} && "
            "echo Loaded environment from ${bootenv} && "
            "env import -t ${load_addr} ${filesize}"
        ),

        # Memory addresses
        "load_addr": "0x3000000",
        "bitstream_addr": "0x100000",
        "bootenv": "uEnv.txt",

        # MTD partition layout (the key to 10-partition support)
        "mtdids": "nand0=pl35x-nand",
        "mtdparts": BRAIINS_MTDPARTS,

        # Firmware metadata
        "bitstream_off": f"0x{bitstream_off:x}",
        "bitstream_size": f"0x{bitstream_size:x}",
        "kernel_off": f"0x{kernel_off:x}",
        "kernel_size": f"0x{kernel_size:x}",
        "firmware": str(firmware_slot),

        # Miner identity (MUST preserve)
        "ethaddr": mac,
        "miner_hwid": hwid or mac,
        "miner_model": miner_model,

        # BraiinsOS flags
        "bos_auto_upgrade_enable": "0",

        # Clear any stock boot flags
        "ethact": "Gem.e000b000",
    }

    return build_uboot_env(env_vars, header_size=5, flags_byte=b"\x01")
