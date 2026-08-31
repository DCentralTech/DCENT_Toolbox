# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Board fingerprinter — identify control board type and map applicable unlocks.

Detects the exact control board variant via SSH probes (SoC, boot source,
eFuse status, board files) and returns a structured report of what unlocks
are available for that specific hardware.

Control board types and their SoCs:
  - C55/C71: Xilinx Zynq-7010/7020 (S9, S9i, S19, S19 Pro, S19 XP)
  - BB18: TI AM335x BeagleBone Black (S19j, S19j Pro)
  - C76/C81/C83/CBE: Amlogic A113D (S19k Pro, S21, S21 Pro)
  - C88/CB8/CB4: CVitek CV1835 (S19k Pro, S21, KS3, KS5)

D-Central Technologies, 2026
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import re

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command


class BoardType(str, Enum):
    """Control board hardware type."""
    ZYNQ = "zynq"           # Xilinx Zynq-7000 (C55, C71)
    BBB = "bbb"             # BeagleBone Black (BB18)
    AMLOGIC = "amlogic"     # Amlogic A113D (C76, C81, C83, CBE)
    CVITEK = "cvitek"       # CVitek CV1835 (C88, CB8, CB4)
    # Phase 1F (2026-05-15) — Braiins BCB100 replacement control board
    # (STM32MP157 SoC, S19-family Antminers). Lab-only board family;
    # detection here is enough to classify a unit, full toolbox install
    # support is gated by DCENT_BCB100_ACCEPT_UNVERIFIED=1.
    BCB100 = "bcb100"       # Braiins BCB100 (STM32MP157, S19 family)
    UNKNOWN = "unknown"


class UnlockFeasibility(str, Enum):
    """How easy it is to unlock this board.

    NOTE: feasibility describes the *theoretical* difficulty of the
    technique on this hardware class — NOT whether the toolbox can drive it
    for you. A technique can be ``EASY`` in principle yet still require a
    human at a soldering iron / SD card / USB cable. The orthogonal
    :class:`AutomationStatus` is the honest "can the toolbox do this?" axis;
    always read the two together.
    """
    EASY = "easy"
    MODERATE = "moderate"
    HARD = "hard"
    BLOCKED = "blocked"


class AutomationStatus(str, Enum):
    """Truth-in-advertising: does an executor for this technique actually exist?

    UNLOCK-3 honesty axis. The fingerprinter is a *catalog* — it advertises
    every technique known to apply to a board class. That catalog must NEVER
    imply the toolbox can perform a technique it cannot. Each advertised
    technique carries one of these statuses so automation and operators can
    tell a one-command capability apart from a "here is the manual procedure"
    reference.

    Values (most → least capable):

    * ``AUTOMATED`` — a real toolbox executor drives this end-to-end against a
      live target (e.g. ``dcent unlock`` web/HTTP bypasses, ``dcent password``,
      ``dcent audit``, ``dcent backup``, ``dcent eeprom`` read). The ``notes``
      should name the ``dcent`` subcommand.
    * ``OPERATOR_GATED`` — a real toolbox executor can drive the live action,
      but only after an explicit operator gate and a physical/out-of-band setup
      such as USB-OTG/maskrom. The ``notes`` must name the gate and must not
      imply one-command automation.
    * ``PLANNER_ONLY`` — a module exists that BUILDS the exact plan / command
      strings (pinout, U-Boot sequences, ``aml_burn_tool`` argv, ...) but stops
      at the documented LIVE EXECUTION BOUNDARY: it does NOT open a serial port,
      drive a USB burn, or write storage. Execution is a separate,
      operator-performed step. The ``notes`` cross-reference the planner module
      (verified to exist before this status is assigned).
    * ``MANUAL`` — no executor and no planner: a purely physical / out-of-band
      operator procedure (SD-card insert, jumper move, pin strapping, board
      swap). The toolbox documents it; it does not perform it.
    * ``EVIDENCE_GAP`` — the technique is research-grade and proof-pending on DCENT
      hardware, or blocked pending a live bench unit / open RE. Never reported
      as a capability.
    """

    AUTOMATED = "automated"
    OPERATOR_GATED = "operator_gated"
    PLANNER_ONLY = "planner_only"
    MANUAL = "manual"
    EVIDENCE_GAP = "evidence_gap"


@dataclass
class ApplicableUnlock:
    """An unlock/technique that applies to this board type.

    ``feasibility`` is the theoretical difficulty axis; ``automation_status``
    is the orthogonal "can the toolbox actually do this?" axis (UNLOCK-3). A
    catalog entry must never imply an automated capability the toolbox lacks:
    anything without a real executor is ``MANUAL`` / ``PLANNER_ONLY`` /
    ``EVIDENCE_GAP``. A physical route with a real executor but required
    operator setup is ``OPERATOR_GATED``; only an end-to-end software executor is
    ``AUTOMATED``. ``executor_ref`` optionally names the module / command that
    backs an executable entry (verified to exist).
    """
    name: str
    method: str
    feasibility: UnlockFeasibility
    notes: str = ""
    automation_status: AutomationStatus = AutomationStatus.MANUAL
    executor_ref: str = ""


@dataclass
class BoardFingerprint:
    """Complete control board identification and unlock mapping."""
    ip: str
    board_type: BoardType = BoardType.UNKNOWN
    board_variant: str = ""        # C55, C71, BB18, C76, C81, C88, etc.
    soc: str = ""                  # Zynq-7010, AM335x, A113D, CV1835
    cpu_info: str = ""             # /proc/cpuinfo summary
    architecture: str = ""         # armv7l, aarch64
    kernel: str = ""               # uname -r
    boot_source: str = ""          # nand, sd, emmc
    efuse_status: str = ""         # programmed, unprogrammed, unknown
    # Per-unit Zynq-7000 boot-chain lock from EFUSE_STATUS (0xF800D010 bit
    # 0x400): "locked", "unlocked", or "" when the word was unreadable.
    boot_chain_lock: str = ""
    memory_mb: int = 0
    storage_type: str = ""         # nand, emmc, spi-nand
    miner_model: str = ""          # S9, S19k Pro, S21, etc.
    # 17-series per-model facts (BHB part number, geometry, controller
    # class) when miner_model is one of the BM1397 SKUs; {} otherwise.
    model_facts: dict[str, object] = field(default_factory=dict)
    unlocks: list[ApplicableUnlock] = field(default_factory=list)

    @property
    def feasibility(self) -> UnlockFeasibility:
        """Overall unlock feasibility for this board."""
        if not self.unlocks:
            return UnlockFeasibility.BLOCKED
        best = min(self.unlocks, key=lambda e: list(UnlockFeasibility).index(e.feasibility))
        return best.feasibility

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "board_type": self.board_type.value,
            "board_variant": self.board_variant,
            "soc": self.soc,
            "cpu_info": self.cpu_info,
            "architecture": self.architecture,
            "kernel": self.kernel,
            "boot_source": self.boot_source,
            "efuse_status": self.efuse_status,
            "boot_chain_lock": self.boot_chain_lock,
            "memory_mb": self.memory_mb,
            "storage_type": self.storage_type,
            "miner_model": self.miner_model,
            "model_facts": self.model_facts,
            "overall_feasibility": self.feasibility.value,
            "unlocks": [
                {
                    "name": e.name,
                    "method": e.method,
                    "feasibility": e.feasibility.value,
                    # UNLOCK-3: the honest "can the toolbox do this?" axis,
                    # surfaced alongside feasibility so consumers never read
                    # an advertised technique as an automated capability.
                    "automation_status": e.automation_status.value,
                    "executor_ref": e.executor_ref,
                    "notes": e.notes,
                }
                for e in self.unlocks
            ],
        }


# Zynq-7000 EFUSE_STATUS word interpretation (pure, host-testable).
# Source: A2 section 3 model 4 -- Braiins "miner nand_install" reads
# 0xF800D010 and refuses when bit 0x400 is set ("control board is locked");
# the unlock word 0xDF0D at 0xF800D004 is documented but NEVER written by any
# DCENT tool (irreversible-ish platform state; out of policy).
EFUSE_STATUS_ADDR = 0xF800D010
EFUSE_STATUS_BOOT_CHAIN_LOCK_BIT = 0x400
EFUSE_UNLOCK_WORD = 0xDF0D  # documented reference only; DCENT never writes it


def interpret_efuse_status_word(word: str) -> str:
    """Classify a devmem-read EFUSE_STATUS word ("" when unreadable).

    Returns "locked" (bit 0x400 set -- full boot-chain replacement refused
    by the ROM; SD trial + ramdisk-swap routes still available), "unlocked"
    (full-chain NAND A/B install available), or "" (unreadable/absent).
    """
    text = (word or "").strip()
    if not text.startswith("0x"):
        return ""
    try:
        value = int(text.split()[0], 16)
    except ValueError:
        return ""
    return "locked" if value & EFUSE_STATUS_BOOT_CHAIN_LOCK_BIT else "unlocked"


# BM1397 17-series per-model facts (2026-08-27 armada). Sources: A1 section
# V2/V6 (board part numbers + geometry), A1 section V1 (controller classes:
# T17 shares the S17 dsPIC33 G2a flow; the "+" boards are PIC16F1704 G2b),
# A2 section 2 (VNish factory points). Pure reference data surfaced by
# `dcent fingerprint`.
S17_FAMILY_MODEL_FACTS: dict[str, dict[str, object]] = {
    "S17": {
        "board_pn": "BHB07601", "chains": 3, "chips_per_chain": 48,
        "controller_class": "dsPIC33EP16GS202 (G2a framed)",
    },
    "S17 Pro": {
        "board_pn": "BHB07601", "chains": 3, "chips_per_chain": 48,
        "controller_class": "dsPIC33EP16GS202 (G2a framed)",
    },
    "S17+": {
        "board_pn": "BHB07602", "chains": 3, "chips_per_chain": 65,
        "controller_class": "PIC16F1704 (G2b)",
    },
    "T17": {
        "board_pn": "BHB07701", "chains": 3, "chips_per_chain": 30,
        "controller_class": "dsPIC33EP16GS202 (G2a, A1 V1)",
    },
    "T17+": {
        "board_pn": "BHB07702", "chains": 3, "chips_per_chain": 44,
        "controller_class": "PIC16F1704 (G2b, A1 V1)",
    },
}


def s17_family_model_fact(model: str) -> dict[str, object] | None:
    """Facts dict for a fingerprint-detected 17-series model token (or None)."""
    return S17_FAMILY_MODEL_FACTS.get(model)


# SoC identification patterns from /proc/cpuinfo + device-tree + sysfs.
#
# Phase 1C (2026-05-15) extended this map to cover CV1835 sysfs evidence
# the cpuinfo path alone misses: ``/sys/devices/platform/cv*`` and
# ``/sys/class/cvi-base/`` exist on every Cvitek/Sophgo CV1835 carrier
# but `/proc/cpuinfo` on some VNish-CV builds reports only the generic
# ARM Cortex-A53 string. The full pattern list stays cpuinfo-first and
# `_probe_cpu` augments with sysfs probes (see `_probe_cpu` body).
SOC_PATTERNS = {
    "zynq": BoardType.ZYNQ,
    "xlnx,zynq": BoardType.ZYNQ,
    "xilinx": BoardType.ZYNQ,
    "am335x": BoardType.BBB,
    "am33xx": BoardType.BBB,
    "ti,am335x": BoardType.BBB,
    "beaglebone": BoardType.BBB,
    "meson": BoardType.AMLOGIC,
    "amlogic": BoardType.AMLOGIC,
    "a113": BoardType.AMLOGIC,
    "cvitek": BoardType.CVITEK,
    "cv183": BoardType.CVITEK,
    "cv181": BoardType.CVITEK,
    "sophgo": BoardType.CVITEK,
    "mars": BoardType.CVITEK,     # SOPHGO Mars board name
    "cvi-base": BoardType.CVITEK,  # `/sys/class/cvi-base/` driver hook
    # Phase 1F (2026-05-15) — Braiins BCB100 (STM32MP157, S19 family).
    "stm32mp": BoardType.BCB100,
    "stm32mp15": BoardType.BCB100,
    "stm,stm32mp157": BoardType.BCB100,
    "bcb100": BoardType.BCB100,
    "braiins,bcb100": BoardType.BCB100,
}


async def fingerprint_board(
    miner: Miner,
    password: str | None = None,
) -> BoardFingerprint:
    """Identify control board type and map applicable unlocks.

    Runs a series of non-destructive SSH probes to determine the exact
    hardware platform, then maps all known unlocks for that platform.

    Args:
        miner: Target miner with SSH access
        password: SSH password override

    Returns:
        BoardFingerprint with hardware details and unlock mapping
    """
    fp = BoardFingerprint(ip=miner.ip)

    # Authenticate
    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if output and "OK" in output:
            user, pwd = u, p
            break

    if not user:
        return fp

    # Run all probes
    await _probe_cpu(miner.ip, user, pwd, fp)
    await _probe_system(miner.ip, user, pwd, fp)
    await _probe_storage(miner.ip, user, pwd, fp)
    await _probe_boot_source(miner.ip, user, pwd, fp)
    await _probe_efuse(miner.ip, user, pwd, fp)
    await _probe_miner_model(miner.ip, user, pwd, fp)

    # Identify board type from collected data
    _identify_board(fp)

    # BM1397 17-series per-model facts (2026-08-27 armada): BHB part number,
    # 3xNN geometry, controller class — pure reference data from A1/A2.
    fp.model_facts = dict(s17_family_model_fact(fp.miner_model) or {})

    # Map applicable unlocks
    _map_unlocks(fp)

    return fp


async def _probe_cpu(
    ip: str, user: str, pwd: str, fp: BoardFingerprint,
) -> None:
    """Read /proc/cpuinfo and identify SoC.

    Phase 1C (2026-05-15) extended this probe with CV1835-specific
    sysfs evidence: ``/sys/devices/platform/cv*`` and
    ``/sys/class/cvi-base/`` exist on every Cvitek/Sophgo carrier and
    are a more reliable signal than `/proc/cpuinfo` on VNish-CV builds.
    """
    cmd = (
        "cat /proc/cpuinfo 2>/dev/null | head -30; "
        "echo '---'; "
        "uname -m 2>/dev/null; "
        "echo '---'; "
        "cat /proc/device-tree/compatible 2>/dev/null | tr '\\0' ' '; "
        "echo '---'; "
        "cat /proc/device-tree/model 2>/dev/null; "
        "echo '---'; "
        # CV1835 sysfs signals — present on all Cvitek/Sophgo carriers.
        "ls -d /sys/devices/platform/cv* 2>/dev/null; "
        "ls -d /sys/class/cvi-base 2>/dev/null; "
        "echo '---'; "
        # BCB100 / STM32MP15 evidence — Phase 1F (2026-05-15). The
        # STM32MP15 family ships a `Hardware : STM32MP1` cpuinfo string
        # but the more reliable signal is `/proc/device-tree/compatible`
        # containing `stm32mp15` and the `/sys/devices/platform/soc/`
        # entries the kernel exposes.
        "ls -d /sys/devices/platform/stm32mp* 2>/dev/null; "
        "cat /sys/firmware/devicetree/base/compatible 2>/dev/null | tr '\\0' ' '"
    )
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)
    if not output:
        return

    parts = output.split("---")

    if len(parts) >= 1:
        cpuinfo = parts[0].strip()
        fp.cpu_info = cpuinfo[:200]

    if len(parts) >= 2:
        fp.architecture = parts[1].strip()

    # Match SoC from cpuinfo + device tree + sysfs
    full_text = output.lower()
    for pattern, board_type in SOC_PATTERNS.items():
        if pattern in full_text:
            fp.board_type = board_type
            break

    # Extract specific SoC name
    if "zynq-7010" in full_text or "7z010" in full_text:
        fp.soc = "Zynq-7010"
    elif "zynq-7020" in full_text or "7z020" in full_text:
        fp.soc = "Zynq-7020"
    elif "zynq" in full_text:
        fp.soc = "Zynq-7000"
    elif "am335x" in full_text or "am33xx" in full_text:
        fp.soc = "AM335x"
    elif "a113" in full_text:
        fp.soc = "A113D"
    elif "cv183" in full_text:
        fp.soc = "CV1835"
    elif "cv181" in full_text:
        fp.soc = "CV1812H"
    elif "stm32mp157" in full_text or "stm,stm32mp157" in full_text:
        fp.soc = "STM32MP157"
    elif "stm32mp15" in full_text or "stm32mp1" in full_text:
        fp.soc = "STM32MP15"


async def _probe_system(
    ip: str, user: str, pwd: str, fp: BoardFingerprint,
) -> None:
    """Read kernel version and memory info."""
    cmd = (
        "uname -r 2>/dev/null; "
        "echo '---'; "
        "grep MemTotal /proc/meminfo 2>/dev/null"
    )
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)
    if not output:
        return

    parts = output.split("---")
    if len(parts) >= 1:
        fp.kernel = parts[0].strip()

    if len(parts) >= 2:
        mem_line = parts[1].strip()
        # "MemTotal:      262144 kB" -> 256 MB
        try:
            kb = int(mem_line.split()[1])
            fp.memory_mb = kb // 1024
        except (IndexError, ValueError):
            pass


async def _probe_storage(
    ip: str, user: str, pwd: str, fp: BoardFingerprint,
) -> None:
    """Detect storage type (NAND, eMMC, SPI-NAND)."""
    cmd = (
        "cat /proc/mtd 2>/dev/null | head -5; "
        "echo '---'; "
        "ls /dev/mmcblk* 2>/dev/null | head -3; "
        "echo '---'; "
        "dmesg 2>/dev/null | grep -i 'nand\\|emmc\\|spi.*flash' | head -3"
    )
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)
    if not output:
        return

    lower = output.lower()
    if "mtd" in lower and "nand" in lower:
        fp.storage_type = "nand"
    elif "mmcblk" in lower:
        fp.storage_type = "emmc"
    elif "spi" in lower and "nand" in lower:
        fp.storage_type = "spi-nand"
    elif "mtd" in lower:
        fp.storage_type = "nand"


async def _probe_boot_source(
    ip: str, user: str, pwd: str, fp: BoardFingerprint,
) -> None:
    """Detect boot source (NAND, SD card, eMMC)."""
    cmd = (
        # Zynq: check boot mode register
        "cat /proc/device-tree/chosen/bootargs 2>/dev/null; "
        "echo '---'; "
        "mount 2>/dev/null | grep 'on / '; "
        "echo '---'; "
        "cat /proc/cmdline 2>/dev/null"
    )
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)
    if not output:
        return

    lower = output.lower()
    if "mmcblk" in lower or "sd" in lower:
        fp.boot_source = "sd"
    elif "ubi" in lower or "nand" in lower:
        fp.boot_source = "nand"
    elif "emmc" in lower:
        fp.boot_source = "emmc"
    else:
        fp.boot_source = "nand"  # Default for most miners


async def _probe_efuse(
    ip: str, user: str, pwd: str, fp: BoardFingerprint,
) -> None:
    """Check if secure boot eFuses are programmed.

    Two independent Zynq-7000 readouts (both read-only ``devmem``):

    * ``0xF8007080`` devcfg RSA_EN (bit 5) -- the coarse "is secure boot
      programmed at all" signal used since Phase 1.
    * ``0xF800D010`` EFUSE_STATUS bit ``0x400`` -- the PER-UNIT boot-chain
      lock the Braiins NAND-install path gates on (A2 section 3, model 4:
      "miner nand_install" refuses with "control board is locked" when the
      bit is set; unlock word 0xDF0D at 0xF800D004 is NOT written by any
      DCENT tool). 2026-08-27 armada: this bit selects the S17-family
      install route -- clear => full-chain NAND A/B is available; set =>
      SD trial (always available, stock u-boot chain-load) or the
      VNish-model ramdisk-swap route (mtd1/mtd4 only, mtd0 untouched).
    """
    cmd = (
        # Zynq: read devcfg register for RSA_EN
        "devmem 0xF8007080 2>/dev/null; "
        "echo '---'; "
        # Zynq: per-unit boot-chain lock word (EFUSE_STATUS)
        "devmem 0xF800D010 2>/dev/null; "
        "echo '---'; "
        # Generic: check for secure boot indicators
        "dmesg 2>/dev/null | grep -i 'secure.boot\\|rsa_en\\|efuse' | head -3"
    )
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)
    if not output:
        fp.efuse_status = "unknown"
        return

    lower = output.lower()
    # Zynq: 0xF8007080 devcfg register, bit 5 = RSA_EN
    # If RSA_EN = 0, secure boot is NOT enforced
    parts = output.split("---")
    if parts[0].strip().startswith("0x"):
        try:
            val = int(parts[0].strip(), 16)
            rsa_en = (val >> 5) & 1
            fp.efuse_status = "rsa_programmed" if rsa_en else "rsa_unprogrammed"
        except ValueError:
            fp.efuse_status = "unknown"
    elif "secure boot" in lower:
        fp.efuse_status = "secure_boot_enabled"
    else:
        fp.efuse_status = "unknown"

    # EFUSE_STATUS @ 0xF800D010, bit 0x400 (parts[1]). Pure interpretation
    # lives in interpret_efuse_status_word(); read-only, never writes
    # 0xF800D004.
    if len(parts) > 1:
        fp.boot_chain_lock = interpret_efuse_status_word(parts[1].strip())


async def _probe_miner_model(
    ip: str, user: str, pwd: str, fp: BoardFingerprint,
) -> None:
    """Detect miner model from hostname/config."""
    cmd = (
        "hostname 2>/dev/null; "
        "echo '---'; "
        "cat /usr/bin/compile_time 2>/dev/null; "
        "echo '---'; "
        "cat /tmp/type 2>/dev/null; "
        "echo '---'; "
        "grep -i 'model\\|machine' /proc/device-tree/model 2>/dev/null"
    )
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)
    if not output:
        return

    fp.miner_model = _miner_model_from_probe(output)


_MODEL_PATTERNS: tuple[tuple[str, str], ...] = (
    # Keep distinct held carriers ahead of their base-family substrings.
    (r"\bu3s21exph\b", "S21e XP Hydro"),
    (r"s21[\s_-]*pro[\s_-]*\+", "S21 Pro+"),
    (r"s21[\s_-]*xp[\s_-]*hyd(?:ro)?", "S21 XP Hydro"),
    (r"s21[\s_-]*xp[\s_-]*imm(?:ersion)?", "S21 XP Imm"),
    (r"s21e[\s_-]*xp[\s_-]*hydro", "S21e XP Hydro"),
    (r"s21e[\s_-]*hydro", "S21e Hydro"),
    (r"s21[\s_-]*\+[\s_-]*hyd(?:ro)?", "S21+ Hydro"),
    (r"s21[\s_-]*hyd(?:ro)?", "S21 Hydro"),
    (r"s21[\s_-]*xp", "S21 XP"),
    (r"s21[\s_-]*pro", "S21 Pro"),
    (r"s21[\s_-]*imm(?:ersion)?", "S21 Imm"),
    (r"s21[\s_-]*\+\+", "S21++"),
    (r"s21[\s_-]*\+", "S21+"),
    (r"\bs21e\b", "S21e"),
    (r"\bs21\b", "S21"),
    (r"s19j[\s_-]*pro[\s_-]*\+", "S19j Pro+"),
    (r"s19j[\s_-]*pro[\s_-]*a\b", "S19j Pro-A"),
    (r"s19j[\s_-]*xp", "S19j XP"),
    (r"s19j[\s_-]*pro", "S19j Pro"),
    (r"s19j[\s_-]*\+", "S19j+"),
    (r"\bs19j\b", "S19j"),
    (r"s19k[\s_-]*pro", "S19k Pro"),
    (r"\bs19k\b", "S19k Pro"),
    (r"s19[\s_-]*xp", "S19 XP"),
    (r"s19[\s_-]*pro", "S19 Pro"),
    (r"\bs19\b", "S19"),
    (r"s17[\s_-]*pro", "S17 Pro"),
    (r"s17[\s_-]*\+", "S17+"),
    (r"\bs17\b", "S17"),
    (r"\bs9i\b", "S9i"),
    (r"\bs9\b", "S9"),
    (r"\bt21\b", "T21"),
    (r"t17[\s_-]*\+", "T17+"),
    (r"\bt17\b", "T17"),
    (r"\bt9\b", "T9"),
    (r"\bl7\b", "L7"),
    (r"\bl3\b", "L3+"),
    (r"\bks3\b", "KS3"),
    (r"\bks5\b", "KS5"),
)


def _miner_model_from_probe(output: str) -> str:
    """Return the most specific model token present in one read-only probe."""

    lower = output.lower()
    for pattern, model in _MODEL_PATTERNS:
        if re.search(pattern, lower):
            return model
    return ""


def _identify_board(fp: BoardFingerprint) -> None:
    """Determine board variant from collected probe data."""
    if fp.board_type == BoardType.ZYNQ:
        if "7010" in fp.soc:
            fp.board_variant = "C55"
        elif "7020" in fp.soc:
            fp.board_variant = "C71"
        else:
            fp.board_variant = "C55/C71"
    elif fp.board_type == BoardType.BBB:
        fp.board_variant = "BB18"
    elif fp.board_type == BoardType.AMLOGIC:
        if fp.miner_model in ("S21", "S21 Pro"):
            fp.board_variant = "C81/C83"
        elif fp.miner_model == "S19k Pro":
            fp.board_variant = "C76"
        else:
            fp.board_variant = "C76/C81/C83/CBE"
    elif fp.board_type == BoardType.CVITEK:
        if fp.miner_model in ("KS3", "KS5"):
            fp.board_variant = "CB4"
        else:
            fp.board_variant = "C88/CB8"
    elif fp.board_type == BoardType.BCB100:
        fp.board_variant = "BCB100"


def _map_unlocks(fp: BoardFingerprint) -> None:
    """Map all applicable unlocks for the identified board type."""
    fp.unlocks = []

    if fp.board_type == BoardType.ZYNQ:
        fp.unlocks = [
            ApplicableUnlock(
                name="SD Card Boot",
                method="Physical: exact-board SD boot only when a matching DCENT_OS image exists",
                feasibility=UnlockFeasibility.MODERATE,
                # No executor inserts/boots an SD card for you — physical only.
                # 'dcent sdcard' BUILDS/validates an image; it does not perform
                # the boot. So this is MANUAL, not an automated unlock.
                automation_status=AutomationStatus.MANUAL,
                notes="MANUAL (physical SD insert + power-cycle; not automated). S9/AM1 is the "
                      "mature SD lane. AM2/S19-class Zynq variants remain lab- or runtime-gated; "
                      "check 'dcent support --flash-readiness' and 'dcent sdcard matrix' before "
                      "using any SD image. 'dcent sdcard build/validate' prepares the card; the "
                      "boot itself is an operator step.",
            ),
            ApplicableUnlock(
                name="Signature Bypass (CGI overwrite)",
                method="Web upload: Replace upgrade.cgi via firmware upload mechanism",
                feasibility=UnlockFeasibility.EASY,
                # Real executor: unlocks/signature_bypass.py via 'dcent unlock'.
                automation_status=AutomationStatus.AUTOMATED,
                executor_ref="dcent unlock --method pre-july (unlocks/signature_bypass.py)",
                notes="AUTOMATED. Works on pre-July 2019 firmware. Use 'dcent unlock --method pre-july'.",
            ),
            ApplicableUnlock(
                name="Signature Bypass (runme.sh)",
                method="Web upload: runme.sh patcher executed by stock upgrade.cgi",
                feasibility=UnlockFeasibility.MODERATE,
                # A 'dcent unlock --method july2019' command exists
                # (unlocks/signature_bypass.build_july2019_bypass), but the
                # technique itself is evidence-gap on July-2019+ firmware
                # (gated on the open VNish Unlocker2 IV-derivation RE). Honest
                # status is EVIDENCE_GAP — do not advertise it as a working
                # automated capability even though the command can be invoked.
                # executor_ref is intentionally left empty: that field is the
                # machine-readable "backed by a working executor" signal and
                # must stay blank for a proof-pending technique. The PARTIAL caveat
                # and the command name live in `notes` instead.
                automation_status=AutomationStatus.EVIDENCE_GAP,
                notes="EVIDENCE_GAP. Candidate on some July 2019+ Zynq firmware with proof pending (open "
                      "Unlocker2 .NET IV-derivation RE). A 'dcent unlock --method july2019' command "
                      "exists (unlocks/signature_bypass.py), but treat as controlled validation "
                      "only — not a guaranteed unlock.",
            ),
            ApplicableUnlock(
                name="Hostname Injection (CVE-2018-11220)",
                method="HTTP POST: Command injection via unsanitized hostname field",
                feasibility=UnlockFeasibility.MODERATE,
                # Real executor: unlocks/hostname_injection.enable_ssh_via_hostname.
                automation_status=AutomationStatus.AUTOMATED,
                executor_ref="dcent unlock --method hostname (unlocks/hostname_injection.py)",
                notes="AUTOMATED. Pre-2019 firmware only. Causes reboot on some versions. "
                      "Use 'dcent unlock --method hostname'.",
            ),
            ApplicableUnlock(
                name="Ping Injection (network_diag.cgi)",
                method="HTTP POST: Inline root RCE via unsanitised _ant_ipaddress field (no reboot)",
                feasibility=UnlockFeasibility.EASY,
                # Real executor: unlocks/network_diag_injection.enable_ssh_via_ping.
                # Strongest remote Zynq vector; added to the catalog so the
                # advertised set matches what 'dcent unlock' actually drives.
                automation_status=AutomationStatus.AUTOMATED,
                executor_ref="dcent unlock --method ping (unlocks/network_diag_injection.py)",
                notes="AUTOMATED. Strongest stock-Zynq remote vector — inline root RCE, no reboot. "
                      "Use 'dcent unlock --method ping'. Best-evidenced on the Zynq corpus.",
            ),
            ApplicableUnlock(
                name="EEPROM Read",
                method="SSH + I2C: Read/decrypt hash board EEPROM",
                feasibility=UnlockFeasibility.EASY,
                # Real executor: unlocks/eeprom_decrypt.py via 'dcent eeprom'.
                automation_status=AutomationStatus.AUTOMATED,
                executor_ref="dcent eeprom (unlocks/eeprom_decrypt.py)",
                notes="AUTOMATED (read only). Requires SSH access. Keep hashboard EEPROM WRITES "
                      "disabled unless an explicit repair workflow and backup are proven for that board.",
            ),
        ]

    elif fp.board_type == BoardType.BBB:
        fp.unlocks = [
            ApplicableUnlock(
                name="SD Card Boot",
                method="Physical: exact AM335x SD image and board-specific boot artifacts",
                feasibility=UnlockFeasibility.HARD,
                # Physical insert/power-cycle; no executor performs it.
                automation_status=AutomationStatus.MANUAL,
                notes="MANUAL (physical SD boot; not automated). AM3-BB S19j Pro runtime mining is "
                      "proven, but SD cold boot is still blocked on the live unit. Use 'dcent sdcard "
                      "matrix'; do not treat SD insertion or SYSBOOT as a generic recovery recipe.",
            ),
            ApplicableUnlock(
                name="NAND Write",
                method="SSH: NAND writes are disabled until backup/restore proof exists",
                feasibility=UnlockFeasibility.HARD,
                # No DCENT_OS AM3-BB NAND writer is enabled — gap, not capability.
                automation_status=AutomationStatus.EVIDENCE_GAP,
                notes="EVIDENCE_GAP. No DCENT_OS AM3-BB NAND path is enabled. Requires physical SD "
                      "recovery, full NAND backup, readback verification, and restore-to-stock proof "
                      "first. The toolbox does NOT write AM3-BB NAND today.",
            ),
            ApplicableUnlock(
                name="U-Boot Serial Console",
                method="Physical: Connect UART to internal pads, interrupt boot",
                feasibility=UnlockFeasibility.EASY,
                # A planner exists (builds pinout + terminal spec + U-Boot
                # command sequences + fw_setenv argv) but it stops at the LIVE
                # EXECUTION BOUNDARY: no serial port is opened, no keystroke is
                # sent. So PLANNER_ONLY, not AUTOMATED. Module verified present.
                automation_status=AutomationStatus.PLANNER_ONLY,
                executor_ref="locked_install/uboot_console.py (plan_uboot_console_session — builds "
                             "pinout/sequences; no live serial driver)",
                notes="PLANNER_ONLY. The toolbox BUILDS the UART pinout, terminal spec, and exact "
                      "U-Boot command sequences (env-flip, tftpboot+bootm, fw_setenv) for review — "
                      "see locked_install/uboot_console.py. It does NOT open a real serial port or "
                      "send keystrokes; the console session is an operator-driven step. Full U-Boot "
                      "shell access once interrupted; AM335x has no secure boot.",
            ),
            ApplicableUnlock(
                name="SYSBOOT Pin Strapping",
                method="Physical: Change boot device via pin strapping",
                feasibility=UnlockFeasibility.MODERATE,
                # Pure hardware procedure; no executor and no planner.
                automation_status=AutomationStatus.MANUAL,
                notes="MANUAL (physical pin strapping; not automated). Requires identifying the "
                      "correct pins on the control board. The toolbox does not model or drive this.",
            ),
        ]

    elif fp.board_type == BoardType.AMLOGIC:
        fp.unlocks = [
            ApplicableUnlock(
                name="USB OTG Unlock",
                method="Physical: micro-USB OTG pre-lock recovery-image downgrade",
                feasibility=UnlockFeasibility.MODERATE,
                # A real live-burn executor exists, but the operator must supply
                # the recovery artifact/tooling and put the board into USB-OTG /
                # maskrom. So OPERATOR_GATED, not AUTOMATED.
                automation_status=AutomationStatus.OPERATOR_GATED,
                executor_ref="locked_install/amlogic_otg_unlock.py + cli/commands/amlogic_unlock.py "
                             "(plan_amlogic_otg_unlock + --yes --live-burn)",
                notes="OPERATOR_GATED. The toolbox classifies the lock window "
                      "(NOT_LOCKED / UNLOCKABLE_OTG / BLOCKED_USB_FUSED / EVIDENCE_GAP), "
                      "builds the ordered OTG downgrade-unlock plan, and can drive the "
                      "USB-OTG burn only with --yes --live-burn after the operator supplies "
                      "the recovery artifact/tooling and places the board in USB-OTG/maskrom. "
                      "Verified unlock still requires the live unsigned-upload probe; DCENT_OS "
                      "keeps stock AMLCtrl out of normal in-place flash paths.",
            ),
            ApplicableUnlock(
                name="JP1 Jumper Recovery",
                method="Physical: JP1 jumper + USB recovery mode",
                feasibility=UnlockFeasibility.MODERATE,
                # Pure hardware procedure; no executor and no planner.
                automation_status=AutomationStatus.MANUAL,
                notes="MANUAL (physical jumper + USB recovery; not automated). Recovery-mode "
                      "references are board/date specific. They do not change the DCENT_OS AMLCtrl "
                      "boundary or rootfs-window lab gates.",
            ),
            ApplicableUnlock(
                name="Amlogic Recovery Research",
                method="Physical: recovery-mode research context",
                feasibility=UnlockFeasibility.HARD,
                # Research-grade only — explicitly not a capability.
                automation_status=AutomationStatus.EVIDENCE_GAP,
                notes="EVIDENCE_GAP. Research-grade only. DCENT_OS does not decrypt, resign, or "
                      "bypass the stock AMLCtrl encrypted boot chain.",
            ),
            ApplicableUnlock(
                name="Board Replacement",
                method="Physical: Swap control board with CVitek or BBB variant",
                feasibility=UnlockFeasibility.MODERATE,
                # Physical hardware swap; the toolbox cannot do this.
                automation_status=AutomationStatus.MANUAL,
                notes="MANUAL (physical board swap; not automated). The only path if all software "
                      "unlocks are blocked (Sept 2025+ eFuse). Zeus Mining sells replacement boards.",
            ),
        ]

    elif fp.board_type == BoardType.CVITEK:
        fp.unlocks = [
            ApplicableUnlock(
                name="SD Card Boot (non-persistent)",
                method="Unavailable: CV1835 is eMMC-first and has no admitted DCENT_OS recovery path",
                feasibility=UnlockFeasibility.HARD,
                # Blocked pending a live bench unit — not a capability.
                automation_status=AutomationStatus.EVIDENCE_GAP,
                notes="NOT_IMPLEMENTED. Detection is retained for diagnostics only; do not infer "
                      "artifact, runtime, install, update, or recovery support from CVITEK package names.",
            ),
            ApplicableUnlock(
                name="Network Re-injection",
                method="Software: Re-inject 3rd-party firmware after every reboot",
                feasibility=UnlockFeasibility.MODERATE,
                # Third-party workflow context only; the toolbox does not do it.
                automation_status=AutomationStatus.EVIDENCE_GAP,
                notes="EVIDENCE_GAP. Third-party workflow context only. DCENT_Toolbox has no CV1835 "
                      "deployment route or override.",
            ),
            ApplicableUnlock(
                name="U-Boot Env Modification",
                method="SSH: Modify U-Boot environment variables (unsigned partition)",
                feasibility=UnlockFeasibility.HARD,
                # Experimental, not a supported path, no executor.
                automation_status=AutomationStatus.EVIDENCE_GAP,
                notes="EVIDENCE_GAP. Experimental and not a DCENT_OS supported path. Requires live "
                      "eMMC map, readback, and restore proof for the exact unit.",
            ),
            ApplicableUnlock(
                name="LuxOS Persistent Install",
                method="Software: LuxOS achieved persistence on B5/C5 sub-variants",
                feasibility=UnlockFeasibility.HARD,
                # External vendor claim — not a DCENT_OS capability.
                automation_status=AutomationStatus.EVIDENCE_GAP,
                notes="EVIDENCE_GAP. External vendor claim/context. It is not DCENT_OS flash readiness.",
            ),
        ]

    elif fp.board_type == BoardType.BCB100:
        fp.unlocks = [
            ApplicableUnlock(
                name="SD Recovery Evidence",
                method="Unavailable: insert-SD-and-reset procedure is held but boot bytes are absent",
                feasibility=UnlockFeasibility.HARD,
                automation_status=AutomationStatus.EVIDENCE_GAP,
                notes="EVIDENCE_GAP. BCB100 SD socket/reset behavior is documented, but DCENT_OS "
                      "has no STM32MP157 BSP-derived boot artifacts, exact eMMC topology, or "
                      "restore proof. Detection must route to evidence collection only.",
            ),
            ApplicableUnlock(
                name="UART / BOOT Recovery Evidence",
                method="Physical: documented UART and BOOT nets without an admitted transport",
                feasibility=UnlockFeasibility.HARD,
                automation_status=AutomationStatus.EVIDENCE_GAP,
                notes="EVIDENCE_GAP. The physical nets are known, but no DCENT_OS recovery "
                      "transport or persistent writer is authorized for BCB100.",
            ),
        ]

    # Universal unlocks (all boards). All three are driven end-to-end by real
    # CLI executors, so they are AUTOMATED (the only network/SSH techniques here
    # the toolbox actually performs for the operator).
    universal = [
        ApplicableUnlock(
            name="Password Recovery",
            method="SSH + HTTP: Test 53+ default credentials",
            feasibility=UnlockFeasibility.EASY,
            automation_status=AutomationStatus.AUTOMATED,
            executor_ref="dcent password (unlocks/password_crack.py)",
            notes="AUTOMATED. Use 'dcent password' to test all known defaults.",
        ),
        ApplicableUnlock(
            name="VNish Security Audit",
            method="SSH: Detect backdoors, devfee, phone-home, blacklist",
            feasibility=UnlockFeasibility.EASY,
            automation_status=AutomationStatus.AUTOMATED,
            executor_ref="dcent audit (unlocks/vnish_security_audit.py)",
            notes="AUTOMATED. Use 'dcent audit' for full VNish vulnerability scan.",
        ),
        ApplicableUnlock(
            name="Config Backup/Restore",
            method="SSH: Export and reimport miner configuration",
            feasibility=UnlockFeasibility.EASY,
            automation_status=AutomationStatus.AUTOMATED,
            executor_ref="dcent backup save/restore (unlocks/config_backup.py)",
            notes="AUTOMATED. Use 'dcent backup save/restore'.",
        ),
    ]
    fp.unlocks.extend(universal)

    # Add eFuse-specific notes. RSA_EN status is one input, not proof that a
    # DCENT_OS SD image exists or has booted on this exact control board.
    if fp.efuse_status == "rsa_unprogrammed":
        for e in fp.unlocks:
            if "SD Card" in e.name and fp.board_type == BoardType.ZYNQ:
                e.notes += (
                    " RSA_EN appears unprogrammed on this Zynq probe, but SD support "
                    "still requires an exact board-target image and live readiness proof."
                )
