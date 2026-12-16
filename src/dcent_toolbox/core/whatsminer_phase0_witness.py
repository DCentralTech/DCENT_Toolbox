# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Phase-0 UART witness prep for the WhatsMiner CB6/H616 lane (plan-only).

The single operator-gated bench session (checklist
dcentos-whatsminer/docs/PHASE0_UART_RECON_CHECKLIST.md, gates
G-A/G-B) is the highest-leverage metal action in the whole WhatsMiner lane.
This module converts that session from "capture and hope" into a ceremony:
a pinned expected-outputs table + the gate decision tree, so ONE run closes
G1 (secure-mode observation), G4/N3 (PMU identity), G5 (LUKS master key),
G2 (SD media order), G8 (bootdelay interrupt) and G6 (FEL probe
observation) deterministically.

Evidence boundary (house pattern — read this literally):

* Every expected-output anchor cites a held binary plus its SHA-256.  The
  three sources are components of the held ASICDip ``IMAGEWTY`` image
  (``whatsminer_asicdip_recovery.ASCIDIP_WHATSMINER_IMAGEWTY_PROFILE`` is
  the single source of truth for the SHAs):
  ``06_boot0_nand.fex`` (component 6), ``08_u-boot.fex`` (component 8) and
  ``24_env.fex`` (component 24).
* The pinned strings prove only that those binaries CAN print them.  They
  do not prove the lab unit's runtime state, which of its boot stages run,
  or any outcome.  ``classify_boot_line`` reports which pinned anchor a
  captured line hits — never a verdict about the device.
* This module does no I/O, opens no serial port, contacts no miner, and
  grants no execution authority of any kind.  The capture tool stays
  dcentos-whatsminer/tools/uart_capture.py (bench,
  operator-gated).

Honest limitation pinned here (held-byte-checked, 2026-11-06): the
``FIRST_INSTALL_DESIGN.md`` §8 G1 row expects a boot0 line shaped
``Detected security mode``.  That template is ABSENT from the entire held
IMAGEWTY image (byte-searched, both boot0 variants + U-Boot).  The G1 gate
below is therefore observation-based, not template-based: watch for any
security-mode indication in the captured log; the held U-Boot's own
security-shaped anchors (``the system is secure``, ``secure enable bit:
%d``) are pinned as the only held templates, with the design doc's
expectation demoted to a record citation.

Tier vocabulary (WHATSMINER-M60-DESK-LANE.md): HELD-BYTES / ARTIFACT-
STRINGS over HELD-BYTES / RECORD.  Offsets are byte offsets into the named
component as pinned by the IMAGEWTY profile (verified read-only against
the held image, 2026-11-06).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from typing import Any, Final

__all__ = [
    "BOOT0_EXPECTED_LINES",
    "ENV_FACTS",
    "ExpectedBootLine",
    "PHASE0_GATES",
    "Phase0SessionPlan",
    "SESSION_COMMAND_BLOCKS",
    "UBOOT_EXPECTED_LINES",
    "WitnessGate",
    "classify_boot_line",
    "plan_phase0_witness",
]


# ----- Source pins (single source of truth: the IMAGEWTY profile) ------------
#
# The SHAs below are the pinned component SHA-256 values from
# ``whatsminer_asicdip_recovery.ASCIDIP_WHATSMINER_IMAGEWTY_PROFILE``
# (components 6 / 8 / 24).  They are restated as plain string constants so
# this module stays I/O-free and importable without the analyzer module;
# ``tests/test_whatsminer_phase0_witness.py`` asserts the two never drift
# apart.

BOOT0_MEMBER: Final = "06_boot0_nand.fex"
BOOT0_SHA256: Final = (
    "adf87f4717d8e589f89e6633e148eb7cb703074aecc56c7c121cf165a698f104"
)
UBOOT_MEMBER: Final = "08_u-boot.fex"
UBOOT_SHA256: Final = (
    "a9dbd8e55335c82d0644573c99f27474d7ce3964f7f9a7873fd909ed6091a5eb"
)
ENV_MEMBER: Final = "24_env.fex"
ENV_SHA256: Final = (
    "249c8494d44442ccf08dbe853c37e564d06a547a186ae3702a7fa22807812e84"
)

_IMAGEWTY_RELATIVE: Final = (
    "research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/"
    "Whatsminer-ALL-Models_1.6.0.1_h616-after20231213.img"
)
_IMAGEWTY_COMPONENT_OFFSETS: Final = {
    BOOT0_MEMBER: (0x42C00, 65536),
    UBOOT_MEMBER: (0x62C00, 622592),
    ENV_MEMBER: (0x3F8000, 135112),
}


@dataclass(frozen=True)
class ExpectedBootLine:
    """One pinned boot-log anchor and the gate observation it serves.

    ``pattern`` is either an exact literal (matched whole-line) or a
    printf-style ``%``-template (``%s`` / ``%d`` / ``%x`` / ``%u`` /
    ``%2d``) matched template-aware.  ``source_offset_note`` cites the
    byte offset of the template inside the named held component.  A match
    proves only that the observed line hits a template the held binary
    can print — nothing about device state.
    """

    pattern: str
    source_member: str
    source_sha256: str
    source_offset_note: str
    tier: str
    closes_gate: str
    decision: str


# ----- Boot0 anchors (G4/N3 PMU branch + G1/G6 observation surface) ---------

BOOT0_EXPECTED_LINES: Final = (
    ExpectedBootLine(
        pattern="HELLO! BOOT0 is starting!",
        source_member=BOOT0_MEMBER,
        source_sha256=BOOT0_SHA256,
        source_offset_note="component 6 (0x42C00) +0xccb2",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G-witness-marker",
        decision="boot0 first-stage banner; capture is live at the boot0 stage",
    ),
    ExpectedBootLine(
        pattern="BOOT0 commit : %s",
        source_member=BOOT0_MEMBER,
        source_sha256=BOOT0_SHA256,
        source_offset_note="component 6 (0x42C00) +0xcccd",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G-witness-marker",
        decision="boot0 build identity line; record the commit string verbatim",
    ),
    ExpectedBootLine(
        pattern="the chip id is 0x%x",
        source_member=BOOT0_MEMBER,
        source_sha256=BOOT0_SHA256,
        source_offset_note="component 6 (0x42C00) +0xc0ac",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G-witness-marker",
        decision="SoC chip-id print; record the hex value (expected H616-class)",
    ),
    ExpectedBootLine(
        pattern="PMU: AXP858",
        source_member=BOOT0_MEMBER,
        source_sha256=BOOT0_SHA256,
        source_offset_note="component 6 (0x42C00) +0xcad6",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G4/N3",
        decision=(
            "PMU identity = AXP858 — DCENT power-rail map resolves for the "
            "AXP858 contract; N3 closed"
        ),
    ),
    ExpectedBootLine(
        pattern="PMU: AXP1530",
        source_member=BOOT0_MEMBER,
        source_sha256=BOOT0_SHA256,
        source_offset_note="component 6 (0x42C00) +0xcb01",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G4/N3",
        decision=(
            "PMU identity = AXP1530 — DCENT power-rail map resolves for the "
            "AXP1530 contract; N3 closed"
        ),
    ),
    ExpectedBootLine(
        pattern="PMU: AXP806",
        source_member=BOOT0_MEMBER,
        source_sha256=BOOT0_SHA256,
        source_offset_note="component 6 (0x42C00) +0xcb21",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G4/N3",
        decision=(
            "PMU identity = AXP806 — DCENT power-rail map resolves for the "
            "AXP806 contract; N3 closed"
        ),
    ),
    ExpectedBootLine(
        pattern="unknow PMU",
        source_member=BOOT0_MEMBER,
        source_sha256=BOOT0_SHA256,
        source_offset_note="component 6 (0x42C00) +0xcae3",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G4/N3",
        decision=(
            "boot0 detected a PMU outside its table — G4 stays OPEN; "
            "transcribe every PMU-shaped line and file the negative"
        ),
    ),
    ExpectedBootLine(
        pattern="ic cant match axp, please check...",
        source_member=BOOT0_MEMBER,
        source_sha256=BOOT0_SHA256,
        source_offset_note="component 6 (0x42C00) +0xc0c1",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G4/N3",
        decision=(
            "PMU probe failed at the I2C level — G4 stays OPEN; do not "
            "retry with any write (read-only session)"
        ),
    ),
    ExpectedBootLine(
        pattern="eraly jump fel",
        source_member=BOOT0_MEMBER,
        source_sha256=BOOT0_SHA256,
        source_offset_note="component 6 (0x42C00) +0xb59d (sic — vendor typo)",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G6",
        decision=(
            "boot0 is jumping to FEL (USB) — G6 observation positive: FEL "
            "entry exists on this path; lsusb 1f3a:efe8 next, touch nothing"
        ),
    ),
    ExpectedBootLine(
        pattern="total dram para:%d",
        source_member=BOOT0_MEMBER,
        source_sha256=BOOT0_SHA256,
        source_offset_note="component 6 (0x42C00) +0xb6af",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="ram_class-evidence",
        decision=(
            "DRAM parameter line — the Phase-0 observation the registry's "
            "ram_class=Unevidenced cell waits on (a printed size, not a "
            "held byte, matures that cell)"
        ),
    ),
)

#: The G4 answer set proper: the ONLY ``PMU: AXP…``-shaped templates in the
#: pinned boot0 (byte-enumerated 2026-11-06; guarded by tests).  Whichever
#: literal appears on the wire IS the PMU identity — no interpretation
#: needed.  The held U-Boot carries a BROADER set (adds ``PMU: AXP152``,
#: ``PMU: %s found``, ``PMU: no found``); a U-Boot-stage AXP152 line is a
#: stage-specific observation, not a fifth boot0 answer.
PMU_ANSWER_SET_BOOT0: Final = ("PMU: AXP858", "PMU: AXP1530", "PMU: AXP806")

PMU_ANSWER_SET_UBOOT_EXTRA: Final = (
    ExpectedBootLine(
        pattern="PMU: %s found",
        source_member=UBOOT_MEMBER,
        source_sha256=UBOOT_SHA256,
        source_offset_note="component 8 (0x62C00) +0x69e70 (the held U-Boot "
        "also carries AXP152 +0x69d3f and `PMU: no found` +0x69e7f)",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G4/N3",
        decision=(
            "U-Boot-stage PMU print (template; the held U-Boot also knows "
            "AXP152) — record the name; boot0's line remains the G4 anchor"
        ),
    ),
)


# ----- U-Boot anchors (G6 FEL observation + G2/G3 loader trace + G8) ---------

UBOOT_EXPECTED_LINES: Final = PMU_ANSWER_SET_UBOOT_EXTRA + (
    ExpectedBootLine(
        pattern="sunxi_usb_init",
        source_member=UBOOT_MEMBER,
        source_sha256=UBOOT_SHA256,
        source_offset_note="component 8 (0x62C00) +0x5d0de",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G6",
        decision="U-Boot USB stack init — the FEL/USB observation window is open",
    ),
    ExpectedBootLine(
        pattern="AWUSBFEX",
        source_member=UBOOT_MEMBER,
        source_sha256=UBOOT_SHA256,
        source_offset_note="component 8 (0x62C00) +0x5dcbe",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G6",
        decision=(
            "device enumerated in FEL/EFEX mode — G6 positive; on the host "
            "lsusb must show 1f3a:efe8 (observation only)"
        ),
    ),
    ExpectedBootLine(
        pattern="sunxi_efex_next_action=%d",
        source_member=UBOOT_MEMBER,
        source_sha256=UBOOT_SHA256,
        source_offset_note="component 8 (0x62C00) +0x5de7a",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G6",
        decision="EFEX state-machine trace; record the action code verbatim",
    ),
    ExpectedBootLine(
        pattern="usb burn fail: not support burn private data",
        source_member=UBOOT_MEMBER,
        source_sha256=UBOOT_SHA256,
        source_offset_note="component 8 (0x62C00) +0x606d3",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G6",
        decision=(
            "USB burn path refused — G6 negative evidence for the FEL burn "
            "route on this build; still observation-only"
        ),
    ),
    ExpectedBootLine(
        pattern="sunxi flash read :offset %x, %d bytes %s",
        source_member=UBOOT_MEMBER,
        source_sha256=UBOOT_SHA256,
        source_offset_note="component 8 (0x62C00) +0x5d8d7",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G2/G3",
        decision=(
            "the sunxi loader read trace — during an SD insertion this line "
            "over SD/MMC device indices counts as 'media seen' (record the "
            "offset/bytes args; they reveal the load order for G2/G3)"
        ),
    ),
    ExpectedBootLine(
        pattern="Hit any key to stop autoboot: %2d ",
        source_member=UBOOT_MEMBER,
        source_sha256=UBOOT_SHA256,
        source_offset_note="component 8 (0x62C00) +0x5e6f1",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G8",
        decision=(
            "the bootdelay countdown IS interruptible — a keypress landing "
            "here must yield the U-Boot `=>` prompt (G8 closes on the "
            "observed branch, not the printed number alone)"
        ),
    ),
    ExpectedBootLine(
        pattern="the system is secure",
        source_member=UBOOT_MEMBER,
        source_sha256=UBOOT_SHA256,
        source_offset_note="component 8 (0x62C00) +0x5d88d",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G1",
        decision=(
            "a held-template secure-mode indication — if this (or any "
            "secure-mode line) prints, TOC0 verification is likely "
            "enforced; the DCENT-signed-chain lane then needs MicroBT-"
            "grade keys (FIRST_INSTALL_DESIGN §8)"
        ),
    ),
    ExpectedBootLine(
        pattern="secure enable bit: %d",
        source_member=UBOOT_MEMBER,
        source_sha256=UBOOT_SHA256,
        source_offset_note="component 8 (0x62C00) +0x75456",
        tier="ARTIFACT-STRINGS over HELD-BYTES",
        closes_gate="G1",
        decision=(
            "explicit secure-bit print — record the value: 1 ⇒ enforced "
            "(signed-chain lane walled), 0 ⇒ stock-verbatim admission rule "
            "is convenience, not law"
        ),
    ),
)


# ----- Env facts (24_env.fex held member + record tier) ----------------------

ENV_FACTS: Final = {
    "bootdelay": {
        "value": "0",
        "source": ENV_MEMBER,
        "source_sha256": ENV_SHA256,
        "source_offset_note": "component 24 (0x3F8000) +0x116",
        "tier": "HELD-BYTES (env member) + RECORD (the -2 embedded-default "
        "claim is WHATSMINER-SCOPE §1.2 record; no bootdelay=-2 literal "
        "exists anywhere in the held image)",
        "note": "bootdelay=0 in the held env copy; U-Boot embedded defaults "
        "carry bootdelay=2 (+0x5fe17) and bootdelay=0 (+0x76203)",
    },
    "bootcmd": {
        "value": "sunxi_flash read 45000000 env;go 45020000;run setargs_nand boot_normal",
        "source": ENV_MEMBER,
        "source_sha256": ENV_SHA256,
        "source_offset_note": "component 24 (0x3F8000) +0xc7",
        "tier": "HELD-BYTES",
        "note": "ends in `run setargs_nand boot_normal` — the G8 interrupt "
        "window is inside this command chain",
    },
    "console": {
        "value": "console=ttyS0,115200",
        "source": ENV_MEMBER,
        "source_sha256": ENV_SHA256,
        "source_offset_note": "component 24 (0x3F8000) +0x13a",
        "tier": "HELD-BYTES",
        "note": "the DTB-pinned pinout (PH0/PH1, 115200 8N1, 3.3 V) — "
        "checklist §2",
    },
    "nand_root": {
        "value": "/dev/nand0p4",
        "source": ENV_MEMBER,
        "source_sha256": ENV_SHA256,
        "source_offset_note": "component 24 (0x3F8000) +0x221",
        "tier": "HELD-BYTES",
        "note": "rootfs partition device — the LUKS container dmsetup will "
        "name in the P0 key line",
    },
}


# ----- The gate decision tree -----------------------------------------------

@dataclass(frozen=True)
class WitnessGate:
    """One operator-gated identity question the session can close."""

    gate_id: str
    question: str
    expected_evidence: str
    session_step: str
    outcome_branches: tuple[tuple[str, str], ...]


PHASE0_GATES: Final = (
    WitnessGate(
        gate_id="G1",
        question="Is TOC0 verification (secure boot / eFuse ROTPK) enforced on the lab unit?",
        expected_evidence=(
            "Any secure-mode indication in the captured BROM/boot0/U-Boot "
            "log. HONEST LIMIT: the design doc's expected `Detected "
            "security mode` boot0 line is NOT held — that template is "
            "absent from the entire held image (byte-checked 2026-11-06). "
            "The only held templates are U-Boot's `the system is secure` "
            "(+0x5d88d) and `secure enable bit: %d` (+0x75456). Absence of "
            "any such line is itself the G1 answer (see branches)."
        ),
        session_step="checklist §3 capture + §4 P0; FIRST_INSTALL_DESIGN §8 G1",
        outcome_branches=(
            (
                "secure-mode line present / bit=1",
                "verification enforced — every DCENT chain must be "
                "stock-verbatim or MicroBT-keyed; the signed-chain lane is "
                "walled and R1's stock-verbatim rule is LAW",
            ),
            (
                "no secure-mode line anywhere in a complete capture",
                "not enforced (dev-grade certs hypothesis strengthens but "
                "is not proven by silence) — stock-verbatim admission "
                "remains convenience; flag for one unsigned-chain bench "
                "test before relying on it",
            ),
        ),
    ),
    WitnessGate(
        gate_id="G4/N3",
        question="Which PMU does the lab M60S VK10 carry (AXP858 / AXP1530 / AXP806)?",
        expected_evidence=(
            "One literal from the pinned boot0 answer set: `PMU: AXP858` / "
            "`PMU: AXP1530` / `PMU: AXP806` — these three plus `unknow "
            "PMU` and `ic cant match axp…` are the ONLY PMU-shaped "
            "templates the held boot0 can print (byte-enumerated, guarded "
            "by tests). Whichever appears on the wire IS the identity."
        ),
        session_step="checklist §3 capture (boot0 stage prints it, no shell needed)",
        outcome_branches=(
            ("PMU: AXP858", "N3 closed — DCENT power-rail map builds on the AXP858 contract"),
            ("PMU: AXP1530", "N3 closed — AXP1530 contract"),
            ("PMU: AXP806", "N3 closed — AXP806 contract"),
            (
                "unknow PMU / ic cant match axp / no PMU line",
                "G4 stays OPEN — transcribe every PMU-shaped line, file the "
                "negative; psu.rs keeps refusing (correct behavior)",
            ),
        ),
    ),
    WitnessGate(
        gate_id="G5",
        question="What is the LUKS1 master key of the stock rootfs, and is it per-unit or per-variant?",
        expected_evidence=(
            "The P0 line from `dmsetup table --showkeys`, expected shape "
            "`0 <sectors> crypt aes-xts-plain64 <64 hex chars> 0 "
            "/dev/nand0p4 0` — the 64 hex chars are the 256-bit AES-XTS "
            "master key. Device /dev/nand0p4 is pinned by the held env "
            "(nand_root). Offline confirmation: the key must open the held "
            "rootfs extraction (checklist §8)."
        ),
        session_step="checklist §4 P0 (THE KEY — run first)",
        outcome_branches=(
            (
                "line captured and key opens the held rootfs offline",
                "G5 closed — Strategy B (stock-shaped OTA container) and "
                "the btminer/KF1978 RE lane unlock; test per-variant "
                "sharing at the next unit",
            ),
            (
                "no shell reached / dmsetup missing",
                "G5 open — fall back to §5 login ladder; do NOT force "
                "anything; the session's other gates still close",
            ),
        ),
    ),
    WitnessGate(
        gate_id="G2",
        question="Does an inserted SD actually divert the CB6 boot, and does an invalid SD fall back to NAND cleanly?",
        expected_evidence=(
            "BROM/boot0 output while an SD is inserted vs absent. The held "
            "SD-path boot0 (component 7, sha 50ad7e9b…b5d0c) carries the "
            "detection anchors `***Try SD card %d***`, `***SD/MMC %d init "
            "OK!!!***`, `***SD/MMC %d init error!!!***`; the NAND boot0 "
            "carries NO SD strings at all; U-Boot's `sunxi flash read "
            ":offset %x, %d bytes %s` traces the loader's reads. A boot "
            "log that never mentions SD media while a card is inserted is "
            "the decisive negative."
        ),
        session_step="checklist §3 capture, one boot with SD, one without (operator-gated)",
        outcome_branches=(
            (
                "SD init lines appear and boot diverts",
                "G2 closed SD-first — the CHIPSENIMA lane's no-write first "
                "witness ladder is viable as designed",
            ),
            (
                "SD ignored / init error lines and NAND boot proceeds",
                "G2 closed NAND-first (or card/boot-sector rejected) — the "
                "SD lane needs the stock kit's exact card geometry before "
                "any DCENT SD is attempted",
            ),
        ),
    ),
    WitnessGate(
        gate_id="G8",
        question="Does bootdelay=0 (held env) truly block the autoboot interrupt?",
        expected_evidence=(
            "Keypress hammering during power-on while capturing. The held "
            "U-Boot's countdown template `Hit any key to stop autoboot: "
            "%2d ` only prints when a delay actually elapses. A `=>` "
            "prompt proves interruptibility; silence proves the held "
            "bootdelay=0 takes effect."
        ),
        session_step="checklist §3 capture + one keypress boot",
        outcome_branches=(
            (
                "countdown prints and `=>` prompt reached",
                "G8 closed interruptible — the emergency-shell lane "
                "exists; record `printenv` output (read-only)",
            ),
            (
                "no countdown, no prompt, boot proceeds",
                "G8 closed NOT interruptible as-shipped — mid-burn abort "
                "must not assume a console; `boot` from a `=>` prompt is "
                "not an option on this build",
            ),
        ),
    ),
    WitnessGate(
        gate_id="G6",
        question="Does the CB6 expose a FEL (USB) entry path, and what happens when boot media all fail?",
        expected_evidence=(
            "Observation-only: UART lines `eraly jump fel` (sic, boot0) / "
            "`sunxi_usb_init` / `AWUSBFEX` / `sunxi_efex_next_action=%d`, "
            "and on the HOST `lsusb` showing Allwinner `1f3a:efe8`. NEVER "
            "enter FEL or run sunxi-fel in Phase 0 — this gate records "
            "existence only."
        ),
        session_step="checklist §6 (optional, informational)",
        outcome_branches=(
            (
                "FEL lines / 1f3a:efe8 observed",
                "G6 closed present — the class-B/C last-resort recovery "
                "path exists; note the entry method observed",
            ),
            (
                "no FEL indication on any failed-media boot",
                "G6 closed absent-on-this-path — the revert story must not "
                "lean on FEL; NAND/SD rails only",
            ),
        ),
    ),
)


# ----- The session plan ------------------------------------------------------

#: Ordered on-shell command blocks, verbatim from checklist §4 (P0→P3,
#: `dmsetup table --showkeys` first).  Plan data only — running them is the
#: operator's gated action, never this module's.
SESSION_COMMAND_BLOCKS: Final = (
    {
        "block": "P0-key",
        "priority": "P0",
        "purpose": "THE LUKS MASTER KEY (the session's reason for existing)",
        "commands": (
            "dmsetup table --showkeys | tee /tmp/dmsetup_keys.txt",
            "cat /proc/crypto",
            "ls /sys/block/dm-*/slaves/",
            "cat /sys/kernel/debug/dm-crypt/*/key 2>/dev/null",
        ),
        "closes_gate": "G5",
    },
    {
        "block": "P0-identity",
        "priority": "P0",
        "purpose": "system identity (kernel, mtd map, cmdline)",
        "commands": (
            "uname -a",
            "cat /proc/cpuinfo | head -20",
            "cat /proc/mtd",
            "ls -la /dev/nand* /dev/mtd*",
            "cat /proc/cmdline",
            "uci show 2>/dev/null | head -100",
        ),
        "closes_gate": "G1-supporting/G7-adjacent",
    },
    {
        "block": "P1-rootfs",
        "priority": "P1",
        "purpose": "rootfs dump for offline analysis + btminer RE",
        "commands": (
            "ip addr",
            "tar czf /tmp/rootfs_dump.tar.gz --exclude=/proc --exclude=/sys --exclude=/dev --exclude=/tmp --exclude=/run / 2>/dev/null",
            "ls -lh /tmp/rootfs_dump.tar.gz",
        ),
        "closes_gate": "G5-confirmation",
    },
    {
        "block": "P1-binaries",
        "priority": "P1",
        "purpose": "btminer + keyd extraction",
        "commands": (
            "which btminer keyd 2>/dev/null",
            "ls -la /usr/bin/btminer /usr/sbin/keyd 2>/dev/null",
            "ldd /usr/bin/btminer 2>/dev/null",
            "strings /usr/sbin/keyd | grep -iE 'luks|key|crypt|pass|ssk|rotpk|huk' | head -50",
        ),
        "closes_gate": "N1-prep (key-walled until G5)",
    },
    {
        "block": "P1-kernel",
        "priority": "P1",
        "purpose": "kernel config + live device tree",
        "commands": (
            "zcat /proc/config.gz > /tmp/kernel.config 2>/dev/null",
            "dtc -I fs /proc/device-tree > /tmp/live.dts 2>/dev/null",
            "ls /lib/modules/ 2>/dev/null",
        ),
        "closes_gate": "G7-supporting",
    },
    {
        "block": "P2-asic",
        "priority": "P2",
        "purpose": "ASIC interface discovery",
        "commands": (
            "ls -la /dev/spi* /dev/ttyS* /dev/i2c* 2>/dev/null",
            "lsmod 2>/dev/null",
            "cat /proc/devices 2>/dev/null",
            "ps aux 2>/dev/null | grep -iE 'btminer|cgminer|miner|asic'",
            "fuser /dev/ttyS1 /dev/ttyS2 /dev/ttyS3 2>/dev/null",
        ),
        "closes_gate": "G7",
    },
    {
        "block": "P2-init",
        "priority": "P2",
        "purpose": "how LUKS is unlocked at boot",
        "commands": (
            "ls -la /etc/init.d/",
            "cat /etc/init.d/btminer 2>/dev/null",
            "grep -rEl 'cryptsetup|luksOpen|dmsetup|keyd' /etc/ 2>/dev/null",
        ),
        "closes_gate": "G5-confirmation",
    },
    {
        "block": "P3-nand",
        "priority": "P3",
        "purpose": "optional targeted NAND dumps (network, not UART)",
        "commands": (
            "dd if=/dev/nand0p4 of=/tmp/rootfs_nand.bin bs=1M",
            "dd if=/dev/nand0p3 of=/tmp/boot_nand.bin bs=1M",
        ),
        "closes_gate": "backup",
    },
)

#: Checklist §7 artifact names the operator brings back.
SESSION_ARTIFACTS: Final = (
    "captures/uart_boot_<timestamp>.log",
    "captures/cb6v10_uart_<date>/pinout.md + board photos",
    "captures/luks_master_key.txt",
    "captures/rootfs_dump.tar.gz",
    "captures/binaries/btminer + keyd",
    "captures/kernel.config (if available)",
    "captures/live.dts (if dtc present)",
    "captures/init_scripts/",
    "captures/dmesg.txt",
)

#: The two absolute nevers (checklist §9) — restated in every plan render.
SESSION_NEVERS: Final = (
    "NEVER write to eFuse — no efuse commands, ever (checklist §9.3)",
    "NEVER run fw_setenv or any environment write (checklist §9.4)",
)

_OPERATOR_GATE: Final = "G-A/G-B"
_DEVICE_CONTACT: Final = "none-at-plan-time"
_AUTHORIZED: Final = False


@dataclass(frozen=True)
class Phase0SessionPlan:
    """The complete, printable Phase-0 witness ceremony (plan-only)."""

    gates: tuple[WitnessGate, ...]
    boot0_expected_lines: tuple[ExpectedBootLine, ...]
    uboot_expected_lines: tuple[ExpectedBootLine, ...]
    env_facts: dict[str, dict[str, str]]
    command_blocks: tuple[dict[str, Any], ...]
    expected_artifacts: tuple[str, ...]
    nevers: tuple[str, ...]
    device_contact: str = field(default=_DEVICE_CONTACT, init=False)
    execution_authorized: bool = field(default=_AUTHORIZED, init=False)
    operator_gate: str = field(default=_OPERATOR_GATE, init=False)
    serial_io_in_toolbox: bool = field(default=_AUTHORIZED, init=False)

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe view of the plan (nested dataclasses expanded)."""

        return {
            "gates": [
                {
                    "gate_id": g.gate_id,
                    "question": g.question,
                    "expected_evidence": g.expected_evidence,
                    "session_step": g.session_step,
                    "outcome_branches": [
                        {"branch": b, "meaning": m} for b, m in g.outcome_branches
                    ],
                }
                for g in self.gates
            ],
            "boot0_expected_lines": [
                {
                    "pattern": line.pattern,
                    "source_member": line.source_member,
                    "source_sha256": line.source_sha256,
                    "source_offset_note": line.source_offset_note,
                    "tier": line.tier,
                    "closes_gate": line.closes_gate,
                    "decision": line.decision,
                }
                for line in self.boot0_expected_lines
            ],
            "uboot_expected_lines": [
                {
                    "pattern": line.pattern,
                    "source_member": line.source_member,
                    "source_sha256": line.source_sha256,
                    "source_offset_note": line.source_offset_note,
                    "tier": line.tier,
                    "closes_gate": line.closes_gate,
                    "decision": line.decision,
                }
                for line in self.uboot_expected_lines
            ],
            "env_facts": self.env_facts,
            "command_blocks": [
                {**block, "commands": list(block["commands"])}
                for block in self.command_blocks
            ],
            "expected_artifacts": list(self.expected_artifacts),
            "nevers": list(self.nevers),
            "device_contact": self.device_contact,
            "execution_authorized": self.execution_authorized,
            "operator_gate": self.operator_gate,
            "serial_io_in_toolbox": self.serial_io_in_toolbox,
        }


def plan_phase0_witness() -> Phase0SessionPlan:
    """Build the Phase-0 witness session plan.  Pure; no I/O, no contact."""

    return Phase0SessionPlan(
        gates=PHASE0_GATES,
        boot0_expected_lines=BOOT0_EXPECTED_LINES,
        uboot_expected_lines=UBOOT_EXPECTED_LINES,
        env_facts=dict(ENV_FACTS),
        command_blocks=SESSION_COMMAND_BLOCKS,
        expected_artifacts=SESSION_ARTIFACTS,
        nevers=SESSION_NEVERS,
    )


# ----- Offline capture classification ----------------------------------------

_TEMPLATE_CONVERSIONS: Final = (
    # (printf token, regex fragment) — longest tokens first so %2d beats %d.
    ("%2d", r"\s?\d{1,2}"),
    ("%zu", r"\d+"),
    ("%x", r"[0-9a-fA-F]+"),
    ("%u", r"\d+"),
    ("%d", r"-?\d+"),
    ("%s", r".+"),
    ("%%", r"%"),
)


def _pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a pinned literal/template into a whole-line regex."""

    out: list[str] = []
    i = 0
    while i < len(pattern):
        if pattern[i] == "%":
            for token, frag in _TEMPLATE_CONVERSIONS:
                if pattern.startswith(token, i):
                    out.append(frag)
                    i += len(token)
                    break
            else:
                out.append(re.escape(pattern[i]))
                i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


_PATTERN_CACHE: Final[dict[str, re.Pattern[str]]] = {}


def classify_boot_line(line: str) -> tuple[ExpectedBootLine, ...]:
    """Return every pinned anchor a captured line hits (never a verdict).

    Whole-line matching after stripping trailing whitespace/newline: a
    captured line matches a literal anchor only on exact equality, and a
    template anchor only when it fills the template exactly.  A near-miss
    (e.g. ``PMU: AXP999``) matches nothing.  The return value says which
    expected outputs the held binaries could have printed — it says
    nothing about the device.
    """

    text = line.rstrip("\r\n")
    matches: list[ExpectedBootLine] = []
    for anchor in BOOT0_EXPECTED_LINES + UBOOT_EXPECTED_LINES:
        regex = _PATTERN_CACHE.get(anchor.pattern)
        if regex is None:
            regex = _pattern_to_regex(anchor.pattern)
            _PATTERN_CACHE[anchor.pattern] = regex
        if regex.fullmatch(text):
            matches.append(anchor)
    return tuple(matches)


def plan_json() -> str:
    """Convenience: the full plan as an indented JSON string (pure)."""

    return json.dumps(plan_phase0_witness().to_dict(), indent=2)
