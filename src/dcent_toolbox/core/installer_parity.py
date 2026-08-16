# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Third-party reference-installer parity map — evidence-tagged, plan-only.

Operator goal: DCENT_Toolbox must have **all the same abilities as the
reference third-party installer** (the network installer whose post-Sept-2025
stock capability was decoded from the held RE corpus, 2026-08-14; corpus
location and full findings:
internal development notes). This module
decomposes that mechanism into named abilities and maps each to DCENT's
honest current status:

* ``have``     — a DCENT capability already covers this ability.
* ``partial``  — DCENT has pieces; a named gap remains.
* ``missing``  — no DCENT capability; this is the engineering lane.

Every row carries the evidence it is derived from. No foreign exploit
payload is copied into this tree — DCENT equivalents are our own
implementations. Offline, plan-only, never authorizing execution.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


PARITY_SCHEMA_VERSION = 1

STATUS_HAVE = "have"
STATUS_PARTIAL = "partial"
STATUS_MISSING = "missing"


@dataclass(frozen=True)
class ParityAbility:
    ability: str
    reference_how: str
    evidence: str
    dcent_status: str
    dcent_where: str
    gap: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ability": self.ability,
            "reference_how": self.reference_how,
            "evidence": self.evidence,
            "dcent_status": self.dcent_status,
            "dcent_where": self.dcent_where,
            "gap": self.gap,
            "authorizes_execution": False,
            "device_contact": "none",
        }


def _abilities() -> tuple[ParityAbility, ...]:
    return (
        ParityAbility(
            ability="LAN scan + fleet-wide network install",
            reference_how=(
                "network scan; 'Scanning network with config', "
                "'Installing firmware to hosts', mass install UI"
            ),
            evidence="strings: scan/install logs",
            dcent_status=STATUS_HAVE,
            dcent_where="dcent scan / dcent install batch / dcent tui fleet ops",
            gap="",
        ),
        ParityAbility(
            ability="Stock identification incl. old-vs-new API split",
            reference_how=(
                "probes /cgi-bin/get_system_info.cgi AND .php, miner_type.cgi, "
                "summary.cgi, luci; old/new API detection branches"
            ),
            evidence="strings: /cgi-bin/get_system_info.{cgi,php}, api-version logs",
            dcent_status=STATUS_PARTIAL,
            dcent_where="core/detector.py (CGI probes) — the concurrent G-wave "
            "is extending it; .php (newest stock) endpoints are not all covered",
            gap="probe set for the 2025/2026 stock .php API on locked units",
        ),
        ParityAbility(
            ability="Per-stock-firmware-label exploit dispatcher",
            reference_how=(
                "per-label exploit modules for FR-1.12 (251009), FR-1.76 "
                "(251015), FR-1.104 (251202) and an FR-1.28 race; each is a "
                "crafted Bitmain BMU container ('build BMU A' / 'BMU B v2' "
                "per parser generation, runtime RSA keypair) uploaded as "
                "'update.bmu' to the stock /cgi-bin/upgrade.cgi"
            ),
            evidence=(
                "strings: per-label module paths + FR-x labels; multipart "
                "update.bmu template; 'build BMU A/B v2' step names; "
                "'no strategy for stock firmware label'"
            ),
            dcent_status=STATUS_MISSING,
            dcent_where=(
                "our cascade covers Zynq pre-Jul-2019/Jul-31-2019 + BB 22322 "
                "+ Amlogic pre-Mar-2024; nothing for the FR-x 2025/2026 labels"
            ),
            gap=(
                "DCENT per-label strategy modules for current-gen stock "
                "builds (each label = one web-entry exploit + payload). "
                "This is THE missing ability for post-Sept-2025 AML and "
                "the current-gen install race."
            ),
        ),
        ParityAbility(
            ability="Root privesc on stock via confused deputy",
            reference_how=(
                "crafted-BMU upload plants www/pages/cgi-bin/shell.cgi "
                "(#!/bin/sh) into the stock web root; the stock httpd runs "
                "CGIs as root, giving a verified root command channel "
                "(sudo id -> uid=0) then the /etc/sudoers miner line"
            ),
            evidence=(
                "strings: shell.cgi plant template + 'confirmed uid=' logs; "
                "carved sudoers-writer binary (fully decompiled)"
            ),
            dcent_status=STATUS_PARTIAL,
            dcent_where=(
                "BB 22322 privesc (bitmain_bb_access); Zynq runme patcher; "
                "no deputy-exploit for AML/current-gen stock"
            ),
            gap="our own root-chain for AML stock builds (RE the stock daemon "
            "attack surface; never copy foreign payloads)",
        ),
        ParityAbility(
            ability="Modern SSH/SFTP persistence (bundled dropbear kit)",
            reference_how=(
                "ships current dropbear + libcrypto/libcrypt + gesftpserver "
                "+ miner passwd entry; uninstall removes the sudoers line"
            ),
            evidence="carved dropbear-only kit tarball; strings: install-dropbear step",
            dcent_status=STATUS_PARTIAL,
            dcent_where="exploits/ssh_enabler.py re-enables stock dropbear "
            "(old 2012.55 on S9-class); core/ssh_kit.py defines the modern "
            "kit contract + validator — no binaries shipped",
            gap="stage + pin a modern ARMhf dropbear+gesftpserver kit "
            "(validated by core/ssh_kit.inspect_ssh_kit)",
        ),
        ParityAbility(
            ability="Board-specific NAND/eMMC write kit",
            reference_how=(
                "Zynq: prebuilt 128KiB uboot-env image; NAND boards: bundled "
                "nandwrite/nanddump; env-write variant binary"
            ),
            evidence="four carved per-board kit tarballs from the held corpus",
            dcent_status=STATUS_HAVE,
            dcent_where=(
                "fw_setenv/target_sysupgrade writers (XIL), rootfs-window "
                "writer (AML), uboot_env.py builder — matching the "
                "no-raw-dd doctrine"
            ),
            gap="",
        ),
        ParityAbility(
            ability="Install safety: sleep-mode + idle verification",
            reference_how=(
                "sleep mode (confirm hashrate dropped, else reboot), "
                "miner-idle sampling before write"
            ),
            evidence="strings: sleep-mode + idle-sample logs",
            dcent_status=STATUS_PARTIAL,
            dcent_where="dcent curtail/sleep/wake exist as standalone verbs; "
            "not bound into the install procedure as a gate",
            gap="bind cut-hash-before-write into the install step machine",
        ),
        ParityAbility(
            ability="Pool/network config preservation across install",
            reference_how="read pool config -> install -> re-apply pool config",
            evidence="strings: pool config logs",
            dcent_status=STATUS_PARTIAL,
            dcent_where="core/config_migration.py + nvs_preserve.py",
            gap="wire preservation into every first-install route as a step",
        ),
        ParityAbility(
            ability="Procedure-step machine with rollback",
            reference_how=(
                "procedure-step modules; 'Rolling back procedure steps: "
                "%{count}'; per-step reboot handling; step timeout"
            ),
            evidence="strings: procedure-step paths + rollback logs",
            dcent_status=STATUS_PARTIAL,
            dcent_where="amlogic_offline_transaction + first-install "
            "write-block machinery (XIL/AML lanes)",
            gap="generalize to a cross-family install procedure engine",
        ),
        ParityAbility(
            ability="Uninstall / revert to stock",
            reference_how=(
                "uninstall validation (their OS required), ~2-minute uninstall "
                "command, sudoers lock-back, firmware revert"
            ),
            evidence="strings: uninstall logs",
            dcent_status=STATUS_PARTIAL,
            dcent_where="revert routes for all four firmwares (W3); "
            "revert_to_stock_am3_aml_* scripts",
            gap="live restore proofs (already the roadmap Wave-2 gate)",
        ),
        ParityAbility(
            ability="CVitek (CV1835) install lane",
            reference_how=(
                "board matrix includes CVitek; installs their OS on CVitek "
                "boards from gained root (write from running stock)"
            ),
            evidence="strings: CVitek enum in the board roster",
            dcent_status=STATUS_MISSING,
            dcent_where="no DCENT_OS CV1835 build target (matrix denied) — "
            "third-party lanes (runtime overlay + signed sd2nand recovery) "
            "prove the shape",
            gap="a DCENT_OS CV1835 build + overlay writer would follow the "
            "proven lane shape (see board-advisor --family cv)",
        ),
    )


def build_installer_parity() -> dict[str, Any]:
    abilities = [item.to_dict() for item in _abilities()]
    counts = {
        status: sum(1 for item in abilities if item["dcent_status"] == status)
        for status in (STATUS_HAVE, STATUS_PARTIAL, STATUS_MISSING)
    }
    return {
        "schema_version": PARITY_SCHEMA_VERSION,
        "kind": "installer_parity",
        "question": (
            "Which reference-installer abilities does DCENT_Toolbox have, "
            "partially have, or lack?"
        ),
        "evidence_corpus": (
            "held third-party installer RE corpus, release 0.16.4 (location: "
            "internal development notes)"
        ),
        "device_contact": "none",
        "authorizes_execution": False,
        "plan_only": True,
        "foreign_payload_policy": (
            "foreign payloads are held for analysis only; DCENT ships its "
            "own implementations."
        ),
        "abilities": abilities,
        "summary": {
            **counts,
            "headline": (
                "The reference installer's decisive ability — per-stock-label "
                "web exploits (FR-1.12/251009, FR-1.76/251015, FR-1.104/251202, "
                "FR-1.28 race) landing root through a confused deputy, then "
                "dropbear+SFTP and a board-specific NAND write — is DCENT's "
                "one MISSING class. Scan, writers, and safety steps exist in "
                "pieces; the per-label exploit modules are the engineering "
                "lane."
            ),
        },
        "next_actions": [
            "dcent board-advisor --ota-coverage",
            "dcent board-advisor --family aml",
        ],
    }


__all__ = [
    "PARITY_SCHEMA_VERSION",
    "ParityAbility",
    "build_installer_parity",
]
