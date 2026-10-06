# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Registry of DCENT_* environment-variable gates.

Operators have to memorize a growing list of ``DCENT_*`` env gates
(``DCENT_AM2_SKIP_FAST_UART``, ``DCENT_AM3_BB_DSPIC_EARLY_ENABLE``,
hardware bring-up gates when enabling the various
control-board families. This module catalogues every gate referenced
either from this toolbox or from the broader DCENT_OS source so the
``dcent env-vars`` CLI can list them with scope, default, effect, and
safety classification.

The registry is *descriptive*: it does NOT set or read os.environ on
import. It exists so operators stop reading the project docs to know which
gates exist. Safety values follow the convention:

- ``safe``        — UX/cosmetic toggle, no runtime risk
- ``lab``         — bench-only flag, gated proof or evidence required
- ``destructive`` — bypasses a safety guard (corruption / brick / data loss risk)
- ``dev-only``    — developer ergonomics (test runs / fast banners)

Adding new gates:
    1. Append a new ``EnvGate(...)`` to ``ENV_GATES`` in source order.
    2. Keep ``effect`` to a single line, no trailing period.
    3. Pick a ``scope`` from the literal union; do not invent new ones
       without updating the dataclass annotation.
    4. ``since`` is the wave/phase that introduced the gate when known,
       otherwise the dash character ``"—"``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

EnvScope = Literal[
    "core",
    "install",
    "tui",
    "hal",
    "recovery",
    "build",
    "audio",
    "banner",
    "notifications",
    "transport",
]

EnvSafety = Literal["safe", "lab", "destructive", "dev-only"]


@dataclass(frozen=True)
class EnvGate:
    """A single ``DCENT_*`` environment-variable gate.

    Attributes
    ----------
    name:
        Exact environment-variable name as it appears in source. ASCII
        only; UPPER_SNAKE_CASE; ``DCENT_*`` prefix is the convention but
        some gates (``NO_AUDIO``) are accepted as aliases.
    scope:
        Subsystem the gate belongs to. Used by the ``--scope`` filter on
        ``dcent env-vars``.
    default:
        Human-readable description of the value when the gate is not
        set. Common forms: ``"0"``, ``"unset"``, ``"<not set>"``, or a
        sentinel string like ``"<auto-detect>"``.
    effect:
        Single-line description of what flipping the gate does.
    safety:
        Classification used by the ``--safety`` filter on
        ``dcent env-vars``. Operators should treat ``destructive`` as
        "do not set unless you have read the corresponding memory rule".
    referenced_in_file:
        Primary source file referencing the gate, if known. Used so
        operators can grep for context. ``None`` when the gate is
        documented but only enforced in sibling projects (dcentos,
        scripts) and not the toolbox itself.
    since:
        Wave/phase the gate was introduced. ``"—"`` when the
        introduction predates the W10 dev-kit waves.
    """

    name: str
    scope: EnvScope
    default: str
    effect: str
    safety: EnvSafety
    referenced_in_file: str | None
    since: str | None


# Canonical registry. Order is curated: install gates first (most often
# consulted), then TUI/audio/banner cosmetic toggles, then HAL/runtime
# gates grouped by control-board family, then recovery, then build.
ENV_GATES: list[EnvGate] = [
    # ------------------------------------------------------------------
    # Install pipeline
    # ------------------------------------------------------------------
    EnvGate(
        name="DCENT_ALLOW_UNSIGNED_INSTALL",
        scope="install",
        default="0",
        effect="Allow `dcent install` to proceed when the local package lacks a valid Ed25519 signature",
        safety="lab",
        referenced_in_file="src/dcent_toolbox/cli/commands/install.py",
        since="W9",
    ),
    EnvGate(
        name="DCENT_RUNTIME_BINARY",
        scope="install",
        default="<not set>",
        effect="Absolute path to a local dcentrald binary used by runtime-only install routes",
        safety="dev-only",
        referenced_in_file="src/dcent_toolbox/core/installer.py",
        since="—",
    ),
    EnvGate(
        name="DCENT_ALLOW_PACKAGE_BOARD_MISMATCH",
        scope="install",
        default="0",
        effect="Skip the package board-family vs detected board-family equality check (lab override)",
        safety="lab",
        referenced_in_file="src/dcent_toolbox/core/installer.py",
        since="—",
    ),
    EnvGate(
        name="DCENT_RELEASE_PUBKEY_HEX",
        scope="install",
        default="<not set>",
        effect="Override Ed25519 release pubkey via inline hex (32-byte raw key) for package verification",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/core/install_package.py",
        since="—",
    ),
    EnvGate(
        name="DCENT_RELEASE_PUBKEY_FILE",
        scope="install",
        default="<not set>",
        effect="Override Ed25519 release pubkey via file path for package verification",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/core/install_package.py",
        since="—",
    ),
    EnvGate(
        name="DCENT_ALLOW_UNSIGNED_SYSUPGRADE",
        scope="install",
        default="0",
        effect="Allow target-sysupgrade install routes to proceed when the .tar bundle is unsigned (lab only)",
        safety="lab",
        referenced_in_file="src/dcent_toolbox/cli/commands/package.py",
        since="W9",
    ),
    EnvGate(
        name="DCENT_BCB100_ACCEPT_UNVERIFIED",
        scope="install",
        default="0",
        # 2026-08-02: no longer sufficient on its own. DCENT_OS registers
        # bcb100-s19jpro with install_authorization=denied (Developer preview)
        # and artifact_kind=none: the runtime fact is risk-gated
        # (--accept-risk) but remains an evidence gap, so nothing executes. Kept
        # (still consumed by the HAL scaffold + the planner gate) but described
        # honestly so `dcent env-vars` does not advertise an unblock it cannot
        # deliver.
        effect="Acknowledge the unverified STM32MP15 BCB100 scaffold (lab). Does NOT publish an install route: bcb100-s19jpro is a Developer-preview target with no DCENT_OS artifact, so no executable toolbox install lane exists for it (an --accept-risk acknowledgement cannot create one)",
        safety="lab",
        referenced_in_file="src/dcent_toolbox/core/installer.py",
        since="Phase 1F",
    ),
    # ------------------------------------------------------------------
    # Audio / banner cosmetic toggles
    # ------------------------------------------------------------------
    EnvGate(
        name="NO_AUDIO",
        scope="audio",
        default="<not set>",
        effect="Disable chiptune playback in the TUI (legacy alias — DCENT_NO_AUDIO preferred)",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/audio/player.py",
        since="W1",
    ),
    EnvGate(
        name="DCENT_NO_AUDIO",
        scope="audio",
        default="<not set>",
        effect="Disable chiptune playback in the TUI; auto-set under CI / non-tty / missing sounddevice",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/audio/player.py",
        since="W1",
    ),
    EnvGate(
        name="DCENT_NO_BANNER",
        scope="banner",
        default="<not set>",
        effect="Suppress the DCENTRAL boot banner and 3-second boot sequence on every dcent invocation",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/cli/banner.py",
        since="W1",
    ),
    EnvGate(
        name="DCENT_FAST_BOOT",
        scope="banner",
        default="<not set>",
        effect="Collapse the per-line sleeps in the boot banner to zero (used by tests and dev loops)",
        safety="dev-only",
        referenced_in_file="src/dcent_toolbox/cli/banner.py",
        since="W1",
    ),
    # ------------------------------------------------------------------
    # TUI / firmware catalog
    # ------------------------------------------------------------------
    EnvGate(
        name="DCENT_FIRMWARE_DIR",
        scope="tui",
        default="<not set>",
        effect="Prepend an absolute path to the TUI firmware-catalog search list for local artifact lookup",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/tui/catalog/catalog.py",
        since="W4",
    ),
    # ------------------------------------------------------------------
    # AM2 / Zynq XIL S19j Pro HAL gates (dcentrald)
    # ------------------------------------------------------------------
    EnvGate(
        name="DCENT_AM2_SKIP_FAST_UART",
        scope="hal",
        default="0",
        effect="Skip the BM1362 FastUART (3 Mbaud) negotiation on AM2 Zynq — XIL accepted-share path stays at 115200",
        safety="lab",
        referenced_in_file=None,
        since="—",
    ),
    EnvGate(
        name="DCENT_AM2_SERIAL_WORK_DISPATCH",
        scope="hal",
        default="0",
        effect="Route AM2 work dispatch through the lab unit-BB 88-byte serial codec instead of the FPGA WORK_TX/RX FIFO",
        safety="lab",
        referenced_in_file=None,
        since="XIL milestone 2026-05-15",
    ),
    EnvGate(
        name="DCENT_AM2_SKIP_115200_PER_CHIP",
        scope="hal",
        default="0",
        effect="Opt-out of the BM1362 per-chip-init A8/MiscCtrl×3/3C×3 loop on AM2 — load-bearing for XIL accepted shares",
        safety="lab",
        referenced_in_file=None,
        since="XIL milestone 2026-05-15",
    ),
    EnvGate(
        name="DCENT_AM2_TRUST_DEGRADED_FW",
        scope="hal",
        default="0",
        effect="Bypass the dsPIC fw=0x86 refusal guard on AM2 hybrid mining (corruption-prevention guarantee #3)",
        safety="destructive",
        referenced_in_file=None,
        since="—",
    ),
    EnvGate(
        name="DCENT_AM2_ALLOW_LAB_OVERVOLT",
        scope="hal",
        default="0",
        effect="Lift the dsPIC <=14500 mV rail hard cap up to DSPIC_MAX_VOLTAGE_MV (15140) for the AMTC ~15.0V cold-boot pre-open (lab/bench only; production never exceeds 14500)",
        safety="lab",
        referenced_in_file=None,
        since="2026-05-29",
    ),
    EnvGate(
        name="DCENT_AM2_WRITE_WORK_TIME_MMIO",
        scope="hal",
        default="0",
        effect="AM2 common+0x14 read/write/readback diagnostic — RO-flag vs RW-WORK_TIME contradiction probe",
        safety="lab",
        referenced_in_file=None,
        since="2026-05-14",
    ),
    EnvGate(
        name="DCENT_AM2_FRONT_FAN_UIO",
        scope="hal",
        default="<not set>",
        effect="UIO number of the secondary front-fan control surface (paired with DCENT_AM2_FRONT_FAN_PWM_OFFSET); set ONLY after a live PWM sweep confirms which UIO drives the front fans",
        safety="lab",
        referenced_in_file=None,
        since="2026-05-20",
    ),
    EnvGate(
        name="DCENT_AM2_FRONT_FAN_PWM_OFFSET",
        scope="hal",
        default="<not set>",
        effect="Byte offset (dec or 0x-hex) of the front-fan PWM duty register on the secondary surface; both this and DCENT_AM2_FRONT_FAN_UIO must be set to drive the front fans independently",
        safety="lab",
        referenced_in_file=None,
        since="2026-05-20",
    ),
    EnvGate(
        name="DCENT_AM2_EEPROM_PIC_DETECT",
        scope="hal",
        default="0",
        effect="When set, the hashboard EEPROM preamble (read by the energize gate at I2C 0x50) becomes authoritative for PIC-vs-NoPic detection — a clear 0x05 0x11 (Bhb56902) preamble forces PicType::NoPic regardless of model-string/chip-id; weak/timeout/ambiguous signals fall back to today's declarative result. Default-OFF (telemetry-first); never overrides toward dsPIC on a weak signal. Closes the BM1366/S19k Pro NoPic mis-routing hazard (Wave 24 W24-NOPIC).",
        safety="lab",
        referenced_in_file=None,
        since="2026-05-22",
    ),
    EnvGate(
        name="DCENT_AM2_AXIS_AWARE_PVT_CLAMP",
        scope="hal",
        default="0",
        effect="When set, the autotuner's PVT-envelope clamp at tuner.rs:1054 classifies the silicon-profile voltage axis (core-mV ~1340 vs chain-rail ~12450 mV via a 5000 mV split); a chain-rail preset runs the freq-only clamp + emits an INFO log instead of the misleading 'OutsidePvt' WARN. Default-OFF; voltage delivery is unchanged in both gate states (am2 hybrid hard-refuses SetVoltage regardless). Wave 24 W24-EFF.",
        safety="lab",
        referenced_in_file=None,
        since="2026-05-22",
    ),
    EnvGate(
        name="DCENT_AM2_SKIP_THERMAL_SUPERVISOR",
        scope="hal",
        default="0",
        effect="Lab override that disables the mandatory Am2ThermalSupervisor (dsPIC LM75A + XADC die-temp fallback)",
        safety="destructive",
        referenced_in_file=None,
        since="2026-05-14",
    ),
    # ------------------------------------------------------------------
    # AM3 BB S19j Pro HAL gates (dcentrald)
    # ------------------------------------------------------------------
    EnvGate(
        name="DCENT_AM3_BB_DSPIC_EARLY_ENABLE",
        scope="hal",
        default="0",
        effect="Enable early dsPIC ENABLE_VOLTAGE on AM3 BB cold boot — proven load-bearing for lab unit accepted shares",
        safety="lab",
        referenced_in_file=None,
        since="2026-05-13",
    ),
    EnvGate(
        name="DCENT_AM3_BB_LOG_RX_FRAMES",
        scope="hal",
        default="0",
        effect="Verbose log every parsed BM1362 RX frame on AM3 BB — diagnostic only, noisy at sustained share rates",
        safety="dev-only",
        referenced_in_file=None,
        since="2026-05-12",
    ),
    EnvGate(
        name="DCENT_AM3_BB_ENABLE_FAST_UART",
        scope="hal",
        default="0",
        effect="Enable BM1362 FastUART (3 Mbaud) on AM3 BB — lab-only performance handoff still under investigation",
        safety="lab",
        referenced_in_file=None,
        since="2026-05-13",
    ),
    # ------------------------------------------------------------------
    # CV1835 / BCB100 HAL gates
    # ------------------------------------------------------------------
    EnvGate(
        name="DCENT_CV1835_ACCEPT_INFERRED_SOC_REGS",
        scope="hal",
        default="0",
        effect="Allow CV1835 cold-boot trace + SoC peripheral mmap when register offsets are RE-inferred not bench-confirmed",
        safety="lab",
        referenced_in_file=None,
        since="W15 (renamed from _FPGA)",
    ),
    EnvGate(
        name="DCENT_CV1835_ACCEPT_INFERRED_FPGA",
        scope="hal",
        default="0",
        effect="Deprecated alias for DCENT_CV1835_ACCEPT_INFERRED_SOC_REGS — CV1835 has NO FPGA, kept for back-compat",
        safety="lab",
        referenced_in_file=None,
        since="W12 (deprecated W15)",
    ),
    EnvGate(
        name="DCENT_BB_TRUST_INFERRED_AXI_IOCTL",
        scope="hal",
        default="0",
        effect="Historical AM335x BB AXI-IOCTL trust gate (removed; the bitmain_axi.ko IOCTLs are now handled directly)",
        safety="lab",
        referenced_in_file=None,
        since="W10 (removed W11)",
    ),
    # ------------------------------------------------------------------
    # Recovery
    # ------------------------------------------------------------------
    EnvGate(
        name="DCENT_REVERT_AUTHORIZED",
        scope="recovery",
        default="<not set>",
        effect="Sentinel set by the install pipeline during stock-revert SSH probes — DCENT_REVERT_DONE marker companion",
        safety="destructive",
        referenced_in_file="src/dcent_toolbox/cli/commands/install.py",
        since="—",
    ),
    EnvGate(
        name="DCENT_REVERT_DONE",
        scope="recovery",
        default="<not set>",
        effect="Companion marker set after a successful revert-to-stock — read by `dcent install` to confirm the revert leg completed before re-installing DCENT_OS",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/cli/commands/install.py",
        since="—",
    ),
    # ------------------------------------------------------------------
    # Notifications (rules-engine optional outbound channels)
    # ------------------------------------------------------------------
    EnvGate(
        name="DCENT_NOTIFY_TG_TOKEN",
        scope="notifications",
        default="<not set>",
        effect="Telegram bot token for rules-engine notifications — optional, no telemetry leaves this machine without operator setup",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/cli/commands/rules.py:439",
        since="S4",
    ),
    EnvGate(
        name="DCENT_NOTIFY_TG_CHAT",
        scope="notifications",
        default="<not set>",
        effect="Telegram chat ID for rules-engine notifications — optional, paired with DCENT_NOTIFY_TG_TOKEN",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/cli/commands/rules.py:440",
        since="S4",
    ),
    EnvGate(
        name="DCENT_NOTIFY_SMTP_USER",
        scope="notifications",
        default="<not set>",
        effect="SMTP username for rules-engine email notifications — optional, paired with DCENT_NOTIFY_SMTP_PASS",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/cli/commands/rules.py:459",
        since="S4",
    ),
    EnvGate(
        name="DCENT_NOTIFY_SMTP_PASS",
        scope="notifications",
        default="<not set>",
        effect="SMTP password for rules-engine email notifications — optional, paired with DCENT_NOTIFY_SMTP_USER",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/cli/commands/rules.py:460",
        since="S4",
    ),
    # W10 fleet-service alerting sinks (core/alerting.py::_sinks_from_env).
    # All optional; no telemetry leaves this machine unless the operator
    # configures a sink. Reuse the DCENT_NOTIFY_SMTP_USER/PASS creds above.
    EnvGate(
        name="DCENT_ALERT_WEBHOOK_URL",
        scope="notifications",
        default="<not set>",
        effect="Generic webhook URL for fleet-service alert fan-out — optional, posts JSON alerts to this endpoint",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/core/alerting.py",
        since="W10",
    ),
    EnvGate(
        name="DCENT_ALERT_DISCORD_URL",
        scope="notifications",
        default="<not set>",
        effect="Discord webhook URL for fleet-service alerts — optional, formats alerts for the Discord webhook API",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/core/alerting.py",
        since="W10",
    ),
    EnvGate(
        name="DCENT_ALERT_EMAIL_HOST",
        scope="notifications",
        default="<not set>",
        effect="SMTP host for fleet-service email alerts — optional, must be paired with DCENT_ALERT_EMAIL_TO",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/core/alerting.py",
        since="W10",
    ),
    EnvGate(
        name="DCENT_ALERT_EMAIL_TO",
        scope="notifications",
        default="<not set>",
        effect="Destination address for fleet-service email alerts — optional, paired with DCENT_ALERT_EMAIL_HOST",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/core/alerting.py",
        since="W10",
    ),
    EnvGate(
        name="DCENT_ALERT_EMAIL_PORT",
        scope="notifications",
        default="587",
        effect="SMTP port for fleet-service email alerts — optional, defaults to 587 (STARTTLS submission)",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/core/alerting.py",
        since="W10",
    ),
    EnvGate(
        name="DCENT_ALERT_EMAIL_SECURITY",
        scope="notifications",
        default="starttls",
        effect="SMTP transport security for fleet-service email alerts — optional, one of starttls/ssl/none (default starttls)",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/core/alerting.py",
        since="W10",
    ),
    EnvGate(
        name="DCENT_ALERT_EMAIL_FROM",
        scope="notifications",
        default="<not set>",
        effect="From address for fleet-service email alerts — optional, falls back to the SMTP username when unset",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/core/alerting.py",
        since="W10",
    ),
    # ------------------------------------------------------------------
    # Core / transport
    # ------------------------------------------------------------------
    EnvGate(
        name="DCENT_HOME",
        scope="core",
        default="<not set>",
        effect="XDG-style override for the ~/.dcent/ home directory used by rules storage and operator state",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/core/rules/storage.py:40",
        since="S4",
    ),
    EnvGate(
        name="DCENT_TOOLS_DIR",
        scope="transport",
        default="<not set>",
        effect="Override for the repo-root tools/ discovery path used by the SSH fallback chain (paramiko → node ssh_cmd.js → sshpass)",
        safety="safe",
        referenced_in_file="src/dcent_toolbox/transport/ssh.py:282",
        since="—",
    ),
]


def get_env_gates() -> tuple[EnvGate, ...]:
    """Return the canonical env-gate registry as an immutable tuple."""
    return tuple(ENV_GATES)


def get_env_gates_by_scope(scope: EnvScope | str) -> tuple[EnvGate, ...]:
    """Return env gates whose ``scope`` matches the argument."""
    return tuple(gate for gate in ENV_GATES if gate.scope == scope)


def get_env_gates_by_safety(safety: EnvSafety | str) -> tuple[EnvGate, ...]:
    """Return env gates whose ``safety`` matches the argument."""
    return tuple(gate for gate in ENV_GATES if gate.safety == safety)
