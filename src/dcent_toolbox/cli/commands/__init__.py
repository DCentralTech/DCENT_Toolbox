# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CLI command registry — all commands register their subparsers here."""

from __future__ import annotations

import argparse

from dcent_toolbox.cli.common import add_global_arg_aliases
from dcent_toolbox.cli.commands import (
    # topic-aware structured help (registered first
    # so `dcent help` is the most-discoverable subcommand).
    help as help_cmd,
    scan, detect, info, pools, config,
    flash, unlock, diagnose, reboot, build, execute,
    # v2.1 — exploit/diagnostic commands
    backup, eeprom, password, probe, audit,
    # v2.2 — new exploit arsenal
    clean, harden, fingerprint, fan, tune, unpack, sdcard,
    # v2.3 — SSH NAND install pipeline
    install,
    # v2.4 — BitAxe OTA flashing
    ota,
    # UART rescue / advanced flashing (Developer Preview, default-OFF):
    # `dcent uart list-ports|identify|plan|flash`. The third install-method
    # group — D-Central USB-to-UART cable + resident U-Boot console. Read/plan
    # subcommands contact no port; flash evaluates the write-gate set and stops
    # at the live-execution boundary (never opens a port or writes NAND).
    uart,
    # v2.5 — Serial monitor + NVS tools
    monitor, nvs,
    # v2.5 — Dev loop
    build_flash,
    # v2.5 — Live terminal dashboard
    stats,
    # raw SSH passthrough (exec / put / get) wrapping transport/ssh.py
    ssh,
    # v2.5 — DCENT_axe fun commands
    achievements, creature,
    # v2.6 — BitAxe remote autotuner
    autotune,
    # v2.7 — Version / changelog commands
    diff, changelog,
    # v2.8 — generated support matrix
    support,
    # v2.8 — Fleet management + leaderboard
    fleet, leaderboard,
    # v2.9 — Local package inspection
    package,
    # vendor profile importer
    import_profile,
    # support-safe diagnostic bundle (redacted log archive)
    diag,
    # Bitmain BMU container parser + verifier (read-only)
    bmu,
    # PVT envelope show/validate + boot-phase fetch/watch
    pvt, boot_phase,
    # TUI — keygen-vibes Textual dashboard
    tui,
    # post-install mining-proof verifier
    verify_mining,
    # `dcent accept <ip>` read-only PASS/FAIL acceptance gate
    # (folds live telemetry + health/anomaly/mining-proof into one verdict).
    accept,
    # `dcent lifecycle` local-only device-lifecycle stage coverage report
    lifecycle,
    # `dcent migrate-config` local-only vendor-config → DCENT_OS translator
    migrate_config,
    # `dcent simulate` local-only fake-miner harness (loopback CGMiner/AxeOS
    # servers the real transport connects to; --self-test = connect→run→PASS/FAIL
    # with no hardware). Contacts no real miner — it IS the fake miner.
    simulate,
    # canonical first-step diagnostic orchestrator
    doctor,
    # DCENT_* env-gate registry CLI
    env_vars,
    # Stratum V1 swiss-knife (proxy / tap /
    # verify-share / vbits-histogram). Folds tools/stratum_proxy.py +
    # tools/verify_share.py.
    stratum,
    # `dcent asic` parent (init-gen/i2c-scan/fpga-regs/pic-analyze)
    asic,
    # YAML-driven automation engine
    rules,
    # `dcent autopilot` profit-aware tune/pool loop
    autopilot,
    # `dcent upgrade` firmware auto-upgrade scheduler
    upgrade,
    # `dcent locate <ip>` LED blink locator
    locate,
    # `dcent factory-reset <ip>` double-gated destructive reset
    factory_reset,
    # `dcent amlogic-unlock <ip>` USB-OTG downgrade-unlock
    # for March-2024+ firmware-locked Bitmain Amlogic boards (DESTRUCTIVE; gated;
    # plan-only past the live-execution boundary).
    amlogic_unlock,
    # `dcent live` devmem/probe-chain/fpga-regdump
    # (live-hardware-as-a-debugger trio).
    # poke is double-gated (--yes-i-know-what-im-doing + hardcoded
    # dangerous-address blocklist).
    live,
    # `dcent forensics anomaly` reverse-engineering corpus expert system
    forensics,
    # `dcent nfo` scene release-group artifact (local-only)
    nfo,
    # `dcent fund` support/funding link (local-only, offline-safe)
    fund,
    # per-FSM live-soak harness (plan/observe; read-only & safe)
    soak,
    # `dcent recover <ip>` non-interactive recovery umbrella
    # (doctor + fingerprint + plan-only backup/install). PLAN-ONLY by
    # contract; never flashes, never bypasses any downstream `--yes`.
    recover,
    # `dcent ipreport` listens for the control
    # board's IP Report button broadcast (UDP 14235). Listen-only.
    ipreport,
    # `dcent serve`: host-side fleet daemon exposing /metrics (Prometheus)
    # + /status (JSON) bound to 127.0.0.1 by default + rules-on-tick.
    serve,
    # `dcent sitemap`: physical rack/position heatmap from a facility
    # layout CSV joined with read-only fleet telemetry.
    sitemap,
    # Smart-PDU / Home-Assistant outlet power control (real AC cut).
    # `dcent pdu on|off|cycle|status <outlet>`: switch physical outlets via
    # Shelly / Tasmota / Synaccess / Home-Assistant. off/cycle CUT AC and are
    # destructive (--dry-run default, --yes gated, proof-ladder vocabulary).
    pdu,
    # curtail / sleep / wake grid-demand-response power control.
    # Three sibling top-level verbs that cut hash (curtail/sleep) or restore
    # prior state (wake) via each vendor's EXISTING backend power op. State-
    # changing (--dry-run default, --yes gated, proof-ladder vocabulary);
    # cut-hash-before-noise — never raises fan PWM.
    curtail,
    # `dcent completion {bash,zsh,fish,powershell}`: emit a shell
    # completion script introspected from the live argparse tree (never
    # hardcoded, so it stays in lockstep with the CLI). Local-only; never
    # contacts a miner.
    completion,
    # `dcent bot run|status`: SAFE Telegram chat-ops controller.
    # OFF by default (requires bot token + chat-ID allowlist), read-only
    # by default, destructive ops gated behind in-chat typed-confirm that
    # reuses the --yes/proof-ladder discipline. Long-poll only (no inbound
    # port); never echoes secrets. `register()` imports only argparse.
    bot,
)

# All command modules — each has register(subparsers) and run(args)
COMMANDS = [
    # `dcent help <topic>` first for discoverability
    help_cmd,
    # Core commands
    scan, detect, info, pools, config,
    # Exploit commands
    flash, unlock, execute,
    # OTA — ESP32 WiFi firmware update
    ota,
    # UART rescue / advanced flashing (Developer Preview, default-OFF)
    uart,
    # Security — audit, clean, harden
    audit, clean, harden,
    # Recon — fingerprint
    fingerprint,
    # Tuning — fan, frequency/voltage
    fan, tune,
    # Diagnostic commands
    # doctor is the canonical first-step orchestrator.
    # Goes alphabetically before eeprom in the diagnostic block.
    doctor,
    diagnose, probe, eeprom, password, backup, reboot,
    # DCENT_* env-gate registry CLI (alphabetical near `eeprom`)
    env_vars,
    # Stratum V1 swiss-knife parent
    stratum,
    # `dcent asic` parent (init-gen/i2c-scan/fpga-regs/pic-analyze)
    asic,
    # YAML-driven automation engine
    rules,
    # `dcent autopilot` profit-aware tune/pool loop
    autopilot,
    # `dcent upgrade` firmware auto-upgrade scheduler
    upgrade,
    # `dcent locate <ip>` LED blink locator
    locate,
    # `dcent factory-reset <ip>` (double-gated, destructive)
    factory_reset,
    # `dcent amlogic-unlock <ip>` USB-OTG downgrade-unlock
    # (DESTRUCTIVE; defaults to --dry-run; plan-only past the live boundary)
    amlogic_unlock,
    # `dcent live` devmem/probe-chain/fpga-regdump trio.
    # peek/probe-chain/regdump READ-only; poke double-gated.
    live,
    # `dcent forensics anomaly` reverse-engineering corpus expert system
    forensics,
    # Firmware tools — unpack, sdcard
    unpack, sdcard,
    # Install — SSH NAND flash pipeline
    install,
    # Build tools
    build,
    # BitAxe / ESP32 serial tools
    monitor, nvs,
    # Dev loop — build + flash + monitor
    build_flash,
    # Live terminal dashboard
    stats,
    # DCENT_axe fun commands
    achievements, creature,
    # BitAxe remote autotuner
    autotune,
    # Version / changelog
    diff, changelog,
    # raw SSH passthrough (exec / put / get) wrapping transport/ssh.py
    ssh,
    # Support matrix
    support,
    # Package inspection
    package,
    # Fleet management + leaderboard
    fleet, leaderboard,
    # vendor profile importer
    import_profile,
    # support-safe diagnostic bundle (redacted log archive)
    diag,
    # Bitmain BMU container parser + verifier (read-only)
    bmu,
    # PVT envelope inspection + boot-phase observer
    pvt, boot_phase,
    # TUI — keygen-vibes Textual dashboard
    tui,
    # post-install mining-proof verifier
    verify_mining,
    # `dcent accept <ip>` read-only PASS/FAIL acceptance gate
    accept,
    # `dcent lifecycle` local-only device-lifecycle stage coverage report
    lifecycle,
    # `dcent migrate-config` local-only vendor-config → DCENT_OS translator
    migrate_config,
    # `dcent simulate` local-only fake-miner harness (no hardware needed)
    simulate,
    # `dcent nfo` scene release-group artifact (local-only)
    nfo,
    # `dcent fund` support/funding link (local-only, offline-safe)
    fund,
    # `dcent soak` per-FSM live-soak harness (plan/observe)
    soak,
    # `dcent recover <ip>` non-interactive recovery umbrella
    recover,
    # `dcent ipreport` IP Report button listener
    ipreport,
    # host-side fleet daemon (/metrics + /status + rules) and the
    # physical rack/position heatmap renderer.
    serve, sitemap,
    # Smart-PDU / Home-Assistant outlet power control (real AC cut).
    pdu,
    # curtail / sleep / wake (grid/demand-response). curtail.register()
    # adds three sibling top-level verbs (curtail, sleep, wake).
    curtail,
    # shell completion script generator (bash/zsh/fish/powershell).
    # Local-only; introspects the live argparse tree.
    completion,
    # SAFE Telegram chat-ops bot. OFF by default; read-only by
    # default; destructive ops gated behind an in-chat typed-confirm.
    bot,
]


def _walk_registered_parsers(
    parser: argparse.ArgumentParser,
) -> list[argparse.ArgumentParser]:
    """Return every nested subparser below *parser*."""
    found: list[argparse.ArgumentParser] = []
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        for child in action.choices.values():
            found.append(child)
            found.extend(_walk_registered_parsers(child))
    return found


def register_all(subparsers: argparse._SubParsersAction) -> None:
    """Register all command subparsers."""
    for cmd_module in COMMANDS:
        cmd_module.register(subparsers)
    for parser in subparsers.choices.values():
        add_global_arg_aliases(parser)
        for child in _walk_registered_parsers(parser):
            add_global_arg_aliases(child)
