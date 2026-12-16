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
    beta,
    scan,
    detect,
    info,
    pools,
    config,
    discover,
    flash,
    k230,
    unlock,
    prepare,
    artifact,
    diagnose,
    reboot,
    build,
    execute,
    # v2.1 — unlock/diagnostic commands
    backup,
    eeprom,
    password,
    probe,
    audit,
    # v2.2 — new unlock arsenal
    clean,
    harden,
    fingerprint,
    fan,
    tune,
    unpack,
    sdcard,
    # v2.3 — SSH NAND install pipeline
    install,
    # C2 beta first-light: one-command journey consumer of
    # core/beta_journey (single enrollment/consent; composes the existing
    # gates — never bypasses one) + its standing stock-restore sibling.
    firstlight,
    revert,
    # L04 runtime first light: bounded census/work on an INSTALLED unit
    # (renamed from the lane's `firstlight` during the L04×c2 merge —
    # distinct command, no shared state).
    firstlight_census,
    # v2.4 — BitAxe OTA flashing
    ota,
    # UART rescue / advanced flashing (Developer Preview, default-OFF):
    # `dcent uart list-ports|identify|plan|flash`. The third install-method
    # group — D-Central USB-to-UART cable + resident U-Boot console. Read/plan
    # subcommands contact no port; flash evaluates the write-gate set and stops
    # at the live-execution boundary (never opens a port or writes NAND).
    uart,
    # v2.5 — Serial monitor + NVS tools
    monitor,
    nvs,
    # v2.5 — Dev loop
    build_flash,
    # v2.5 — Live terminal dashboard
    stats,
    # raw SSH passthrough (exec / put / get) wrapping transport/ssh.py
    ssh,
    # v2.5 — DCENT_axe fun commands
    achievements,
    creature,
    # v2.6 — BitAxe remote autotuner
    autotune,
    # v2.7 — Version / changelog commands
    diff,
    changelog,
    self_update,
    # v2.8 — generated support matrix
    support,
    # Experimental CV1835 already-open-runtime /nvdata candidate transaction
    cv1835_runtime,
    # v2.8 — Fleet management + leaderboard
    fleet,
    leaderboard,
    # `dcent fleet-serve`: host-side fleet-batch HTTP service serving the
    # fleet-manager GUI's documented contract (F-1, W13-H). Loopback-only
    # default; batches run in-process through the fleet convert/rollback
    # core; every CLI gate intact.
    fleet_serve,
    # v2.9 — Local package inspection
    package,
    # vendor profile importer
    import_profile,
    # support-safe diagnostic bundle (redacted log archive)
    diag,
    # Bitmain BMU container parser + verifier (read-only)
    bmu,
    # Local fwtool/usign signature verification with an explicit candidate key.
    fwtool,
    # PVT envelope show/validate + boot-phase fetch/watch
    pvt,
    boot_phase,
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
    # `dcent migrate` honest migrate-wizard inventory + plan (C2 planner)
    migrate,
    # `dcent simulate` local-only fake-miner harness (loopback CGMiner/AxeOS
    # servers the real transport connects to; --self-test = connect→run→PASS/FAIL
    # with no hardware). Contacts no real miner — it IS the fake miner.
    simulate,
    # canonical first-step diagnostic orchestrator
    doctor,
    # `dcent preflight [target]` average-user install-readiness check:
    # local env (Python/OS/SSH lib) + generated-matrix model support
    # (installable / engine-beta / management-only) + origin-firmware
    # route hook + TCP reachability. Plain-language PASS/FIX rows; no
    # stack traces; read-only.
    preflight,
    # `dcent identify` — "Which Antminer do I have?" question walk:
    # cooling/series/model/control-board/hashboard answers mapped onto
    # the generated registry with honest tiers + next steps. The step
    # BEFORE preflight --model. Read-only, offline (registry join only).
    identify,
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
    # `dcent amlogic-route` exact-identity offline route selector. It never
    # contacts a miner and never grants flash authority.
    amlogic_route,
    # `dcent controlboard-route` controller-first offline route selector.
    # It unifies the SD/SSH/recovery/specialist entry points without model-only
    # inference and never grants flash authority.
    controlboard_route,
    # `dcent board-advisor` offline SSH-access + DCENT_OS install playbook
    # per control-board family (XIL/BB/AML/CV), including blocked-lane
    # workarounds (SD rail, USB-OTG downgrade, UART console, control-board
    # swap). Offline-only and plan-only; never authorizes execution.
    board_advisor,
    # `dcent stock-unlock` per-stock-label unlock strategy dispatcher
    # (installer parity): plan/list offline, probe = read-only live GET.
    # Fail-closed: unknown labels never fall through to a generic strategy.
    stock_unlock,
    # `dcent am2-first-install` typed AM2/XIL first-install capsule
    # contract + offline capsule inspector + staged plan (Wave 3).
    # Offline-only and plan-only; never authorizes a write.
    am2_first_install,
    # `dcent bb-nand-first-install` typed AM335x BeagleBone S19j Pro NAND
    # OTA transition-capsule contract + inspector + staged plan (Wave 4).
    # Offline-only and plan-only; never authorizes a write.
    bb_nand_first_install,
    bb_recovery_media,
    bb_execution_media,
    s21_management_media,
    # `dcent nano3-recovery plan|build|inspect|import` — the Nano 3
    # recovery-payload medium writer + CLI importer (round-5 gap G4): composes
    # the hash-bounded recovery medium (rollback kdimg + pinned READ_LBA
    # loader + tools + keys + journal reservation) as regular host files and
    # imports a composed set back for the separately-gated K230 KBURN device
    # path. Host files only; never a block device, never physical media.
    nano3_recovery,
    # `dcent s19k-aml-first-install` typed S19k Pro Amlogic (A113D/AXG)
    # NAND first-install capsule contract + inspector + staged plan +
    # refuse-by-default run-dry apply gate (geometry pinned to the
    # dcentos s19k contract modules). Offline-only; never authorizes a
    # write and never contacts a miner.
    s19k_aml_first_install,
    # `dcent aml-autoscript-install` DCENT aml_autoscript micro-USB install
    # media wrapper (compat gap G-017): authors the plaintext U-Boot
    # autoscript + payload staging media the on-board vendor Amlogic U-Boot
    # executes (the buildable rail — NOT the ROM sdc-burn OTP-AES wall),
    # carrying the rootfs-window admission law (exact-map guard, CRC-verified
    # payload, window-only write, cmp readback, recovery-flag commit).
    # Host staging only; authored + offline-sim-rehearsed; live-witness
    # pending; never writes external media, never contacts a miner.
    aml_autoscript_install,
    # `dcent stock-nand-writer` decoded stock NAND maps (XIL 7-partition,
    # BB 12-partition dtb-pinned) + mechanical /proc/mtd matcher + the
    # stage1 WRITER contract. Offline-only and plan-only.
    stock_nand_writer,
    # `dcent whatsminer-avenues` typed MicroBT Whatsminer stock→DCENT_OS
    # install-lane scoreboard (corpus-pinned). Offline-only and
    # plan-only; never authorizes a write.
    whatsminer_avenues,
    # `dcent whatsminer-dialect` Whatsminer firmware source-dialect
    # classifier (file-level, structural evidence only) + 191-model
    # install playbook joined to the avenue lane states. Offline-only
    # and plan-only; never authorizes a write.
    whatsminer_dialect,
    # `dcent whatsminer-first-install` typed MicroBT Whatsminer CB6/H616
    # first-install capsule contract + inspector + staged plan (W-WM3).
    # Offline-only and plan-only; never authorizes a write.
    whatsminer_first_install,
    # `dcent whatsminer-phase0` Phase-0 UART witness prep — the pinned
    # expected-outputs table + gate decision tree for the ONE
    # operator-gated bench session that closes the CB6 identity gates
    # (G1/G4-N3/G5/G2/G8/G6), plus offline capture classification.
    # Plan-only; no serial I/O, no device contact, no authority.
    whatsminer_phase0,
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
    # `dcent recovery media <board-target>` known-good SD recovery-media
    # producer — the SAFE sibling of the full-NAND restore executor. Emits a
    # regular .img + sha256 manifest from held bytes; NEVER opens a block
    # device, never contacts a miner. Refuses NOT-MAPPED families.
    recovery,
    # `dcent ipreport` listens for the control
    # board's IP Report button broadcast (UDP 14235). Listen-only.
    ipreport,
    # `dcent serve`: host-side fleet daemon exposing /metrics (Prometheus)
    # + /status (JSON) bound to 127.0.0.1 by default + rules-on-tick.
    serve,
    # `dcent sitemap`: physical rack/position heatmap from a facility
    # layout CSV joined with read-only fleet telemetry.
    sitemap,
    # W9-D G1: T3 qualification receipts (pack / pull / export / pubkey).
    receipts,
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
    # `dcent xil25-stamp keygen|mint|verify`: the ADV-S19-07 operator
    # ceremony for the lab unit unit-identity stamp (offline, host files
    # only; the operator private key never ships on a unit).
    xil25_stamp,
)

# All command modules — each has register(subparsers) and run(args)
COMMANDS = [
    beta,
    # `dcent help <topic>` first for discoverability
    help_cmd,
    # Core commands
    scan,
    detect,
    info,
    pools,
    config,
    discover,
    # Unlock commands
    flash,
    k230,
    unlock,
    prepare,
    artifact,
    execute,
    # OTA — ESP32 WiFi firmware update
    ota,
    # UART rescue / advanced flashing (Developer Preview, default-OFF)
    uart,
    # Security — audit, clean, harden
    audit,
    clean,
    harden,
    # Recon — fingerprint
    fingerprint,
    # Tuning — fan, frequency/voltage
    fan,
    tune,
    # Diagnostic commands
    # doctor is the canonical first-step orchestrator.
    # Goes alphabetically before eeprom in the diagnostic block.
    doctor,
    # preflight is the pre-install readiness check (computer + model
    # support + reachability) for a first-time installer.
    preflight,
    # identify is the model-discovery question walk that feeds it.
    identify,
    diagnose,
    probe,
    eeprom,
    password,
    backup,
    reboot,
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
    # Exact-identity, offline-only Amlogic route selection.
    amlogic_route,
    # Controller-first, offline-only cross-family route selection.
    controlboard_route,
    # Offline per-family SSH-enable + install playbook (plan-only).
    board_advisor,
    # Per-stock-label unlock strategy dispatcher (plan/list offline;
    # probe read-only).
    stock_unlock,
    # Typed AM2/XIL first-install capsule contract + staged plan
    # (offline, plan-only).
    am2_first_install,
    # Typed AM335x/BB S19j Pro NAND OTA first-install capsule contract +
    # inspector + staged plan (offline, plan-only).
    bb_nand_first_install,
    bb_recovery_media,
    bb_execution_media,
    s21_management_media,
    # Nano 3 recovery-payload medium writer + importer (offline, host files
    # only; the device path stays the separately-gated kburn rail).
    nano3_recovery,
    # Typed S19k Pro Amlogic NAND first-install capsule contract +
    # inspector + staged plan + run-dry apply gate (offline,
    # refuse-by-default).
    s19k_aml_first_install,
    # DCENT aml_autoscript micro-USB install media wrapper (G-017):
    # host staging + offline-sim rehearsal only (authored; live-pending).
    aml_autoscript_install,
    # Decoded stock NAND maps + /proc/mtd matcher + stage1 writer
    # contract for the two decoded families (offline, plan-only).
    stock_nand_writer,
    # Typed Whatsminer install-avenue scoreboard (offline, plan-only).
    whatsminer_avenues,
    # Whatsminer firmware dialect classifier + 191-model playbook
    # (offline, plan-only).
    whatsminer_dialect,
    # Typed Whatsminer CB6/H616 first-install capsule contract +
    # inspector + staged plan (offline, plan-only).
    whatsminer_first_install,
    # Phase-0 UART witness prep for the CB6 identity gates
    # (plan + gates + offline capture classify; plan-only).
    whatsminer_phase0,
    # `dcent live` devmem/probe-chain/fpga-regdump trio.
    # peek/probe-chain/regdump READ-only; poke double-gated.
    live,
    # `dcent forensics anomaly` reverse-engineering corpus expert system
    forensics,
    # Firmware tools — unpack, sdcard
    unpack,
    sdcard,
    # Install — SSH NAND flash pipeline
    install,
    # `dcent firstlight` — beta one-command journey (enroll → detect → fetch
    # → backup → install → reconnect → observe) behind ONE consent gate;
    # offline until consent; every beta_journey gate composed, none removed.
    firstlight,
    # `dcent firstlight-census` — L04 bounded ASIC census/work + checked
    # idle restore on an INSTALLED unit (renamed during the L04×c2 merge).
    firstlight_census,
    # `dcent revert` — stock restore from a first-light journey backup
    # (real AM2 stock8 executor); fail-closed documented executor gap
    # where no restore executor exists.
    revert,
    # Build tools
    build,
    # BitAxe / ESP32 serial tools
    monitor,
    nvs,
    # Dev loop — build + flash + monitor
    build_flash,
    # Live terminal dashboard
    stats,
    # DCENT_axe fun commands
    achievements,
    creature,
    # BitAxe remote autotuner
    autotune,
    # Version / changelog
    diff,
    changelog,
    self_update,
    # raw SSH passthrough (exec / put / get) wrapping transport/ssh.py
    ssh,
    # Support matrix
    support,
    cv1835_runtime,
    # Package inspection
    package,
    # Fleet management + leaderboard
    fleet,
    leaderboard,
    # `dcent fleet-serve`: the fleet-manager GUI's host-side batch service
    # (HTTP/WS contract, loopback default, in-process CLI core execution).
    fleet_serve,
    # vendor profile importer
    import_profile,
    # support-safe diagnostic bundle (redacted log archive)
    diag,
    # Bitmain BMU container parser + verifier (read-only)
    bmu,
    fwtool,
    # PVT envelope inspection + boot-phase observer
    pvt,
    boot_phase,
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
    # `dcent migrate` honest migrate-wizard inventory + plan (C2 planner)
    migrate,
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
    # `dcent recovery media|verify|list` known-good SD recovery-media producer
    recovery,
    # `dcent ipreport` IP Report button listener
    ipreport,
    # host-side fleet daemon (/metrics + /status + rules) and the
    # physical rack/position heatmap renderer.
    serve,
    sitemap,
    # W9-D G1: T3 qualification receipts — `dcent receipts pack`
    # (standalone tester, GET-only device pack export) + pull/export/
    # pubkey wrapping the dcent-fleet-receipts controller binary.
    receipts,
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
    # `dcent xil25-stamp keygen|mint|verify` — the ADV-S19-07 operator
    # ceremony for the lab unit unit-identity stamp (offline; the private
    # key never ships on a unit).
    xil25_stamp,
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
