# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Topic registry for ``dcent help <topic>``.

Each entry is a curated narrative about a workflow / persona of the
toolbox. Topics surface a *categorized* slice of the ~51-subcommand
flat surface, plus a multi-line example with annotations and pointers
to related topics.

Contract (also enforced by ``tests/test_help_topics.py``):

* every topic listed in :data:`TOPIC_REGISTRY` has a non-empty
  ``workflow_example`` (no placeholder topics);
* every name in ``commands_in_topic`` resolves to a real registered
  parser — either a top-level subcommand registered in
  ``cli/commands/__init__.py::COMMANDS`` (e.g. ``doctor``,
  ``install``), or a ``"<top> <sub>"`` pair where the leading token
  is a top-level command (e.g. ``"sdcard build"``);
* every persona (recovery / install / unlock / diag / fleet / re /
  sdcard / firmware / tuning / security / weapons / bench / support /
  getting-started)
  has a topic. When you add a new command, append it to whichever
  topic(s) it serves.

Reference for the operator (R) is by intention separate from the
machine-readable ``--help`` epilog. ``--help`` lists *every*
subcommand; ``dcent help <topic>`` is curated. The two are allowed
to diverge as long as every help-topic command is real.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass(frozen=True)
class HelpTopic:
    """A curated narrative slice of the dcent-toolbox surface."""

    title: str
    summary: str
    commands_in_topic: List[str] = field(default_factory=list)
    workflow_example: str = ""
    see_also: List[str] = field(default_factory=list)


# Canonical topic taxonomy. Adding a topic should be
# treated like adding a public CLI surface: pick the persona, write a
# workflow example, point at related topics, and add tests.

TOPIC_REGISTRY: Dict[str, HelpTopic] = {
    # ------------------------------------------------------------------
    "getting-started": HelpTopic(
        title="Getting started — new user quickstart",
        summary=(
            "If you just installed dcent-toolbox, start here. The toolbox "
            "is 100% local by default: no cloud tether, no DevFee, no "
            "license server. Local inspection and support matrices never "
            "contact miners; network discovery and preflight do so only when "
            "you run those commands."
        ),
        commands_in_topic=[
            "help",
            "support",
            "diag bundle",
            "doctor",
            "preflight",
            "env-vars",
            "completion",
            "tui",
            "scan",
            "detect",
            "info",
            "unlock",
            "install",
            "bot",
            "nfo",
        ],
        workflow_example=(
            "# 1) See what dcent-toolbox can do + where you can take it\n"
            "dcent --help                       # flat subcommand list\n"
            "dcent help                         # categorized topic taxonomy (THIS)\n"
            "dcent help recovery                # narrative for bricked-miner workflow\n"
            "dcent support                      # generated support matrix (which routes are proven)\n"
            "dcent diag bundle --dry-run 192.168.1.100  # support bundle plan, no miner contact\n"
            "dcent env-vars                     # discover the 22+ DCENT_* env gates\n"
            "dcent completion bash              # shell tab-completion (also zsh/fish/powershell)\n"
            "dcent nfo                          # the scene release NFO (greetz, group news)\n"
            "\n"
            "# 2) The canonical first step for ANY miner\n"
            "dcent doctor 192.168.1.100         # parallel 8-check diagnostic + suggested next commands\n"
            "\n"
            "# 2b) Planning to INSTALL DCENT_OS? Check readiness first (computer + model + reachability)\n"
            "dcent preflight 192.168.1.100 --model am1-s9   # plain-language PASS/FIX, read-only\n"
            "\n"
            "# 3) Open the interactive dashboard (keygen TUI)\n"
            "dcent tui                          # neighbour-first; press R to scan, Enter on a row\n"
            "\n"
            "# 3b) Want fleet status in Telegram? The chat-ops bot is OFF by default\n"
            "dcent bot status                   # see how to configure it (read-only first; see `help fleet`)\n"
            "\n"
            "# 4) Or work from the CLI\n"
            "dcent scan                         # neighbour-first discover (only real miners)\n"
            "dcent detect 192.168.1.100         # identify firmware\n"
            "dcent info 192.168.1.100           # full status (hashrate/temps/pools)\n"
            "\n"
            "# 5) Don't know a unit's IP? Press its IP Report button:\n"
            "dcent ipreport                     # listen for the control board's IP Report broadcast"
        ),
        see_also=["recovery", "diag", "install", "tuning"],
    ),
    # ------------------------------------------------------------------
    "recovery": HelpTopic(
        title="Recovery — rescue a bricked or unresponsive miner",
        summary=(
            "Multi-step workflow for a miner that won't boot, ships without "
            "SSH, or is in an unknown state. Always plan + back up before "
            "writing. Every destructive step requires explicit --yes. "
            "The canonical FIRST step is `dcent recover <ip>` — a single "
            "non-interactive umbrella that runs doctor + fingerprint + "
            "(optional) unlock --plan + backup nand plan + install --plan "
            "and emits one proof-ladder envelope rolled up to the weakest "
            "rung observed."
        ),
        commands_in_topic=[
            "recover",
            "doctor",
            "detect",
            "fingerprint",
            "unlock",
            "backup",
            "install",
            "verify-mining",
        ],
        workflow_example=(
            "# 0) CANONICAL FIRST STEP — the recovery umbrella (plan-only)\n"
            "dcent recover 192.168.1.100                    # doctor + fingerprint + plan-only backup/install\n"
            "dcent recover 192.168.1.100 --allow-unlock     # add unlock --plan when SSH is down\n"
            "dcent recover 192.168.1.100 --json             # machine-readable envelope\n"
            "\n"
            "# 1) Manual sequence (what `recover` does for you, step by step)\n"
            "dcent doctor 192.168.1.100                     # preflight + fingerprint + verify-mining + audit\n"
            "dcent detect 192.168.1.100                     # if you want just the firmware fingerprint\n"
            "dcent fingerprint 192.168.1.100                # control-board family + applicable unlocks\n"
            "\n"
            "# 2) If locked down (Bitmain post-2019 signature wall), unlock first\n"
            "dcent unlock 192.168.1.100 --plan              # dry-run, see the proof ladder\n"
            "dcent unlock 192.168.1.100 --method ping --yes # signature bypass + SSH\n"
            "\n"
            "# 3) Back up config + storage map BEFORE flashing\n"
            "dcent backup save 192.168.1.100 --output backups/\n"
            "dcent backup nand 192.168.1.100                 # /proc/mtd partition inventory\n"
            "dcent tui                                      # Ctrl+N opens recovery-grade NAND Backup Wizard\n"
            "\n"
            "# 4) Plan the exact DCENT_OS package, then follow the model runbook\n"
            "dcent install <MINER_IP> -f <SIGNED_PACKAGE> --plan --json\n"
            "# Commit only from the S9/S19j Pro runbook or an explicit lab route after recovery gates pass.\n"
            "dcent verify-mining 192.168.1.100              # 3 budgets: enum/nonce/share\n"
            "\n"
            "# Common next-step hints (the canonical lookup table the CLI prints on failure):\n"
            "#   install + ssh_unavailable     -> try `dcent unlock <ip> --plan` to bring SSH up first\n"
            "#   verify-mining + UNVERIFIABLE  -> try `dcent doctor <ip>` for a full triage\n"
            "#   unlock + all-methods-failed   -> try `dcent fingerprint <ip>` then `dcent help unlock`\n"
            "#   fingerprint + ssh_unavailable -> try `dcent unlock <ip> --plan`\n"
            "#   flash + upload_rejected       -> try `dcent install <ip> --plan` instead — flash is legacy"
        ),
        see_also=["unlock", "install", "diag", "security"],
    ),
    # ------------------------------------------------------------------
    "install": HelpTopic(
        title="Install — route DCENT_OS onto Antminer and ESP targets",
        summary=(
            "Plan, write, and verify a DCENT_OS install. The toolbox "
            "supports Antminer SSH NAND flash, SD-first cold-boot, "
            "rootfs-window lab rails, and DCENT_OS-for-ESP OTA/USB routes "
            "depending on the control-board family. All paths emit "
            "proof-ladder JSON; destructive Antminer execution stays behind "
            "--yes or the matching typed/interactive gate. Keep the vocabulary "
            "exact: dry_run_ready, confirmation_required, not_started, "
            "not_attempted, not_required_dry_run, required. "
            "Important: Antminer install routes run over an ALREADY-OPEN SSH "
            "session — `install` does NOT enable SSH. On a locked stock "
            "Antminer, bring SSH up first with `dcent unlock` (software enable "
            "is proven on pre-July-2019 Zynq only) or via the board's physical rail "
            "(SD-card cold-boot on signed Zynq, USB-OTG downgrade on "
            "Mar-2024+ Amlogic via the operator-gated `amlogic-unlock "
            "--live-burn` path). DCENT_OS-for-ESP routes "
            "use HTTP OTA for update packages on running AxeOS/DCENT_axe "
            "devices or USB serial factory flash through `dcent flash`; both "
            "require the companion signed manifest and DCENT_OTA_PUBLIC_KEY_HEX. "
            "Install support is route- and "
            "board-specific, NOT 'any Antminer software-only'; "
            "run `dcent preflight <ip> --model <model>` for the plain-language "
            "is-my-miner-supported answer (installable / engine-beta / "
            "management-only, from the generated matrix), then "
            "`dcent install --list-routes` and `dcent support "
            "--flash-readiness` to see which path is proven for a unit."
        ),
        commands_in_topic=[
            "preflight",
            "doctor",
            "detect",
            "fingerprint",
            "package",
            "controlboard-route",
            "install",
            "amlogic-route",
            "amlogic-unlock",
            "sdcard",
            "backup",
            "verify-mining",
        ],
        workflow_example=(
            "# 1) Identify the physical control board before choosing an install path\n"
            "dcent doctor 192.168.1.100                     # confirms preflight gates pass\n"
            "dcent fingerprint 192.168.1.100 --json > fingerprint.json\n"
            "dcent controlboard-route --fingerprint-json fingerprint.json --json\n"
            "# Broad Zynq observations need an independent --board-family am1|am2.\n"
            "dcent controlboard-route --template > controlboard-evidence.json\n"
            "dcent controlboard-route --evidence controlboard-evidence.json --json\n"
            "dcent controlboard-route --list-targets --json\n"
            "\n"
            "# 2) Confirm the package is well-formed and inspect the exact route\n"
            "dcent install --list-routes                    # see every available install route\n"
            "dcent install --list-routes --explain 192.168.1.100   # which routes match THIS target?\n"
            "dcent package inspect dcentos-sysupgrade-am1-s9.tar\n"
            "dcent package inspect dcentaxe-bitaxe-gamma-0.3.0-update.bin\n"
            "# Amlogic requires explicit PCB/SoC/layout evidence; generate the offline form first.\n"
            "dcent amlogic-route --template > amlogic-evidence.json\n"
            "dcent amlogic-route --evidence amlogic-evidence.json --json\n"
            "\n"
            "# 3) Plan the exact package and target, then read the proof envelope first\n"
            "dcent install <MINER_IP> -f <SIGNED_PACKAGE> --plan --json   # dry_run_ready or evidence-gap blockers\n"
            "\n"
            "# 4) Back up first; commit only with the exact model runbook below\n"
            "dcent backup save <MINER_IP> --output backups/\n"
            "\n"
            "# 4a) DCENT_OS-for-ESP public targets: Max, Ultra, Supra, Gamma, Hex Ultra, Hex Supra\n"
            "# OTA/USB packages require a companion signed manifest and DCENT_OTA_PUBLIC_KEY_HEX.\n"
            "dcent install 192.168.1.42 -f dcentaxe-bitaxe-gamma-0.3.0-update.bin --dry-run\n"
            "dcent install --route dcentos-esp-bitaxe-gamma-ota-usb 192.168.1.42 -f dcentaxe-bitaxe-gamma-0.3.0-update.bin --dry-run\n"
            "# USB first-flash uses the same package proof rail but runs through `dcent flash`.\n"
            "dcent flash --serial COM3 -f dcentaxe-bitaxe-gamma-0.3.0-factory.bin --dry-run\n"
            "\n"
            "# 4b) Antminer route examples (all gated by dcent support --flash-readiness)\n"
            "# Get firmware: no published HTTPS URL. Name the signed local tar with\n"
            "# `dcent artifact --board <target>` and inspect it (`dcent package inspect`).\n"
            "# Per-model runbooks ship inside that signed package, not as toolbox docs.\n"
            "# DCENT_OTA_PUBLIC_KEY_HEX ships with a signed ESP package when one exists.\n"
            "# S9 XIL (am1-s9): confirm the route with the toolbox, then follow the package runbook.\n"
            "dcent support --flash-readiness                       # which Antminer routes are proven\n"
            "dcent install --list-routes --explain <S9_IP>         # which routes match THIS S9\n"
            "dcent install <S9_IP> -f <S9_SIGNED_PACKAGE> --plan --json\n"
            "dcent install <S9_IP> -f <S9_SIGNED_PACKAGE> --dry-run\n"
            "# S19j Pro XIL (am2-s19jpro-zynq): persistent route is recovery/proof-gated.\n"
            "dcent install --list-routes --explain <S19JPRO_XIL_IP>\n"
            "dcent install <S19JPRO_XIL_IP> -f <S19JPRO_SIGNED_PACKAGE> --plan --json\n"
            "dcent install <S19JPRO_XIL_IP> -f <S19JPRO_SIGNED_PACKAGE> --dry-run\n"
            "# For lab-only persistent AM2 routes, first prepare rollback evidence and restore verification.\n"
            "dcent backup rollback <S19JPRO_XIL_IP> --artifact-dir <RESTORE_EVIDENCE_DIR>\n"
            "dcent backup restore-verify <S19JPRO_XIL_IP> --artifact-dir <RESTORE_EVIDENCE_DIR>\n"
            "\n"
            "# 5) For SD-first experiments, check readiness before any block-device write:\n"
            "dcent sdcard matrix\n"
            "dcent support --flash-readiness\n"
            "dcent sdcard am3-bb-validate <dcentos-am3-bb-sdcard.tar>\n"
            "\n"
            "# 6) Prove the install mines (not just \"PID alive\")\n"
            "dcent verify-mining 192.168.1.100 --wait 180   # PROVEN / PARTIAL / FAILED / UNVERIFIABLE"
        ),
        see_also=["recovery", "sdcard", "firmware", "diag"],
    ),
    # ------------------------------------------------------------------
    "unlock": HelpTopic(
        title="Unlock — break vendor lock and reclaim root",
        summary=(
            "Bitmain signature bypass, SSH enable, CGMiner API enable, "
            "and post-unlock cleanup. Use on miners you own; the toolbox "
            "is GPL-3.0 and we expect you to follow your local laws. "
            "Honest per-board reality: the 5-method web-CGI cascade is "
            "authenticated-CGI command injection (web-admin password on "
            "port 80), NOT an SSH auth bypass. Software SSH-enable on a "
            "LOCKED stock unit is live-proven on pre-July-2019 Zynq ONLY; "
            "July-2019+ Zynq is Preview / evidence-gap (AES IV gap, SD-card "
            "fallback), BeagleBone/AM335x ships SSH already-on as non-root "
            "`miner:miner` and uses the tcp/22322 root-privesc only after "
            "that SSH session is reachable, and Amlogic/CVitek "
            "have no software enable (USB-OTG/physical or RSA-walled). This "
            "is the SAME generational wall every competitor hits — no "
            "vendor forges Bitmain RSA signatures. See `dcent fingerprint "
            "<ip>` for the per-target verdict."
        ),
        commands_in_topic=[
            "unlock",
            "amlogic-unlock",
            "audit",
            "clean",
            "harden",
            "password",
            "fingerprint",
            "ssh",
        ],
        workflow_example=(
            "# 1) Recon — is there a known unlock for this control board?\n"
            "dcent fingerprint 192.168.1.100\n"
            "# Or run doctor first to get every check in one shot\n"
            "dcent doctor 192.168.1.100 --credentials        # includes the cred-cycling matrix\n"
            "\n"
            "# 2) Full automated unlock (signature bypass + SSH + API enable)\n"
            "dcent unlock 192.168.1.100 --plan              # dry-run\n"
            "dcent unlock 192.168.1.100 --method ping --yes\n"
            "\n"
            "# 3) Third-party-firmware audit + clean (dev-fee redirection / phone-home telemetry)\n"
            "dcent audit 192.168.1.100                      # 7 findings (devfee, phone-home, ...)\n"
            "dcent clean 192.168.1.100 --set-password mypass\n"
            "\n"
            "# 4) Harden so it stays yours\n"
            "dcent harden 192.168.1.100                     # firewall, telemetry off, password rotate\n"
            "dcent password 192.168.1.100                   # confirm credentials via brute/default list"
        ),
        see_also=["recovery", "security", "re", "diag"],
    ),
    # ------------------------------------------------------------------
    "diag": HelpTopic(
        title="Diagnose — figure out what a miner is doing",
        summary=(
            "Read-only inspection: identify firmware, probe internals, "
            "monitor live telemetry, and verify mining. Useful before "
            "and after any destructive operation."
        ),
        commands_in_topic=[
            "doctor",
            "detect",
            "fingerprint",
            "probe",
            "scan",
            "monitor",
            "info",
            "diagnose",
            "verify-mining",
            "ssh",
            "env-vars",
            "diag",
            "diag bundle",
        ],
        workflow_example=(
            "# 1) Canonical first step — runs every read-only check in parallel\n"
            "dcent doctor 192.168.1.100                     # preflight + fingerprint + verify-mining + audit\n"
            "dcent doctor 192.168.1.0/24 --quick --markdown # multi-target daily report\n"
            "\n"
            "# 2) What's out there?\n"
            "dcent scan --dry-run                           # plan only; no network contact\n"
            "dcent scan                                     # neighbour-first (confirmed miners only)\n"
            "dcent ipreport                                 # find a unit by its IP Report button (UDP 14235)\n"
            "dcent detect 192.168.1.100                     # firmware fingerprint\n"
            "\n"
            "# 3) Drill into one unit\n"
            "dcent info 192.168.1.100                       # hashrate / temps / pools\n"
            "dcent probe 192.168.1.100                      # deep extraction (VNish API, EEPROM, config)\n"
            "dcent diagnose 192.168.1.100                   # 12-check SSH hardware probe\n"
            "dcent fingerprint 192.168.1.100                # control board + applicable unlocks\n"
            "\n"
            "# 4) Raw SSH passthrough (3-layer transport: paramiko/Node/sshpass)\n"
            "dcent ssh exec 192.168.1.100 'cat /proc/mtd'   # one-shot remote command\n"
            "dcent ssh get 192.168.1.100 /etc/os-release ./os-release\n"
            "\n"
            "# 5) Live debugging (serial / SSH log tail)\n"
            "dcent monitor COM3 --baud 115200 --timestamp\n"
            "\n"
            "# 6) After install, prove it's actually mining\n"
            "dcent verify-mining 192.168.1.100 --wait 180   # PROVEN / PARTIAL / FAILED / UNVERIFIABLE\n"
            "\n"
            "# 7) Need to file a bug? Build a redacted support archive\n"
            "dcent diag bundle 192.168.1.100 --dry-run      # list collection set; no SSH yet\n"
            "dcent diag bundle 192.168.1.100 --output bundle.tar.gz  # redacted by default\n"
            "dcent env-vars --currently-set                 # which DCENT_* gates are active?"
        ),
        see_also=["fleet", "tuning", "re", "getting-started"],
    ),
    # ------------------------------------------------------------------
    "fleet": HelpTopic(
        title="Fleet — operate many miners at once",
        summary=(
            "Discover, monitor, and rank a fleet. Batch ops use async "
            "concurrency with a per-host semaphore so SSH backends "
            "don't starve the controller."
        ),
        commands_in_topic=[
            "scan",
            "serve",
            "bot",
            "fleet status",
            "fleet update",
            "fleet export",
            "fleet map",
            "fleet matrix",
            "sitemap",
            "monitor",
            "stats",
            "leaderboard",
            "curtail",
            "sleep",
            "wake",
            "info",
            "verify-mining",
        ],
        workflow_example=(
            "# 1) Discover everything on the wire (neighbour-first; no CIDR required)\n"
            "dcent scan --dry-run               # plan only; no network contact\n"
            "dcent scan --csv > miners.csv\n"
            "\n"
            "# 2) Fleet-wide status (read-only)\n"
            "dcent fleet status --watch\n"
            "dcent fleet export --csv fleet_stats.csv\n"
            "\n"
            "# 3) Parallel OTA / config push: plan first, then answer the interactive prompt\n"
            "dcent fleet update --firmware dcentaxe-bitaxe-gamma-0.3.0-update.bin --dry-run\n"
            "dcent fleet update --firmware dcentaxe-bitaxe-gamma-0.3.0-update.bin\n"
            "# Note: upload_accepted is not reboot/version/rollback/mining proof\n"
            "\n"
            "# 4) Rank by hashrate, efficiency, temperature\n"
            "dcent leaderboard --category hashrate\n"
            "\n"
            "# 5) Live dashboards\n"
            "dcent fleet map --no-fx\n"
            "dcent fleet matrix --no-fx\n"
            "dcent stats 192.168.1.100\n"
            "\n"
            "# 6) Always-on host-side fleet daemon: Prometheus /metrics + /status JSON\n"
            "#    (bound to 127.0.0.1 by default; runs the rules engine each poll tick)\n"
            "dcent serve --targets 192.168.1.100,192.168.1.101 --once   # single scrape, then exit\n"
            "dcent serve --interval 30                                 # neighbour-first; Ctrl+C to stop\n"
            "#    curl http://127.0.0.1:9833/metrics   (point Prometheus/Grafana here)\n"
            "\n"
            "# 6b) SAFE Telegram chat-ops — query (and, if you opt in, control) the fleet from chat.\n"
            "#     OFF by default: needs a bot token + a chat-ID allowlist (config or env). Read-only\n"
            "#     by default; destructive ops need control_enabled AND an in-chat typed confirm.\n"
            "#     Long-poll only (no inbound port); secrets never echoed.\n"
            "dcent bot status                                           # show resolved config (token redacted)\n"
            "DCENT_BOT_TOKEN=... DCENT_BOT_ALLOWED_CHATS=12345 dcent bot run   # start (read-only)\n"
            "\n"
            "# 7) Physical rack/position heatmap from a facility layout CSV (ip,site,rack,row,position)\n"
            "dcent sitemap render --csv layout.csv                      # terminal hot/cold overlay\n"
            "dcent sitemap render --csv layout.csv --html sitemap.html  # self-contained HTML export\n"
            "dcent sitemap render --csv layout.csv --no-telemetry       # structure-only, no miner contact\n"
            "\n"
            "# 8) Grid / demand-response: curtail the whole fleet, then wake it\n"
            "#    (firmware-level cut-hash via each vendor's existing power op;\n"
            "#    --yes gated; records prior state so wake restores it)\n"
            "dcent curtail 192.168.1.0/24 --dry-run         # plan only, no miner contact\n"
            "dcent curtail 192.168.1.0/24 --yes             # cut hash fleet-wide\n"
            "dcent wake 192.168.1.0/24 --yes                # restore prior operating state\n"
            "\n"
            "# 9) After any DCENT_OS install/update, prove accepted shares\n"
            "dcent verify-mining 192.168.1.100 --wait 180"
        ),
        see_also=["diag", "tuning", "getting-started"],
    ),
    # ------------------------------------------------------------------
    "bench": HelpTopic(
        title="Bench developer - DCENT_OS install and proof loop",
        summary=(
            "Bench workflow for developing or validating DCENT_OS routes. "
            "Start with generated support truth, inspect artifacts locally, "
            "plan the route, capture backups, then prove mining before "
            "calling a route done."
        ),
        commands_in_topic=[
            "support",
            "package",
            "install",
            "sdcard",
            "doctor",
            "ssh",
            "diag bundle",
            "verify-mining",
            "unpack",
            "build",
            "soak",
        ],
        workflow_example=(
            "# 1) Read shipped support truth before touching hardware\n"
            "dcent support --flash-readiness\n"
            "dcent support --antminer-roadmap\n"
            "\n"
            "# 2) Validate local artifacts without device contact\n"
            "dcent package inspect ./dcentos-sysupgrade-am1-s9.tar\n"
            "dcent unpack analyze ./vendor-firmware.tar.gz\n"
            "\n"
            "# 3) Plan the exact install route; do not execute on the first pass\n"
            "dcent install --list-routes\n"
            "dcent install <MINER_IP> -f <SIGNED_PACKAGE> --plan --json\n"
            "\n"
            "# 4) Capture evidence, run the write path, then prove mining\n"
            "dcent doctor 192.168.1.100 --full --markdown --output bench-pre.md\n"
            "dcent diag bundle 192.168.1.100 --dry-run\n"
            "# Execute only with the exact signed package/runbook command after lab/public gates pass.\n"
            "dcent verify-mining 192.168.1.100 --wait 180\n"
            "\n"
            "# 5) For SD-first experiments, check readiness before any write\n"
            "dcent sdcard matrix\n"
            "dcent support --flash-readiness\n"
            "dcent sdcard am3-bb-validate <dcentos-am3-bb-sdcard.tar>"
        ),
        see_also=["install", "sdcard", "firmware", "diag", "support"],
    ),
    # ------------------------------------------------------------------
    "re": HelpTopic(
        title="Reverse engineering — pull artifacts off a miner",
        summary=(
            "Read-only firmware/EEPROM/NAND extraction and offline "
            "container inspection."
        ),
        commands_in_topic=[
            "unpack",
            "eeprom",
            "fingerprint",
            "probe",
            "audit",
            "extract-bmu",
            "verify-bmu",
            "verify-fwtool",
            "decrypt-bmu-s21",
            "backup",
            "nfo",
        ],
        workflow_example=(
            "# 1) Identify what you're looking at\n"
            "dcent fingerprint 192.168.1.100                # control board + chip family\n"
            "dcent probe 192.168.1.100                      # config / kernel / live state\n"
            "\n"
            "# 2) Read the 32-byte headers from qualified hashboard EEPROM slots\n"
            "dcent eeprom 192.168.1.100\n"
            "\n"
            "# 3) NAND/eMMC map for offline analysis; Ctrl+N in TUI does recovery-grade dumps\n"
            "dcent backup nand 192.168.1.100\n"
            "\n"
            "# 4) Offline container inspection (no device contact)\n"
            "dcent unpack analyze stock-firmware.tar.gz\n"
            "dcent unpack extract stock-firmware.tar.gz --output unpacked/\n"
            "dcent extract-bmu s19j_firmware.bmu --output-dir bmu-parts/\n"
            "dcent verify-bmu s19j_firmware.bmu             # RSA-2048 / VNish ECDSA\n"
            "dcent decrypt-bmu-s21 s21_firmware.bmu --output-dir s21-parts/\n"
            "\n"
            "# 5) Third-party-firmware audit: detect dev-fee redirection / phone-home telemetry for write-ups\n"
            "dcent audit 192.168.1.100                      # 7 detections (read-only)\n"
            "\n"
            "# 6) Read the scene release NFO — greetz to the RE forerunners,\n"
            "#    open-source crews, and scene legends (local-only, no miner)\n"
            "dcent nfo                                      # the DCENTRAL R.G. release NFO"
        ),
        see_also=["firmware", "unlock", "security"],
    ),
    # ------------------------------------------------------------------
    "sdcard": HelpTopic(
        title="SD card — build and validate bootable images",
        summary=(
            "Generate bootable SD images for exact supported variants: "
            "S9 Zynq is the public SD-boot try path (keep the card; not NAND "
            "install). Exact S9i/S9j/S9D/T9+ lanes can build hash-pinned host "
            "artifacts. S9i/S9j images are writable through the guarded raw-card "
            "writer as Experimental boot routes; S9D/T9+ remain host-artifact-only. "
            "AM2 and AM335x BeagleBone rails remain Experimental "
            "until exact cold-boot witnesses advance their independent "
            "external-media matrix facets — AM2 production SD signing stays "
            "blocked without complete boot "
            "artifacts (CE-410). Plain S19 has no generic safe SD route; use "
            "`sdcard matrix` / flash-readiness and exact variants only. "
            "SD-first cold-boot is the non-destructive proof-of-life path "
            "only where that board's SD product is complete (today: S9). "
            "Raw-writing the SD media is still a local block-device write: "
            "dry-run first, OS disks are refused, and oversized devices "
            "require an explicit --yes."
        ),
        commands_in_topic=[
            "sdcard build",
            "sdcard validate",
            "sdcard guide",
            "sdcard matrix",
            "sdcard devices",
            "sdcard write",
            "sdcard install",
            "sdcard am1-artifact",
            "sdcard am2-build",
            "sdcard am2-drill",
            "sdcard am3-bb-validate",
            "sdcard am3-bb-stage",
        ],
        workflow_example=(
            "# 1) See the jumper / SD-boot guide for your board\n"
            "dcent sdcard guide --model S9\n"
            "dcent sdcard matrix                            # which boards have SD-first proof\n"
            "\n"
            "# 2) Build a Zynq SD image\n"
            "dcent sdcard build ./boot \\\n"
            "    --model S9 \\\n"
            "    --output dcentos-s9.img\n"
            "\n"
            "# 3) Validate before writing physical media\n"
            "dcent sdcard validate ./boot\n"
            "\n"
            "# 4) Write physical SD media (local only; no miner contact)\n"
            "dcent sdcard devices --wait-for-card 30\n"
            "dcent sdcard write dcentos-s9.img --device /dev/sdX --dry-run\n"
            "dcent sdcard write dcentos-s9.img --device /dev/sdX\n"
            "# OS-disk writes are refused outright. Add --yes only for an intentional >256 GB device.\n"
            "\n"
            "# 5) Analyze or build an exact legacy AM1 sibling host artifact\n"
            "dcent sdcard am1-artifact --board-target am1-s9i --bundle ./exact-s9i-bundle\n"
            "dcent sdcard am1-artifact --board-target am1-s9i --bundle ./exact-s9i-bundle --output ./new-s9i.img\n"
            "dcent sdcard write ./new-s9i.img --device /dev/sdX\n"
            "# S9i/S9j boot remains Experimental and does not mutate onboard NAND.\n"
            "\n"
            "# 6) Build a DCENT_OS image from a pinned VNish SD donor when that route applies\n"
            "dcent sdcard install --list\n"
            "dcent sdcard install --from-vnish s19jpro-bb --output dcentos-from-vnish.img\n"
            "\n"
            "# 7) AM3-BB (BeagleBone) S19j Pro payload staging\n"
            "dcent sdcard am3-bb-validate ./am3-bb-payload.tar\n"
            "dcent sdcard am3-bb-stage ./am3-bb-payload.tar --output-dir staged/\n"
            "\n"
            "# 8) AM2 typed build/write flow (S17 Pro example)\n"
            "dcent sdcard am2-build --board-target am2-s17p --dry-run\n"
            "dcent sdcard am2-build --board-target am2-s17p --device /dev/sdX --accept-lab-media\n"
            "# S19j Pro additionally requires --artifacts plus --payload-tar/--payload-dir.\n"
            "dcent sdcard am2-drill 192.168.1.100 --artifact-dir ./am2-evidence -- --variant s19pro\n"
            "\n"
            "# 9) Analyze/materialize exact vendor Xilinx recovery media (never a DCENT install)\n"
            "dcent recovery xilinx am2-xil-s19j --json\n"
            "dcent recovery xilinx am2-xil-s19j --output ./new-vendor-recovery.img --execute --acknowledge-vendor-nand-installer\n"
            "\n"
            "# 10) Verify held Xilinx archives that are not recovery profiles (no extraction/output)\n"
            "dcent recovery xilinx-held am2-s17plus --json"
        ),
        see_also=["install", "firmware", "recovery"],
    ),
    # ------------------------------------------------------------------
    "firmware": HelpTopic(
        title="Firmware — local artifact handling",
        summary=(
            "Inspect, unpack, verify, and build firmware packages. All "
            "commands here are local-only (device_contact: none) unless "
            "you explicitly pass a target."
        ),
        commands_in_topic=[
            "unpack",
            "extract-bmu",
            "verify-bmu",
            "verify-fwtool",
            "decrypt-bmu-s21",
            "package",
            "build",
            "build-flash",
        ],
        workflow_example=(
            "# 1) Inspect a vendor firmware archive (local, no miner)\n"
            "dcent unpack analyze stock-firmware.tar.gz\n"
            "dcent unpack extract stock-firmware.tar.gz --output unpacked/\n"
            "\n"
            "# 2) Inspect a DCENT_OS sysupgrade bundle / DCENT_axe manifest\n"
            "dcent package inspect dcentos-sysupgrade-am1-s9.tar\n"
            "dcent package inspect dcentaxe-bitaxe-gamma-0.3.0-manifest.json\n"
            "# AM2 vendor capsules: verify signature/writer evidence without executing it.\n"
            "dcent package am2-capsule vendor-update.tar.gz --trusted-root vendor-root.pem --json\n"
            "# CV1835 variants: verify model-scoped overlays/recovery components; no eMMC writes.\n"
            "dcent package cv1835-variant-evidence --json\n"
            "\n"
            "# 3) Parse / verify Bitmain BMU containers (read-only)\n"
            "dcent extract-bmu s19j_firmware.bmu --output-dir bmu-parts/\n"
            "dcent verify-bmu s19j_firmware.bmu --scheme rsa2048\n"
            "dcent decrypt-bmu-s21 s21_firmware.bmu --output-dir s21-parts/\n"
            "\n"
            "# 4) Build web-uploadable unlock packages (no miner)\n"
            "dcent build --output-dir packages/\n"
            "\n"
            "# 5) DCENT_OS for ESP dev loop: inspect + OTA or first USB flash\n"
            "dcent package inspect dcentaxe-bitaxe-gamma-0.3.0-manifest.json\n"
            "dcent install 192.168.1.42 -f dcentaxe-bitaxe-gamma-0.3.0-update.bin --dry-run\n"
            "dcent flash --serial COM3 -f dcentaxe-bitaxe-gamma-0.3.0-factory.bin --dry-run"
        ),
        see_also=["install", "sdcard", "re"],
    ),
    # ------------------------------------------------------------------
    "tuning": HelpTopic(
        title="Tuning — home / efficiency / space-heater profiles",
        summary=(
            "Frequency / voltage / fan / pool tuning for a single miner "
            "or the whole fleet. Profiles: silent / eco / stock / turbo. "
            "DCENT_OS for ESP Bitaxe-class devices + Antminer. Home/space-heater mode keeps fan PWM <=30 "
            "and voltage <=14500 mV; the wattage target is subordinate to "
            "those caps. For grid / demand-response there is also "
            "curtail / sleep / wake (firmware-level cut-hash) and pdu "
            "(physical outlet AC cut) — both cut hash before noise and "
            "never spin fans up."
        ),
        commands_in_topic=[
            "tune",
            "fan",
            "autotune",
            "pools",
            "config",
            "curtail",
            "sleep",
            "wake",
            "pdu",
            "soak",
            "verify-mining",
            "tui",
        ],
        workflow_example=(
            "# 1) Space-heater path in the TUI (recommended for home use)\n"
            "dcent tui                                      # Ctrl+H opens the Space Heater Wizard\n"
            "# Wizard caps: fan_pwm <=30, voltage_mv <=14500, target wattage subordinate to caps\n"
            "# Terminal proof: verify-mining accepted-share validation\n"
            "\n"
            "# 2) Apply a built-in profile from CLI\n"
            "dcent tune profile 192.168.1.100 --profile silent --restart\n"
            "dcent tune profile 192.168.1.100 --profile eco --restart\n"
            "\n"
            "# 3) Custom freq / voltage\n"
            "dcent tune set 192.168.1.100 --freq 450 --voltage 870 --restart\n"
            "\n"
            "# 4) Fan policy (fixed % or auto with temp target)\n"
            "dcent fan set 192.168.1.100 --percent 30\n"
            "dcent fan auto 192.168.1.100 --target-temp 65\n"
            "\n"
            "# 5) Pool config\n"
            "dcent pools get 192.168.1.100\n"
            "dcent pools set 192.168.1.100 \\\n"
            "    --url stratum+tcp://public-pool.io:21496 \\\n"
            "    --worker bc1q...\n"
            "\n"
            "# 6) BitAxe remote autotuner (sweep frequencies)\n"
            "dcent autotune 192.168.1.100 --min-freq 400 --max-freq 550\n"
            "\n"
            "# 7) Generic config read/write\n"
            "dcent config get 192.168.1.100 fan.target_temp\n"
            "dcent config set 192.168.1.100 fan.target_temp 65\n"
            "\n"
            "# 8) Grid / demand-response: cut hash fast (firmware-level), then wake\n"
            "#    Records the prior state so `wake` restores it. --yes gated; cuts\n"
            "#    hash before noise (never spins fans up). Unsupported vendors say so.\n"
            "dcent curtail 192.168.1.100 --dry-run          # plan only, no miner contact\n"
            "dcent curtail 192.168.1.100 --yes              # drop to lowest power / cut hash\n"
            "dcent sleep 192.168.1.0/24 --yes               # low-power idle across a fleet\n"
            "dcent wake 192.168.1.100 --yes                 # restore the recorded operating state\n"
            "\n"
            "# 9) Physical AC cut via a smart-PDU / Home-Assistant outlet (strongest action).\n"
            "#    `off`/`cycle` CUT MAINS — destructive; outlets live in ~/.dcent/pdu.yaml.\n"
            "dcent pdu list                                 # configured outlets (secrets redacted)\n"
            "dcent pdu status rack-a-1                       # read-only outlet state\n"
            "dcent pdu off rack-a-1 --dry-run               # plan only, no PDU contact\n"
            "dcent pdu cycle rack-a-1 --yes                 # power-cycle (off->on)\n"
            "\n"
            "# 10) Confirm the tuned unit is still producing accepted shares\n"
            "dcent verify-mining 192.168.1.100 --wait 180"
        ),
        see_also=["diag", "fleet", "weapons"],
    ),
    # ------------------------------------------------------------------
    "security": HelpTopic(
        title="Security — audit and harden",
        summary=(
            "Detect third-party-firmware dev-fee redirection, phone-home "
            "telemetry, and weak credentials. Then clean and lock the miner down."
        ),
        commands_in_topic=[
            "audit",
            "clean",
            "harden",
            "password",
            "eeprom",
        ],
        workflow_example=(
            "# 1) Audit (read-only) — 7 detections for VNish + generic checks\n"
            "dcent audit 192.168.1.100\n"
            "dcent audit 192.168.1.0/24 --json > audit.json\n"
            "\n"
            "# 2) Clean known backdoors (SSH key, phone-home, blacklist, devfee blocker)\n"
            "dcent clean 192.168.1.100 --set-password mypass --yes\n"
            "\n"
            "# 3) Lock it down (firewall + telemetry off + password rotate)\n"
            "dcent harden 192.168.1.100 --yes\n"
            "\n"
            "# 4) Credential recovery / brute (against your own miner)\n"
            "dcent password 192.168.1.100\n"
            "dcent password 192.168.1.100 --extra mypass,otherpass\n"
            "\n"
            "# 5) Inspect the header of each qualified hashboard EEPROM slot\n"
            "dcent eeprom 192.168.1.100 --json"
        ),
        see_also=["unlock", "re", "recovery"],
    ),
    # ------------------------------------------------------------------
    "support": HelpTopic(
        title="D-Central support - redacted evidence and safe routing",
        summary=(
            "Support workflow for collecting shareable evidence without "
            "leaking wallets, pool credentials, public IPs, or MACs. Use "
            "redacted bundles and proof-first status before recommending "
            "any write path. This is local-only support evidence; no "
            "cloud upload is performed by the toolbox."
        ),
        commands_in_topic=[
            "doctor",
            "diag bundle",
            "support",
            "scan",
            "detect",
            "fingerprint",
            "info",
            "package",
            "install",
            "verify-mining",
            "env-vars",
        ],
        workflow_example=(
            "# 1) Triage with read-only commands\n"
            "dcent doctor 192.168.1.100 --quick --markdown --output case.md\n"
            "dcent detect 192.168.1.100\n"
            "dcent fingerprint 192.168.1.100\n"
            "dcent info 192.168.1.100\n"
            "\n"
            "# 2) Build a support archive safe to share\n"
            "dcent diag bundle 192.168.1.100 --dry-run\n"
            "dcent diag bundle 192.168.1.100 --output case-42.tar.gz  # redacted by default\n"
            "\n"
            "# 3) Check route support and environment gates before advising writes\n"
            "dcent support --flash-readiness\n"
            "dcent env-vars --currently-set\n"
            "dcent install 192.168.1.100 --plan --json\n"
            "\n"
            "# 4) After a customer-performed install, verify mining conservatively\n"
            "dcent verify-mining 192.168.1.100 --wait 180"
        ),
        see_also=["diag", "recovery", "install", "security", "bench"],
    ),
    # ------------------------------------------------------------------
    "weapons": HelpTopic(
        title="Weapons — the unique-capability catalog",
        summary=(
            "Tour of the 67 unique multi-vendor capabilities. "
            "For the full catalog see CAPABILITIES.md."
        ),
        commands_in_topic=[
            "unlock",
            "audit",
            "clean",
            "fingerprint",
            "eeprom",
            "extract-bmu",
            "verify-bmu",
            "decrypt-bmu-s21",
            "sdcard",
            "install",
            "verify-mining",
            "autotune",
        ],
        workflow_example=(
            "# Unique-capability catalog — representative examples:\n"
            "\n"
            "# Bitmain signature-bypass family (CGI overwrite, runme.sh, hostname injection)\n"
            "dcent unlock 192.168.1.100 --plan\n"
            "dcent unlock 192.168.1.100 --method ping --yes\n"
            "\n"
            "# Third-party-firmware audit: dev-fee redirection / phone-home telemetry (7 findings)\n"
            "dcent audit 192.168.1.100\n"
            "dcent clean 192.168.1.100 --set-password mypass\n"
            "\n"
            "# Inspect a previously saved 256-byte hashboard EEPROM page offline\n"
            "dcent eeprom --file hashboard.bin\n"
            "\n"
            "# Bitmain BMU container parser + RSA-2048 / VNish ECDSA verifier\n"
            "dcent extract-bmu s19j_firmware.bmu --output-dir bmu-parts/\n"
            "dcent verify-bmu s19j_firmware.bmu --scheme rsa2048\n"
            "dcent decrypt-bmu-s21 s21_firmware.bmu --output-dir s21-parts/\n"
            "\n"
            "# SD-first cold-boot research for AM3-BB (readiness-gated)\n"
            "dcent sdcard matrix\n"
            "dcent sdcard am3-bb-validate <dcentos-am3-bb-sdcard.tar>\n"
            "\n"
            "# Post-install mining-proof verifier (3 time budgets)\n"
            "dcent verify-mining 192.168.1.100\n"
            "\n"
            "# Full catalog: CAPABILITIES.md"
        ),
        see_also=["unlock", "re", "install", "security"],
    ),
}


# Persona check — every persona named in the project plan must have
# an entry. Tests assert this list is a subset of the registry keys.
EXPECTED_TOPICS: tuple[str, ...] = (
    "recovery",
    "install",
    "unlock",
    "diag",
    "fleet",
    "re",
    "sdcard",
    "firmware",
    "tuning",
    "security",
    "weapons",
    "bench",
    "support",
    "getting-started",
)


TOPIC_ALIASES: Dict[str, str] = {
    # Operator verbs from the common workflow map.
    "diagnose": "diag",
    "diagnosis": "diag",
    "doctor": "diag",
    "scan": "fleet",
    "discovery": "fleet",
    "fingerprint": "diag",
    "unlocking": "unlock",
    "backup": "recovery",
    "nand-backup": "recovery",
    # The `dcent recover <ip>` umbrella lives under the
    # recovery topic; help on the bare verb routes there.
    "recover": "recovery",
    "rescue": "recovery",
    "umbrella": "recovery",
    "installing": "install",
    "verify": "diag",
    "verify-mining": "diag",
    "mining-proof": "diag",
    "sd-card": "sdcard",
    "sd-card-write": "sdcard",
    "sdcard-write": "sdcard",
    "sdcard-devices": "sdcard",
    "fleet-operations": "fleet",
    "space-heater": "tuning",
    "heater": "tuning",
    "support-bundle": "support",
    "support-bundles": "support",
    "reverse-engineering": "re",
    "research": "re",
}


def list_topics() -> List[str]:
    """Return the topic names in canonical (declaration) order."""
    return list(TOPIC_REGISTRY.keys())


def get_topic(name: str) -> HelpTopic | None:
    """Look up a topic by name. Returns ``None`` if unknown."""
    return TOPIC_REGISTRY.get(name)


def resolve_topic_name(name: str) -> tuple[str, HelpTopic | None]:
    """Resolve a topic or alias to ``(canonical_name, topic_or_none)``."""
    key = (name or "").strip().lower()
    canonical = TOPIC_ALIASES.get(key, key)
    return canonical, TOPIC_REGISTRY.get(canonical)


def aliases_for_topic(name: str) -> List[str]:
    """Return aliases that point at ``name`` in declaration order."""
    return [alias for alias, topic in TOPIC_ALIASES.items() if topic == name]


def suggest_topics(query: str, limit: int = 5) -> List[str]:
    """Suggest topics close to ``query``.

    Uses simple substring + difflib ratio. Pure-stdlib, no fuzzy deps.
    """
    import difflib

    q = query.strip().lower()
    if not q:
        return []
    names = list_topics()
    alias_target = TOPIC_ALIASES.get(q)
    if alias_target:
        return [alias_target]
    # 1) Substring matches first (preserve declaration order).
    substr = [n for n in names if q in n.lower()]
    if substr:
        return substr[:limit]
    alias_substr = [
        target for alias, target in TOPIC_ALIASES.items()
        if q in alias and target in TOPIC_REGISTRY
    ]
    if alias_substr:
        seen: set[str] = set()
        out: list[str] = []
        for target in alias_substr:
            if target not in seen:
                seen.add(target)
                out.append(target)
        return out[:limit]
    # 2) Fall back to difflib close matches.
    return difflib.get_close_matches(q, names, n=limit, cutoff=0.4)
