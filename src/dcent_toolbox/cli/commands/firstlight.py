# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""``dcent firstlight`` — the beta tester's one-command DCENT_OS enrollment.

C2 lane (internal development notes plan exit
criteria E2/E6): make "beta tester runs one command" true at the CLI
level WITHOUT touching any gate. This command is a thin consumer of
:mod:`dcent_toolbox.core.beta_journey` — it owns no transport, writer,
validator or admission logic of its own:

    enroll -> detect -> fetch -> backup -> install -> (operator reboot)
    -> reconnect -> observe

The journey library already refuses out-of-order steps, unsigned or
swapped capsules, foreign boards, drifted recovery media and unconfirmed
mutations (:class:`~dcent_toolbox.core.beta_journey.BetaJourneyError`
with one exact remedy per failure mode). ``firstlight`` COMPOSES those
existing gates behind ONE explicit consent interaction: the plan
(target, route, backup destination, revert path) is built and shown
offline, the operator confirms once, and only then does any stage
contact the miner. JSON/CSV callers without ``--yes`` get
``confirmation_required`` with zero contact, exactly like every other
destructive ``dcent`` command. Signature admission, evidence-gap blocks
and backup verification are never bypassed — they are the stages.

The toolbox never reboots the miner (the journey's install stage records
``reboot_performed: false``). After the install stage commits the stock
recovery transition, the run stops with the exact resume command;
``--resume`` continues reconnect -> observe from the retained journey
record once the operator has power-cycled the unit. Stock restore is the
sibling command ``dcent revert``.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path
import sys

from rich.console import Console

from dcent_toolbox.cli.common import (
    CONFIRM_CANCELLED,
    CONFIRM_NEEDS_CONFIRMATION,
    confirmation_gate,
)
from dcent_toolbox.core import am1_s9_journey as am1_journey
from dcent_toolbox.core.am2_first_install_executor import ParamikoAm2TargetTransport
from dcent_toolbox.core import beta_journey as journey
from dcent_toolbox.core.evidence_gap import EVIDENCE_GAP_TARGETS

ENVELOPE_SCHEMA = "dcent-toolbox.firstlight.v1"

#: Firstlight-owned custody sidecar: records the enrolled host so a resume
#: against a different address is a deliberate, flagged act (RedInstall F3).
HOST_SIDECAR_FILENAME = "firstlight.json"

#: Stages this command composes, in journey order, per leg. ``restore`` and
#: ``support`` stay with the journey library and the ``dcent revert``
#: sibling; firstlight ends at a verified native observation.
FIRSTLIGHT_STAGES = ("detect", "fetch", "backup", "install", "reconnect", "observe")

#: The am1-s9 network leg (E2 Drop-1/S9): same journey contract, standing
#: stock->DCENT_OS backend, no full-NAND backup stage (see
#: core/am1_s9_journey.py for the honest differences).
AM1_S9_STAGES = am1_journey.STAGES

#: Stages that reach the miner (AM2: pinned root-SSH transport; am1-s9: the
#: standing stock backend's SSH).
CONTACT_STAGES = frozenset({"detect", "backup", "install", "reconnect", "observe"})


def _stages_for(record: dict) -> tuple[str, ...]:
    """Ordered stages for the record's journey family."""
    return am1_journey.STAGES if am1_journey.family_of(record) == "am1" else FIRSTLIGHT_STAGES


def refuse_evidence_gap_target(host: str | None) -> None:
    """Front gate shared with ``dcent install`` (RedInstall F1).

    Recorded evidence-gap units (the canonical do-not-contact target set in
    :data:`dcent_toolbox.core.evidence_gap.EVIDENCE_GAP_TARGETS`) refuse
    before any contact: the journey does not carry the typed evidence-gap
    acknowledgment ladder, so such a target cannot enter firstlight or
    revert at all.
    """
    if host and str(host).strip() in EVIDENCE_GAP_TARGETS:
        raise journey.BetaJourneyError(
            "evidence_gap_target_blocked",
            "refusing a recorded evidence-gap target; such units go through "
            "`dcent install` and its typed evidence-gap acknowledgment ladder only",
        )


#: XIL25 protected-target sentinels (RedInstall F1): the exact `lab unit` home
#: unit under an active fan-noise incident. ``dcent install`` gates this unit
#: behind the typed ``--confirm-non-fan-install`` intent flag, matching by IP
#: *or* MAC (``cli/commands/install.py`` front gate). The beta journey
#: deliberately carries NO intent-acknowledgment flag, so it refuses the unit
#: outright — a strictly stronger gate, never a weaker one. Single-source
#: rule: if install.py's sentinels ever change, update this pair with them.
XIL25_PROTECTED_IP = "203.0.113.25"
XIL25_PROTECTED_MAC = "aa:bb:cc:dd:ee:ff"


def refuse_xil25_protected_target(host: str | None) -> None:
    """IP half of the XIL25 protected-target front gate (RedInstall F1)."""
    if host and str(host).strip() == XIL25_PROTECTED_IP:
        raise journey.BetaJourneyError(
            "xil25_protected_target",
            f"the exact {XIL25_PROTECTED_IP} unit is protected by the "
            "fan-incident gate; install is not a fan diagnostic",
        )


def refuse_xil25_protected_mac(mac: str | None) -> None:
    """MAC half of the XIL25 protected-target gate, checked after detect.

    Closes the borrowed-IP/different-address hole: the unit is identified by
    its detected MAC whichever address it answers on.
    """
    if mac and str(mac).strip().lower() == XIL25_PROTECTED_MAC:
        raise journey.BetaJourneyError(
            "xil25_protected_target",
            f"the live unit's MAC {XIL25_PROTECTED_MAC} is the protected lab unit "
            "home unit; install is not a fan diagnostic",
        )


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "firstlight",
        help="One-command DCENT_OS beta journey: enroll, backup, install, verify",
        description=(
            "Beta-tester first light: runs the U01 beta journey end to end "
            "against ONE exact unit with a single enrollment/consent "
            "interaction. Shows the plan (target, route, backup destination, "
            "revert path), asks for ONE explicit confirmation, then executes "
            "enroll -> detect -> fetch -> backup -> install and — after the "
            "operator power-cycles the miner into the recovery image — "
            "reconnect -> observe. Every gate is the existing beta_journey "
            "gate (signed capsule admission, exact detected identity, full "
            "stock-NAND backup verification, confirmed transaction); nothing "
            "contacts the miner before the one confirmation, and any refused "
            "stage fails the whole run closed with an exact remedy. "
            "Re-run with --resume to continue an enrolled journey from its "
            "retained record; use `dcent revert` to restore stock from this "
            "journey's backup when the trial ends. TWO legs (E2 Drop-1): the "
            "AM2 XIL capsule leg (target e.g. am2-s19jpro-zynq) and the "
            "am1-s9 network leg — the campaign's sole first_install_supported "
            "row (target am1-s9, --firmware <signed DCENT_OS sysupgrade "
            "package>) — which drives the standing two-reboot stock->DCENT_OS "
            "installer backend. The am1-s9 leg reboots the unit itself as "
            "part of that proven transaction and keeps no full-NAND backup; "
            "its stock-restore path is `dcent recovery stock`."
        ),
    )
    p.add_argument(
        "target",
        nargs="?",
        help=(
            "Exact first-install board target key: am1-s9 (network leg, the "
            "sole first_install_supported row) or an AM2 XIL target (e.g. "
            "am2-s19jpro-zynq; see `dcent install --image list`). Required "
            "unless --resume."
        ),
    )
    p.add_argument(
        "--workspace",
        metavar="DIR",
        required=True,
        help=(
            "Journey workspace directory holding the retained beta-journey.json "
            "record, the full-NAND backup/ and the install transaction"
        ),
    )
    p.add_argument(
        "--host",
        metavar="IP",
        help="The one exact miner IP (root SSH). Required to contact the unit.",
    )
    p.add_argument(
        "--capsule",
        metavar="PATH",
        help="Signed first-install capsule (.tar.gz) bound to this exact board target",
    )
    p.add_argument(
        "--recovery-image",
        metavar="PATH",
        dest="recovery_image",
        help="Recovery image the unit boots after the install stage (hashed automatically)",
    )
    p.add_argument(
        "--install-config",
        metavar="PATH",
        dest="install_config",
        help="Mining configuration retained on the installed image",
    )
    p.add_argument(
        "--known-hosts",
        metavar="PATH",
        dest="known_hosts",
        help=(
            "Operator-pinned SSH known_hosts file (a new server key is never "
            "trusted) — AM2 leg"
        ),
    )
    p.add_argument("--username", default="root", help="SSH username (default: root)")
    p.add_argument(
        "--identity-file",
        metavar="KEY",
        dest="identity_file",
        help="SSH private key for the root credential (AM2 leg)",
    )
    p.add_argument(
        "--firmware",
        metavar="PATH",
        dest="firmware",
        help=(
            "am1-s9 leg: signed DCENT_OS sysupgrade package (.tar) admitted "
            "through the standing dcentos.sysupgrade-authority/v1 contract "
            "(unsigned lab packages are refused on this command)"
        ),
    )
    p.add_argument(
        "--password",
        help=(
            "am1-s9 leg: root SSH password (the standing installer also "
            "cycles the stock admin/root/empty candidates)"
        ),
    )
    p.add_argument(
        "--braiins-package",
        metavar="PATH",
        dest="braiins_package",
        help=(
            "am1-s9 leg: explicit BraiinsOS boot-component package path "
            "(default: bundled/SHA-pinned download-on-demand, same as "
            "`dcent install`)"
        ),
    )
    p.add_argument(
        "--allow-host-change",
        action="store_true",
        dest="allow_host_change",
        help=(
            "With --resume: permit resuming at a different address than the "
            "enrolled one (e.g. DHCP change). The unit identity is still "
            "MAC-checked at reconnect. (RedInstall F3 custody note)"
        ),
    )
    p.add_argument(
        "--resume",
        action="store_true",
        help=(
            "Continue the journey retained in --workspace from its record "
            "(after the operator reboot: reconnect + observe)"
        ),
    )
    p.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Grant the one enrollment consent for every stage of this run",
    )
    p.set_defaults(func=run)


def build_transport(args: argparse.Namespace, record: dict | None = None):
    """Build the real transport for the enrolled unit (per journey family).

    Test seam: offline tests monkeypatch this symbol to return the
    simulated-device fixture (the same pattern as
    ``cli/stock_revert.py::run(adapter_factory=...)``). The CLI itself
    builds no socket before the consent gate has returned PROCEED.

    AM2 leg: the pinned root-SSH paramiko transport (known_hosts required,
    RejectPolicy). am1-s9 leg: the standing stock backend's adapter — SSH
    credential cycling like `dcent install`; the unit identity is MAC-bound
    at detect/reconnect/observe instead (core/am1_s9_journey.py).
    """
    if not getattr(args, "host", None):
        raise journey.BetaJourneyError("missing_input", "--host IP")
    refuse_evidence_gap_target(str(args.host))
    refuse_xil25_protected_target(str(args.host))
    if record is not None and am1_journey.family_of(record) == "am1":
        return am1_journey.Am1S9Transport(
            str(args.host), password=getattr(args, "password", None) or ""
        )
    known_hosts = getattr(args, "known_hosts", None)
    if not known_hosts and record is not None:
        known_hosts = record.get("paths", {}).get("known_hosts")
    if not known_hosts:
        raise journey.BetaJourneyError("known_hosts_missing", "--known-hosts PATH")
    return ParamikoAm2TargetTransport(
        str(args.host),
        Path(known_hosts),
        username=getattr(args, "username", None) or "root",
        password=getattr(args, "password", None),
        key_filename=getattr(args, "identity_file", None),
    )


def _envelope() -> dict:
    return {
        "schema": ENVELOPE_SCHEMA,
        "command": "firstlight",
        "state": "not_started",
        "proof_scope": "not_target_contacted",
        "device_contact": "none",
        "consent": "not_granted",
        "journey_id": "",
        "target": "",
        "model_display": "",
        "steps": {},
        "stages": [],
        "next_action": "",
    }


def _load_or_enroll(args: argparse.Namespace) -> dict:
    """Offline: load the retained journey (resume) or enroll a new one."""
    workspace = Path(args.workspace)
    if getattr(args, "resume", False) or (workspace / journey.JOURNEY_FILENAME).is_file():
        # An enrolled workspace is always resumed from its retained record
        # (a second enroll would refuse with journey_exists anyway).
        record = journey.load_journey(workspace)
        sidecar = workspace / HOST_SIDECAR_FILENAME
        enrolled_host = ""
        if sidecar.is_file():
            try:
                enrolled_host = str(json.loads(sidecar.read_text(encoding="utf-8")).get("enrolled_host", ""))
            except (OSError, ValueError):
                enrolled_host = ""
        supplied_host = str(getattr(args, "host", "") or "")
        if (enrolled_host and supplied_host
                and supplied_host.strip() != enrolled_host
                and not getattr(args, "allow_host_change", False)):
            raise journey.BetaJourneyError(
                "resume_host_mismatch",
                f"this journey enrolled {enrolled_host}; refusing to resume "
                f"against {supplied_host}. Re-run with --allow-host-change "
                "only if the unit's address changed (identity is still "
                "MAC-checked at reconnect)",
            )
        return record
    missing = [
        "--" + flag
        for flag, value in (
            ("target", getattr(args, "target", None)),
            ("firmware", getattr(args, "firmware", None)),
        )
        if not value
    ] if str(getattr(args, "target", "") or "").strip().lower() == am1_journey.AM1_S9_TARGET else [
        "--" + flag
        for flag, value in (
            ("target", getattr(args, "target", None)),
            ("capsule", getattr(args, "capsule", None)),
            ("recovery-image", getattr(args, "recovery_image", None)),
            ("install-config", getattr(args, "install_config", None)),
            ("known-hosts", getattr(args, "known_hosts", None)),
        )
        if not value
    ]
    if missing:
        raise journey.BetaJourneyError(
            "missing_input", "first-light enrollment requires: " + ", ".join(missing)
        )
    if str(args.target).strip().lower() == am1_journey.AM1_S9_TARGET:
        return am1_journey.step_enroll_am1(
            workspace=workspace,
            target=args.target,
            firmware=args.firmware,
        )
    return journey.step_enroll(
        workspace=workspace,
        target=args.target,
        capsule=args.capsule,
        recovery_image=args.recovery_image,
        install_config=args.install_config,
        known_hosts=args.known_hosts,
    )


def _record_enrolled_host(args: argparse.Namespace, workspace: Path) -> None:
    """Firstlight-owned custody note (RedInstall F3): remember which address
    the journey enrolled so a resume against a different one is deliberate."""
    host = str(getattr(args, "host", "") or "").strip()
    if not host:
        return
    (workspace / HOST_SIDECAR_FILENAME).write_text(
        json.dumps({"enrolled_host": host}, sort_keys=True) + "\n", encoding="utf-8"
    )


def _plan(record: dict, args: argparse.Namespace) -> dict:
    """Offline plan facts, derived only from the record + shipped catalog."""
    view = journey.dashboard_view(record)
    stages = _stages_for(record)
    remaining = [
        name
        for name in stages
        if (record.get("steps", {}).get(name, {}).get("state")) != "ok"
    ]
    workspace = record["paths"]["workspace"]
    host = getattr(args, "host", None) or "<ip>"
    am1 = am1_journey.family_of(record) == "am1"
    if am1:
        return {
            "journey_id": view["journey_id"],
            "target": view["target"],
            "model_display": view["model_display"],
            "route": view["route"],
            "workspace": workspace,
            "firmware": record["paths"]["firmware"],
            "backup_destination": (
                "none — the standing two-reboot stock installer verifies its "
                "writes by readback and arms auto-recovery; no full-NAND copy "
                "is taken on this leg"
            ),
            "revert_command": (
                f"dcent recovery stock source-import-s9 --host {host} "
                "(the standing am1-s9 exact saved-stock restore transaction)"
            ),
            "reboot_note": (
                "the standing stock installer reboots the unit itself (twice) "
                "as part of the proven two-reboot transaction"
            ),
            "stages_this_run": remaining,
            "contact_stages": [name for name in remaining if name in am1_journey.CONTACT_STAGES],
        }
    return {
        "journey_id": view["journey_id"],
        "target": view["target"],
        "model_display": view["model_display"],
        "route": view["route"],
        "workspace": workspace,
        "capsule": record["paths"]["capsule"],
        "recovery_image": record["paths"]["recovery_image"],
        "install_config": record["paths"]["install_config"],
        "known_hosts": record["paths"]["known_hosts"],
        "backup_destination": record["paths"]["backup"],
        "revert_command": (
            f"dcent revert {host} --workspace {workspace} "
            f"--known-hosts {record['paths']['known_hosts']}"
        ),
        "reboot_note": "the toolbox never reboots the miner; you power-cycle it when told to",
        "stages_this_run": remaining,
        "contact_stages": [name for name in remaining if name in CONTACT_STAGES],
    }


def _print_plan(console: Console, plan: dict) -> None:
    console.print(f"[bold]First-light plan — {plan['model_display']} "
                  f"[{plan['target']}][/bold]")
    console.print(f"  journey:      {plan['workspace']} (id {plan['journey_id'][:12]}…)")
    if plan["route"]:
        console.print(f"  route:        {plan['route']}")
    artifact = plan.get("capsule") or plan.get("firmware") or ""
    if artifact:
        console.print(f"  artifact:     {artifact}")
    backup = plan["backup_destination"]
    suffix = " (full stock NAND, verified)" if plan.get("capsule") else ""
    console.print(f"  backup:       {backup}{suffix}")
    console.print(f"  revert path:  {plan['revert_command']}", markup=False)
    console.print(
        "  stages:       " + " -> ".join(plan["stages_this_run"])
        + "   [contact: " + ", ".join(plan["contact_stages"]) + "]"
    )
    console.print(
        "[yellow]One confirmation covers every stage of this run. "
        + plan.get("reboot_note", "") + ".[/yellow]"
    )


def _stage_detail(name: str, record: dict) -> str:
    step = record.get("steps", {}).get(name, {})
    if am1_journey.family_of(record) == "am1":
        if name == "detect":
            return (
                f"MAC {step.get('mac')} model={step.get('model')} "
                f"ctrl_board={step.get('ctrl_board')} mtd={step.get('mtd_count')}"
            )
        if name == "fetch":
            return (
                f"firmware {str(step.get('firmware_sha256', ''))[:16]}… "
                f"signature={step.get('signature_status')} "
                f"version={step.get('package_version')}"
            )
        if name == "install":
            return (
                f"{step.get('transaction')} "
                f"phase1={bool(step.get('phase1_complete'))} "
                f"phase2={bool(step.get('phase2_complete'))} "
                f"post_verify={step.get('post_verify', '')}"
            ).strip()
        if name == "reconnect":
            return f"same MAC verified; native proof {step.get('native_version_proof', '')}".strip()
        if name == "observe":
            return (
                f"{step.get('native_version', '')} "
                f"population={step.get('population')} "
                f"mining_proof={step.get('mining_proof_status')}"
            ).strip()
        return ""
    if name == "detect":
        return f"MAC {step.get('mac')} hwid {step.get('hwid')} profile={step.get('profile_status')}"
    if name == "fetch":
        pin = "pinned+verified" if step.get("pin_verified") else "digest recorded (stage admission decides)"
        return f"capsule {str(step.get('capsule_sha256', ''))[:16]}… ({pin})"
    if name == "backup":
        return f"{step.get('partitions')} partitions captured and verified"
    if name == "install":
        key = step.get("recovery_client_key_path", "")
        detail = (
            f"transaction {step.get('transaction_state')} "
            f"(reboot_performed={bool(step.get('reboot_performed'))})"
        )
        if key:
            detail += f" reconnect key: {key}"
        return detail
    if name == "reconnect":
        return f"transaction {step.get('transaction_state')} (per-install client credential)"
    if name == "observe":
        return (
            f"{step.get('native_version', '')} "
            f"population={step.get('population')} "
            f"mining_proof={step.get('mining_proof_status')}"
        ).strip()
    return ""


def _run_install_stage(record: dict, args: argparse.Namespace, transport, console: Console) -> dict:
    """Compose the journey's plan-then-confirm gate under the ONE consent.

    ``journey.step_install`` without confirmation runs the automatic
    offline preflight (backup identity, capsule admission, config
    validation; nothing contacts the miner) and then raises
    ``confirmation_required`` — that is the journey's own gate, satisfied
    here by the single consent the operator already granted this run.
    The confirmed call re-hashes every input and refuses drift.
    """
    try:
        journey.step_install(record)
    except journey.BetaJourneyError as pending:
        if pending.mode != "confirmation_required":
            raise
        if getattr(args, "output_format", "table") == "table":
            console.print("  [dim]stage install: automatic preflight plan recorded "
                          "(offline; nothing contacted the miner)[/dim]")
    return journey.step_install(record, transport, confirm=True)


def _run_install_stage_am1(
    record: dict, args: argparse.Namespace, transport, console: Console
) -> dict:
    """Same plan-then-confirm composition for the am1-s9 leg (one backend)."""
    try:
        am1_journey.step_install_am1(record)
    except journey.BetaJourneyError as pending:
        if pending.mode != "confirmation_required":
            raise
        if getattr(args, "output_format", "table") == "table":
            console.print("  [dim]stage install: automatic preflight plan recorded "
                          "(offline; nothing contacted the miner)[/dim]")
    return am1_journey.step_install_am1(
        record,
        transport,
        confirm=True,
        braiins_package_path=getattr(args, "braiins_package", None),
    )


def _reboot_handoff(args: argparse.Namespace, console: Console, plan: dict) -> bool:
    """Return True when the run may continue to reconnect in-process.

    AM2 leg: the toolbox never reboots the miner — the operator power-cycles
    it into the recovery image. am1-s9 leg: the standing installer already
    rebooted the unit as part of its transaction; the operator waits for the
    first native boot to finish. On an interactive terminal the operator
    presses Enter when the unit is up; any non-interactive caller stops here
    with the exact resume command.
    """
    resume_command = (
        f"dcent firstlight --resume --workspace {plan['workspace']} "
        f"--host {getattr(args, 'host', '') or '<ip>'}"
    )
    interactive = (
        getattr(args, "output_format", "table") == "table"
        and sys.stdin.isatty()
        and sys.stdout.isatty()
    )
    if not interactive:
        return False
    am1 = "am1-s9" in str(plan.get("target", ""))
    if am1:
        console.print(
            "\n[bold yellow]Install committed: the standing stock installer "
            "rebooted the unit into DCENT_OS. Let the first boot finish "
            "(~2-4 minutes; the runtime and stratum take a moment).[/bold yellow]"
        )
    else:
        console.print(
            "\n[bold yellow]Install committed (reboot_performed=false). "
            "Power-cycle the miner now to boot the recovery image.[/bold yellow]"
        )
    console.print(f"Press Enter once it is back up — or Ctrl-C to stop and "
                  f"resume later with: {resume_command}", markup=False)
    try:
        input("continue? [Enter after reboot / Ctrl-C] ")
    except EOFError:
        return False
    return True


def _emit_json(envelope: dict) -> None:
    print(json.dumps(envelope, indent=2))


def _emit_csv(envelope: dict) -> None:
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=("command", "state", "proof_scope", "device_contact", "detail"),
    )
    writer.writeheader()
    error = envelope.get("error") or {}
    detail = "; ".join(
        stage.get("detail", "") for stage in envelope.get("stages", [])
    )
    if error:
        detail = (detail + "; " if detail else "") + (
            f"{error.get('mode', '')}: {error.get('remedy', '')}"
        )
    writer.writerow(
        {
            "command": envelope["command"],
            "state": envelope["state"],
            "proof_scope": envelope["proof_scope"],
            "device_contact": envelope["device_contact"],
            "detail": detail or envelope.get("next_action", ""),
        }
    )
    print(output.getvalue(), end="")


def _print_summary(console: Console, envelope: dict, plan: dict | None) -> None:
    error = envelope.get("error") or {}
    if error:
        console.print(f"[red]stage refusal — {error.get('mode')}[/red]")
        console.print(f"  remedy: {error.get('remedy', '')}", markup=False)
    if envelope["state"] == "stopped_for_reboot":
        console.print("[bold yellow]Stopped for the operator reboot.[/bold yellow]")
    if envelope["state"] == "ok":
        console.print("[bold green]First light complete.[/bold green]")
    steps = envelope.get("steps", {})
    if steps:
        console.print(
            "  steps: " + " ".join(f"{name}={state}" for name, state in steps.items())
        )
    if envelope.get("next_action"):
        console.print(f"  next: {envelope['next_action']}", markup=False)
    if plan and envelope["state"] == "ok":
        console.print(f"  trial over? {plan['revert_command']}", markup=False)


def _emit(args: argparse.Namespace, console: Console, envelope: dict, plan: dict | None) -> None:
    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        _emit_json(envelope)
    elif fmt == "csv":
        _emit_csv(envelope)
    else:
        _print_summary(console, envelope, plan)


def run(args: argparse.Namespace) -> int:
    console = Console()
    envelope = _envelope()
    plan: dict | None = None
    try:
        # RedInstall F1: recorded evidence-gap units and the protected XIL25
        # target refuse before anything.
        refuse_evidence_gap_target(getattr(args, "host", None))
        refuse_xil25_protected_target(getattr(args, "host", None))
        record = _load_or_enroll(args)
        # Blind-critic F1 follow-up (2026-09-15): the detect-stage MAC check
        # is one-shot; a re-run/resume after its own refusal must refuse on
        # every invocation, read from the record itself.
        refuse_xil25_protected_mac(
            record.get("steps", {}).get("detect", {}).get("mac")
        )
        if not getattr(args, "resume", False):
            _record_enrolled_host(args, Path(args.workspace))
        envelope["journey_id"] = record.get("journey_id", "")
        envelope["target"] = record.get("target", "")
        envelope["model_display"] = record.get("model_display", "")
        plan = _plan(record, args)
        am1 = am1_journey.family_of(record) == "am1"
        envelope["steps"] = {
            name: record.get("steps", {}).get(name, {}).get("state", "not_run")
            for name in _stages_for(record)
        }

        if not plan["stages_this_run"]:
            envelope["state"] = "already_complete"
            envelope["next_action"] = (
                "Nothing left to run. Trial over? " + plan["revert_command"]
            )
            _emit(args, console, envelope, plan)
            return 0

        # ── THE one consent interaction (offline plan first, contact after) ──
        if getattr(args, "output_format", "table") == "table":
            _print_plan(console, plan)
        if am1:
            warning = (
                f"Stages {', '.join(plan['contact_stages'])} contact "
                f"{getattr(args, 'host', '') or 'the enrolled unit'} over SSH "
                "through the standing am1-s9 stock installer; the install stage "
                "runs the two-reboot stock->DCENT_OS transaction (the standing "
                "installer reboots the unit itself, and NO full-NAND backup is "
                "taken on this leg — its rollback net is readback-verified "
                f"writes plus armed auto-recovery). Stock-restore path: "
                f"{plan['revert_command']}"
            )
        else:
            warning = (
                f"Stages {', '.join(plan['contact_stages'])} contact "
                f"{getattr(args, 'host', '') or 'the enrolled unit'} over pinned "
                f"root SSH; the install stage writes NAND through the signed "
                f"first-install transaction after the verified full-NAND backup. "
                f"Revert path: {plan['revert_command']}"
            )
        gate = confirmation_gate(
            args,
            action=(
                f"First-light enrollment: run {', '.join(plan['stages_this_run'])} "
                f"on {plan['model_display']} ({plan['target']})"
            ),
            warning=warning,
            console=console,
        )
        if gate == CONFIRM_NEEDS_CONFIRMATION:
            envelope["state"] = "confirmation_required"
            envelope["next_action"] = (
                "Review the plan above, then re-run with --yes (or confirm "
                "interactively). Nothing contacted the miner."
            )
            _emit(args, console, envelope, plan)
            return 0
        if gate == CONFIRM_CANCELLED:
            envelope["state"] = "cancelled"
            envelope["next_action"] = "Consent declined; nothing contacted the miner."
            _emit(args, console, envelope, plan)
            return 0
        envelope["consent"] = (
            "granted_via_yes" if getattr(args, "yes", False) else "granted_interactive"
        )

        transport = build_transport(args, record)
        contact_label = "ssh_stock_installer" if am1 else "ssh_root_pinned"

        contacted = False
        for name in plan["stages_this_run"]:
            if name in (am1_journey.CONTACT_STAGES if am1 else CONTACT_STAGES):
                contacted = True
                envelope["device_contact"] = contact_label
            envelope["proof_scope"] = (
                "execution_attempted_only" if contacted else "not_target_contacted"
            )
            if am1:
                if name == "install":
                    record = _run_install_stage_am1(record, args, transport, console)
                elif name == "reconnect":
                    # The one consent of this run covers the reconnect's
                    # post-reboot verification (confirm=True).
                    record = am1_journey.step_reconnect_am1(record, transport, confirm=True)
                elif name == "fetch":  # offline package admission
                    record = am1_journey.step_fetch_am1(record)
                else:  # detect, observe
                    record = getattr(am1_journey, f"step_{name}_am1")(record, transport)
            elif name == "install":
                record = _run_install_stage(record, args, transport, console)
            elif name == "reconnect":
                # The one consent of this run covers the reconnect's
                # resumption of the mutating transaction (confirm=True).
                record = journey.step_reconnect(record, transport, confirm=True)
            elif name in CONTACT_STAGES:
                record = getattr(journey, f"step_{name}")(record, transport)
            else:  # fetch is offline
                record = getattr(journey, f"step_{name}")(record)
            detail = _stage_detail(name, record)
            envelope["stages"].append({"stage": name, "state": "ok", "detail": detail})
            envelope["steps"][name] = "ok"
            if getattr(args, "output_format", "table") == "table":
                console.print(f"[bold]stage {name}[/bold] … ok — {detail}")
            if name == "detect":
                # RedInstall F1, MAC half: the XIL25 protected unit refuses
                # whichever address it answers on — immediately after the
                # identity is bound, before any further stage runs.
                refuse_xil25_protected_mac(
                    record.get("steps", {}).get("detect", {}).get("mac")
                )

            if name == "install" and plan["stages_this_run"][-1] != "install":
                # AM2: the physical reboot is the operator's action (the
                # toolbox never reboots the miner). am1-s9: the standing
                # installer rebooted the unit; wait out the first boot.
                if not _reboot_handoff(args, console, plan):
                    envelope["state"] = "stopped_for_reboot"
                    if am1:
                        envelope["next_action"] = (
                            "The stock installer committed and rebooted the unit "
                            "into DCENT_OS. Let the first boot finish, then: "
                            f"dcent firstlight --resume --workspace {plan['workspace']} "
                            f"--host {getattr(args, 'host', '') or '<ip>'}"
                        )
                    else:
                        envelope["next_action"] = (
                            "Power-cycle the miner to boot the recovery image, then: "
                            f"dcent firstlight --resume --workspace {plan['workspace']} "
                            f"--host {getattr(args, 'host', '') or '<ip>'}"
                        )
                    _emit(args, console, envelope, plan)
                    return 0

        envelope["state"] = "ok"
        observe = record.get("steps", {}).get("observe", {})
        envelope["next_action"] = (
            "DCENT_OS is installed and observed. Trial over? " + plan["revert_command"]
            if observe.get("state") == "ok"
            else "Journey stages complete for this run."
        )
        _emit(args, console, envelope, plan)
        return 0
    except journey.BetaJourneyError as refused:
        envelope["state"] = "refused"
        envelope["error"] = {
            "mode": refused.mode,
            "remedy": refused.remedy or str(refused),
            "message": str(refused),
        }
        envelope["next_action"] = refused.remedy or str(refused)
        if refused.mode == "journey_exists":
            envelope["next_action"] = (
                f"Retain and continue with: dcent firstlight --resume "
                f"--workspace {getattr(args, 'workspace', '')} --host "
                f"{getattr(args, 'host', '') or '<ip>'}"
            )
        _emit(args, console, envelope, plan)
        return 1
