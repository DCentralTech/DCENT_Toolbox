# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""amlogic-unlock command — USB-OTG downgrade-unlock for locked Bitmain Amlogic.

THE MARQUEE LOCKED-INSTALL DIFFERENTIATOR. On a March-2024+ firmware-locked
Bitmain Amlogic board (S19j Pro / S19k Pro / S21, A113D control board), Braiins,
LuxOS, and VNish all require an out-of-band hardware unlock kit. This command
orchestrates the in-software-assisted equivalent: plan + validate driving
``aml_burn_tool`` / ``aml_sdc_burn.ini`` to flash a GENUINE pre-lock eMMC image
(restoring SSH + the signature-free upgrade path), then chain into the existing
``AMLOGIC_ROOTFS_WINDOW`` writer to land DCENT_OS.

Usage::

    dcent amlogic-unlock <ip> --dry-run                 # plan only (default)
    dcent amlogic-unlock <ip> --recovery-image PATH --yes --live-burn

CONTRACT (load-bearing):
  * DESTRUCTIVE — defaults to ``--dry-run``; execution requires ``--yes``.
  * Refuses unless the board fingerprints as a LOCKED Amlogic unit (Amlogic
    A113D + stock firmware at/after the lock cutover). Fingerprint is gathered
    over SSH when reachable, OR supplied explicitly via ``--board-type`` /
    ``--fw-date`` / ``--model`` (locked stock units usually have NO SSH, so the
    operator-supplied path is first-class).
  * Emits the proof-ladder vocabulary verbatim and reports ``unlock_verified``
    only after the live post-burn unsigned-upload probe succeeds. Planning caps
    at ``dry_run_ready``; ``--yes --live-burn`` crosses the LIVE EXECUTION
    BOUNDARY, needs the external Amlogic tool + the board physically in
    USB-OTG/maskrom mode + an operator at the unit, and otherwise returns a
    fail-closed live execution state.

D-Central Technologies, 2026 — Wave-3 locked-install.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
from datetime import date, datetime

from rich.console import Console

from typing import Optional

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.exploits.amlogic_unlock import (
    AmlogicUnlockExecution,
    AmlogicUnlockOrchestration,
    ExecuteState,
    FwDateReader,
    UnsignedUploadProbe,
    execute_amlogic_unlock,
    orchestrate_amlogic_unlock,
)
from dcent_toolbox.locked_install import (
    PROOF_BLOCKED,
    PROOF_CONFIRMATION_REQUIRED,
    PROOF_DRY_RUN_READY,
    PROOF_EVIDENCE_GAP,
    PROOF_PLAN_ONLY,
)


# Proof-pending-after-plan honesty string (mirrors unlock.py / factory_reset.py).
AMLOGIC_UNLOCK_UNPROVEN = (
    "the actual OTG/eMMC burn, the pre-lock firmware date observed on a live "
    "boot, unsigned-upload acceptance after the downgrade, SSH restoration, "
    "and the subsequent rootfs-window DCENT_OS write"
)

_FIELDNAMES = (
    "ip",
    "success",
    "proof_ladder_state",
    "confirmation_state",
    "device_contact",
    "ready_to_execute",
    "verdict",
    "sub_rail",
    "tool_available",
    "image_valid",
    "blockers",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "amlogic-unlock",
        help="USB-OTG downgrade-unlock a locked Bitmain Amlogic board (DESTRUCTIVE; gated)",
        description=(
            "Plan + validate the USB-OTG downgrade-unlock for a March-2024+ "
            "firmware-locked Bitmain Amlogic board (A113D). Flashes a genuine "
            "pre-lock eMMC image to restore SSH + signature-free upgrade, then "
            "chains into the rootfs-window writer. Defaults to --dry-run; "
            "requires --yes to acknowledge. Refuses unless the board "
            "fingerprints as a LOCKED Amlogic unit. The actual USB burn is a "
            "separate, operator-performed step at the live-execution boundary."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IP(s), CIDR ranges, or CSV files")
    # Pre-lock recovery image (the operator-supplied genuine Bitmain build).
    p.add_argument(
        "--recovery-image", dest="recovery_image", default="",
        help="Path to the genuine pre-lock Bitmain stock recovery .img for THIS model",
    )
    p.add_argument(
        "--recovery-model", dest="recovery_model", default="",
        help="Model the recovery image is FOR (cross-model images brick the A113D)",
    )
    p.add_argument(
        "--expected-sha256", dest="expected_sha256", default=None,
        help="Expected SHA256 of the recovery image (verified locally before plan)",
    )
    p.add_argument(
        "--no-image-magic", dest="no_image_magic", action="store_true",
        help=(
            "Relax the aml_image_v2 magic check for a raw/decompressed "
            "card-flash payload; requires --expected-sha256"
        ),
    )
    # Explicit fingerprint overrides (locked stock units usually lack SSH).
    p.add_argument(
        "--board-type", dest="board_type", default="",
        help="Override board class (e.g. 'amlogic'); skips SSH fingerprint",
    )
    p.add_argument(
        "--board-variant", dest="board_variant", default="",
        help="Board variant (C76/C81/C83/CBE)",
    )
    p.add_argument(
        "--model", dest="model", default="",
        help="Target miner model (e.g. 'S19k Pro', 'S21')",
    )
    p.add_argument(
        "--fw-date", dest="fw_date", default="",
        help="Stock firmware date YYYY-MM-DD (system_filesystem_version) for lock-window classification",
    )
    p.add_argument(
        "--firmware", dest="firmware", default="stock",
        help="Override detected firmware label (default: stock)",
    )
    p.add_argument(
        "--no-micro-usb", dest="no_micro_usb", action="store_true",
        help="Mark the micro-USB OTG port as fused/absent (forces BLOCKED)",
    )
    p.add_argument(
        "--recovery-image-date", dest="recovery_image_date", default="",
        help=(
            "Firmware DATE of the recovery image being flashed (YYYY-MM-DD). "
            "REQUIRED for a live burn (--live-burn): the strict pre-burn gate "
            "refuses unless this date is genuinely PRE-lock (< 2024-03-01)."
        ),
    )
    p.add_argument(
        "--live-burn", dest="live_burn", action="store_true",
        help=(
            "Drive the ACTUAL USB-OTG burn (DESTRUCTIVE, crosses the live-"
            "execution boundary). Requires --yes, a valid --recovery-image, and "
            "a pre-lock --recovery-image-date. Without this flag --yes only "
            "acknowledges the plan (dry_run_ready)."
        ),
    )
    p.add_argument(
        "--dry-run", "--plan", dest="dry_run", action="store_true",
        help="Show the unlock plan only; do not acknowledge or build for execution",
    )
    p.set_defaults(func=run)


def _parse_fw_date(raw: str) -> date | None:
    raw = (raw or "").strip()
    if not raw:
        return None
    for fmt in ("%Y-%m-%d", "%Y%m%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(raw, fmt).date()
        except ValueError:
            continue
    return None


def _row_from_orch(orch: AmlogicUnlockOrchestration) -> dict[str, object]:
    verdict = orch.plan.verdict.value if orch.plan else ""
    sub_rail = (
        orch.plan.sub_rail.value if orch.plan and orch.plan.sub_rail else ""
    )
    tool_available = bool(orch.tool.available) if orch.tool else False
    image_valid = bool(orch.image.valid) if orch.image else False
    # Success here is procedural: a usable, acknowledged plan with no blockers.
    success = orch.ready_to_execute
    return {
        "ip": orch.ip,
        "success": success,
        "proof_ladder_state": orch.proof_ladder_state,
        "confirmation_state": orch.confirmation_state,
        "device_contact": orch.device_contact,
        "ready_to_execute": orch.ready_to_execute,
        "verdict": verdict,
        "sub_rail": sub_rail,
        "tool_available": tool_available,
        "image_valid": image_valid,
        "blockers": "; ".join(orch.blockers),
        "detail": orch.detail,
    }


def _print_rows(
    console: Console,
    orchs: list[AmlogicUnlockOrchestration],
    *,
    fmt: str,
    show_plan: bool,
) -> None:
    rows = [_row_from_orch(o) for o in orchs]
    if fmt == "json":
        print(json.dumps({"results": [o.to_dict() for o in orchs]}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return

    for orch in orchs:
        state = orch.proof_ladder_state
        ip = orch.ip
        if state == PROOF_DRY_RUN_READY:
            console.print(f"  {ip}: [green]dry_run_ready[/green] - {orch.detail}")
        elif state == PROOF_CONFIRMATION_REQUIRED:
            console.print(
                f"  {ip}: [yellow]confirmation_required[/yellow] - {orch.detail}"
            )
        elif state == PROOF_BLOCKED:
            console.print(f"  {ip}: [red]BLOCKED[/red] - {orch.detail}")
        elif state == PROOF_EVIDENCE_GAP:
            console.print(f"  {ip}: [yellow]evidence_gap[/yellow] - {orch.detail}")
        elif state == PROOF_PLAN_ONLY:
            console.print(f"  {ip}: [cyan]plan_only[/cyan] - {orch.detail}")
        else:
            console.print(f"  {ip}: {state} - {orch.detail}")

        if orch.blockers:
            console.print("    [red]blockers:[/red]")
            for b in orch.blockers:
                console.print(f"      - {b}")

        if show_plan and orch.plan and orch.plan.steps:
            console.print(
                f"    [dim]sub-rail:[/dim] {orch.plan.sub_rail.value if orch.plan.sub_rail else '-'}"
            )
            for s in orch.plan.steps:
                tag = "[red]![/red]" if s.destructive else " "
                console.print(f"    {tag} {s.order}. {s.title}")
            console.print(
                f"    [dim]then chains into:[/dim] {orch.plan.chains_into}"
            )
            console.print(
                f"    [dim]proof pending until live:[/dim] {AMLOGIC_UNLOCK_UNPROVEN}"
            )


def _empty_envelope(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
    elif fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


async def _fingerprint_board_type(miner: Miner, password: str | None) -> tuple[str, str, str]:
    """Best-effort SSH fingerprint → (board_type, board_variant, model).

    Returns empty strings on any failure — the caller falls back to the
    operator-supplied overrides. Never raises, never blocks the plan.
    """
    try:
        # Imported lazily so the command works (with explicit overrides) even
        # if the SSH/fingerprint stack is unavailable in a given environment.
        from dcent_toolbox.exploits.board_fingerprint import fingerprint_board

        fp = await fingerprint_board(miner, password=password)
        return fp.board_type.value, fp.board_variant, fp.miner_model
    except Exception:
        return "", "", ""


def _build_live_seams(password: Optional[str]) -> tuple[FwDateReader, UnsignedUploadProbe]:
    """Build the REAL live wire seams for a post-burn re-fingerprint.

    Only reached on the genuine ``--live-burn`` operator path. Tests never call
    this — they monkeypatch :func:`_build_live_seams` (or
    :func:`execute_amlogic_unlock`) so no transport is contacted. Both seams are
    best-effort and fail-closed (return ``None`` / ``False`` on any error), so a
    probe failure can never be mistaken for a verified unlock.
    """

    async def read_fw_date(ip: str) -> Optional[date]:
        try:
            from dcent_toolbox.core.miner import Miner as _Miner
            from dcent_toolbox.exploits.board_fingerprint import fingerprint_board

            fp = await fingerprint_board(_Miner(ip=ip), password=password)
            raw = getattr(fp, "stock_fw_date", None) or getattr(fp, "fw_date", None)
            if isinstance(raw, date):
                return raw
            if isinstance(raw, str):
                return _parse_fw_date(raw)
            return None
        except Exception:
            return None

    async def probe_unsigned_upload(ip: str) -> bool:
        # A genuinely-unlocked pre-lock stock unit accepts an unsigned upload at
        # upgrade.cgi. This is a LIVE wire probe; on this default path it stays
        # conservative (returns False) so it never fabricates an unlock — the
        # operator supplies a real probe in a live run, or verifies manually.
        # (Implementing a non-destructive upgrade.cgi accept-probe is a separate
        # live-validation deliverable; see SSH-ENABLE-OTA-INSTALL-FINDINGS P2-C.)
        return False

    return read_fw_date, probe_unsigned_upload


_EXEC_FIELDNAMES = (
    "ip",
    "state",
    "proof_ladder_state",
    "device_contact",
    "unlocked",
    "pre_burn_code",
    "burn_code",
    "verify_code",
    "detail",
)


def _exec_row(ex: AmlogicUnlockExecution) -> dict[str, object]:
    return {
        "ip": ex.ip,
        "state": ex.state.value,
        "proof_ladder_state": ex.proof_ladder_state,
        "device_contact": ex.device_contact,
        "unlocked": ex.unlocked,
        "pre_burn_code": ex.pre_burn.code.value if ex.pre_burn else "",
        "burn_code": ex.burn.code.value if ex.burn else "",
        "verify_code": ex.verification.code.value if ex.verification else "",
        "detail": ex.detail,
    }


def _run_live_burn(
    console: Console,
    orchs: list[AmlogicUnlockOrchestration],
    *,
    fmt: str,
    structured: bool,
    recovery_image_date: date | None,
    password: Optional[str],
) -> None:
    """Drive the live OTG burn + verify for each cleared orchestration.

    Tests monkeypatch :func:`_build_live_seams` (or
    :func:`execute_amlogic_unlock`) so no real transport / subprocess runs.
    """
    read_fw_date, probe_unsigned_upload = _build_live_seams(password)

    async def exec_all() -> list[AmlogicUnlockExecution]:
        out: list[AmlogicUnlockExecution] = []
        for orch in orchs:
            out.append(
                await execute_amlogic_unlock(
                    orch,
                    recovery_image_date=recovery_image_date,
                    confirm=True,
                    read_fw_date=read_fw_date,
                    probe_unsigned_upload=probe_unsigned_upload,
                )
            )
        return out

    execs = asyncio.run(exec_all())

    if fmt == "json":
        print(json.dumps({"results": [e.to_dict() for e in execs]}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_EXEC_FIELDNAMES)
        writer.writeheader()
        writer.writerows(_exec_row(e) for e in execs)
        print(out.getvalue().rstrip())
        return

    for ex in execs:
        if ex.state is ExecuteState.UNLOCK_VERIFIED:
            console.print(f"  {ex.ip}: [green]unlock_verified[/green] - {ex.detail}")
        elif ex.state is ExecuteState.REFUSED_PRE_BURN:
            console.print(f"  {ex.ip}: [red]refused_pre_burn[/red] - {ex.detail}")
        elif ex.state is ExecuteState.BURN_OK_UNLOCK_UNVERIFIED:
            console.print(
                f"  {ex.ip}: [yellow]burn_ok_unlock_unverified[/yellow] - {ex.detail}"
            )
        else:
            console.print(f"  {ex.ip}: [red]{ex.state.value}[/red] - {ex.detail}")
        if ex.burn:
            console.print(f"    [dim]burn:[/dim] {ex.burn.code.value} - {ex.burn.detail}")
        if ex.verification:
            console.print(
                f"    [dim]verify:[/dim] {ex.verification.code.value} - "
                f"{ex.verification.detail}"
            )

    verified = sum(1 for e in execs if e.unlocked)
    console.print(
        f"\n[bold]{verified}/{len(execs)} unit(s) live-verified unlocked.[/bold] "
        "A verified unlock is NOT a DCENT_OS install — chain into the "
        "rootfs-window writer separately to land DCENT_OS."
    )


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = bool(getattr(args, "dry_run", False))
    yes = bool(getattr(args, "yes", False))
    live_burn = bool(getattr(args, "live_burn", False))
    recovery_image_date = _parse_fw_date(getattr(args, "recovery_image_date", ""))
    password = getattr(args, "password", None)

    miners = get_targets(args)
    if not miners:
        if structured:
            _empty_envelope(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    recovery_image = getattr(args, "recovery_image", "") or ""
    recovery_model = getattr(args, "recovery_model", "") or ""
    expected_sha256 = getattr(args, "expected_sha256", None)
    no_image_magic = bool(getattr(args, "no_image_magic", False))
    board_type_override = (getattr(args, "board_type", "") or "").strip()
    board_variant = (getattr(args, "board_variant", "") or "").strip()
    model = (getattr(args, "model", "") or "").strip()
    firmware = (getattr(args, "firmware", "stock") or "stock").strip()
    fw_date = _parse_fw_date(getattr(args, "fw_date", ""))
    micro_usb_present = not bool(getattr(args, "no_micro_usb", False))

    # confirm is acknowledged only when the operator passed --yes for a real
    # (non-dry-run) build. --yes only flips the confirmation state; it does NOT
    # drive the live USB burn (that is the operator's separate step).
    confirm = yes and not dry_run

    async def build_one(miner: Miner) -> AmlogicUnlockOrchestration:
        # Resolve the board fingerprint. Explicit override wins; otherwise try
        # SSH (locked stock units usually have none → falls back to "").
        bt, bv, mdl = board_type_override, board_variant, model
        if not bt:
            sshed_bt, sshed_bv, sshed_mdl = await _fingerprint_board_type(
                miner, password
            )
            bt = sshed_bt or bt
            bv = bv or sshed_bv
            mdl = mdl or sshed_mdl

        return orchestrate_amlogic_unlock(
            ip=miner.ip,
            board_type=bt,
            firmware=firmware,
            board_variant=bv,
            miner_model=mdl,
            stock_fw_date=fw_date,
            micro_usb_present=micro_usb_present,
            recovery_image_path=recovery_image,
            recovery_image_model=recovery_model,
            expected_image_sha256=expected_sha256,
            confirm=confirm,
            require_image_magic=not no_image_magic,
        )

    async def build_all() -> list[AmlogicUnlockOrchestration]:
        return [await build_one(m) for m in miners]

    orchs = asyncio.run(build_all())

    # --- LIVE BURN BRANCH (operator --yes + --live-burn; crosses the boundary)
    if live_burn and yes and not dry_run:
        _run_live_burn(
            console, orchs, fmt=fmt, structured=structured,
            recovery_image_date=recovery_image_date, password=password,
        )
        return

    # show the step list only on dry-run / confirmation in table mode (not in
    # structured output, which carries the full plan in JSON already).
    show_plan = not structured
    _print_rows(console, orchs, fmt=fmt, show_plan=show_plan)

    if structured:
        return

    if live_burn and not yes:
        console.print(
            "\n[red]--live-burn requires --yes.[/red] Refusing to drive a "
            "destructive USB-OTG burn without explicit acknowledgement."
        )
        return

    if dry_run:
        console.print(
            "\n[yellow]Plan only.[/yellow] No board was contacted for an "
            "unlock and no burn was built. Rerun with --yes (and a valid "
            "--recovery-image) to acknowledge the destructive plan."
        )
    elif not yes:
        console.print(
            "\n[yellow]Execution requires --yes after reviewing the plan.[/yellow] "
            "amlogic-unlock is DESTRUCTIVE (downgrades stock firmware over USB-OTG)."
        )
    else:
        ready = sum(1 for o in orchs if o.ready_to_execute)
        console.print(
            f"\n[bold]{ready}/{len(orchs)} plan(s) acknowledged + dry_run_ready.[/bold] "
            "The actual USB-OTG burn is a separate operator step at the "
            "live-execution boundary (board in USB-OTG/maskrom mode + the "
            "Amlogic burn tool). Add [bold]--live-burn[/bold] (with "
            "--recovery-image-date) to drive it now."
        )


__all__ = ["register", "run"]
