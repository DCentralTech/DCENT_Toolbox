# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""verify-mining command — Phase 4H post-install mining proof.

Polls /tmp/s99verify.json + /var/lib/dcentrald/state.json on the target
miner, parses them with ``dcent_toolbox.core.verifier``, and reports:

  * chain enum within 60s   (V7 floor)
  * first nonce within 120s (V9 budget)
  * first share within 180s (V10 budget)

Overall status: proven / partial / failed / unverifiable.

Read-only. Never reboots, never re-flashes, never restarts dcentrald.
Use this after ``dcent install`` to certify the install actually
produces hashrate, not just a live PID + HTTP socket.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from typing import Optional

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.device_capabilities import (
    DeviceObservation,
    observations_from_mapping,
    observations_from_miner,
)
from dcent_toolbox.core.verify_admission import (
    VERIFY_STATUS_BLOCKED,
    VerifyAdmission,
    plan_verify_admission,
)
from dcent_toolbox.core.verifier import (
    DEFAULT_CHAIN_ENUM_BUDGET_S,
    DEFAULT_FIRST_NONCE_BUDGET_S,
    DEFAULT_FIRST_SHARE_BUDGET_S,
    MiningProofStatus,
    MiningProofVerification,
    next_action,
    status_emoji,
    status_explanation,
    verify_mining_proof,
)
from dcent_toolbox.transport.ssh import ssh_command


STATE_JSON_PATH = "/var/lib/dcentrald/state.json"
S99VERIFY_JSON_PATH = "/tmp/s99verify.json"

# Tests replace this to avoid live detect. Production uses detect_firmware.
_observe_live_target = None


def _is_live_verify_target(args: argparse.Namespace) -> bool:
    """True for `dcent verify-mining <ip>` with no local facts/fixtures."""

    ip = str(getattr(args, "target", None) or "").strip()
    if not ip:
        return False
    if str(getattr(args, "from_facts", None) or "").strip():
        return False
    if getattr(args, "state_json", None) or getattr(args, "s99verify_json", None):
        return False
    return True


async def observe_live_verify_target(ip: str) -> DeviceObservation:
    """Read-only identity for live verify-mining. Never invents a board."""

    target = (ip or "").strip()
    hook = _observe_live_target
    if hook is not None:
        got = hook(target)
        if asyncio.iscoroutine(got):
            got = await got
        if isinstance(got, DeviceObservation):
            return got
        if got is None:
            return observations_from_mapping({"ip": target})
        return observations_from_miner(got)
    try:
        from dcent_toolbox.core.detector import detect_firmware

        miner = await detect_firmware(Miner(ip=target))
        return observations_from_miner(miner)
    except Exception:
        return observations_from_mapping({"ip": target})


def _emit_admission(admit: VerifyAdmission, console: Console, fmt: str) -> None:
    payload = admit.to_dict()
    if fmt == "json":
        print(json.dumps(payload, indent=2))
        return
    console.print(f"Verify: {admit.status}")
    console.print(admit.reason)


def _verification_from_admission(admit: VerifyAdmission) -> MiningProofVerification:
    return MiningProofVerification(
        status=MiningProofStatus.UNVERIFIABLE,
        board_target=admit.board_target,
        parse_errors=[admit.reason],
    )


async def admit_live_verify_args(args: argparse.Namespace) -> VerifyAdmission | None:
    """Admission for the live IP path. None when this is not a live target."""

    cached = getattr(args, "_verify_admission", None)
    if isinstance(cached, VerifyAdmission):
        return cached
    if not _is_live_verify_target(args):
        return None
    obs = await observe_live_verify_target(str(args.target))
    admit = plan_verify_admission(obs)
    args._verify_admission = admit
    return admit


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "verify-mining",
        help="Post-install mining-proof verifier (chain enum / first nonce / first share)",
        description=(
            "Read /tmp/s99verify.json + /var/lib/dcentrald/state.json from the "
            "target miner and verify three time budgets: chain enum within 60s, "
            "first nonce within 120s, first accepted share within 180s. Read-only; "
            "never reboots or restarts dcentrald. Use after 'dcent install' to "
            "certify the install produces hashrate (not just a live PID + HTTP "
            "socket)."
        ),
    )
    p.add_argument("target", nargs="?", default=None, help="Target miner IP (single host).")
    p.add_argument(
        "--from-facts",
        metavar="PATH",
        default=None,
        help="Local identity facts JSON. Admission-only; no SSH when blocked.",
    )
    p.add_argument(
        "--wait",
        type=int,
        default=0,
        help=(
            "Poll the on-miner JSON for up to N seconds before classifying. "
            "Useful when the install just rebooted and S99verify is still "
            "running (default 0: read once)."
        ),
    )
    p.add_argument(
        "--password",
        default=None,
        help="SSH password (defaults to firmware credential cycling)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="SSH per-command timeout (s)",
    )
    p.add_argument(
        "--state-json",
        default=None,
        help=(
            "Local path to a state.json fixture; skips SSH fetch. Used by the "
            "CI regression slice (Phase 4G) for offline replay."
        ),
    )
    p.add_argument(
        "--s99verify-json",
        default=None,
        help=(
            "Local path to a s99verify.json fixture; skips SSH fetch. "
            "Optional; verifier degrades gracefully when only state.json "
            "is supplied."
        ),
    )
    p.add_argument(
        "--chain-enum-budget-s",
        type=int,
        default=DEFAULT_CHAIN_ENUM_BUDGET_S,
        help=f"Chain enum budget seconds (default {DEFAULT_CHAIN_ENUM_BUDGET_S})",
    )
    p.add_argument(
        "--first-nonce-budget-s",
        type=int,
        default=DEFAULT_FIRST_NONCE_BUDGET_S,
        help=f"First-nonce budget seconds (default {DEFAULT_FIRST_NONCE_BUDGET_S})",
    )
    p.add_argument(
        "--first-share-budget-s",
        type=int,
        default=DEFAULT_FIRST_SHARE_BUDGET_S,
        help=f"First-share budget seconds (default {DEFAULT_FIRST_SHARE_BUDGET_S})",
    )
    p.add_argument(
        "--partial-yield-floor",
        type=int,
        default=None,
        help=(
            "Override the per-family chain-yield floor. Defaults: am1=60, "
            "am2=22, am3-bb=3 chains, am3-aml=80, cv1835=50."
        ),
    )
    p.set_defaults(func=run)


async def _fetch_remote_text(
    ip: str,
    user: str,
    password: str,
    remote_path: str,
    timeout: float,
) -> Optional[str]:
    """Return the contents of a remote file via SSH, or None on error."""
    cmd = f"cat {remote_path} 2>/dev/null"
    try:
        out = await ssh_command(ip, user, password, cmd, timeout=timeout)
    except Exception:
        return None
    if not out or not out.strip():
        return None
    return out


async def _gather_artifacts(
    ip: str,
    password: Optional[str],
    timeout: float,
) -> tuple[Optional[str], Optional[str], list[str]]:
    """SSH-fetch state.json + s99verify.json. Returns
    (state_text, s99verify_text, parse_errors)."""
    errors: list[str] = []
    # We don't actually know the firmware type — use a Miner with
    # firmware=None so credential cycling tries every default.
    fake_miner = Miner(ip=ip)
    state_text: Optional[str] = None
    s99verify_text: Optional[str] = None
    for user, pwd in get_credentials(fake_miner.firmware, password=password):
        state_text = await _fetch_remote_text(
            ip, user, pwd, STATE_JSON_PATH, timeout
        )
        if state_text is None:
            # try next credential
            continue
        s99verify_text = await _fetch_remote_text(
            ip, user, pwd, S99VERIFY_JSON_PATH, timeout
        )
        break
    if state_text is None:
        errors.append(
            f"could not fetch {STATE_JSON_PATH} from {ip} (auth or path missing)"
        )
    return state_text, s99verify_text, errors


def _load_local_text(path: str) -> tuple[Optional[str], Optional[str]]:
    """Read a local file, returning (text, err). err is non-None on
    failure."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read(), None
    except OSError as exc:
        return None, str(exc)


def _print_table(
    console: Console, ip: str, verification: MiningProofVerification
) -> None:
    """Human-readable table render."""
    table = Table(
        title=(
            f"Mining-proof verification — {ip} — "
            f"{status_emoji(verification.status)} {verification.status.value}"
        )
    )
    table.add_column("Check", style="bold")
    table.add_column("Outcome")
    table.add_column("Detail")
    for c in verification.checks:
        outcome_str = c.outcome.value
        if c.outcome.value == "pass":
            outcome_str = "[green]pass[/green]"
        elif c.outcome.value in ("fail", "timeout"):
            outcome_str = f"[red]{c.outcome.value}[/red]"
        elif c.outcome.value == "unverifiable":
            outcome_str = f"[yellow]{c.outcome.value}[/yellow]"
        table.add_row(c.name, outcome_str, c.detail)
    console.print(table)
    if verification.v14_failures:
        console.print(
            f"S99verify V1..V14 failures: {', '.join(verification.v14_failures)}"
        )
    for err in verification.parse_errors:
        console.print(f"[red]parse:[/red] {err}")
    color = {
        MiningProofStatus.PROVEN: "green",
        MiningProofStatus.PARTIAL: "yellow",
        MiningProofStatus.FAILED: "red",
        MiningProofStatus.UNVERIFIABLE: "magenta",
    }[verification.status]
    console.print(
        f"[bold {color}]meaning:[/bold {color}] "
        f"{status_explanation(verification)}"
    )
    console.print(f"[bold]next_action:[/bold] {next_action(verification)}")


def _emit_json(ip: str, verification: MiningProofVerification) -> None:
    envelope = {
        "target": ip,
        "verification": verification.to_dict(),
    }
    print(json.dumps(envelope, indent=2))


def _exit_code(verification: MiningProofVerification) -> int:
    """Map mining-proof status to a process exit code.

    PROVEN       -> 0
    PARTIAL      -> 0 (mining works; the V11/V12/V13/V14 fail-closed
                       events are separate alerts, not blocking)
    FAILED       -> 1
    UNVERIFIABLE -> 2 (operator should investigate the artifact, not
                       the hardware)
    """
    if verification.status in (
        MiningProofStatus.PROVEN,
        MiningProofStatus.PARTIAL,
    ):
        return 0
    if verification.status == MiningProofStatus.FAILED:
        return 1
    return 2


async def _verify_once(
    args: argparse.Namespace,
) -> MiningProofVerification:
    admit = await admit_live_verify_args(args)
    if admit is not None and (
        admit.status == VERIFY_STATUS_BLOCKED or not admit.mining_proof_allowed
    ):
        return _verification_from_admission(admit)

    state_text: Optional[str] = None
    s99verify_text: Optional[str] = None
    parse_errors: list[str] = []

    if args.state_json:
        text, err = _load_local_text(args.state_json)
        if err:
            parse_errors.append(f"--state-json: {err}")
        state_text = text
    if args.s99verify_json:
        text, err = _load_local_text(args.s99verify_json)
        if err:
            parse_errors.append(f"--s99verify-json: {err}")
        s99verify_text = text

    if state_text is None and not args.state_json:
        # No offline override — fetch over SSH.
        state_text, s99verify_text, fetch_errs = await _gather_artifacts(
            args.target, args.password, args.timeout
        )
        parse_errors.extend(fetch_errs)

    verification = verify_mining_proof(
        state_text,
        s99verify_text,
        state_json_path=args.state_json or STATE_JSON_PATH,
        s99verify_json_path=args.s99verify_json or S99VERIFY_JSON_PATH,
        chain_enum_budget_s=args.chain_enum_budget_s,
        first_nonce_budget_s=args.first_nonce_budget_s,
        first_share_budget_s=args.first_share_budget_s,
        partial_yield_floor=args.partial_yield_floor,
    )
    # Surface any prior fetch errors via the envelope's parse_errors.
    for err in parse_errors:
        if err not in verification.parse_errors:
            verification.parse_errors.append(err)
    return verification


async def _verify_with_wait(args: argparse.Namespace) -> MiningProofVerification:
    deadline = time.monotonic() + max(args.wait, 0)
    last: Optional[MiningProofVerification] = None
    while True:
        verification = await _verify_once(args)
        last = verification
        if verification.status == MiningProofStatus.PROVEN:
            return verification
        admit = getattr(args, "_verify_admission", None)
        if (
            isinstance(admit, VerifyAdmission)
            and (admit.status == VERIFY_STATUS_BLOCKED or not admit.mining_proof_allowed)
        ):
            return verification
        if time.monotonic() >= deadline:
            return verification
        await asyncio.sleep(5.0)


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    if fmt == "csv":
        # Refuse before live detect/admission so `--csv` stays a documented
        # error and tests never port-scan a dummy IP.
        print(
            "csv unsupported for a single-host mining-proof report — use --json",
            file=sys.stderr,
        )
        sys.exit(2)
    facts = (getattr(args, "from_facts", None) or "").strip()
    if facts:
        from dcent_toolbox.core.device_capabilities import load_observations_from_path

        obs = load_observations_from_path(facts)
        admit = plan_verify_admission(obs)
        if admit.status == VERIFY_STATUS_BLOCKED or not admit.mining_proof_allowed:
            _emit_admission(admit, console, fmt)
            return

    if _is_live_verify_target(args):
        admit = asyncio.run(admit_live_verify_args(args))
        if admit is not None and (
            admit.status == VERIFY_STATUS_BLOCKED or not admit.mining_proof_allowed
        ):
            _emit_admission(admit, console, fmt)
            return

    if not facts and not getattr(args, "target", None) and not getattr(
        args, "state_json", None
    ):
        msg = "Add a target IP or --from-facts <file.json>."
        if fmt == "json":
            print(json.dumps({"error": "missing_identity", "message": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return

    try:
        verification = asyncio.run(_verify_with_wait(args))
    except KeyboardInterrupt:
        sys.exit(130)

    if fmt == "json":
        _emit_json(args.target, verification)
    else:
        _print_table(console, args.target, verification)

    sys.exit(_exit_code(verification))
