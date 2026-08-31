# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent install --from-stock`` CLI surface (STOCK_ONRAMP_BLUEPRINT S1-S9).

Argument registration + operator-facing handler for the stock on-ramp
pipeline in :mod:`dcent_toolbox.core.stock_onramp`. Conventions follow the
existing install command exactly:

* **Plan-first / dry-run default-true** — without ``--yes`` the command
  ONLY renders a plan (S2 read-only fingerprint probes + the C0 signed
  artifact gate + the S3 plan). No configuration write, no staging, no
  persistent write ever happens without ``--yes``.
* **C4 separate authorization** — a persistent-storage (NAND-class) write
  additionally requires the explicit ``--c4-authorization <token>`` issued
  with the rendered plan; the run's ``--yes`` never covers C4.
* **Refusal honesty** — states use the proof-ladder vocabulary; the C4
  write handoff is deferred to the per-platform artifacts lane and the
  output says so rather than claiming success.

Terminology: operator-facing strings use the unlock/enabler vocabulary
(2026-08-25 terminology rule).
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from rich.console import Console

from dcent_toolbox.core.stock_onramp import (
    CREDENTIAL_CLASS_A_OPERATOR,
    CREDENTIAL_CLASS_B_KNOWN_DEFAULTS,
    CREDENTIAL_CLASS_C_RECOVERY_ENABLER,
    FROM_STOCK_ARTIFACT_UNSIGNED_WARNING,
    STATE_CONFIRMATION_REQUIRED,
    STATE_DRY_RUN_READY,
    TargetSpec,
    execute_from_stock_run,
    issue_c4_authorization_token,
    plan_from_stock_run,
)
from dcent_toolbox.core.stock_onramp_backup import get_env_backup_manifest_signer

_CREDENTIAL_CLASS_CHOICES = (
    CREDENTIAL_CLASS_A_OPERATOR,
    CREDENTIAL_CLASS_B_KNOWN_DEFAULTS,
    CREDENTIAL_CLASS_C_RECOVERY_ENABLER,
)


def register_from_stock_arguments(p: argparse.ArgumentParser) -> None:
    """Register the --from-stock flag group on the install subparser."""
    p.add_argument(
        "--from-stock",
        action="store_true",
        help=(
            "Stock on-ramp: install DCENT_OS onto a miner still running "
            "stock Bitmain firmware over the operator's LAN. Plan-first: "
            "without --yes only the read-only fingerprint + signed-artifact "
            "gate + plan render run. A persistent (NAND-class) write "
            "additionally requires the separate --c4-authorization token "
            "issued with the plan."
        ),
    )
    p.add_argument(
        "--credential-class",
        choices=_CREDENTIAL_CLASS_CHOICES,
        default=CREDENTIAL_CLASS_A_OPERATOR,
        help=(
            "S6 credential path: A operator credentials (default; no "
            "unlock needed at all), B known-defaults (D-Central-owned "
            "units with --owned-unit only), C recovery enabler (refused "
            "stub in this build — UART/SD physical lanes are the route "
            "for lost-credential owned units)."
        ),
    )
    p.add_argument(
        "--owned-unit",
        action="store_true",
        help=(
            "Ownership attestation (required for credential class B/C): "
            "the unit is D-Central-owned/controlled and the operator "
            "authorizes default/recovery credential use on it."
        ),
    )
    p.add_argument(
        "--c4-authorization",
        metavar="TOKEN",
        default=None,
        help=(
            "SEPARATE explicit authorization for the C4 persistent-storage "
            "write class. Issued with the rendered plan; never covered by "
            "--yes; absent from every default path."
        ),
    )
    p.add_argument(
        "--from-stock-ledger-dir",
        metavar="DIR",
        default=None,
        help=(
            "Operator-side ledger directory for the backup-manifest copy "
            "(revert-custody dual custody, section 2.5)."
        ),
    )
    p.add_argument(
        "--ssh-user",
        metavar="USER",
        default=None,
        help="Operator SSH username for the target (credential class A).",
    )
    p.add_argument(
        "--ssh-password",
        metavar="PASSWORD",
        default=None,
        help=(
            "Operator SSH password for the target (credential class A). "
            "Prefer a shell prompt over a persisted flag where possible; "
            "never echoed back in any output."
        ),
    )


def _envelope(
    *,
    success: bool,
    mode: str,
    state: str,
    proof_ladder_state: str,
    detail: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "success": success,
        "mode": mode,
        "state": state,
        "proof_ladder_state": proof_ladder_state,
        "detail": detail,
        "device_contact": mode,
    }
    if extra:
        payload.update(extra)
    return payload


def handle_from_stock(args: argparse.Namespace, console: Console, fmt: str) -> None:
    """Wire the from-stock stages behind the toolbox gate conventions."""
    targets: list[str] = [str(t) for t in (getattr(args, "targets", None) or [])]
    artifact_dir = (getattr(args, "firmware", None) or "").strip()
    credential_class = getattr(args, "credential_class", CREDENTIAL_CLASS_A_OPERATOR)
    owned_unit = bool(getattr(args, "owned_unit", False))
    c4_token = getattr(args, "c4_authorization", None)
    dry_run = bool(getattr(args, "dry_run", False))
    confirmed = bool(getattr(args, "yes", False)) and not dry_run

    def _emit(payload: dict[str, Any]) -> None:
        if fmt == "json":
            print(json.dumps(payload, indent=2, sort_keys=True))
        elif fmt == "csv":
            keys = ["success", "mode", "state", "proof_ladder_state", "detail"]
            print(",".join(keys))
            print(",".join(str(payload.get(k, "")).replace(",", ";") for k in keys))
        else:
            color = "green" if payload.get("success") else "yellow"
            console.print(
                f"[{color}]from-stock {payload.get('state')}"
                f"[/{color}]: {payload.get('detail')}"
            )
            for key in ("fingerprint", "plan"):
                block = payload.get(key)
                if isinstance(block, dict):
                    console.print_json(json.dumps(block, sort_keys=True))

    if not targets or len(targets) != 1:
        _emit(
            _envelope(
                success=False,
                mode="none",
                state="input_error",
                proof_ladder_state="not_started",
                detail=(
                    "--from-stock takes exactly one target host in this "
                    "tranche (single-unit, per-action operator authorization)"
                ),
            )
        )
        return
    if not artifact_dir:
        _emit(
            _envelope(
                success=False,
                mode="none",
                state="input_error",
                proof_ladder_state="not_started",
                detail=(
                    "--from-stock requires -f <artifact-dir> pointing at the "
                    "local signed DCENT artifact bundle (MANIFEST.json + "
                    "MANIFEST.sig + release_ed25519.pub + payloads); nothing "
                    "is ever downloaded"
                ),
            )
        )
        return

    host = targets[0]
    target = TargetSpec(
        host=host,
        ssh_user=getattr(args, "ssh_user", None),
        ssh_password=getattr(args, "ssh_password", None),
    )

    # The live transport is the ONLY path that can open a socket; it is
    # constructed here (operator-invoked command) and used for the S2
    # read-only probes in plan mode, mirroring `install --dry-run`.
    from dcent_toolbox.core.stock_onramp import LiveStockTransport

    transport = LiveStockTransport(target)

    result = plan_from_stock_run(
        transport=transport,
        artifact_dir=artifact_dir,
        credential_class=credential_class,
        owned_unit_attestation=owned_unit,
        evidence_gap_ack=getattr(args, "acknowledge_evidence_gap", None),
    )

    if result.state in (STATE_DRY_RUN_READY, STATE_CONFIRMATION_REQUIRED):
        # Issue the C4 token WITH the plan so the operator can grant it
        # explicitly — it is never auto-attached to the plan object.
        if result.plan is not None:
            c4_token_issued = issue_c4_authorization_token(result.plan)
        else:  # pragma: no cover - plan always present in these states
            c4_token_issued = ""
        if not confirmed or result.proof_ladder_state != STATE_DRY_RUN_READY:
            _emit(
                _envelope(
                    success=result.state == STATE_DRY_RUN_READY,
                    mode="plan",
                    state=result.state,
                    proof_ladder_state=result.proof_ladder_state,
                    detail=result.detail,
                    extra={
                        "fingerprint": (
                            result.fingerprint.to_json_dict()
                            if result.fingerprint
                            else None
                        ),
                        "plan": result.plan.to_json_dict() if result.plan else None,
                        "c4_authorization_required": True,
                        "c4_authorization_token_issued": c4_token_issued,
                        "next_action": (
                            "review the plan; re-run with --yes (and, for the "
                            "C4 persistent-write class only, --c4-authorization "
                            "<token>) to execute"
                        ),
                    },
                )
            )
            return
        # --yes given and the plan is dry_run_ready → gated execute path.
        exec_result = execute_from_stock_run(
            result.plan,
            transport=transport,
            confirmed=confirmed,
            c4_authorization=c4_token,
            manifest_signer=get_env_backup_manifest_signer(),
        )
        success = exec_result.proof_ladder_state in (STATE_DRY_RUN_READY,)
        _emit(
            _envelope(
                success=success,
                mode="execute",
                state=exec_result.state,
                proof_ladder_state=exec_result.proof_ladder_state,
                detail=exec_result.detail,
                extra={
                    "fingerprint": (
                        exec_result.fingerprint.to_json_dict()
                        if exec_result.fingerprint
                        else None
                    ),
                    "plan": exec_result.plan.to_json_dict() if exec_result.plan else None,
                    "quiesce": (
                        exec_result.quiesce.to_json_dict()
                        if exec_result.quiesce
                        else None
                    ),
                    "auth": exec_result.auth.to_json_dict() if exec_result.auth else None,
                    "contact_classes_performed": exec_result.contact_classes_performed,
                    "unsigned_artifact_warning": (
                        FROM_STOCK_ARTIFACT_UNSIGNED_WARNING
                        if exec_result.state == STATE_CONFIRMATION_REQUIRED
                        and "lab" in exec_result.detail
                        else None
                    ),
                },
            )
        )
        return

    _emit(
        _envelope(
            success=False,
            mode="plan",
            state=result.state,
            proof_ladder_state=result.proof_ladder_state,
            detail=result.detail,
            extra={
                "fingerprint": (
                    result.fingerprint.to_json_dict() if result.fingerprint else None
                ),
            },
        )
    )


__all__ = ["handle_from_stock", "register_from_stock_arguments"]
