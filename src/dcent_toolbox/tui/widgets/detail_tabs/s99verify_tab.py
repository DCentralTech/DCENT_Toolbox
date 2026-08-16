# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab 8 — S99verify V1-V14 panel.

Tab refresh is plan-only (no silent SSH). Live read of
``/tmp/s99verify.json`` happens only after Y / ProofLadderConfirm via
the ``s99verify-fetch`` tool. Parses the schema-v2 contract produced
by the on-miner Phase 4A S99verify init script, and renders:

* Status line — target IP + last-mining-proof timestamp + verdict
  (color-coded PROVEN / PARTIAL / FAILED / UNVERIFIABLE).
* V1-V14 list as a DataTable — V<N> | name | status | evidence (short).
* Footer — per-budget timing: chain enum (target ≤60s, actual), first
  nonce (target ≤120s, actual), first share (target ≤180s, actual).
* Refresh action — ``r`` keybind (scoped to this tab; does NOT trigger
  fleet rescan).
* Empty state — "No mining proof on file. Run
  ``dcent verify-mining <ip> --wait 180`` to capture." when no file is
  present yet.

Schema-v2 canonical fields:

* ``version`` — 1 or 2 (we accept either).
* ``board_family`` / ``board_target`` / ``platform``.
* ``verdict`` (when present) — PROVEN / PARTIAL / FAILED / UNVERIFIABLE.
  Otherwise we synthesize from per-check pass/fail counts and timing.
* ``checks`` — list. Tolerated shapes:

      [{"id": "V1", "name": "ssh-reachable", "status": "PASS",
        "evidence": "Dropbear listening"}]

  AND the actual on-miner emitter (Phase 4A canonical):

      [{"id": "V1", "passed": true, "detail": "..."}]

  Both are mapped to a single internal :class:`_Check` record.

* ``timing`` — ``{chain_enum_s, first_nonce_s, first_share_s}``.
  Tolerates synonym keys observed in older artifacts
  (``chain_enum_seconds``, etc.).

Live fetch uses ``s99verify-fetch`` (one-shot cat, not the 180s
``verify-mining`` wait). Bounded retry: 2 attempts, 2 s timeout each
on the authorized path only.

Honors ``--no-fx`` and per-tab activation lazy-load contract from
:class:`DetailTab`.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.widgets import DataTable, Static

from .base import DetailTab


_LOG = logging.getLogger(__name__)


# --- contract constants ----------------------------------------------------

# Phase 4H budgets — match dcent_toolbox.core.verifier.DEFAULT_*_BUDGET_S.
DEFAULT_CHAIN_ENUM_BUDGET_S: int = 60
DEFAULT_FIRST_NONCE_BUDGET_S: int = 120
DEFAULT_FIRST_SHARE_BUDGET_S: int = 180

# Per-SSH-attempt timeout. Two attempts back-to-back, per task spec.
DEFAULT_SSH_TIMEOUT_S: float = 2.0
DEFAULT_SSH_RETRIES: int = 2

# Remote path of the S99verify artifact (Phase 4A canonical).
S99VERIFY_JSON_REMOTE_PATH: str = "/tmp/s99verify.json"

# Verdict color map for the status line.
_VERDICT_COLOR = {
    "proven": "green",
    "partial": "yellow",
    "failed": "red",
    "unverifiable": "magenta",
}


# --- internal record types -------------------------------------------------


@dataclass
class _Check:
    """Normalized V1..V14 record after parsing either schema shape."""

    cid: str  # "V1" .. "V14"
    name: str  # short human-readable name (e.g. "ssh-reachable")
    status: str  # "PASS" / "FAIL" / "PENDING" / "SKIPPED" / "UNKNOWN"
    evidence: str  # short detail string

    @property
    def status_markup(self) -> str:
        s = (self.status or "").upper()
        if s == "PASS":
            return "[green]PASS[/green]"
        if s == "FAIL":
            return "[red]FAIL[/red]"
        if s == "PENDING":
            return "[yellow]PENDING[/yellow]"
        if s == "SKIPPED":
            return "[dim]SKIPPED[/dim]"
        return f"[dim]{s or '?'}[/dim]"


# --- public widget ---------------------------------------------------------


class S99VerifyTab(DetailTab):
    """V1-V14 cold-boot proof matrix viewer."""

    BINDINGS = [
        # Tab-scoped refresh. Does NOT trigger any fleet rescan.
        Binding("r", "refresh_now", "Refresh", show=False),
        Binding("y", "fetch_live", "Fetch live proof", show=False),
    ]

    DEFAULT_CSS = ""

    def __init__(
        self,
        ip: str,
        *,
        run_tool=None,
        ssh_fetch: Optional[Callable[[str, float, int], Awaitable[Optional[str]]]] = None,
        ssh_timeout_s: float = DEFAULT_SSH_TIMEOUT_S,
        ssh_retries: int = DEFAULT_SSH_RETRIES,
        password: Optional[str] = None,
        chain_enum_budget_s: int = DEFAULT_CHAIN_ENUM_BUDGET_S,
        first_nonce_budget_s: int = DEFAULT_FIRST_NONCE_BUDGET_S,
        first_share_budget_s: int = DEFAULT_FIRST_SHARE_BUDGET_S,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(ip, run_tool=run_tool, id=id, classes=classes)
        # Injectable SSH fetcher so tests can short-circuit the network.
        self._ssh_fetch = ssh_fetch
        self._ssh_timeout_s = ssh_timeout_s
        self._ssh_retries = max(1, int(ssh_retries))
        self._password = password
        self._chain_enum_budget_s = chain_enum_budget_s
        self._first_nonce_budget_s = first_nonce_budget_s
        self._first_share_budget_s = first_share_budget_s

        # Widget refs filled in compose.
        self._summary: Static | None = None
        self._table: DataTable | None = None
        self._footer: Static | None = None
        # Latest parsed envelope (or None if empty-state).
        self._last_envelope: Optional[dict[str, Any]] = None
        self._last_verdict: str = ""
        self._last_timestamp: str = ""
        self._last_fetch_attempts: int = 0
        self._last_fetch_error: str = ""
        self._live_fetched: bool = False

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose_body(self) -> ComposeResult:
        self._summary = Static(
            "[dim](no s99verify data yet — refresh in progress)[/dim]",
            id=f"s99verify-summary-{self._slug}",
            classes="detail-tab-summary",
        )
        yield self._summary

        self._table = DataTable(
            id=f"s99verify-table-{self._slug}",
            show_cursor=True,
            cursor_type="row",
            zebra_stripes=False,
            classes="detail-tab-body",
        )
        # 4 columns: V<N> | Name | Status | Evidence
        self._table.add_columns("V<N>", "Check", "Status", "Evidence")
        yield self._table

        self._footer = Static(
            "[dim]timing: chain enum —, first nonce —, first share —[/dim]",
            id=f"s99verify-footer-{self._slug}",
            classes="detail-tab-footer",
        )
        yield self._footer

    # ------------------------------------------------------------------
    # Refresh
    # ------------------------------------------------------------------

    async def _do_refresh(self) -> None:
        """Tab refresh is plan-only. Live SSH only after Confirm (Y)."""
        if self._live_fetched and self._last_envelope is not None:
            return
        self._render_plan_gated()

    async def _do_live_fetch(self) -> None:
        """Authorized live path — SSH-reads /tmp/s99verify.json."""
        text, attempts, err = await self._fetch_remote(
            S99VERIFY_JSON_REMOTE_PATH
        )
        self._last_fetch_attempts = attempts
        self._last_fetch_error = err or ""
        self._apply_live_text(text, err)

    def action_fetch_live(self) -> None:
        """Y — ProofLadderConfirm then apply live s99verify into this tab."""
        self.request_authorized_live("s99verify-fetch")

    def _apply_authorized_live(self, name: str, result) -> None:
        if name != "s99verify-fetch":
            return
        if result is None:
            return
        text = extract_s99verify_text(result)
        if not text:
            if self._live_fetched and self._last_envelope is not None:
                return
            contact = getattr(result, "device_contact", None)
            state = str(getattr(result, "proof_ladder_state", "") or "")
            if contact == "none" or state in {"dry_run_ready", "cancelled"}:
                self._render_plan_gated()
                return
            err = None
            rows = getattr(result, "rows", None) or []
            first = rows[0] if rows else {}
            if isinstance(first, dict):
                err = first.get("error") or "file not found or empty"
            self._apply_live_text(None, err)
            return
        self._apply_live_text(text)

    def _apply_live_text(
        self, text: Optional[str], err: Optional[str] = None
    ) -> None:
        if not text:
            if self._live_fetched and self._last_envelope is not None:
                return
            self._render_empty_state(err)
            return
        try:
            envelope = json.loads(text)
        except json.JSONDecodeError as exc:
            _LOG.debug("s99verify.json malformed for %s: %s", self.ip, exc)
            if self._live_fetched and self._last_envelope is not None:
                return
            self._render_parse_error(f"malformed JSON: {exc}")
            return
        if not isinstance(envelope, dict):
            if self._live_fetched and self._last_envelope is not None:
                return
            self._render_parse_error(
                f"not a JSON object (got {type(envelope).__name__})"
            )
            return
        self._live_fetched = True
        self._last_envelope = envelope
        self._render_envelope(envelope)

    def _render_plan_gated(self) -> None:
        if self._summary is not None:
            self._summary.update(
                "[yellow]Live s99verify fetch is plan-gated on this tab.[/yellow] "
                "Press [bold]Y[/bold] to authorise a live read of "
                f"{S99VERIFY_JSON_REMOTE_PATH}."
            )

    async def _fetch_remote(
        self, path: str
    ) -> tuple[Optional[str], int, Optional[str]]:
        """Fetch ``path`` from the target via the shared helper."""
        return await fetch_s99verify_text(
            self.ip,
            path=path,
            password=self._password,
            timeout_s=self._ssh_timeout_s,
            retries=self._ssh_retries,
            ssh_fetch=self._ssh_fetch,
        )

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    def _render_empty_state(self, err: Optional[str]) -> None:
        """Render the empty-state guidance when s99verify.json is
        missing or unreadable."""
        if self._summary is not None:
            note = ""
            if err:
                note = f"\n[dim]last attempt: {err}[/dim]"
            self._summary.update(
                "[bold]── S99verify V1-V14 ──[/bold]   "
                f"target: [bold]{self.ip}[/bold]   "
                "[magenta]verdict: NO PROOF ON FILE[/magenta]\n"
                "No mining proof on file. Run "
                "[bold]dcent verify-mining "
                f"{self.ip} --wait 180[/bold] to capture."
                + note
            )
        if self._table is not None:
            try:
                self._table.clear()
            except Exception:  # noqa: BLE001
                pass
            try:
                self._table.add_row(
                    "—",
                    "(no checks reported)",
                    "[dim]PENDING[/dim]",
                    "S99verify has not run on this target yet",
                )
            except Exception:  # noqa: BLE001
                pass
        if self._footer is not None:
            self._footer.update(
                "[dim]timing: chain enum —, first nonce —, "
                "first share —[/dim]"
            )
        self._last_envelope = None
        self._last_verdict = "unverifiable"
        self._last_timestamp = ""

    def _render_parse_error(self, msg: str) -> None:
        if self._summary is not None:
            self._summary.update(
                "[bold]── S99verify V1-V14 ──[/bold]   "
                f"target: [bold]{self.ip}[/bold]   "
                "[magenta]verdict: UNVERIFIABLE[/magenta]\n"
                f"[red]parse:[/red] {msg}"
            )
        if self._table is not None:
            try:
                self._table.clear()
            except Exception:  # noqa: BLE001
                pass
        if self._footer is not None:
            self._footer.update(
                "[dim]timing: unverifiable[/dim]"
            )
        self._last_envelope = None
        self._last_verdict = "unverifiable"
        self._last_timestamp = ""

    def _render_envelope(self, envelope: dict[str, Any]) -> None:
        checks = parse_checks(envelope)
        verdict = classify_verdict(envelope, checks)
        timestamp = extract_timestamp(envelope)
        board_family = (
            envelope.get("board_family")
            or envelope.get("board_target")
            or envelope.get("platform")
            or ""
        )
        self._last_verdict = verdict
        self._last_timestamp = timestamp or ""

        if self._summary is not None:
            color = _VERDICT_COLOR.get(verdict, "white")
            ts_part = (
                f"   last proof: [bold]{timestamp}[/bold]"
                if timestamp else "   last proof: [dim]—[/dim]"
            )
            fam_part = (
                f"   family: {board_family}"
                if board_family else ""
            )
            n_pass = sum(
                1 for c in checks if (c.status or "").upper() == "PASS"
            )
            n_fail = sum(
                1 for c in checks if (c.status or "").upper() == "FAIL"
            )
            n_total = len(checks)
            self._summary.update(
                "[bold]── S99verify V1-V14 ──[/bold]   "
                f"target: [bold]{self.ip}[/bold]"
                f"   verdict: [{color}]{verdict.upper()}[/{color}]"
                f"{ts_part}{fam_part}\n"
                f"[bold]{n_pass}[/bold] passed / "
                f"[red]{n_fail}[/red] failed / "
                f"{n_total} total"
                "   [dim]press [bold]r[/bold] to refresh[/dim]\n"
                f"[dim]{_verdict_explanation(verdict)}[/dim]"
            )

        if self._table is not None:
            try:
                self._table.clear()
            except Exception:  # noqa: BLE001
                pass
            if not checks:
                try:
                    self._table.add_row(
                        "—",
                        "(no checks reported)",
                        "[yellow]PENDING[/yellow]",
                        "envelope had no recognizable checks list",
                    )
                except Exception:  # noqa: BLE001
                    pass
            else:
                for c in checks:
                    try:
                        self._table.add_row(
                            c.cid,
                            c.name,
                            c.status_markup,
                            (c.evidence or "")[:120],
                        )
                    except Exception:  # noqa: BLE001
                        continue

        if self._footer is not None:
            self._footer.update(self._render_timing_line(envelope))

    def _render_timing_line(self, envelope: dict[str, Any]) -> str:
        timing = extract_timing(envelope)

        def fmt(value: Optional[float], budget: int) -> str:
            if value is None:
                return f"[dim]—[/dim] (target ≤{budget}s)"
            try:
                fval = float(value)
            except (ValueError, TypeError):
                return f"[dim]—[/dim] (target ≤{budget}s)"
            if fval < 0:
                # Clock skew or malformed.
                return (
                    f"[red]{fval:.1f}s[/red] (target ≤{budget}s, "
                    "clock skew)"
                )
            color = "green" if fval <= budget else "red"
            return f"[{color}]{fval:.1f}s[/{color}] (target ≤{budget}s)"

        return (
            "timing: chain enum "
            f"{fmt(timing.get('chain_enum_s'), self._chain_enum_budget_s)}, "
            "first nonce "
            f"{fmt(timing.get('first_nonce_s'), self._first_nonce_budget_s)}, "
            "first share "
            f"{fmt(timing.get('first_share_s'), self._first_share_budget_s)}"
        )

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_refresh_now(self) -> None:
        """``r`` keybind — plan-only refresh. Live SSH is Y / Confirm."""
        try:
            self.run_worker(
                self.refresh_data(),
                exclusive=False,
                name=f"s99verify-refresh-{self._slug}",
            )
        except Exception:  # noqa: BLE001
            return

    # ------------------------------------------------------------------
    # Test helpers / public introspection
    # ------------------------------------------------------------------

    @property
    def verdict(self) -> str:
        """Latest verdict string (lowercase) — useful for tests."""
        return self._last_verdict

    @property
    def envelope(self) -> Optional[dict[str, Any]]:
        return self._last_envelope

    @property
    def fetch_attempts(self) -> int:
        return self._last_fetch_attempts


async def fetch_s99verify_text(
    ip: str,
    *,
    path: str = S99VERIFY_JSON_REMOTE_PATH,
    password: Optional[str] = None,
    timeout_s: float = DEFAULT_SSH_TIMEOUT_S,
    retries: int = DEFAULT_SSH_RETRIES,
    ssh_fetch: Optional[Callable[[str, float, int], Awaitable[Optional[str]]]] = None,
) -> tuple[Optional[str], int, Optional[str]]:
    """SSH-read ``path`` with bounded retry. Used by the tab and the tool.

    Returns ``(text_or_None, attempts_made, last_error_or_None)``.
    """
    attempts = 0
    last_err: Optional[str] = None
    budget = max(1, int(retries))
    for _ in range(budget):
        attempts += 1
        try:
            text = await asyncio.wait_for(
                _fetch_s99verify_once(
                    ip,
                    path=path,
                    password=password,
                    timeout_s=timeout_s,
                    retries=budget,
                    ssh_fetch=ssh_fetch,
                ),
                timeout=timeout_s,
            )
            if text:
                return text, attempts, None
            last_err = "file not found or empty"
        except asyncio.TimeoutError:
            last_err = f"ssh timeout after {timeout_s}s"
        except Exception as exc:  # noqa: BLE001
            last_err = f"ssh error: {exc}"
    return None, attempts, last_err


async def _fetch_s99verify_once(
    ip: str,
    *,
    path: str,
    password: Optional[str],
    timeout_s: float,
    retries: int,
    ssh_fetch: Optional[Callable[[str, float, int], Awaitable[Optional[str]]]],
) -> Optional[str]:
    if ssh_fetch is not None:
        return await ssh_fetch(path, timeout_s, retries)
    try:
        from ....transport.ssh import ssh_command
        from ....core.credentials import get_credentials
        from ....core.miner import Miner
    except Exception as exc:  # noqa: BLE001
        _LOG.debug("transport import failed: %s", exc)
        return None
    fake = Miner(ip=ip)
    cmd = f"cat {path} 2>/dev/null"
    for user, pwd in get_credentials(fake.firmware, password=password):
        try:
            out = await ssh_command(
                ip, user, pwd, cmd,
                timeout=timeout_s,
            )
        except Exception:  # noqa: BLE001
            continue
        if out and out.strip():
            return out
    return None


def extract_s99verify_text(result) -> str:
    """Pull s99verify JSON text from a ToolResult. Empty when plan-gated."""
    if result is None:
        return ""
    contact = getattr(result, "device_contact", None)
    state = str(getattr(result, "proof_ladder_state", "") or "")
    if contact == "none" or state in {"dry_run_ready", "cancelled"}:
        return ""
    rows = getattr(result, "rows", None) or []
    first = rows[0] if rows else {}
    for key in ("s99verify_json", "text", "envelope_text"):
        val = first.get(key) if isinstance(first, dict) else None
        if isinstance(val, dict):
            return json.dumps(val)
        if isinstance(val, str) and val.strip():
            return val
    raw = getattr(result, "raw_output", "") or ""
    if str(raw).lstrip().startswith("{"):
        return str(raw)
    return ""


# --- parse helpers (public so tests can import them) -----------------------


_CANONICAL_V_NAMES: dict[str, str] = {
    "V1": "ssh-reachable",
    "V2": "mcp-reachable",
    "V3": "dashboard-served",
    "V4": "dcentrald-running",
    "V5": "psu-engaged",
    "V6": "pic-fw-validated",
    "V7": "chain-yield-acceptable",
    "V8": "stratum-handshake",
    "V9": "first-nonce",
    "V10": "first-share",
    "V11": "fan-cap-honored",
    "V12": "thermal-supervisor-ok",
    "V13": "no-no-nonce-stall",
    "V14": "upgrade-stage-cleared",
}


def _coerce_status(item: dict[str, Any]) -> str:
    """Map either ``status`` or ``passed`` to PASS/FAIL/PENDING/SKIPPED."""
    if "status" in item and item["status"] is not None:
        s = str(item["status"]).strip().upper()
        if s in {"PASS", "FAIL", "PENDING", "SKIPPED", "UNKNOWN"}:
            return s
        # Tolerate lowercase / synonyms.
        if s in {"OK", "GREEN", "TRUE"}:
            return "PASS"
        if s in {"BAD", "RED", "FALSE"}:
            return "FAIL"
        if s in {"YELLOW", "WAITING"}:
            return "PENDING"
        return s
    if "passed" in item:
        p = item["passed"]
        if p is True:
            return "PASS"
        if p is False:
            return "FAIL"
        return "PENDING"
    return "UNKNOWN"


def _coerce_evidence(item: dict[str, Any]) -> str:
    for key in ("evidence", "detail", "details", "message"):
        v = item.get(key)
        if isinstance(v, str) and v:
            return v
    return ""


def _coerce_name(item: dict[str, Any]) -> str:
    for key in ("name", "title", "label"):
        v = item.get(key)
        if isinstance(v, str) and v:
            return v
    cid = str(item.get("id") or "").strip()
    if cid and cid in _CANONICAL_V_NAMES:
        return _CANONICAL_V_NAMES[cid]
    return cid or "?"


def parse_checks(envelope: dict[str, Any]) -> list[_Check]:
    """Extract V1..V14 records from either schema-v2 shape.

    Tolerates:

    * ``checks=[{id, name, status, evidence}, ...]`` (task spec canonical)
    * ``checks=[{id, passed, detail}, ...]`` (on-miner Phase 4A emitter)
    """
    raw = envelope.get("checks")
    if not isinstance(raw, list):
        return []
    out: list[_Check] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("id") or "").strip()
        if not cid:
            continue
        out.append(
            _Check(
                cid=cid,
                name=_coerce_name(item),
                status=_coerce_status(item),
                evidence=_coerce_evidence(item),
            )
        )
    return out


def classify_verdict(
    envelope: dict[str, Any], checks: Optional[list[_Check]] = None
) -> str:
    """Compute the top-level verdict (lowercase).

    Conservative priority:

    1. Synthesize from V-check pass/fail counts and ``all_passed``.
    2. Honor an explicit ``verdict`` only when it does not promote weak
       or contradictory evidence to a stronger state.
    """
    if checks is None:
        checks = parse_checks(envelope)

    n_total = len(checks)
    n_pass = sum(1 for c in checks if c.status.upper() == "PASS")
    n_fail = sum(1 for c in checks if c.status.upper() == "FAIL")

    # Detect "critical" failure = any V<=10 failed. V11..V14 are
    # late-cycle checks (fan-cap-honored / thermal-supervisor-ok /
    # no-no-nonce-stall / upgrade-stage-cleared) and their failure is
    # PARTIAL rather than FAILED per the Phase 4H contract.
    def _is_critical_fail(c: _Check) -> bool:
        if c.status.upper() != "FAIL":
            return False
        idx = _critical_v_index(c.cid)
        return idx is not None and idx <= 10

    critical_fail = any(_is_critical_fail(c) for c in checks)

    all_passed = envelope.get("all_passed")
    if isinstance(all_passed, bool):
        if n_total == 0:
            synthesized = "unverifiable"
        elif all_passed and n_fail == 0 and n_pass == n_total:
            synthesized = "proven"
        elif critical_fail:
            synthesized = "failed"
        else:
            synthesized = "partial"
    elif n_total == 0:
        synthesized = "unverifiable"
    elif n_fail == 0 and n_pass == n_total:
        synthesized = "proven"
    elif critical_fail:
        synthesized = "failed"
    elif n_fail > 0:
        synthesized = "partial"
    else:
        synthesized = "partial"

    raw = envelope.get("verdict")
    if isinstance(raw, str) and raw.strip():
        norm = raw.strip().lower()
        if norm in _VERDICT_COLOR:
            if norm == "proven" and synthesized != "proven":
                return synthesized
            if norm == "partial" and synthesized == "failed":
                return "failed"
            return norm
    return synthesized


def _verdict_explanation(verdict: str) -> str:
    if verdict == "proven":
        return "PROVEN requires every reported V1..V14 check to pass."
    if verdict == "partial":
        return "PARTIAL means useful mining evidence exists, but this is not PROVEN."
    if verdict == "failed":
        return "FAILED means a critical mining-proof check failed or timed out."
    return "UNVERIFIABLE means the tab could not trust the proof artifact."


def _critical_v_index(cid: str) -> Optional[int]:
    """Return the int after the V prefix, or None."""
    s = (cid or "").upper().strip()
    if not s.startswith("V"):
        return None
    try:
        return int(s[1:])
    except ValueError:
        return None


def extract_timestamp(envelope: dict[str, Any]) -> str:
    """Return the last-proof timestamp string (best-effort)."""
    for key in (
        "last_mining_proof_at",
        "timestamp",
        "completed_at",
        "started_at",
        "ts",
    ):
        v = envelope.get(key)
        if isinstance(v, str) and v:
            return v
        if isinstance(v, (int, float)) and v > 0:
            # Unix epoch — render UTC ISO8601.
            try:
                return datetime.fromtimestamp(
                    float(v), tz=timezone.utc
                ).strftime("%Y-%m-%dT%H:%M:%SZ")
            except (OverflowError, OSError, ValueError):
                continue
    return ""


def extract_timing(envelope: dict[str, Any]) -> dict[str, Optional[float]]:
    """Normalize ``timing`` block into the three canonical keys.

    Returns a dict with ``chain_enum_s`` / ``first_nonce_s`` /
    ``first_share_s`` keys (each may be None if the source did not
    surface that observation).
    """
    timing = envelope.get("timing") or {}
    if not isinstance(timing, dict):
        timing = {}

    def first_present(*keys: str) -> Optional[float]:
        for k in keys:
            if k in timing and timing[k] is not None:
                try:
                    return float(timing[k])
                except (ValueError, TypeError):
                    continue
            if k in envelope and envelope[k] is not None:
                try:
                    return float(envelope[k])
                except (ValueError, TypeError):
                    continue
        return None

    return {
        "chain_enum_s": first_present(
            "chain_enum_s", "chain_enum_seconds", "chain_enum"
        ),
        "first_nonce_s": first_present(
            "first_nonce_s", "first_nonce_seconds", "first_nonce"
        ),
        "first_share_s": first_present(
            "first_share_s", "first_share_seconds", "first_share"
        ),
    }


__all__ = [
    "S99VerifyTab",
    "DEFAULT_CHAIN_ENUM_BUDGET_S",
    "DEFAULT_FIRST_NONCE_BUDGET_S",
    "DEFAULT_FIRST_SHARE_BUDGET_S",
    "DEFAULT_SSH_TIMEOUT_S",
    "DEFAULT_SSH_RETRIES",
    "S99VERIFY_JSON_REMOTE_PATH",
    "fetch_s99verify_text",
    "extract_s99verify_text",
    "parse_checks",
    "classify_verdict",
    "extract_timestamp",
    "extract_timing",
]
