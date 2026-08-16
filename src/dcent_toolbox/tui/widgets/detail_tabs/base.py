# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Base class for every :class:`MinerDetailScreen` tab widget.

Tabs are :class:`textual.containers.Vertical` containers with a header
status line, a body, and a footer. Concrete tabs override
:meth:`compose_body` and :meth:`_do_refresh`.

The refresh contract:

* :meth:`refresh_data` runs ``_do_refresh()`` inside a Textual worker.
* While running, :attr:`status` is ``"loading"``; the status line shows
  ``[dim]loading...[/dim]``.
* On success, ``_do_refresh()`` returns nothing (it updates the tab
  body in place) and :attr:`status` becomes ``"ready"`` with a
  timestamp.
* On failure, the status line shows the error and :attr:`status`
  becomes ``"error"``.

Each tab tracks ``loaded`` so the screen can decide whether the first
visit to the tab needs a refresh.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Optional

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import Static


_LOG = logging.getLogger(__name__)


class DetailTab(Vertical):
    """Shared base for every Miner Detail tab."""

    DEFAULT_CSS = ""

    def __init__(
        self,
        ip: str,
        *,
        run_tool=None,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(id=id, classes=classes)
        self.ip = ip
        # Textual IDs cannot contain dots — sanitize for child widgets.
        self._slug = _slugify_ip(ip)
        # Injectable run_tool so tests can pass a mock without touching
        # the real registry.
        self._run_tool = run_tool
        self._status_line: Static | None = None
        self.loaded: bool = False
        self.status: str = "idle"
        self.last_error: Optional[str] = None
        self.last_result = None
        self.last_refresh_at: Optional[datetime] = None
        self.refresh_count: int = 0
        self._live_fetched: bool = False

    # ------------------------------------------------------------------
    # Subclass hooks
    # ------------------------------------------------------------------

    def compose_body(self) -> ComposeResult:  # pragma: no cover - abstract
        """Yield the inner body widgets. Concrete tabs override this."""
        yield Static("(empty)")

    async def _do_refresh(self) -> None:
        """Concrete tabs implement this. Should never raise; on error
        set :attr:`last_error` and return.
        """
        raise NotImplementedError

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        self._status_line = Static(
            "[dim]idle[/dim]", classes="detail-tab-status"
        )
        yield self._status_line
        # Then concrete body widgets.
        for w in self.compose_body():
            yield w

    # ------------------------------------------------------------------
    # Refresh entry point
    # ------------------------------------------------------------------

    async def refresh_data(self) -> None:
        """Public refresh entry point.

        Sets the status to "loading", calls ``_do_refresh()``, updates
        the status, and is safe to call from a worker. Never raises;
        all exceptions become a status line update.
        """
        self.status = "loading"
        self.refresh_count += 1
        self._update_status_line()
        try:
            await self._do_refresh()
            self.last_error = None
            self.status = "ready"
            self.loaded = True
            self.last_refresh_at = datetime.now()
        except Exception as exc:  # noqa: BLE001
            _LOG.debug(
                "tab refresh failed for %s: %s", self.ip, exc
            )
            self.last_error = str(exc)
            self.status = "error"
        finally:
            self._update_status_line()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _update_status_line(self) -> None:
        line = self._status_line
        if line is None:
            return
        if self.status == "loading":
            text = "[yellow]loading...[/yellow]"
        elif self.status == "ready" and self.last_refresh_at is not None:
            ts = self.last_refresh_at.strftime("%H:%M:%S")
            text = f"[dim]updated {ts}[/dim]"
        elif self.status == "error":
            err = (self.last_error or "")[:120]
            text = f"[red]error:[/red] {err}"
        else:
            text = "[dim]idle[/dim]"
        try:
            line.update(text)
        except Exception:  # noqa: BLE001
            pass

    async def _invoke(
        self,
        name: str,
        args: Optional[dict] = None,
        *,
        plan_only: Optional[bool] = None,
    ):
        """Call into the tool bridge — overridable for tests.

        Tests can inject ``run_tool=`` into the tab to short-circuit.
        SSH-read detail tools default to plan-only so a tab refresh
        cannot silently contact the miner.
        """
        from ...tools import ssh_read_requires_plan

        if plan_only is None:
            plan_only = ssh_read_requires_plan(name)
        kwargs = dict(args or {})
        if self._run_tool is not None:
            return await self._run_tool(
                name, [self.ip], kwargs, plan_only=plan_only
            )
        from ...tools import run_tool as real_run_tool
        return await real_run_tool(
            name, [self.ip], kwargs, plan_only=plan_only
        )

    def request_authorized_live(self, name: str) -> None:
        """Push ProofLadderConfirm; apply the live result on dismiss.

        Tab refresh stays plan-only. Live SSH happens only after Y.
        """
        from ...tools import list_tools
        from ..confirm import ProofLadderConfirm

        spec = next((s for s in list_tools() if s.name == name), None)
        if spec is None:
            return
        try:
            app = self.app
        except Exception:  # noqa: BLE001
            return
        confirm = ProofLadderConfirm(spec, [self.ip], {})
        app.push_screen(
            confirm,
            lambda result, n=name: self._apply_authorized_live(n, result),
        )

    def _apply_authorized_live(self, name: str, result) -> None:
        """Subclass hook. Default is a no-op."""
        return None

    def _plan_gated_markup(self, tool: str) -> str:
        return (
            f"[yellow]Live {tool} is plan-gated on this tab.[/yellow] "
            "Press [bold]Y[/bold] to authorise a live fetch."
        )

    def _keep_authorized_live(self, result) -> bool:
        """True when a plan-gated refresh must not wipe a prior live apply."""
        return bool(self._live_fetched) and result_is_plan_gated(result)

    def _mark_live_applied(self) -> None:
        self._live_fetched = True


def unwrap_info_row(row: Optional[dict]) -> dict:
    """Flatten shipped ``info`` JSON (``miner.status`` / pools / boards)."""
    if not isinstance(row, dict):
        return {}
    flat = dict(row)
    miner = row.get("miner") if isinstance(row.get("miner"), dict) else {}
    status = miner.get("status") if isinstance(miner.get("status"), dict) else {}
    for key in (
        "hashrate_ghs",
        "accepted",
        "rejected",
        "hw_errors",
        "uptime",
        "temps",
        "fan_speeds",
        "power_w",
    ):
        if key in status and (key not in row or row.get(key) in (None, "", [])):
            flat[key] = status[key]
    if not flat.get("pools") and miner.get("pools"):
        flat["pools"] = miner["pools"]
    if not flat.get("boards") and miner.get("boards"):
        flat["boards"] = miner["boards"]
    if not flat.get("model") and miner.get("model"):
        flat["model"] = miner["model"]
    pools = flat.get("pools") or []
    if pools and isinstance(pools[0], dict):
        flat.setdefault("primary_pool_url", pools[0].get("url") or "")
        flat.setdefault("primary_pool_worker", pools[0].get("worker") or "")
    return flat


def unwrap_fan_row(row: Optional[dict]) -> dict:
    """Flatten shipped ``fan-get`` JSON (``status.fan_speeds_rpm``)."""
    if not isinstance(row, dict):
        return {}
    flat = dict(row)
    status = row.get("status") if isinstance(row.get("status"), dict) else {}
    if not flat.get("mode") and not flat.get("fan_mode"):
        flat["mode"] = status.get("mode") or "auto"
    if not flat.get("fans") and not flat.get("fan_speeds"):
        rpms = status.get("fan_speeds_rpm") or []
        pwm = status.get("fan_percent")
        flat["fans"] = [
            {"rpm": rpm, "pwm": pwm, "status": "ok"} for rpm in rpms
        ]
        flat["fan_speeds"] = list(rpms)
    temps = status.get("temps_c") or []
    if flat.get("max_temp") is None and temps:
        try:
            flat["max_temp"] = max(float(t) for t in temps)
        except (TypeError, ValueError):
            pass
    return flat


def unwrap_tune_row(row: Optional[dict]) -> dict:
    """Flatten shipped ``tune-get`` JSON (``tuning`` / frequency / voltage)."""
    if not isinstance(row, dict):
        return {}
    flat = dict(row)
    tuning = row.get("tuning") if isinstance(row.get("tuning"), dict) else {}
    freq = (
        flat.get("freq_mhz")
        or flat.get("frequency")
        or tuning.get("frequency")
        or tuning.get("freq")
        or tuning.get("freq_mhz")
    )
    volt = (
        flat.get("voltage_mv")
        or flat.get("voltage")
        or tuning.get("voltage")
        or tuning.get("voltage_mv")
    )
    if not flat.get("profile") and not flat.get("current_profile"):
        flat["profile"] = tuning.get("profile") or "custom"
    if not flat.get("autotuner"):
        flat["autotuner"] = tuning.get("autotuner") or flat.get("autotuner_state") or "—"
    if not flat.get("chains") and not flat.get("per_chain"):
        if isinstance(tuning.get("chains"), list) and tuning["chains"]:
            flat["chains"] = tuning["chains"]
        elif freq or volt:
            flat["chains"] = [
                {
                    "id": 0,
                    "freq_mhz": freq or "—",
                    "voltage_mv": volt or "—",
                    "status": "—",
                }
            ]
    return flat


def unwrap_audit_findings(row: Optional[dict]) -> list:
    """Pull findings from shipped ``audit`` JSON (``report.findings``)."""
    if not isinstance(row, dict):
        return []
    raw = row.get("findings")
    if not isinstance(raw, list):
        report = row.get("report") if isinstance(row.get("report"), dict) else {}
        raw = report.get("findings") if isinstance(report.get("findings"), list) else []
    out: list = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        finding = dict(item)
        if not finding.get("detail"):
            finding["detail"] = (
                finding.get("description") or finding.get("evidence") or ""
            )
        out.append(finding)
    return out


def result_is_plan_gated(result) -> bool:
    """True when a ToolResult must not be painted as a live observation."""
    if result is None:
        return True
    contact = getattr(result, "device_contact", None)
    state = str(getattr(result, "proof_ladder_state", "") or "")
    return contact == "none" or state in {"dry_run_ready", "cancelled"}


def extract_diagnose_log_lines(result) -> list[str]:
    """Pull log lines from a diagnose ToolResult. Empty when plan-gated.

    Live diagnose rows use ``detail`` / ``report.results[].output``.
    ``ok`` may be False when checks failed; that is still a live fetch.
    """

    if result is None:
        return []
    contact = getattr(result, "device_contact", None)
    state = str(getattr(result, "proof_ladder_state", "") or "")
    if contact == "none" or state in {"dry_run_ready", "cancelled"}:
        return []
    rows = getattr(result, "rows", None) or []
    first = rows[0] if rows else {}
    lines: list[str] = []
    excerpts = first.get("log_excerpts") or first.get("logs")
    if isinstance(excerpts, list):
        lines.extend(str(item) for item in excerpts)
    elif isinstance(excerpts, str) and excerpts.strip():
        lines.extend(excerpts.splitlines())
    report = first.get("report") or {}
    if isinstance(report, dict):
        for check in report.get("results") or ():
            if not isinstance(check, dict):
                continue
            name = check.get("name") or check.get("check") or "check"
            status = "OK" if check.get("success") else "FAIL"
            lines.append(f"[{name}] {status}")
            output = check.get("output") or ""
            if output:
                lines.extend(f"  {ln}" for ln in str(output).splitlines()[:16])
    if not lines:
        detail = first.get("detail")
        if detail:
            lines.append(str(detail))
    if not lines:
        raw = getattr(result, "raw_output", "") or ""
        if raw and not str(raw).lstrip().startswith("{"):
            lines.extend(str(raw).splitlines())
    return lines


def _slugify_ip(ip: str) -> str:
    """Convert ``"192.168.1.10"`` → ``"192-168-1-10"`` for use in
    Textual widget IDs (which forbid dots).
    """
    return (ip or "miner").replace(".", "-").replace(":", "-").replace(
        " ", "-"
    )


__all__ = [
    "DetailTab",
    "extract_diagnose_log_lines",
    "result_is_plan_gated",
    "unwrap_info_row",
    "unwrap_fan_row",
    "unwrap_tune_row",
    "unwrap_audit_findings",
]

