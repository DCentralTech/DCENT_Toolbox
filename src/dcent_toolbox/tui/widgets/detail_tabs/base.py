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

    async def _invoke(self, name: str, args: Optional[dict] = None):
        """Call into the tool bridge — overridable for tests.

        Tests can inject ``run_tool=`` into the tab to short-circuit.
        """
        if self._run_tool is not None:
            return await self._run_tool(
                name, [self.ip], dict(args or {})
            )
        # Lazy import to avoid heavy bridge import for plain tests.
        from ...tools import run_tool as real_run_tool
        return await real_run_tool(
            name, [self.ip], dict(args or {})
        )


def _slugify_ip(ip: str) -> str:
    """Convert ``"192.168.1.10"`` → ``"192-168-1-10"`` for use in
    Textual widget IDs (which forbid dots).
    """
    return (ip or "miner").replace(".", "-").replace(":", "-").replace(
        " ", "-"
    )


__all__ = ["DetailTab"]

