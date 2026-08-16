# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""MinerDetailScreen — the full-screen Miner Detail Page.

Pushed onto the screen stack by ``Shift+Enter`` on a DataTable row in
:class:`MainScreen`. Owns:

* A header line with miner IP, hostname, model, firmware type, ASIC,
  control board, uptime.
* A :class:`TabbedContent` with 7 panes (Overview / Pools / Tuning /
  Thermal / Boards / Security / Logs).
* A footer line with the key bindings.

Tab lifecycle:

* On mount, every tab widget is constructed but only the *active*
  tab's :meth:`refresh_data` is awaited.
* A 5-second ``set_interval`` re-fires :meth:`refresh_data` on the
  active tab only — never on the inactive panes.
* Switching tabs (``TabbedContent.TabActivated``) triggers a
  refresh on the newly-activated tab if it hasn't loaded yet.

Bindings:

* ``Esc``  — close the screen and return to :class:`MainScreen`.
* ``R``    — refresh the active tab now.
* ``F1``   — open the global help modal.
"""

from __future__ import annotations

import logging
from typing import Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Vertical
from textual.screen import Screen
from textual.widgets import Footer, Static, TabbedContent, TabPane

from ..data import Miner as DisplayMiner
from ..widgets.detail_tabs import (
    BoardsTab,
    LogsTab,
    OverviewTab,
    PoolsTab,
    S99VerifyTab,
    SecurityTab,
    ThermalTab,
    TuningTab,
)


_LOG = logging.getLogger(__name__)


# Order of tabs — index 0 is the default active tab.
_TAB_NAMES: tuple[str, ...] = (
    "Overview",
    "Pools",
    "Tuning",
    "Thermal",
    "Boards",
    "Security",
    "Logs",
    "Verify",
)

DETAIL_BACKGROUND_REFRESH_S: float = 5.0


class MinerDetailScreen(Screen):
    """Full-screen detail view for a single miner."""

    DEFAULT_CSS = ""  # All CSS in tui.tcss.

    BINDINGS = [
        Binding("escape", "close", "Close", show=True, priority=True),
        Binding("r", "refresh_active", "Refresh", show=True),
        Binding("f1", "help", "Help", show=True),
    ]

    def __init__(
        self,
        miner,
        *,
        data_source=None,
        run_tool=None,
        name: str | None = None,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(name=name, id=id, classes=classes)
        # ``miner`` may be:
        #   * a Display-shape :class:`Miner` (mock or live row)
        #   * a core :class:`dcent_toolbox.core.miner.Miner` (when invoked
        #     directly from a test)
        #   * a plain dict with ``ip`` and optional ``hostname``/``model``
        self._miner = miner
        self.ip = _extract_ip(miner)
        self._data_source = data_source
        # Bridge override used by tests.
        self._run_tool_override = run_tool
        # Widget refs filled in compose.
        self._header: Static | None = None
        self._tabbed: TabbedContent | None = None
        self._footer: Static | None = None
        # Per-tab widgets indexed by their TabPane id.
        self._tabs: dict[str, object] = {}
        self._refresh_timer = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Container(id="detail-root", classes="detail-root"):
            self._header = Static(
                self._render_header(),
                id="detail-header",
                classes="detail-header",
            )
            yield self._header
            tabbed = TabbedContent(id="detail-tabs", classes="detail-tabs")
            self._tabbed = tabbed
            with tabbed:
                yield TabPane(
                    "Overview",
                    self._make_tab("overview"),
                    id="tab-overview",
                )
                yield TabPane(
                    "Pools",
                    self._make_tab("pools"),
                    id="tab-pools",
                )
                yield TabPane(
                    "Tuning",
                    self._make_tab("tuning"),
                    id="tab-tuning",
                )
                yield TabPane(
                    "Thermal",
                    self._make_tab("thermal"),
                    id="tab-thermal",
                )
                yield TabPane(
                    "Boards",
                    self._make_tab("boards"),
                    id="tab-boards",
                )
                yield TabPane(
                    "Security",
                    self._make_tab("security"),
                    id="tab-security",
                )
                yield TabPane(
                    "Logs",
                    self._make_tab("logs"),
                    id="tab-logs",
                )
                yield TabPane(
                    "Verify",
                    self._make_tab("s99verify"),
                    id="tab-s99verify",
                )
            self._footer = Static(
                self._footer_text("tab-overview"),
                id="detail-footer",
                classes="detail-footer",
            )
            yield self._footer
        # Standard footer for binding hints.
        yield Footer()

    # Per-tab extra actions. These are real tab-local bindings
    # (show=False, so Textual's own footer hides them) — surfacing them
    # in the detail footer is the only place an operator learns the write
    # actions exist on a given tab. Keep in sync with the tab BINDINGS.
    _TAB_FOOTER_ACTIONS: dict[str, str] = {
        "tab-overview": "Y Fetch live info",
        "tab-pools": "E Edit pools · Y Fetch live pools",
        "tab-tuning": "E Edit tune · P Cycle profile · Y Fetch live tune",
        "tab-thermal": "E Edit fan · Y Fetch live fans",
        "tab-boards": "P Probe board · Y Fetch live boards",
        "tab-security": "C Clean · H Harden · Y Fetch live audit",
        "tab-logs": "Y Fetch live logs",
        "tab-s99verify": "Y Fetch live proof",
    }

    def _footer_text(self, tab_id: str | None) -> str:
        extra = self._TAB_FOOTER_ACTIONS.get(tab_id or "", "")
        extra_part = f" · {extra}" if extra else ""
        return f"Esc Close · R Refresh{extra_part} · F1 Help"

    def _refresh_footer_for_active_tab(self) -> None:
        """Surface the active tab's extra actions in the footer."""
        if self._footer is None:
            return
        name = self.active_tab_name
        tab_id = f"tab-{name}" if name else None
        try:
            self._footer.update(self._footer_text(tab_id))
        except Exception:  # noqa: BLE001
            pass

    def _make_tab(self, kind: str):
        """Construct the tab widget and stash it in :attr:`_tabs`."""
        common = {"ip": self.ip, "run_tool": self._run_tool_override}
        if kind == "overview":
            tab = OverviewTab(
                data_source=self._data_source, **common
            )
        elif kind == "pools":
            tab = PoolsTab(**common)
        elif kind == "tuning":
            tab = TuningTab(**common)
        elif kind == "thermal":
            tab = ThermalTab(**common)
        elif kind == "boards":
            tab = BoardsTab(**common)
        elif kind == "security":
            tab = SecurityTab(**common)
        elif kind == "logs":
            tab = LogsTab(**common)
        elif kind == "s99verify":
            tab = S99VerifyTab(**common)
        else:  # pragma: no cover - guard
            raise ValueError(f"unknown tab kind: {kind!r}")
        self._tabs[kind] = tab
        return tab

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        # Initial refresh of the active tab only.
        self._trigger_active_refresh()
        # Background poll — refresh only the active tab.
        self._refresh_timer = self.set_interval(
            DETAIL_BACKGROUND_REFRESH_S,
            self._trigger_active_refresh,
            name="detail-bg-refresh",
        )

    def on_unmount(self) -> None:
        timer = self._refresh_timer
        if timer is not None:
            try:
                timer.stop()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    def _render_header(self) -> str:
        hostname = _get_attr(self._miner, "hostname", "—")
        model = _get_attr(self._miner, "model", "")
        if not model:
            model = _get_attr(self._miner, "name", "—")
        firmware = _get_attr(self._miner, "firmware", "—")
        # FirmwareType / Enum may render as `FirmwareType.STOCK`; coerce
        # to value when available.
        firmware = getattr(firmware, "value", firmware)
        # Optional richer fields. None of these are required.
        platform = _get_attr(self._miner, "platform", None)
        asic = _get_attr(platform, "board_target", "—") if platform else "—"
        cb = _get_attr(platform, "board_family", "—") if platform else "—"
        status = _get_attr(self._miner, "status", None)
        uptime_s = _get_attr(status, "uptime", 0) if status else 0
        try:
            uptime = _format_uptime(int(uptime_s))
        except Exception:  # noqa: BLE001
            uptime = "—"
        return (
            "[bold cyan]── MINER ──[/bold cyan]   "
            f"[bold]{self.ip}[/bold]   "
            f"hostname: {hostname}   "
            f"model: {model}   "
            f"firmware: {firmware}\n"
            f"ASIC/board: {asic}   "
            f"control board: {cb}   "
            f"uptime: {uptime}"
        )

    # ------------------------------------------------------------------
    # Active tab management
    # ------------------------------------------------------------------

    @property
    def active_tab_name(self) -> str:
        """Return the currently-active tab's pane id (without ``tab-``)."""
        if self._tabbed is None:
            return "overview"
        try:
            active = self._tabbed.active
        except Exception:  # noqa: BLE001
            return "overview"
        if not active:
            return "overview"
        if active.startswith("tab-"):
            return active[len("tab-"):]
        return active

    @property
    def active_tab(self):
        """Return the currently-active tab widget."""
        return self._tabs.get(self.active_tab_name)

    @property
    def tabs(self) -> dict:
        """Read-only view of all tab widgets keyed by name (for tests)."""
        return dict(self._tabs)

    def _trigger_active_refresh(self) -> None:
        """Fire ``refresh_data`` on the active tab inside a worker."""
        tab = self.active_tab
        if tab is None:
            return
        try:
            self.run_worker(
                tab.refresh_data(),
                exclusive=False,
                name=f"detail-refresh-{self.active_tab_name}",
            )
        except Exception:  # noqa: BLE001
            return

    async def refresh_active_now(self) -> None:
        """Test-friendly direct refresh (no worker)."""
        tab = self.active_tab
        if tab is None:
            return
        await tab.refresh_data()

    # ------------------------------------------------------------------
    # Tab activation hook — lazy load
    # ------------------------------------------------------------------

    def on_tabbed_content_tab_activated(
        self, event: TabbedContent.TabActivated
    ) -> None:
        """When the user switches tabs, refresh the new tab if it has
        not loaded yet."""
        # Keep the footer in sync with the active tab's extra actions.
        self._refresh_footer_for_active_tab()
        tab = self.active_tab
        if tab is None:
            return
        if getattr(tab, "loaded", False):
            return
        try:
            self.run_worker(
                tab.refresh_data(),
                exclusive=False,
                name=f"detail-tab-activate-{self.active_tab_name}",
            )
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_close(self) -> None:
        try:
            self.app.pop_screen()
        except Exception:  # noqa: BLE001
            pass

    def action_refresh_active(self) -> None:
        self._trigger_active_refresh()

    def action_help(self) -> None:
        try:
            from ..widgets import HelpModal
            self.app.push_screen(HelpModal())
        except Exception:  # noqa: BLE001
            pass

    def switch_tab(self, name: str) -> None:
        """Programmatic tab switch (used by tests)."""
        if self._tabbed is None:
            return
        try:
            self._tabbed.active = f"tab-{name}"
        except Exception:  # noqa: BLE001
            pass


def _extract_ip(miner) -> str:
    """Extract a usable IP from any of the supported miner shapes."""
    if miner is None:
        return ""
    # Core Miner has ``ip``.
    ip = _get_attr(miner, "ip", "")
    if ip:
        return str(ip)
    # Display Miner has ``name`` which is "IP · model" or just IP.
    name = _get_attr(miner, "name", "")
    if name and " · " in name:
        return name.split(" · ", 1)[0]
    return str(name or "")


def _get_attr(obj, name: str, default):
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _format_uptime(seconds: int) -> str:
    if seconds <= 0:
        return "—"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    if days:
        return f"{days}d {hours:02d}:{mins:02d}"
    return f"{hours:02d}:{mins:02d}"


__all__ = ["MinerDetailScreen", "DETAIL_BACKGROUND_REFRESH_S"]
