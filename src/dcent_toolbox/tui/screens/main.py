# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Main TUI screen — keygen-vibes layout.

    +-------------------------------------------------------+
    | Title bar: ▓▒░ DCENT_TOOLBOX ░▒▓ · tagline · ● ONLINE |
    +-------------------------------------------------------+
    |          D C E N T _ T O O L B O X   logo             |
    |          B I T C O I N · M I N I N G ...              |
    |          ~ bouncing sine-wave greetz scroller ~       |
    +-------------------------------------------------------+
    |  ┌─ left column ───────────────┐ ┌─ right column ──┐  |
    |  │ DEVICES (Enter→detail page) │ │ OUTPUT          │  |
    |  │   # Model OS Hash Temp Util │ │ (hidden until a │  |
    |  │ LIVE OUTPUT                 │ │  tool runs)     │  |
    |  └─────────────────────────────┘ └─────────────────┘  |
    +-------------------------------------------------------+
    |  F1 Help · F2 Fleet · F4 Devices · I Install · ...    |
    +-------------------------------------------------------+

Per-miner POOL + STATS are NOT on this screen — they live in the miner
detail page (``Shift+Enter`` / ``d`` on a DEVICES row → Overview / Pools
tabs). The DEVICES table shows the firmware/OS installed on each unit
(Bitmain / BraiinsOS / LuxOS / VNish / DCENT_OS for Antminers,
ESP-Miner / DCENT_axe for BitAxe).

The right OutputPanel column is hidden via CSS class ``.output-hidden``
until the screen sets ``output_visible=True``. Bulk-select on the
DEVICES table accumulates labels in the reactive ``selected_miners``.
"""

from __future__ import annotations

from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Center, Container, Horizontal, Vertical
from textual.reactive import reactive
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Static

from ..assets.logo import LOGO, WAVE_TEXT, GREETZ_TEXT
from ..assets.scene import (
    miner_status_badge,
    scene_empty_state,
    scene_header,
    token_hex,
)
from ..data import MinerDataSource, MockDataSource
from ..tools import ToolResult, ToolSpec
from ..widgets import (
    ArgPromptModal,
    BmuWizard,
    BounceScroller,
    CommandPalette,
    DeviceActionMenu,
    HelpModal,
    OutputPanel,
    ParticlesLogo,
    ProofLadderConfirm,
    RainbowBorderTimer,
    ReadingModal,
    ScanlineOverlay,
    SdCardWizard,
    WaveText,
)
# Mixin splices — install wizard, axe wizard, detail page,
# fleet ops. Each mixin contributes one or two action methods + helpers
# that compose cleanly with the MainScreen surface.
from ..wave4_axe_screen_mixin import WizardLauncherMixin
from ..wave4_detail_bindings import (
    DETAIL_SCREEN_BINDINGS,
    DetailKeyScreenMixin,
)
from ..wave4_install_screen_mixin import InstallWizardScreenMixin
from ..wave4_fleet_screen_mixin import (
    FKEY_BAR_REPLACEMENT,
    action_fleet_ops as _wave4_action_fleet_ops,
)
# 5 persona wizards (Recovery / Space-heater /
# Fleet-onboarding / Revert-to-stock / RE-session).
from ..persona_bindings import PERSONA_BINDINGS as _PERSONA_BINDINGS
from ..widgets.recovery_wizard import RecoveryWizard
from ..widgets.space_heater_wizard import SpaceHeaterWizard
from ..widgets.fleet_onboarding_wizard import FleetOnboardingWizard
from ..widgets.revert_to_stock_wizard import RevertToStockWizard
from ..widgets.re_session_wizard import ReSessionWizard


# Class added to ``#main-row`` when the OutputPanel is hidden. CSS
# rules under .output-hidden #right-column set display:none.
_OUTPUT_HIDDEN_CLASS = "output-hidden"


# Title-bar cracktro chrome. The middle segment rotates through scene
# taglines (~8 s cadence, driven by the existing _tick_fleet — no new
# timer) when FX are on; under --no-fx the bar stays on frame 0. Every
# tagline is on-brand AND honest: the no-cloud / no-devfee / proof-first
# lines are the load-bearing positioning moat, not filler.
_TITLE_BAR_PREFIX = "▓▒░ DCENT_TOOLBOX ░▒▓"
_TITLE_BAR_SUFFIX = "● ONLINE"
_TITLE_TAGLINES: tuple[str, ...] = (
    "DCENTRAL presents :: DCENT_TOOLBOX",
    "6 firmware ecosystems · one local console",
    "handles bricked units and locked firmware",
    "zero cloud · zero devfee · GPL-3.0",
    "own your keys · own your miners",
    "proof, not procedural success",
    "made in Laval QC by Mining Hackers",
    "the 1337 miner hacking toolbox",
)
# Rotate one tagline every N fleet ticks (1100 ms each → ~7.7 s).
_TITLE_TAGLINE_TICKS = 7


def _title_bar_text(idx: int) -> str:
    tag = _TITLE_TAGLINES[idx % len(_TITLE_TAGLINES)]
    return f"{_TITLE_BAR_PREFIX}  ·  {tag}  ·  {_TITLE_BAR_SUFFIX}"


class MainScreen(
    InstallWizardScreenMixin,
    WizardLauncherMixin,
    DetailKeyScreenMixin,
    Screen,
):
    """The single main screen of the TUI.

    Mixins (in MRO order):

    * :class:`InstallWizardScreenMixin` — DCENT_OS install wizard (``I``).
    * :class:`WizardLauncherMixin`      — DCENT_axe wizard (``Ctrl+Shift+A``).
    * :class:`DetailKeyScreenMixin`     — MinerDetailScreen (``Shift+Enter`` / ``d``).

    Fleet Ops (``F2``) lives as a module-level function in
    :mod:`wave4_fleet_screen_mixin` and is bound onto this class as
    ``action_fleet_ops`` after the class body.
    """

    DEFAULT_CSS = ""  # All CSS lives in tui.tcss.

    BINDINGS = [
        # Row-level interactions — Textual routes these here because the
        # DataTable inside `#devices-table` has focus when a row is
        # active. Both keys also delegate to `_handle_devices_<key>` so
        # we can run them programmatically from tests.
        Binding("enter", "open_device_menu", "Action", show=False),
        Binding("space", "toggle_select", "Select", show=False),
        # Detail page — Shift+Enter + d. Screen-scoped so input
        # fields keep typing behaviour.
        *DETAIL_SCREEN_BINDINGS,
        # `O` is a memorable alias for "open the highlighted unit"
        # (Shift+Enter / d are not discoverable). `A` adds a miner by IP
        # without a scan.
        Binding("o", "open_detail", "Open unit", show=False),
        Binding("a", "add_miner", "Add miner", show=False),
        # Listen for the control board's IP Report button (UDP 14235) and
        # auto-add whatever unit announces itself. Find a freshly-racked
        # miner without knowing its IP or scanning.
        Binding("ctrl+l", "listen_ip_report", "IP report", show=False),
        # Toggle the LOGO header between the BounceScroller-animated
        # DCENT_TOOLBOX wordmark (#logo) and the D-Central particles
        # logo (#particles-logo). No-op under --no-fx (both stay paused).
        Binding("l", "toggle_logo", "Logo", show=False),
        # TUI usability:
        # * G  → the live fleet MAP — opens the live fleet map screen.
        # * F5 → the fleet MATRIX status grid (sister of the map).
        # * F3 → the task launcher ("What do you want to do?").
        # * /  → quick-find: filter the DEVICES table.
        Binding("g", "fleet_map", "Fleet map", show=False),
        Binding("f5", "fleet_matrix", "Fleet matrix", show=False),
        Binding("f3", "task_launcher", "Menu", show=False),
        Binding("slash", "quick_find", "Find", show=False),
        # Ctrl+N → open the NAND Backup Wizard for the selected device.
        # Read-only on the target; emits a manifest.json to the
        # operator-chosen output dir.
        Binding("ctrl+n", "nand_backup_wizard", "NAND backup", show=False),
        # SD-card wizard (D for Disk). Ctrl+D opens the 6-step wizard
        # that unifies the 8 sdcard subcommands.
        Binding("ctrl+d", "sdcard_wizard", "SD wiz", show=False),
        # Ctrl+U → SSH Enabler wizard. Surfaces the 5-method bypass
        # cascade (pre-July / July2019+ / hostname / VNish / api_enabler)
        # as a guided TUI flow. The CLI `dcent unlock --method` stays unchanged.
        Binding("ctrl+u", "ssh_enabler_wizard", "Unlock", show=False),
        # 5 persona wizard hotkeys (Ctrl+R / Ctrl+H /
        # Ctrl+F / Ctrl+Shift+B / Ctrl+E). See persona_bindings.
        *_PERSONA_BINDINGS,
    ]

    # Tick cadences (ms).
    FLEET_INTERVAL_MS: int = 1100   # devices-table refresh cadence
    LOG_INTERVAL_MS_DEFAULT: int = 1200  # midpoint of 700-2500 range

    # Reactive — flipped to True when a tool is running or just
    # completed. Drives CSS class on `#main-row`.
    output_visible: reactive[bool] = reactive(False)

    # Reactive — IPs of currently selected DataTable rows (bulk-select).
    selected_miners: reactive[list[str]] = reactive(list, recompose=False)

    def __init__(
        self,
        data_source: MinerDataSource | None = None,
        *,
        enable_fx: bool = True,
        name: str | None = None,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._data: MinerDataSource = data_source or MockDataSource()
        # When False (``dcent tui --no-fx``), animation timers start
        # paused and the rainbow-border repaint timer is not mounted.
        self._enable_fx: bool = enable_fx
        # Refs filled in during compose / on_mount for tick callbacks.
        self._log_block: Static | None = None
        self._devices_table: DataTable | None = None
        self._devices_empty_hint: Static | None = None
        self._output_panel: OutputPanel | None = None
        self._main_row: Horizontal | None = None
        self._right_column: Container | None = None
        self._log_timer = None  # type: ignore[var-annotated]
        self._fleet_timer = None  # type: ignore[var-annotated]
        # V2-X6 timer-leak sweep. The log ticker is a self-re-arming
        # set_timer chain (_tick_log → _schedule_next_log → set_timer),
        # NOT a screen-scoped set_interval, so it does NOT auto-cancel
        # on screen dismiss — it keeps stinging/flashing a buried screen
        # while the operator is on the detail/fleet screen. on_unmount
        # sets this flag (checked at the top of _tick_log AND
        # _schedule_next_log so the chain dies even if a tick is already
        # in flight) and stops the captured fleet-tick handle.
        self._stopping: bool = False
        # Map of row_key -> miner index, refilled every refresh.
        self._row_to_index: dict[Any, int] = {}
        # THE DROP — one-shot accepted-share copper-flash bar + its
        # cursor into the log buffer (so a pool-accepted line fires the
        # flash exactly once, never re-fires the same line). Mirrors the
        # fleet-map _drain_accepted_share_events cursor pattern.
        self._accept_flash = None  # AcceptFlash | None
        self._last_seen_log_text: str = ""
        # Hashrate-driven copper raster bars (C2-BAR's RasterBars) on the
        # empty `bg` layer; only mounted when FX are on.
        self._raster_bars = None  # RasterBars | None
        # Cheap DEVICES status pulse. Advanced only by the existing
        # fleet refresh tick; no additional animation timer.
        self._fleet_frame: int = 0
        # Min-terminal-size guard widget (V1-D folded a11y); shown below
        # ~72x20 instead of silently clipping the DEVICES table.
        self._size_guard: Static | None = None
        # Phase 1 audit T1-1 — persistent status strip above the F-key
        # footer. ONE Static; updated on every _tick_fleet cadence, no
        # new timer. Visible discovery/poll/error state at all times so
        # the operator can tell at a glance whether the scan ran, how
        # many miners are alive, and whether any are erroring.
        self._status_strip: Static | None = None
        # Phase 1 audit T1-2 — centered "no nodes on the wire" overlay
        # shown only on first launch when no scan has run and the
        # device list is empty. Hidden as soon as devices appear or a
        # scan begins.
        self._welcome_overlay: Container | None = None
        # Tracks whether the operator has triggered (or auto-triggered)
        # a scan at least once. Flips True on R / Ctrl+R, when the
        # data source reports scanning, or once devices appear.
        self._scan_ever_started: bool = False

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        # The no-op ScanlineOverlay is kept so layouts that reserved
        # space for it don't shift.
        yield ScanlineOverlay(id="fx-scanline-overlay")

        # Hashrate-driven copper raster bars on the otherwise-empty `bg`
        # CSS layer (the missing half of the demoscene canon — raster,
        # not text; cheaper than the deleted doom-fire). C2-BAR owns
        # tui/fx/raster_bars.py; we import it DEFENSIVELY so this branch
        # merges independently of C2-BAR (merge order is C4-AUD → C2-BAR
        # → C1-DROP, but robust regardless). Only mounted when FX are on
        # (--no-fx → flat #04060a bg, like RainbowBorderTimer).
        if self._enable_fx:
            try:
                from ..fx.raster_bars import RasterBars

                self._raster_bars = RasterBars(
                    get_hashrate=self._fleet_hashrate_ths,
                    id="fx-raster-bars",
                )
                yield self._raster_bars
            except Exception:  # noqa: BLE001 — C2-BAR not merged yet /
                # raster module unavailable: copper is additive only,
                # the screen is fully functional without it.
                self._raster_bars = None

        if self._enable_fx:
            yield RainbowBorderTimer(
                id="fx-rainbow-timer",
                frame_target="screen-root",
            )

        # When FX are on, the rainbow timer drives the border colour; when
        # off, the ``rainbow-border`` class still gives a static border via
        # tui.tcss so the frame doesn't disappear.
        with Container(id="screen-root", classes="rainbow-border"):
            # --- Title bar ------------------------------------------------
            # Scene voice (V2-M7 / NFO presents-line idiom). The shipped
            # dcent.nfo reads "D C E N T R A L  p r e s e n t s  ::
            # DCENT_TOOLBOX  ::  KEYGEN / 0" — the title bar now matches
            # that cracktro register instead of the enterprise-SaaS
            # "Bitcoin Mining Hacker Toolbox" tagline.
            yield Static(
                _title_bar_text(0),
                id="title-bar",
                classes="title-bar",
            )

            # --- Release-group sigil (V2-X3 / V2-M2) ---------------------
            # GroupTag is the scene-canon "we cracked & released this"
            # mark. W1-C5-NFO built + unit-tested it but mounted it in
            # ZERO screens (~8-agent convergence: the cheapest "feel
            # 1337" win). Mount it once in the title-bar chrome. It is
            # exported from tui.widgets by a sibling agent (V2-GUIDE)
            # that merges BEFORE this branch — but we import it
            # DEFENSIVELY so this branch is independently mergeable
            # (mirrors the AcceptFlash/RasterBars defensive-import
            # idiom below). fx=self._enable_fx honours --no-fx (its
            # flicker contract is deliberately separate from the LOCKED
            # ParticlesLogo breath — no gentle-vibe regression risk).
            try:
                from ..widgets import GroupTag

                yield GroupTag(
                    fx=self._enable_fx, id="group-tag"
                )
            except Exception:  # noqa: BLE001 — V2-GUIDE not merged yet /
                # GroupTag unavailable: the sigil is additive scene
                # chrome, the screen is fully functional without it.
                pass

            # --- THE DROP: one-shot accepted-share copper-flash bar ------
            # 1-row, full-width. Idles invisible; flashes ~500 ms on each
            # pool-accepted LogLine (driven from _tick_log below). It is
            # event-driven one-shot, NEVER always-on. fx=self._enable_fx
            # → under --no-fx the flash is a no-op (the accepted-share
            # magenta colour + ▲ glyph still render in LogLine.render —
            # the drop stays perceptible; FX additive, never load-bearing).
            try:
                from ..fx.accept_flash import AcceptFlash

                self._accept_flash = AcceptFlash(
                    fx=self._enable_fx, id="accept-flash"
                )
                yield self._accept_flash
            except Exception:  # noqa: BLE001 — additive only
                self._accept_flash = None

            # --- Min-terminal-size guard (V1-D folded a11y) -------------
            # Hidden by default; shown (overlaid full-screen) when the
            # terminal is below the ~72x20 viable floor instead of
            # silently clipping the DEVICES table. Styled programmatically
            # (no tcss class dependency — C3-PAL owns tui.tcss; this stays
            # independent). Updated on resize / mount.
            self._size_guard = Static("", id="size-guard")
            # Hidden until _apply_size_guard decides otherwise (on_mount
            # + on_resize). Set here so it never flashes an empty block.
            self._size_guard.styles.display = "none"
            yield self._size_guard

            # --- Banner: logo + wave + bounce scroller -------------------
            with Vertical(id="banner", classes="banner"):
                yield Static(
                    "\n".join(LOGO),
                    id="logo",
                    classes="logo",
                )
                # D-Central "particles" brand logo — alternative LOGO header
                # selected via the `L` keybind. Hidden by default; toggling
                # adds the .show-particles class on #banner so CSS swaps the
                # visibility of #logo and #particles-logo. Honours --no-fx
                # (fx=False strips colour + freezes pulse).
                yield ParticlesLogo(
                    size="medium",
                    fx=self._enable_fx,
                    animated=self._enable_fx,
                    id="particles-logo",
                )
                yield WaveText(
                    WAVE_TEXT,
                    id="wave-text",
                    paused=not self._enable_fx,
                )
                # BounceScroller replaces the old greetz Static + timer.
                # It is self-animating. When --no-fx is set the scroller
                # starts paused (static first frame, no CPU churn).
                yield BounceScroller(
                    GREETZ_TEXT,
                    id="bounce-scroller",
                    paused=not self._enable_fx,
                )

            # --- Split row: left fleet column + right output panel -------
            with Horizontal(
                id="main-row",
                classes=f"main-row {_OUTPUT_HIDDEN_CLASS}",
            ) as main_row:
                self._main_row = main_row
                with Vertical(
                    id="left-column", classes="left-column"
                ):
                    # --- DEVICES table (Enter → per-miner detail page) ---
                    # Per-miner POOL + STATS are NOT here — they're in the
                    # detail page (Shift+Enter / d).
                    with Container(id="devices-container", classes="box"):
                        yield Static(
                            scene_header("DEVICES", "dcent-cyan"),
                            classes="box-title",
                        )
                        table = DataTable(
                            id="devices-table",
                            show_cursor=True,
                            cursor_type="row",
                            zebra_stripes=False,
                        )
                        self._devices_table = table
                        yield table
                        self._devices_empty_hint = Static(
                            self._render_devices_empty_hint(),
                            id="devices-empty-hint",
                            classes="devices-empty-hint",
                        )
                        yield self._devices_empty_hint

                    # --- LIVE OUTPUT log --------------------------------
                    with Container(id="log-container", classes="box"):
                        yield Static(
                            scene_header("LIVE OUTPUT", "dcent-amber"),
                            classes="box-title",
                        )
                        self._log_block = Static(
                            self._render_log(),
                            id="log-block",
                            classes="log-block",
                        )
                        yield self._log_block

                with Container(
                    id="right-column", classes="right-column"
                ) as right_col:
                    self._right_column = right_col
                    self._output_panel = OutputPanel(
                        id="output-panel"
                    )
                    yield self._output_panel

            # --- Centered welcome overlay (Phase 1 audit T1-2) ----------
            # Shown only at first launch when no scan has run and no
            # miners are loaded. Hidden as soon as devices appear or the
            # operator triggers a scan. Programmatically positioned —
            # tui.tcss is owned by another zone; we use Textual styles
            # directly so this branch lands cleanly.
            with Center(id="welcome-overlay") as overlay:
                self._welcome_overlay = overlay
                yield Static(
                    "[bold cyan]░▒▓ NO NODES ON THE WIRE ▓▒░[/bold cyan]\n"
                    "[bold]\\[R][/bold] SCAN  ·  "
                    "[bold]\\[I][/bold] INSTALL  ·  "
                    "[bold]\\[Ctrl+P][/bold] CMDS  ·  "
                    "[bold]\\[F1][/bold] KEYS\n"
                    "[dim]tip: use --auto-scan to start scanning at launch[/dim]",
                    id="welcome-overlay-text",
                )

            # --- Persistent status strip (Phase 1 audit T1-1) -----------
            # ONE Static between main-row and the F-key footer. Updates
            # on the SAME cadence as _tick_fleet — no new timer.
            self._status_strip = Static(
                self._render_status_strip(),
                id="status-strip",
                classes="status-strip",
            )
            yield self._status_strip

            # --- Footer F-key bar ----------------------------------------
            # Only keys that DO something are advertised; `Tab` is the
            # task launcher and `G` opens the fleet map — the two
            # highest-value discovery affordances — so they lead the bar.
            yield Static(
                "▓ F3 Menu · F1 Help · / Find · F2 Fleet · G Map · "
                "F4 Devices · I Install · ^⇧A Axe · Ctrl+P Cmds · M Mute · "
                "F10 Quit ▓",
                id="fkey-bar",
                classes="fkey-bar",
            )

        # TUI-3 single-footer fix: the keygen F-key bar above IS the
        # visible footer. The Textual standard ``Footer()`` rendered a
        # SECOND stacked footer row of raw binding hints — confusing
        # double chrome. We still yield it (its presence keeps Textual's
        # binding-hint machinery wired for screen readers) but hide it so
        # only ONE footer is visible. Hidden in ``on_mount`` so the
        # styles object exists; ``display=none`` reclaims the row.
        yield Footer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        # TUI-3 single-footer fix — collapse the raw Textual Footer so
        # only the keygen F-key bar is visible. Best-effort: a missing
        # Footer (some Textual versions / test harnesses) is harmless.
        try:
            from textual.widgets import Footer as _Footer

            self.query_one(_Footer).styles.display = "none"
        except Exception:  # noqa: BLE001
            pass
        # Populate the DEVICES table.
        if self._devices_table is not None:
            table = self._devices_table
            table.add_columns(
                "#", "Model", "OS", "Hashrate", "Temp", "Util", "Status"
            )
            self._fill_devices_rows(table)
            self._update_devices_empty_state()

        # Fleet refresh — re-poll the device list on a steady cadence.
        # Handle captured so on_unmount can stop it explicitly (V2-X6).
        self._fleet_timer = self.set_interval(
            self.FLEET_INTERVAL_MS / 1000.0,
            self._tick_fleet,
            name="fleet-tick",
        )
        # Log ticker — start with a default delay; reschedule each tick
        # with a jittered 700-2500 ms interval to match JS scheduleLog().
        self._schedule_next_log()

        # Seed the accepted-share cursor at the *current* tail so we
        # don't fire THE DROP for buffer lines that existed before the
        # screen mounted (e.g. the "mining..." starter lines).
        try:
            lines = self._data.log_lines()
            if lines:
                self._last_seen_log_text = lines[-1].text
        except Exception:  # noqa: BLE001
            pass

        # Min-terminal-size guard: evaluate once on mount (covers the
        # case of launching into an already-too-small terminal).
        self._apply_size_guard()

        # Phase 1 audit T1-1 / T1-2 — paint the initial status strip +
        # welcome overlay state. _tick_fleet will keep them fresh from
        # here on.
        self._refresh_status_strip()
        self._refresh_welcome_overlay()

    # ------------------------------------------------------------------
    # THE DROP — hashrate feed for the copper raster bars
    # ------------------------------------------------------------------

    def _fleet_hashrate_ths(self) -> Optional[float]:
        """Total fleet hashrate in TH/s (or None) for the copper bars.

        Passed to C2-BAR's ``RasterBars(get_hashrate=...)`` so the
        background copper speed *is* the mine's pulse (honest telemetry,
        not decoration). Never raises — returns None on any hiccup so
        the bars fall back to their idle phase.
        """
        try:
            devices = self._data.devices()
            if devices:
                return float(sum(m.hashrate_ths for m in devices))
            stats = self._data.stats()
            return float(getattr(stats, "hashrate_ths", 0.0))
        except Exception:  # noqa: BLE001
            return None

    # ------------------------------------------------------------------
    # Min-terminal-size guard (V1-D folded a11y)
    # ------------------------------------------------------------------

    # Viable floor — below this the 7-col DEVICES table clips columns
    # (Status/Util vanish with no scroll indicator → a *correctness*
    # bug, not just cosmetic) and the F-key bar truncates both ends.
    MIN_TERM_WIDTH: int = 72
    MIN_TERM_HEIGHT: int = 20

    def on_resize(self, event) -> None:  # noqa: ANN001
        """Re-evaluate the min-size guard whenever the terminal resizes."""
        self._apply_size_guard()

    def _terminal_size(self) -> tuple[int, int]:
        """(width, height) of the current terminal — best effort."""
        try:
            sz = self.app.size  # Textual Size
            return int(sz.width), int(sz.height)
        except Exception:  # noqa: BLE001
            try:
                import shutil

                ts = shutil.get_terminal_size(fallback=(80, 24))
                return int(ts.columns), int(ts.lines)
            except Exception:  # noqa: BLE001
                return 80, 24

    def _is_terminal_too_small(self) -> bool:
        w, h = self._terminal_size()
        return w < self.MIN_TERM_WIDTH or h < self.MIN_TERM_HEIGHT

    def _apply_size_guard(self) -> None:
        """Show a clear 'resize' message instead of clipping silently.

        Below ~72x20 the DEVICES table loses columns with no scroll
        indicator — the operator can't see miner status. We overlay a
        high-contrast guard message (full screen) and hide the normal
        body; restored automatically when the terminal grows back.
        """
        guard = self._size_guard
        if guard is None:
            return
        too_small = self._is_terminal_too_small()
        try:
            if too_small:
                w, h = self._terminal_size()
                guard.update(
                    f"{scene_header('Terminal too small', 'dcent-magenta')}\n\n"
                    f"DCENT_TOOLBOX needs at least "
                    f"[b]{self.MIN_TERM_WIDTH}x{self.MIN_TERM_HEIGHT}[/] "
                    f"(current: [b]{w}x{h}[/]).\n"
                    "Resize the window, or run "
                    "[b cyan]dcent doctor <ip>[/] for a one-shot report."
                )
                # Overlay full-screen, high contrast, on top of everything.
                guard.styles.display = "block"
                guard.styles.layer = "fx-overlay"
                guard.styles.width = "100%"
                guard.styles.height = "100%"
                guard.styles.background = token_hex("dcent-bg")
                guard.styles.color = token_hex("dcent-white")
                guard.styles.content_align = ("center", "middle")
                guard.styles.text_align = "center"
            else:
                guard.styles.display = "none"
        except Exception:  # noqa: BLE001 — guard is additive; never fatal
            pass

    # ------------------------------------------------------------------
    # Tick callbacks
    # ------------------------------------------------------------------

    def _tick_fleet(self) -> None:
        # ``tick_stats`` keeps the data source's internal projection fresh
        # (the detail page reads per-miner status); the main screen only
        # needs the device-list refresh.
        try:
            self._data.tick_stats()
        except Exception:  # noqa: BLE001
            pass
        self._fleet_frame = (self._fleet_frame + 1) % 1024
        # Refresh the devices table contents. The list may have grown
        # (live discovery) or shrunk (offline transitions), so we
        # rebuild rather than append.
        self._refresh_devices_table()
        # Phase 1 audit T1-1 / T1-2 — refresh the status strip + welcome
        # overlay on the SAME cadence (no new timer).
        self._refresh_status_strip()
        self._refresh_welcome_overlay()
        # Demoscene polish — rotate the title-bar tagline (~8 s) on the
        # SAME cadence. FX-gated: under --no-fx the bar stays on frame 0.
        if self._enable_fx:
            self._refresh_title_bar()

    def _refresh_title_bar(self) -> None:
        """Advance the title-bar tagline rotation. Never raises."""
        idx = self._fleet_frame // _TITLE_TAGLINE_TICKS
        try:
            self.query_one("#title-bar", Static).update(_title_bar_text(idx))
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    # Phase 1 audit T1-1 — persistent status strip
    # ------------------------------------------------------------------

    def _discovery_snapshot(self) -> dict:
        """Snapshot the data source's discovery + poll state.

        Tries ``get_discovery_status()`` first (the canonical seam if a
        future data source exposes it). Falls back to introspecting
        ``_auto_scan`` / ``_paused`` / ``_poll_interval_s`` etc. on the
        :class:`LiveMinerDataSource`. Mock sources don't expose any of
        these — we return a sane "idle / unknown" snapshot. Never
        raises; the strip is decorative, not load-bearing."""
        snap: dict = {
            "scanning": False,
            "scan_target": "",
            "scan_done": 0,
            "scan_total": 0,
            "last_scan_minutes": None,
            "poll_interval_s": None,
            "paused": False,
            "miner_errors": 0,
        }
        ds = self._data
        # Preferred seam.
        getter = getattr(ds, "get_discovery_status", None)
        if callable(getter):
            try:
                ext = getter() or {}
                if isinstance(ext, dict):
                    snap.update(
                        {k: v for k, v in ext.items() if k in snap}
                    )
            except Exception:  # noqa: BLE001
                pass
        # Best-effort introspection.
        try:
            snap["paused"] = bool(getattr(ds, "paused", False) or
                                  getattr(ds, "_paused", False))
        except Exception:  # noqa: BLE001
            pass
        try:
            cfg = getattr(ds, "_cfg", None)
            poll = getattr(cfg, "poll_interval_s", None)
            if poll is None:
                poll = getattr(ds, "_poll_interval_s", None)
            if poll is not None:
                snap["poll_interval_s"] = float(poll)
            scan_target = getattr(cfg, "scan_range", None)
            if not snap["scan_target"] and scan_target:
                snap["scan_target"] = str(scan_target)
        except Exception:  # noqa: BLE001
            pass
        try:
            errs = getattr(ds, "_miner_errors", None)
            if isinstance(errs, dict):
                snap["miner_errors"] = len(errs)
        except Exception:  # noqa: BLE001
            pass
        return snap

    def _app_flags_for_strip(self) -> dict:
        """Mute / FX flags for the right-hand side of the status strip."""
        muted = False
        try:
            app = self.app
            muted = bool(
                getattr(app, "muted", False)
                or getattr(app, "_audio_muted", False)
            )
        except Exception:  # noqa: BLE001
            muted = False
        return {"muted": muted, "fx_off": not self._enable_fx}

    def _render_status_strip(self) -> str:
        """Render the single-line status strip above the F-key footer."""
        snap = self._discovery_snapshot()
        flags = self._app_flags_for_strip()
        # Discovery segment.
        if snap.get("scanning"):
            target = snap.get("scan_target") or "—"
            done = int(snap.get("scan_done") or 0)
            total = int(snap.get("scan_total") or 0)
            if total > 0:
                disc = f"scanning {target} ({done}/{total})"
            else:
                disc = f"scanning {target}"
        elif snap.get("last_scan_minutes") is not None:
            try:
                disc = f"last scan {int(snap['last_scan_minutes'])}m ago"
            except Exception:  # noqa: BLE001
                disc = "discovery: idle"
        else:
            disc = "discovery: idle"
        # Poll cadence.
        poll = snap.get("poll_interval_s")
        if poll is not None:
            poll_seg = f"poll: {int(poll)}s"
        else:
            poll_seg = "poll: —"
        try:
            miners = len(self._data.devices())
        except Exception:  # noqa: BLE001
            miners = 0
        errored = int(snap.get("miner_errors") or 0)
        bits = [disc, poll_seg]
        if snap.get("paused"):
            bits.append("[yellow]paused[/yellow]")
        if flags["muted"]:
            bits.append("[dim]mute[/dim]")
        if flags["fx_off"]:
            bits.append("[dim]fx-off[/dim]")
        bits.append(f"{miners} miners")
        if errored:
            bits.append(f"[red]{errored} errored[/red]")
        else:
            bits.append("0 errored")
        status_line = "[dim]│[/dim] " + " · ".join(bits) + " [dim]│[/dim]"
        # Lead with an action hint so the operator always knows what they
        # can do with the highlighted/selected unit — the single most
        # common "I see no actions" confusion. Falls back to discovery
        # hints when nothing is on the wire.
        action_hint = self._render_action_hint(miners)
        if action_hint:
            return action_hint + "   " + status_line
        return status_line

    def _render_action_hint(self, miner_count: int) -> str:
        """Selection-aware action affordances for the status strip."""
        if miner_count <= 0:
            return (
                "[b green]▶[/b green] [b]\\[R][/b] scan · "
                "[b]\\[A][/b] add miner · [b]\\[Ctrl+P][/b] commands · "
                "[b]\\[F1][/b] help"
            )
        try:
            selected = list(self.selected_miners or [])
        except Exception:  # noqa: BLE001
            selected = []
        if len(selected) > 1:
            return (
                f"[b magenta]▶[/b magenta] [b]{len(selected)} selected[/b] · "
                "[b]\\[Enter][/b] bulk actions · [b]\\[Space][/b] toggle"
            )
        # Single highlighted row.
        idx = self._current_row_index()
        target = None
        if idx is not None:
            try:
                target = self._device_label(idx)
            except Exception:  # noqa: BLE001
                target = None
        who = f"[b cyan]{target}[/b cyan]" if target else "this unit"
        return (
            f"[b green]▶[/b green] {who} · [b]\\[Enter][/b] actions · "
            "[b]\\[O][/b] open · [b]\\[Space][/b] select · [b]\\[A][/b] add"
        )

    def _refresh_status_strip(self) -> None:
        if self._status_strip is None:
            return
        try:
            self._status_strip.update(self._render_status_strip())
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    # Phase 1 audit T1-2 — centered welcome overlay
    # ------------------------------------------------------------------

    def _is_currently_scanning(self) -> bool:
        snap = self._discovery_snapshot()
        return bool(snap.get("scanning"))

    def _refresh_welcome_overlay(self) -> None:
        """Show the overlay only on first launch with no devices and no
        scan-ever-started; hide it as soon as any of those change."""
        overlay = self._welcome_overlay
        if overlay is None:
            return
        try:
            devices = self._data.devices()
        except Exception:  # noqa: BLE001
            devices = []
        scanning = self._is_currently_scanning()
        if scanning or devices:
            self._scan_ever_started = True
        show = (
            not self._scan_ever_started
            and not scanning
            and not devices
        )
        try:
            if show:
                overlay.styles.display = "block"
                overlay.styles.layer = "fx-overlay"
                overlay.styles.width = "100%"
                overlay.styles.height = "auto"
                overlay.styles.content_align = ("center", "middle")
                overlay.styles.text_align = "center"
            else:
                overlay.styles.display = "none"
        except Exception:  # noqa: BLE001
            pass

    def _fill_devices_rows(self, table: DataTable) -> None:
        """Initial population — recorded row keys allow Enter/Space to
        map cursor → miner."""
        self._row_to_index.clear()
        for idx, m in enumerate(self._data.devices()):
            row_key = table.add_row(*self._device_row_values(idx, m))
            self._row_to_index[row_key] = idx

    def _device_row_values(
        self, idx: int, miner
    ) -> tuple[str, str, str, str, str, str, str]:
        """Return the rendered DEVICES row values for ``miner``."""
        selected = self._device_label(idx) in set(self.selected_miners or [])
        slot = f"#{getattr(miner, 'slot', idx):02d}"
        if selected:
            slot = f"[bold cyan]✓[/bold cyan]{slot}"
        # Phase 1 audit T1-3 — surface per-miner errors in the Status
        # column. Read ``_miner_errors[ip]`` from the data source (live
        # backend); mock sources won't have it and we fall back to the
        # existing mining-state badge.
        err_label = self._miner_error_label(idx, miner)
        if err_label:
            status_cell = f"[bold red]⚠ {err_label}[/bold red]"
        else:
            status_cell = miner_status_badge(
                bool(getattr(miner, "mining", False)),
                frame=self._fleet_frame + idx,
            )
        return (
            slot,
            miner.name,
            miner.os_label,
            f"{miner.hashrate_ths:.0f} TH/s",
            f"{miner.temp_c}°C",
            f"[{miner.utilization_bar(10)}] {miner.utilization:3d}%",
            status_cell,
        )

    def _miner_error_label(self, idx: int, miner) -> str:
        """Return a truncated error label for ``miner`` or empty.

        Best-effort: looks up ``_miner_errors[ip]`` on the data source.
        Truncates to 12 chars so the Status column stays narrow."""
        try:
            errs = getattr(self._data, "_miner_errors", None)
            if not isinstance(errs, dict) or not errs:
                return ""
            ip = self._device_label(idx)
            err = errs.get(ip)
            if not err:
                return ""
            text = str(err).splitlines()[0]
            if len(text) > 12:
                text = text[:12]
            return text
        except Exception:  # noqa: BLE001
            return ""

    def _render_devices_empty_hint(self) -> str:
        """Operator guidance for the intentional no-auto-scan state."""
        return (
            "[bold cyan]No miners loaded.[/bold cyan]\n"
            "No network scan has run yet. Press [bold]R[/bold] to scan "
            "the configured CIDR, or launch with [bold]--targets IP,IP[/bold] "
            "for known miners.\n"
            "Use [bold]Ctrl+P[/bold] for local tools and [bold]F1[/bold] "
            "for the full key map."
        )

    def _update_devices_empty_state(self, devices: list | None = None) -> None:
        """Show an explicit empty state instead of an inert blank table."""
        if devices is None:
            try:
                devices = self._data.devices()
            except Exception:  # noqa: BLE001
                devices = []
        has_devices = bool(devices)
        hint = self._devices_empty_hint
        table = self._devices_table
        try:
            if hint is not None:
                hint.styles.display = "none" if has_devices else "block"
            if table is not None:
                table.styles.display = "block" if has_devices else "none"
        except Exception:  # noqa: BLE001
            pass

    def _refresh_devices_table(self) -> None:
        if self._devices_table is None:
            return
        table = self._devices_table
        devices = self._data.devices()
        self._update_devices_empty_state(devices)
        # Rebuild only if the shape changed; otherwise update cells in
        # place so same-count live refreshes show current OS/hash/temp.
        if table.row_count != len(devices):
            table.clear()
            self._fill_devices_rows(table)
            self._reapply_selection_styles()
            return
        if table.row_count == 0:
            self._fill_devices_rows(table)
            self._reapply_selection_styles()
            return
        from textual.coordinate import Coordinate
        for idx, m in enumerate(devices):
            for col, value in enumerate(self._device_row_values(idx, m)):
                try:
                    table.update_cell_at(Coordinate(idx, col), value)
                except Exception:  # noqa: BLE001
                    continue

    def _tick_log(self) -> None:
        # V2-X6: the self-re-arming log chain must die the instant the
        # screen is unmounted — otherwise a buried MainScreen keeps
        # ticking the data source + firing THE DROP's flash/sting while
        # the operator is on the detail/fleet screen.
        if self._stopping:
            return
        self._data.tick_log()
        # THE DROP — fire the one-shot copper-flash + chiptune sting for
        # any *new* pool-accepted line since the last tick. Uses the
        # SINGLE canonical classifier (data._kind_is_accepted via
        # LogLine.is_accepted) — the fleet map's _drain_accepted_share_events
        # routes through the SAME LogLine.is_accepted property (the old
        # divergent open-coded `"accepted" in text or "▲" in line.text`
        # substring copy at fleet_map.py was deleted). Both surfaces now
        # provably agree on exactly what "the drop" is. On the live
        # source, the accepted line itself is emitted by
        # LiveMinerDataSource so THE DROP fires on real hardware, not just
        # --mock.
        self._drain_accepted_drop()
        if self._log_block is not None:
            self._log_block.update(self._render_log())
        # Reschedule with fresh jitter.
        self._schedule_next_log()

    def _drain_accepted_drop(self) -> int:
        """Fire THE DROP for new accepted-share lines; return the count.

        Cursor-based (``_last_seen_log_text``) so a given line fires the
        flash/sting exactly once even though the bounded log buffer is
        re-read every tick. Mirrors the fleet-map
        ``_drain_accepted_share_events`` pattern. Returns the number of
        new accepted lines (used by tests).
        """
        try:
            lines = self._data.log_lines()
        except Exception:  # noqa: BLE001
            return 0
        if not lines:
            return 0
        last_text = self._last_seen_log_text
        new_lines = []
        seen_cursor = last_text == ""
        for line in lines:
            if not seen_cursor:
                if line.text == last_text:
                    seen_cursor = True
                continue
            new_lines.append(line)
        if not seen_cursor:
            # Cursor fell off the end of the bounded buffer — treat the
            # whole (small) buffer as new.
            new_lines = list(lines)
        self._last_seen_log_text = lines[-1].text

        fired = 0
        for line in new_lines:
            try:
                accepted = line.is_accepted
            except Exception:  # noqa: BLE001
                accepted = False
            if not accepted:
                continue
            fired += 1
            # Visible half — one-shot copper-flash (no-op under --no-fx;
            # the magenta colour + ▲ glyph in LogLine.render still show).
            if self._accept_flash is not None:
                try:
                    self._accept_flash.flash()
                except Exception:  # noqa: BLE001
                    pass
            # Audio half — C4-AUD one-shot sting (defensive import; safe
            # no-op under --no-audio / DCENT_NO_AUDIO / no backend).
            self._ring_accept_sting()
        return fired

    def _ring_accept_sting(self) -> None:
        """Ring the chiptune accepted-share sting (defensive, never raises).

        Cross-agent contract: ``dcent_toolbox.audio.player.trigger_sting``
        (Agent C4-AUD) exists, is a safe no-op when audio is unavailable
        / ``--no-audio`` / ``DCENT_NO_AUDIO``, and never raises. Imported
        defensively so this branch merges independently of C4-AUD.
        """
        try:
            from ...audio.player import trigger_sting  # type: ignore
        except Exception:  # noqa: BLE001 — symbol absent / no audio extra
            return
        try:
            trigger_sting("accepted_share")
        except Exception:  # noqa: BLE001 — belt-and-braces
            return

    def _schedule_next_log(self) -> None:
        # V2-X6: never re-arm once unmounting (belt-and-braces with the
        # guard at the top of _tick_log — if unmount lands between a
        # tick and its re-schedule the chain still terminates here).
        if self._stopping:
            return
        # MockDataSource exposes the jitter generator; other backends
        # may not, so default to the constant cadence.
        delay_ms = getattr(
            self._data,
            "next_log_delay_ms",
            lambda: self.LOG_INTERVAL_MS_DEFAULT,
        )()
        self._log_timer = self.set_timer(delay_ms / 1000.0, self._tick_log)

    def on_unmount(self) -> None:
        """Stop the screen's timers on dismiss (V2-X6 timer-leak sweep).

        The fleet tick is a captured ``set_interval`` handle; the log
        ticker is a self-re-arming ``set_timer`` chain that Textual does
        NOT auto-cancel on screen dismiss. Setting ``_stopping`` kills
        the chain at the next (or in-flight) ``_tick_log`` /
        ``_schedule_next_log`` check; the captured handles are also
        stopped explicitly. Mirrors the captured-handle / stop-on-unmount
        idiom in :mod:`dcent_toolbox.tui.fx.decode_chars` and
        :mod:`dcent_toolbox.tui.widgets.group_tag`. Best-effort — a
        failed ``.stop()`` never breaks teardown.
        """
        self._stopping = True
        for handle in (self._log_timer, self._fleet_timer):
            if handle is None:
                continue
            try:
                handle.stop()
            except Exception:  # noqa: BLE001 — teardown is best-effort
                pass

    # ------------------------------------------------------------------
    # Render helpers — pure-functional, no widget state
    #
    # POOL / STATS rendering moved to the per-miner detail page
    # (``screens/detail.py`` Overview + Pools tabs) — they're no longer
    # global on this screen.
    # ------------------------------------------------------------------

    def _render_log(self):
        """Render the LIVE OUTPUT buffer as a kind-aware Rich ``Text``.

        Each :class:`~..data.LogLine` now renders to a kind-aware
        ``Text`` (accepted = magenta + ``▲`` glyph — THE DROP + the
        non-color a11y signal; error = red; info = dim). We join the
        per-line ``Text`` objects with newlines so the colour + glyph
        survive into the ``Static``. ``Static`` accepts any Rich
        renderable, so returning ``Text`` (not ``str``) is correct and
        keeps the accepted-share line visually celebrated.
        """
        from rich.text import Text

        lines = self._data.log_lines()
        if not lines:
            return Text.from_markup(
                scene_empty_state(
                    "No carrier traffic",
                    "R rescan · Ctrl+P command palette",
                )
            )
        out = Text()
        for i, line in enumerate(lines):
            if i:
                out.append("\n")
            out.append_text(line.render())
        return out

    # ------------------------------------------------------------------
    # Bulk select + Enter → DeviceActionMenu
    # ------------------------------------------------------------------

    def _current_row_index(self) -> int | None:
        """Return the cursor row index, or None if no devices."""
        table = self._devices_table
        if table is None or table.row_count == 0:
            return None
        try:
            return int(table.cursor_row)
        except Exception:  # noqa: BLE001
            return None

    def _miner_for_row(self, idx: int):
        devices = self._data.devices()
        if 0 <= idx < len(devices):
            return devices[idx]
        return None

    def _device_label(self, idx: int) -> str:
        """Stable identifier used in bulk-select lists.

        For mock devices we use the miner ``name`` since they have no
        IP; for live miners the ``name`` is typically ``"<ip> · <model>"``
        — we want the IP portion when present, otherwise the full name.
        """
        m = self._miner_for_row(idx)
        if m is None:
            return f"#row-{idx}"
        name = m.name or f"#row-{idx}"
        # Live format: "192.168.1.139 · Antminer S19j Pro"
        if " · " in name:
            return name.split(" · ", 1)[0]
        return name

    def _reapply_selection_styles(self) -> None:
        """Mark selected rows with a cyan ✓ in column 0.

        Textual's DataTable in this version has no per-row CSS API, so
        we approximate the visual cue by rewriting the leading "#NN"
        cell. ``update_cell_at`` takes a Coordinate and avoids the
        ColumnKey lookup that ``update_cell(row_key, "#", ...)`` would
        require (which trips up the synthetic column id "#" since the
        column was added via ``add_columns`` with that header label).
        """
        table = self._devices_table
        if table is None or table.row_count == 0:
            return
        selected = set(self._compute_selected_indexes())
        from textual.coordinate import Coordinate
        for idx in range(table.row_count):
            m = self._miner_for_row(idx)
            base_label = f"#{getattr(m, 'slot', idx):02d}"
            try:
                if idx in selected:
                    table.update_cell_at(
                        Coordinate(idx, 0),
                        f"[bold cyan]✓[/bold cyan]{base_label}",
                    )
                else:
                    table.update_cell_at(
                        Coordinate(idx, 0), base_label
                    )
            except Exception:  # noqa: BLE001
                # Cell might not exist yet during the first paint; ignore.
                continue

    def _compute_selected_indexes(self) -> list[int]:
        """Translate ``selected_miners`` labels back to row indexes."""
        sel_set = set(self.selected_miners or [])
        out: list[int] = []
        for idx in range(len(self._data.devices())):
            if self._device_label(idx) in sel_set:
                out.append(idx)
        return out

    def _resolved_targets(self) -> list[str]:
        """Pick the action targets: bulk-selected if any, else the row
        under the cursor."""
        if self.selected_miners:
            return list(self.selected_miners)
        idx = self._current_row_index()
        if idx is None:
            return []
        return [self._device_label(idx)]

    # ------------------------------------------------------------------
    # TUI-1 — no silent no-ops: empty-target → pick-a-target picker
    # ------------------------------------------------------------------

    def _require_target(self, action_label: str) -> bool:
        """Return True if a target is already resolved.

        If NOT, open the :class:`TargetPickerModal` (Scan / Add-by-IP /
        Listen-for-IP-report) so a target-requiring action is NEVER a
        silent dead keypress on first launch (TUI-1). The caller bails
        when this returns False; the operator gets the target onto the
        DEVICES table, then re-triggers the action.
        """
        try:
            if self._resolved_targets():
                return True
        except Exception:  # noqa: BLE001
            pass
        self._open_target_picker(action_label)
        return False

    def _open_target_picker(self, action_label: str) -> None:
        """Push the pick-a-target modal and route the chosen flow."""
        from ..widgets.target_picker import TargetPickerModal

        try:
            self.app.push_screen(
                TargetPickerModal(action_label=action_label),
                self._on_target_picker_choice,
            )
        except Exception:  # noqa: BLE001
            # Last-resort: at least tell the operator what to do rather
            # than swallow the keypress.
            try:
                self.app.notify(
                    "Select a miner first — press R to scan, A to add "
                    "by IP, or Ctrl+L to listen for an IP report.",
                    severity="warning",
                )
            except Exception:  # noqa: BLE001
                pass

    def _on_target_picker_choice(self, choice: Optional[str]) -> None:
        """Route the TargetPickerModal choice onto the existing flows.

        Reuses the single canonical implementation of each path (the
        ``R`` rescan, the ``A`` add-by-IP modal, the ``Ctrl+L`` IP-report
        listener) — this modal is a router, not a second implementation.
        """
        if not choice:
            return
        if choice == "scan":
            self._scan_ever_started = True
            rescan = getattr(self._data, "rescan", None)
            if callable(rescan):
                try:
                    rescan()
                    self.app.notify("Scanning the network — press R to rescan.")
                except Exception:  # noqa: BLE001
                    pass
            else:
                # Mock source: nudge the operator toward the real path.
                try:
                    self.app.notify(
                        "Scanning isn't available in demo mode. Launch "
                        "'dcent tui' (live) and press R.",
                        severity="warning",
                    )
                except Exception:  # noqa: BLE001
                    pass
        elif choice == "add":
            self.action_add_miner()
        elif choice == "listen":
            self.action_listen_ip_report()

    # ------------------------------------------------------------------
    # TUI-2 — fleet map / matrix reachable from inside the TUI
    # TUI-5 — task-oriented landing launcher
    # ------------------------------------------------------------------

    def action_fleet_map(self) -> None:
        """G: open the live fleet MAP.

        Read-only; reuses the same :class:`MinerDataSource` the main
        screen is driven from, and honours ``--no-fx``.
        """
        try:
            from .fleet_map import FleetMapScreen

            self.app.push_screen(
                FleetMapScreen(self._data, enable_fx=self._enable_fx)
            )
        except Exception:  # noqa: BLE001
            try:
                self.app.notify(
                    "Couldn't open the fleet map.", severity="error"
                )
            except Exception:  # noqa: BLE001
                pass

    def action_fleet_matrix(self) -> None:
        """F5: open the fleet MATRIX status grid (sister of the map)."""
        try:
            from .fleet_matrix import FleetMatrixScreen

            self.app.push_screen(
                FleetMatrixScreen(self._data, enable_fx=self._enable_fx)
            )
        except Exception:  # noqa: BLE001
            try:
                self.app.notify(
                    "Couldn't open the fleet matrix.", severity="error"
                )
            except Exception:  # noqa: BLE001
                pass

    def action_task_launcher(self) -> None:
        """F3: open the task-oriented "What do you want to do?" launcher."""
        from ..widgets.launcher import TaskLauncherModal

        try:
            self.app.push_screen(
                TaskLauncherModal(), self._on_launcher_goal
            )
        except Exception:  # noqa: BLE001
            return

    def _on_launcher_goal(self, goal: Optional[str]) -> None:
        """Route a launcher goal onto the right existing surface."""
        if not goal:
            return
        if goal == "install":
            # Install needs a target — _require_target opens the picker
            # if none is selected, so this is never a dead end.
            self.action_install_wizard()
        elif goal == "diagnose":
            self._open_goal_palette("diagnostics")
        elif goal == "tune":
            self._open_goal_palette("tuning")
        elif goal == "secure":
            self._open_goal_palette("security")
        elif goal == "fleet":
            self.action_fleet_ops()
        elif goal == "recover":
            self.open_recovery_persona()

    def _open_goal_palette(self, category: str) -> None:
        """Open the command palette pre-filtered to a category.

        The palette's category-exact match tier groups all of that
        category's tools first (registry ``_score`` tier 3), so passing
        the bare category name lands the operator on the relevant tools
        without memorising any tool name.
        """
        try:
            self.app.push_screen(
                CommandPalette(initial_query=category),
                self._on_palette_pick,
            )
        except Exception:  # noqa: BLE001
            # Fall back to the unfiltered palette.
            try:
                self.open_command_palette()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------
    # TUI-7 — quick-find: filter the DEVICES table by /
    # ------------------------------------------------------------------

    def action_quick_find(self) -> None:
        """`/`: prompt for a substring and jump the cursor to the first
        matching DEVICES row (IP / model / OS / status).

        A lightweight finder — not a full filter view — so it never hides
        rows (which would desync the bulk-select index map). It moves the
        cursor to the first match and notifies on a miss.
        """
        table = self._devices_table
        if table is None or table.row_count == 0:
            try:
                self.app.notify(
                    "No miners to find yet — press R to scan or A to add "
                    "by IP.",
                    severity="warning",
                )
            except Exception:  # noqa: BLE001
                pass
            return
        from ..tools import ArgSpec
        from ..widgets.arg_prompt import ArgPromptModal

        spec = ArgSpec(
            name="query",
            type="str",
            required=True,
            description="Find miner (IP / model / OS substring)",
        )

        def _on_submit(result) -> None:
            if not result:
                return
            q = str(result.get("query", "")).strip()
            if q:
                self._jump_to_match(q)

        try:
            self.app.push_screen(
                ArgPromptModal("░▒▓ FIND MINER ▓▒░", [spec]),
                _on_submit,
            )
        except Exception:  # noqa: BLE001
            return

    def _device_search_haystack(self, idx: int, miner) -> str:
        """Lowercased searchable text for one device row."""
        parts = [
            self._device_label(idx),
            getattr(miner, "name", "") or "",
            getattr(miner, "os_label", "") or "",
            getattr(miner, "firmware", "") or "",
        ]
        return " ".join(str(p) for p in parts).lower()

    def _jump_to_match(self, query: str) -> int | None:
        """Move the cursor to the first row matching *query*; return its
        index or None on no match (and notify)."""
        table = self._devices_table
        if table is None:
            return None
        q = query.strip().lower()
        devices = self._data.devices()
        for idx, m in enumerate(devices):
            if q in self._device_search_haystack(idx, m):
                try:
                    table.move_cursor(row=idx)
                    table.focus()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    self.app.notify(
                        f"Found: {self._device_label(idx)}", timeout=2.0
                    )
                except Exception:  # noqa: BLE001
                    pass
                return idx
        try:
            self.app.notify(
                f"No miner matches '{query}'.", severity="warning"
            )
        except Exception:  # noqa: BLE001
            pass
        return None

    # ------------------------------------------------------------------
    # Actions — palette / device menu / help / split-view toggle
    # ------------------------------------------------------------------

    def action_open_device_menu(self) -> None:
        """Enter on the DEVICES table: open the action menu."""
        targets = self._resolved_targets()
        if not targets:
            return
        # Resolve per-target firmware so the DeviceActionMenu can filter
        # out tools that don't apply. The data source may not expose a
        # firmware lookup (mock mode) — degrade to None (wildcard).
        lookup = getattr(self._data, "firmware_for_target", None)
        target_firmwares: list[str | None] | None
        if callable(lookup):
            target_firmwares = []
            for t in targets:
                try:
                    target_firmwares.append(lookup(t))
                except Exception:  # noqa: BLE001
                    target_firmwares.append(None)
        else:
            target_firmwares = None
        menu = DeviceActionMenu(
            targets=targets,
            target_firmwares=target_firmwares,
        )
        self.app.push_screen(menu, self._on_device_menu_pick)

    def action_add_miner(self) -> None:
        """`A`: add a miner by IP without scanning the network.

        Opens a one-field prompt; on submit the IP is handed to the live
        data source (`add_target`) which seeds + detects it on the next
        poll. No-op on data sources that don't support manual add (mock).
        """
        adder = getattr(self._data, "add_target", None)
        if not callable(adder):
            self.app.notify(
                "Manual add isn't available in this mode.",
                severity="warning",
            )
            return
        from ..tools import ArgSpec
        from ..widgets.arg_prompt import ArgPromptModal

        spec = ArgSpec(
            name="ip",
            type="str",
            required=True,
            description="Miner IP address (e.g. 192.168.1.79)",
        )

        def _on_submit(result) -> None:
            if not result:
                return
            ip = str(result.get("ip", "")).strip()
            if not ip:
                return
            if adder(ip):
                self.app.notify(f"Added {ip} — detecting…")
            else:
                self.app.notify(f"{ip} is blank or already tracked.")

        self.app.push_screen(
            ArgPromptModal("░▒▓ ADD MINER BY IP ▓▒░", [spec]),
            _on_submit,
        )

    def action_listen_ip_report(self) -> None:
        """`Ctrl+L`: listen ~30s for the IP Report button broadcast.

        Each unit that announces itself is added via the live source's
        `add_target`. Runs as a Textual worker so the UI stays live.
        """
        adder = getattr(self._data, "add_target", None)
        if not callable(adder):
            self.app.notify(
                "IP Report listening isn't available in this mode.",
                severity="warning",
            )
            return
        self.run_worker(
            self._ip_report_worker(adder),
            name="ip-report-listen",
            exclusive=True,
            group="ip-report",
        )

    async def _ip_report_worker(self, adder) -> None:
        from dcent_toolbox.core.ip_reporter import listen_for_ip_reports

        self.app.notify(
            "Listening 30s for the IP Report button — press it on the "
            "control board now."
        )
        added: list[str] = []

        def _on_report(report) -> None:
            try:
                if adder(report.ip):
                    added.append(report.ip)
                    self.app.notify(f"IP report: added {report.ip}")
            except Exception:  # noqa: BLE001
                pass

        try:
            reports = await listen_for_ip_reports(30.0, on_report=_on_report)
        except OSError as exc:
            self.app.notify(
                f"Couldn't listen on UDP 14235: {exc}", severity="error"
            )
            return
        if not reports:
            self.app.notify(
                "No IP report received. Did you press the button?",
                severity="warning",
            )

    def action_toggle_select(self) -> None:
        """Space toggles bulk-select on the current cursor row."""
        idx = self._current_row_index()
        if idx is None:
            return
        label = self._device_label(idx)
        sel = list(self.selected_miners)
        if label in sel:
            sel.remove(label)
        else:
            sel.append(label)
        # Trigger watcher.
        self.selected_miners = sel
        self._reapply_selection_styles()

    def action_help(self) -> None:
        """F1: open the help modal."""
        self.app.push_screen(HelpModal())

    def action_bmu_wizard(self) -> None:
        """Ctrl+B: open the BMU Wizard.

        Opens :class:`BmuWizard` for read-only inspection of Bitmain BMU
        containers / VNish .SIG blobs / S21 AMLSECU! containers. The
        wizard is local-only and never contacts a miner.
        """
        wizard = BmuWizard()
        try:
            self.app.push_screen(wizard, self._on_bmu_wizard_close)
        except Exception:  # noqa: BLE001
            return

    def _on_bmu_wizard_close(self, result) -> None:
        """Hook called when the BMU wizard dismisses.

        Wave-4 install wizard convention: render the final ToolResult in
        the OutputPanel split view so the operator gets a persistent
        summary after the modal closes.
        """
        if result is None:
            return
        # Minimal spec stub so the OutputPanel header is sensible.
        from ..tools import ToolSpec

        spec = ToolSpec(
            name="bmu-wizard",
            title="BMU Wizard",
            risk="read",
            requires_target=False,
            supports_bulk=False,
            has_plan_mode=False,
            args=(),
            description="BMU inspection wizard outcome",
            category="firmware",
            applies_to_firmware=(),
        )
        try:
            self._start_output_panel(spec, [])
            if self._output_panel is not None:
                if getattr(result, "raw_output", None):
                    self._output_panel.append_line(result.raw_output)
                self._output_panel.finish_run(result)
        except Exception:  # noqa: BLE001
            return

    def action_toggle_fx(self) -> None:
        """B: pause/resume background animations (bounce scroller + rainbow
        border) at runtime, without relaunching. No-op under ``--no-fx``
        (the rainbow-border timer isn't mounted and the scroller starts
        paused — toggling it here would un-pause it, so skip when not
        enabled)."""
        from textual.css.query import NoMatches

        if not self._enable_fx:
            return  # --no-fx: skip the toggle entirely

        widgets = []
        for wid_id in (
            "#wave-text",
            "#bounce-scroller",
            "#fx-raster-bars",
            "#fx-rainbow-timer",
        ):
            try:
                widgets.append(self.query_one(wid_id))
            except NoMatches:
                continue
        if not widgets:
            return
        # Drive ALL FX to one unified target state instead of toggling
        # each independently. RasterBars auto-parks after its first frame
        # (PAUSE_AFTER_FIRST_FRAME), so an independent per-widget toggle
        # desyncs it from the others. Use the bounce-scroller as the
        # canonical "FX running?" reference (it never auto-parks).
        ref = next(
            (w for w in widgets if w.id == "bounce-scroller"), widgets[0]
        )
        target_paused = not bool(getattr(ref, "paused", False))
        for w in widgets:
            try:
                fn = getattr(w, "pause" if target_paused else "resume", None)
                if callable(fn):
                    fn()
                else:
                    toggler = getattr(w, "toggle_pause", None)
                    if callable(toggler) and bool(
                        getattr(w, "paused", False)
                    ) != target_paused:
                        toggler()
            except Exception:  # noqa: BLE001
                pass
        paused_state = target_paused
        try:
            self.app.notify(
                "Background FX paused — press B to resume"
                if paused_state
                else "Background FX resumed",
                timeout=2.5,
            )
        except Exception:  # noqa: BLE001
            pass

    def action_nand_backup_wizard(self) -> None:
        """Ctrl+N: open the NAND Backup Wizard for the focused device.

        Uses the same target-resolution logic as Enter on the device row:
        bulk-selected miners win if any are selected, else the cursor row.
        The wizard handles its own multi-step flow; the dismiss callback
        surfaces a success line into the OutputPanel.
        """
        from ..widgets.nand_backup_wizard import NandBackupWizard, WizardOutcome

        # TUI-1: empty target → open the pick-a-target picker, never a
        # silent no-op.
        if not self._require_target("NAND backup"):
            return
        targets = self._resolved_targets()
        if not targets:
            return
        # The wizard currently runs one target at a time — pick the first.
        target = targets[0]
        wizard = NandBackupWizard(target=target)

        def _on_close(outcome: Optional[WizardOutcome]) -> None:
            self._on_nand_backup_close(outcome)

        try:
            self.app.push_screen(wizard, _on_close)
        except Exception:  # noqa: BLE001
            return

    def _on_nand_backup_close(self, outcome) -> None:  # noqa: ANN001
        """Surface the wizard outcome into the OutputPanel.

        On success, drops a single line into the live log so the operator
        sees the manifest path. On cancel, no-op.
        """
        if outcome is None or getattr(outcome, "cancelled", True):
            return
        try:
            mp = getattr(outcome, "manifest_path", None)
            if self._log_block is not None and mp is not None:
                # No persistent state on the screen log; show a notify.
                try:
                    self.app.notify(
                        f"NAND backup manifest: {mp}",
                        timeout=4.0,
                    )
                except Exception:  # noqa: BLE001
                    pass
        except Exception:  # noqa: BLE001
            return
    def action_sdcard_wizard(self) -> None:
        """Ctrl+D: open the SD-card wizard modal.

        The wizard never contacts a miner. Build / write / sign are all
        local. ProofLadderConfirm gates the destructive steps (build,
        physical write, sign) inside the wizard itself.
        """
        try:
            wizard = SdCardWizard()
            self.app.push_screen(wizard, self._on_sdcard_wizard_close)
        except Exception:  # noqa: BLE001
            return

    def _on_sdcard_wizard_close(self, result) -> None:  # noqa: ANN001
        """Hook called when the SD-card wizard dismisses.

        Default implementation is a no-op — the wizard renders its own
        terminal state. A future iteration may surface the final
        :class:`ToolResult` in the OutputPanel.
        """
        return

    def action_toggle_logo(self) -> None:
        """L: toggle the banner LOGO between #logo (BounceScroller-style
        DCENT_TOOLBOX wordmark) and the D-Central particles logo
        (#particles-logo). Implemented by toggling a CSS class on
        #banner so CSS visibility rules in tui.tcss handle the swap.
        No-op under ``--no-fx`` (the particles widget itself stays
        colour-stripped and frozen, but the toggle still works as a
        layout swap)."""
        from textual.css.query import NoMatches

        try:
            banner = self.query_one("#banner")
        except NoMatches:
            return
        try:
            banner.toggle_class("show-particles")
        except Exception:  # noqa: BLE001
            return

    def action_ssh_enabler_wizard(self) -> None:
        """Ctrl+U: open the SSH Enabler wizard.

        Surfaces the iconic 5-method bypass cascade as a 6-step guided
        modal: target → classify → choose → confirm → execute → verify.
        Pre-populates with the currently-focused device row when the
        DEVICES table has a selection; otherwise opens with an empty
        target field and prompts for one.

        The CLI ``dcent unlock`` is untouched — both entry points stay
        valid. This wizard's purpose is to make the per-target route
        classification VISIBLE before authorisation.
        """
        # Lazy import keeps the screens module import-light + avoids any
        # cycle through the wizard's own ``..tools`` imports.
        from ..widgets.ssh_enabler_wizard import SshEnablerWizard
        from ...core.miner import FirmwareType

        # Pre-fill target from the current cursor row (single-target only).
        target = ""
        firmware: FirmwareType | None = None
        try:
            resolver = getattr(self, "_resolved_targets", None)
            picked = list(resolver()) if callable(resolver) else []
        except Exception:  # noqa: BLE001
            picked = []
        if picked:
            target = picked[0]
            # Best-effort firmware lookup from the data source.
            lookup = getattr(self._data, "firmware_for_target", None)
            if callable(lookup):
                try:
                    fw = lookup(target)
                    if fw is not None:
                        firmware = FirmwareType(fw) if not isinstance(
                            fw, FirmwareType
                        ) else fw
                except Exception:  # noqa: BLE001
                    firmware = None
        wizard = SshEnablerWizard(
            initial_target=target,
            initial_firmware=firmware,
        )
        try:
            self.app.push_screen(wizard, self._on_ssh_enabler_close)
        except Exception:  # noqa: BLE001
            return

    def _on_ssh_enabler_close(self, result) -> None:
        """SSH Enabler wizard dismissed. Surface the result if any."""
        if result is None:
            return
        # Surface the final ToolResult in the OutputPanel split view so
        # the operator sees the proof-ladder line + raw output.
        try:
            from ..tools import ToolSpec

            spec = ToolSpec(
                name="ssh-enabler-wizard",
                title="SSH Enabler Wizard",
                risk="destructive",
                requires_target=True,
                supports_bulk=False,
                has_plan_mode=True,
                args=(),
                description="SSH Enabler wizard outcome",
                category="exploit",
                applies_to_firmware=("stock", "vnish", "unknown"),
            )
            self._start_output_panel(spec, list(getattr(result, "targets", []) or []))
            if self._output_panel is not None:
                if getattr(result, "raw_output", None):
                    self._output_panel.append_line(result.raw_output)
                self._output_panel.finish_run(result)
        except Exception:  # noqa: BLE001
            return

    def action_focus_devices(self) -> None:
        """F4: jump focus to the devices table."""
        if self._devices_table is not None:
            try:
                self._devices_table.focus()
            except Exception:  # noqa: BLE001
                pass

    def action_close_output(self) -> None:
        """Esc when the output panel is open: hide it."""
        if self.output_visible:
            self.output_visible = False
            if self._output_panel is not None:
                try:
                    self._output_panel.reset()
                except Exception:  # noqa: BLE001
                    pass

    # ------------------------------------------------------------------
    # Reactive watchers
    # ------------------------------------------------------------------

    def watch_output_visible(self, visible: bool) -> None:
        """Show/hide the right column by toggling a CSS class."""
        if self._main_row is None:
            return
        try:
            if visible:
                self._main_row.remove_class(_OUTPUT_HIDDEN_CLASS)
            else:
                self._main_row.add_class(_OUTPUT_HIDDEN_CLASS)
        except Exception:  # noqa: BLE001
            return

    # ------------------------------------------------------------------
    # Persona wizards (5)
    # ------------------------------------------------------------------

    def _persona_initial_target(self) -> Optional[str]:
        """Best-effort pre-fill: first resolved target IP if any."""
        targets = self._resolved_targets()
        return targets[0] if targets else None

    def open_recovery_persona(self) -> None:
        """Ctrl+R — Recovery Wizard."""
        try:
            self.app.push_screen(
                RecoveryWizard(initial_target=self._persona_initial_target())
            )
        except Exception:  # noqa: BLE001
            pass

    def action_open_recovery_wizard(self) -> None:
        self.open_recovery_persona()

    def open_space_heater_persona(self) -> None:
        """Ctrl+H — Space Heater Wizard."""
        try:
            self.app.push_screen(
                SpaceHeaterWizard(
                    initial_target=self._persona_initial_target(),
                )
            )
        except Exception:  # noqa: BLE001
            pass

    def action_open_space_heater_wizard(self) -> None:
        self.open_space_heater_persona()

    def open_fleet_onboarding_persona(self) -> None:
        """Ctrl+F — Fleet Onboarding Wizard."""
        try:
            self.app.push_screen(FleetOnboardingWizard())
        except Exception:  # noqa: BLE001
            pass

    def action_open_fleet_onboarding_wizard(self) -> None:
        self.open_fleet_onboarding_persona()

    def open_revert_to_stock_persona(self) -> None:
        """Ctrl+Shift+B — Revert to Stock Wizard."""
        try:
            self.app.push_screen(
                RevertToStockWizard(
                    initial_target=self._persona_initial_target(),
                )
            )
        except Exception:  # noqa: BLE001
            pass

    def action_open_revert_to_stock_wizard(self) -> None:
        self.open_revert_to_stock_persona()

    def open_re_session_persona(self) -> None:
        """Ctrl+E — RE Session Wizard."""
        try:
            self.app.push_screen(
                ReSessionWizard(
                    initial_target=self._persona_initial_target(),
                )
            )
        except Exception:  # noqa: BLE001
            pass

    def action_open_re_session_wizard(self) -> None:
        self.open_re_session_persona()

    # ------------------------------------------------------------------
    # Command palette flow — entry point used by app.action_palette()
    # ------------------------------------------------------------------

    def open_command_palette(self) -> None:
        """Public hook — push the palette modal."""
        self.app.push_screen(CommandPalette(), self._on_palette_pick)

    def _on_palette_pick(
        self, pick: Optional[tuple[ToolSpec, dict]]
    ) -> None:
        if pick is None:
            return
        spec, _ = pick
        # Meta entries route to their respective modal flows
        # instead of through the regular tool dispatcher.
        if spec.name == "install-dcentaxe-wizard":
            self.open_axe_install_wizard()
            return
        if spec.name == "install-dcentos-wizard":
            self.action_install_wizard()
            return
        if spec.name == "bmu-wizard":
            self.action_bmu_wizard()
            return
        if spec.name == "sdcard-wizard":
            self.action_sdcard_wizard()
            return
        if spec.name == "read-cyberspace-independence":
            self.app.push_screen(ReadingModal("cyberspace-independence"))
            return
        if spec.name == "read-bitcoin-whitepaper":
            self.app.push_screen(ReadingModal("bitcoin-whitepaper"))
            return
        # Route persona wizard ToolSpecs to their modals.
        if spec.name == "recovery_wizard":
            self.open_recovery_persona()
            return
        if spec.name == "space_heater_wizard":
            self.open_space_heater_persona()
            return
        if spec.name == "fleet_onboarding_wizard":
            self.open_fleet_onboarding_persona()
            return
        if spec.name == "revert_to_stock_wizard":
            self.open_revert_to_stock_persona()
            return
        if spec.name == "re_session_wizard":
            self.open_re_session_persona()
            return
        # Palette tools don't auto-bind targets — we use the current
        # selection (bulk or cursor) when the tool requires a target.
        targets = (
            self._resolved_targets() if spec.requires_target else []
        )
        self._launch_tool(spec, targets)

    def _on_device_menu_pick(
        self, pick: Optional[tuple[ToolSpec, dict]]
    ) -> None:
        if pick is None:
            return
        spec, _ = pick
        # Meta-entry: the DCENT_axe install wizard opens its own modal flow
        # (mirrors the Ctrl+P palette handler) instead of running through the
        # tool dispatcher — so a Bitaxe owner who picks it from the device
        # menu actually gets the guided install wizard.
        if spec.name == "install-dcentaxe-wizard":
            self.open_axe_install_wizard()
            return
        targets = self._resolved_targets()
        self._launch_tool(spec, targets)

    def _launch_tool(
        self, spec: ToolSpec, targets: list[str]
    ) -> None:
        """Common chain: optional ArgPromptModal, then confirm/execute."""
        if spec.args:
            modal = ArgPromptModal(spec.title, spec.args)
            self.app.push_screen(
                modal,
                lambda args: self._after_args(spec, targets, args),
            )
            return
        self._after_args(spec, targets, {})

    def _after_args(
        self,
        spec: ToolSpec,
        targets: list[str],
        args: Optional[dict],
    ) -> None:
        if args is None:
            return
        if getattr(spec, "name", "") == "install":
            from dcent_toolbox.core.wizard_identity import bind_install_identity_args

            ds = getattr(self, "_data", None)
            devices = []
            core = None
            if ds is not None:
                try:
                    devices = list(ds.devices())
                except Exception:  # noqa: BLE001
                    devices = []
                core = getattr(ds, "_miners", None)
            args = bind_install_identity_args(
                args, targets, devices=devices, core_miners=core
            )
        # Read-risk tools execute immediately unless click-confirm is
        # required (backup-nand: plan mode + SSH /proc/mtd on execute).
        from ..tools import tui_click_requires_confirm

        if not tui_click_requires_confirm(spec):
            self._start_output_panel(spec, targets)
            self._run_tool_direct(spec, targets, args)
            return
        # write / destructive / lab / backup-nand: ProofLadderConfirm.
        # Thread the screen's fx flag so --no-fx strips the GENERATE
        # swagger animation in this safety-critical modal (V2-X5).
        confirm = ProofLadderConfirm(spec, targets, args, fx=self._enable_fx)
        self.app.push_screen(
            confirm,
            lambda result: self._after_confirm(spec, targets, result),
        )

    def _after_confirm(
        self, spec: ToolSpec, targets: list[str], result
    ) -> None:
        """When ProofLadderConfirm closes (Esc or done), show the
        result in the OutputPanel split view."""
        if result is None:
            return
        self._start_output_panel(spec, targets)
        if self._output_panel is not None:
            try:
                if getattr(result, "raw_output", None):
                    self._output_panel.append_line(result.raw_output)
                self._output_panel.finish_run(result)
            except Exception:  # noqa: BLE001
                pass

    def _start_output_panel(
        self, spec: ToolSpec, targets: list[str]
    ) -> None:
        if self._output_panel is not None:
            try:
                self._output_panel.start_run(spec, targets)
            except Exception:  # noqa: BLE001
                pass
        self.output_visible = True

    def _run_tool_direct(
        self, spec: ToolSpec, targets: list[str], args: dict
    ) -> None:
        """Read-risk fast path — stream output into the panel.

        We don't block here; the streaming work runs in a Textual
        worker so the UI stays responsive.
        """
        self.run_worker(
            self._worker_run_tool(spec, targets, args),
            exclusive=False,
            name=f"tool-{spec.name}",
        )

    async def _worker_run_tool(
        self, spec: ToolSpec, targets: list[str], args: dict
    ) -> None:
        import json

        from ..tools import stream_tool
        panel = self._output_panel
        result: ToolResult | None = None
        sentinel_payload: dict | None = None
        try:
            async for line in stream_tool(
                spec.name, targets, args, plan_only=False
            ):
                if isinstance(line, str) and line.startswith(
                    "__tool_result__:"
                ):
                    try:
                        sentinel_payload = json.loads(
                            line[len("__tool_result__:"):]
                        )
                    except Exception:  # noqa: BLE001
                        sentinel_payload = None
                    continue
                if panel is not None:
                    panel.append_line(line)
        except Exception as exc:  # noqa: BLE001
            if panel is not None:
                panel.append_line(f"[red]stream failed: {exc}[/red]")
            result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="execution_attempted_only",
                summary=f"stream failed: {exc}",
                error=str(exc),
                targets=list(targets),
            )
        if result is None and sentinel_payload is not None:
            try:
                result = ToolResult(
                    ok=bool(sentinel_payload.get("ok", False)),
                    proof_ladder_state=str(
                        sentinel_payload.get("proof_ladder_state", "failed")
                    ),
                    proof_scope=str(
                        sentinel_payload.get(
                            "proof_scope", "execution_attempted_only"
                        )
                    ),
                    summary=str(sentinel_payload.get("summary", "")),
                    rows=list(sentinel_payload.get("rows", []) or []),
                    raw_output=str(sentinel_payload.get("raw_output", "")),
                    error=sentinel_payload.get("error"),
                    device_contact=sentinel_payload.get("device_contact", "none"),
                    targets=list(sentinel_payload.get("targets", targets)),
                )
            except Exception as exc:  # noqa: BLE001
                result = ToolResult(
                    ok=False,
                    proof_ladder_state="failed",
                    proof_scope="execution_attempted_only",
                    summary=f"sentinel parse crashed: {exc}",
                    error=str(exc),
                    targets=list(targets),
                )
        if result is None:
            result = ToolResult(
                ok=False,
                proof_ladder_state="failed",
                proof_scope="execution_attempted_only",
                summary="execution stream ended without result",
                targets=list(targets),
            )
        if panel is not None:
            panel.finish_run(result)


# Bind the Fleet Ops action onto MainScreen.
# The fleet-ops mixin is authored as module-level functions (rather
# than a mixin class) to avoid MRO chain conflicts.
MainScreen.action_fleet_ops = _wave4_action_fleet_ops  # type: ignore[attr-defined]


__all__ = ["MainScreen"]
