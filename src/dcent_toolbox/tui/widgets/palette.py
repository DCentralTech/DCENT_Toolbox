# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Ctrl+P command palette modal.

Mirrors the VSCode-style command palette: a single Input on top, a
scrollable filtered OptionList below. The list shows every
:class:`ToolSpec` returned by :func:`dcent_toolbox.tui.tools.list_tools`,
formatted as ``[risk-badge] title — description (category)``.

Risk colour conventions match :mod:`tui.tcss`:

* ``read``        — green
* ``write``       — yellow
* ``destructive`` — red
* ``lab``         — magenta

Selection flow on Enter:

1. If the picked ToolSpec has any :class:`ArgSpec`, dismiss with the
   spec and let the caller open :class:`ArgPromptModal`.
2. Otherwise, dismiss with the spec (and an empty args dict) and let
   the caller decide whether to run directly or go through
   :class:`ProofLadderConfirm` based on risk.

The dismiss value is a tuple ``(ToolSpec, args)`` or ``None`` on Esc.
"""

from __future__ import annotations

from typing import Optional

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option

from ..assets.scene import scene_empty_state, scene_header
from ..tools import ToolSpec, list_tools

# `match_tools` / `closest_tool_names` are the ranked, `-`↔`_`-folded,
# subsequence + difflib-did-you-mean matcher (registry.py:262-296). They
# are public in registry.__all__ but NOT re-exported from
# ``..tools.__init__`` (which only re-exports list_tools/run_tool/
# stream_tool), so import them from the registry module directly.
from ..tools.registry import closest_tool_names, match_tools


def _risk_badge_markup(risk: str) -> str:
    """Render the colored ``[RISK]`` prefix for a list entry.

    Returns inline Rich markup so a plain string can be passed to
    OptionList — no need to manually construct Text objects per row.
    """
    risk_upper = risk.upper().ljust(11)
    color = {
        "read": "green",
        "write": "yellow",
        "destructive": "red",
        "lab": "magenta",
    }.get(risk, "white")
    return f"[bold {color}][{risk_upper}][/bold {color}]"


def _format_option(spec: ToolSpec) -> Text:
    """Render one palette row as Rich Text with colored risk badge."""
    badge = _risk_badge_markup(spec.risk)
    body = f" {spec.title} — {spec.description} ({spec.category})"
    return Text.from_markup(badge + body)


def _fuzzy_match(query: str, spec: ToolSpec) -> bool:
    """Case-insensitive filter across name / title / category /
    description."""
    if not query:
        return True
    q = query.lower()
    haystack = (
        f"{spec.name} {spec.title} {spec.category} {spec.description}"
    ).lower()
    return q in haystack


class CommandPalette(ModalScreen[Optional[tuple[ToolSpec, dict]]]):
    """Command palette modal (Ctrl+P)."""

    BINDINGS = [
        Binding("escape", "dismiss(None)", "Cancel", show=False),
    ]

    DEFAULT_CSS = ""  # All CSS lives in tui.tcss under .palette*.

    # Sentinel Option id for the non-selectable "did you mean" row.
    _DYM_OPTION_ID = "__palette_did_you_mean__"

    # Sentinel id prefix for non-selectable category-section headers.
    _HEADER_ID_PREFIX = "__palette_header__"

    def __init__(
        self,
        *,
        specs: list[ToolSpec] | None = None,
        initial_query: str = "",
    ) -> None:
        super().__init__(classes="palette")
        self._all_specs: list[ToolSpec] = (
            list(specs) if specs is not None else list_tools()
        )
        # Optional pre-seeded query (the task launcher opens the palette
        # pre-filtered to a category, e.g. "diagnostics", so the operator
        # lands on the relevant tools without typing — TUI-5).
        self._initial_query: str = (initial_query or "").strip()
        self._filtered: list[ToolSpec] = (
            match_tools(self._initial_query, self._all_specs)
            if self._initial_query
            else list(self._all_specs)
        )
        # Non-selectable "did you mean: …" suggestion row, populated only
        # when a non-empty query matched nothing. Its Option carries
        # ``_DYM_OPTION_ID`` so selecting/submitting it is a hard no-op.
        self._suggestions: list[str] = []
        self._input: Input | None = None
        self._option_list: OptionList | None = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="palette-root", classes="palette-root"):
            yield Static(
                f"{scene_header('COMMAND PALETTE', 'dcent-magenta')}  "
                "type to filter · Enter pick · Esc cancel",
                classes="palette-title",
            )
            self._input = Input(
                value=self._initial_query,
                placeholder="Filter commands (type a category to group)",
                id="palette-input",
                classes="palette-input",
            )
            yield self._input
            self._option_list = OptionList(
                *self._render_options(self._filtered),
                id="palette-list",
                classes="palette-list",
            )
            yield self._option_list

    def on_mount(self) -> None:
        if self._input is not None:
            self._input.focus()
            # Park the cursor at the end so a pre-seeded category query is
            # immediately editable.
            if self._initial_query:
                try:
                    self._input.cursor_position = len(self._initial_query)
                except Exception:  # noqa: BLE001
                    pass

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _query_is_active(self) -> bool:
        """True when the input currently holds a non-empty query.

        Category section headers are shown ONLY in the unfiltered view —
        once the operator types, results are ranked (best-first) so a
        category grouping would be misleading.
        """
        if self._input is None:
            return bool(self._initial_query)
        try:
            return bool((self._input.value or "").strip())
        except Exception:  # noqa: BLE001
            return False

    def _category_header_option(self, category: str) -> Option:
        """A non-selectable section header for a category group."""
        token = {
            "core": "dcent-cyan",
            "fleet": "dcent-cyan",
            "exploit": "dcent-magenta",
            "security": "dcent-amber",
            "recon": "dcent-green",
            "tuning": "dcent-amber",
            "diagnostics": "dcent-green",
            "install": "dcent-cyan",
            "firmware": "dcent-magenta",
            "build": "dcent-dim",
            "general": "dcent-dim",
        }.get(category, "dcent-dim")
        return Option(
            Text.from_markup(scene_header(category.upper(), token)),
            id=f"{self._HEADER_ID_PREFIX}{category}",
            disabled=True,
        )

    def _render_options(self, specs: list[ToolSpec]) -> list[Option]:
        # When there's no active query, group by category with section
        # headers (TUI-4/TUI-5: the flat 95-entry list gets task-oriented
        # structure). When filtering, keep the ranked flat list.
        if self._query_is_active():
            return [Option(_format_option(s), id=s.name) for s in specs]
        # Emit one header per category, the first time that category is
        # seen. ``list_tools()`` is not guaranteed contiguous-by-category
        # (kebab aliases + non-ranked categories land out of order), so we
        # de-dupe header ids defensively — a second header for the same
        # category would otherwise raise DuplicateID in the OptionList.
        out: list[Option] = []
        seen_cats: set[str] = set()
        for s in specs:
            cat = s.category or "general"
            if cat not in seen_cats:
                out.append(self._category_header_option(cat))
                seen_cats.add(cat)
            out.append(Option(_format_option(s), id=s.name))
        return out

    def _did_you_mean_option(self) -> Option:
        """Build the non-selectable 'did you mean: …' texture row.

        Carries ``_DYM_OPTION_ID`` so the selection handlers treat it as
        a hard no-op (it never resolves to a ToolSpec / dispatches a
        tool). Styled distinct from real rows, on-vibe with the keygen
        divider/section grammar.
        """
        body = scene_empty_state(
            "no match",
            "Did you mean: " + ", ".join(self._suggestions),
        )
        return Option(
            Text.from_markup(body),
            id=self._DYM_OPTION_ID,
            disabled=True,
        )

    def _rebuild_list(self) -> None:
        if self._option_list is None:
            return
        self._option_list.clear_options()
        if not self._filtered and self._suggestions:
            self._option_list.add_option(self._did_you_mean_option())
        options = self._render_options(self._filtered)
        for opt in options:
            self._option_list.add_option(opt)
        if self._filtered:
            # Highlight the first SELECTABLE row (skip a leading category
            # header in the grouped/unfiltered view).
            try:
                first_idx = next(
                    (
                        i
                        for i, o in enumerate(options)
                        if not self._is_non_selectable_id(o.id)
                    ),
                    0,
                )
                self._option_list.highlighted = first_idx
            except Exception:  # noqa: BLE001
                pass

    def _is_non_selectable_id(self, opt_id: Optional[str]) -> bool:
        """True for the did-you-mean row and category section headers."""
        if opt_id is None:
            return True
        return (
            opt_id == self._DYM_OPTION_ID
            or opt_id.startswith(self._HEADER_ID_PREFIX)
        )

    def _spec_for_id(self, opt_id: Optional[str]) -> Optional[ToolSpec]:
        """Resolve an option id back to its ToolSpec (None for chrome)."""
        if self._is_non_selectable_id(opt_id):
            return None
        return next(
            (s for s in self._all_specs if s.name == opt_id), None
        )

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    @on(Input.Changed, "#palette-input")
    def _on_input_changed(self, event: Input.Changed) -> None:
        query = (event.value or "").strip()
        # Ranked + kebab-alias-aware: an empty query keeps every spec
        # (registry order), and the convention-correct kebab name
        # ("recovery-wizard") now resolves — match_tools folds -/_ and
        # scores exact > prefix > substring > title/desc > subsequence.
        self._filtered = match_tools(query, self._all_specs)
        if not self._filtered and query:
            self._suggestions = closest_tool_names(query, self._all_specs)
        else:
            self._suggestions = []
        self._rebuild_list()

    @on(Input.Submitted, "#palette-input")
    def _on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit_highlighted()

    @on(OptionList.OptionSelected, "#palette-list")
    def _on_option_selected(
        self, event: OptionList.OptionSelected
    ) -> None:
        # Section headers + the did-you-mean row are texture — they never
        # resolve to a ToolSpec / dispatch.
        spec = self._spec_for_id(event.option.id)
        if spec is None:
            return
        self.dismiss((spec, {}))

    def _submit_highlighted(self) -> None:
        if self._option_list is None or not self._filtered:
            return
        # Resolve the highlighted row by its option id (the row index no
        # longer maps 1:1 to ``_filtered`` once category headers are
        # interleaved in the grouped view).
        idx = self._option_list.highlighted
        spec: Optional[ToolSpec] = None
        if idx is not None:
            try:
                opt = self._option_list.get_option_at_index(idx)
                spec = self._spec_for_id(opt.id)
            except Exception:  # noqa: BLE001
                spec = None
        # Fall back to the first filtered spec (e.g. a header was
        # highlighted, or the OptionList API differs across versions).
        if spec is None and self._filtered:
            spec = self._filtered[0]
        if spec is None:
            return
        self.dismiss((spec, {}))

    # ------------------------------------------------------------------
    # Testing helpers (no-public-API, but useful for assertions)
    # ------------------------------------------------------------------

    @property
    def filtered_specs(self) -> list[ToolSpec]:
        """Current filtered list (for tests)."""
        return list(self._filtered)


__all__ = ["CommandPalette", "_fuzzy_match", "_risk_badge_markup"]
