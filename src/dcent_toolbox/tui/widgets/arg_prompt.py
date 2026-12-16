# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ArgPromptModal — render one form field per :class:`ArgSpec`.

Field type → widget mapping:

* ``str`` / ``ip`` / ``cidr`` / ``path`` → :class:`Input`
* ``int`` / ``float``                    → :class:`Input` with validator
* ``bool``                               → :class:`Checkbox`
* ``choice``                             → :class:`Select`
* ``secret``                             → :class:`Input(password=True)`

Required fields must be non-empty before Submit becomes valid; Enter on
an incomplete form is silently ignored. Tab moves between fields, Esc
cancels (dismisses with None).
"""

from __future__ import annotations

from typing import Any, Optional, Sequence

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll, Horizontal
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Checkbox,
    Input,
    Label,
    Select,
    Static,
)

from ..tools import ArgSpec


_TEXT_TYPES = {"str", "ip", "cidr", "path"}
_NUM_TYPES = {"int", "float"}
# Textual 8 names the no-selection sentinel NULL; earlier releases used BLANK.
_SELECT_EMPTY = Select.NULL if hasattr(Select, "NULL") else Select.BLANK


def _coerce_value(arg: ArgSpec, raw: Any) -> Any:
    """Coerce a widget value to the type implied by ``arg.type``.

    Returns ``None`` if coercion fails on a typed field — callers treat
    that as "invalid" without crashing.
    """
    if arg.type == "bool":
        return bool(raw)
    if arg.type == "choice":
        return raw  # already one of arg.choices
    if raw is None:
        return None
    if isinstance(raw, str):
        raw = raw.strip()
        if raw == "":
            return None
    if arg.type == "int":
        try:
            return int(raw)
        except (TypeError, ValueError):
            return None
    if arg.type == "float":
        try:
            return float(raw)
        except (TypeError, ValueError):
            return None
    # str, ip, cidr, path, secret
    return raw


class ArgPromptModal(ModalScreen[Optional[dict[str, Any]]]):
    """Form modal for ToolSpec.args.

    Dismisses with the typed args dict on submit, ``None`` on cancel.
    """

    BINDINGS = [
        Binding("escape", "dismiss(None)", "Cancel", show=False),
    ]

    DEFAULT_CSS = ""  # CSS in tui.tcss .arg-prompt*.

    def __init__(
        self,
        tool_title: str,
        args: Sequence[ArgSpec],
        *,
        preserve_optional_defaults: bool = True,
    ) -> None:
        super().__init__(classes="arg-prompt")
        self._tool_title = tool_title
        self._args: list[ArgSpec] = list(args)
        self._preserve_optional_defaults = preserve_optional_defaults
        # name -> widget
        self._widgets: dict[str, Any] = {}
        self._error_label: Static | None = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(
            id="arg-prompt-root",
            classes="arg-prompt-root",
        ):
            yield Static(
                f"─ ARGS ─ {self._tool_title}",
                classes="arg-prompt-title",
            )
            with VerticalScroll(classes="arg-prompt-body"):
                for arg in self._args:
                    yield from self._compose_field(arg)
            self._error_label = Static(
                "",
                id="arg-prompt-error",
                classes="arg-prompt-error",
            )
            yield self._error_label
            with Horizontal(classes="arg-prompt-footer"):
                yield Button(
                    "Submit (Enter)",
                    id="arg-prompt-submit",
                    variant="success",
                )
                yield Button(
                    "Cancel (Esc)",
                    id="arg-prompt-cancel",
                    variant="default",
                )

    def _compose_field(self, arg: ArgSpec) -> ComposeResult:
        label_text = (
            f"{arg.name}{'*' if arg.required else ''} ({arg.type})"
            f"  — {arg.description}" if arg.description else
            f"{arg.name}{'*' if arg.required else ''} ({arg.type})"
        )
        yield Label(label_text, classes="arg-prompt-field-label")

        if arg.type == "bool":
            w = Checkbox(
                arg.description or arg.name,
                value=bool(arg.default),
                id=f"arg-{arg.name}",
                classes="arg-prompt-field",
            )
        elif arg.type == "choice":
            options = [(c, c) for c in arg.choices]
            initial = arg.default if arg.default in arg.choices else None
            w = Select(
                options=options,
                value=initial if initial is not None else _SELECT_EMPTY,
                id=f"arg-{arg.name}",
                classes="arg-prompt-field",
            )
        elif arg.type == "secret":
            w = Input(
                value="" if arg.default is None else str(arg.default),
                password=True,
                placeholder="<secret>",
                id=f"arg-{arg.name}",
                classes="arg-prompt-field",
            )
        else:
            placeholder = arg.description or arg.type
            initial = "" if arg.default is None else str(arg.default)
            w = Input(
                value=initial,
                placeholder=placeholder,
                id=f"arg-{arg.name}",
                classes="arg-prompt-field",
            )
        self._widgets[arg.name] = w
        yield w

    def on_mount(self) -> None:
        # Focus the first widget for a fast Tab-flow.
        for name, w in self._widgets.items():
            try:
                w.focus()
            except Exception:  # noqa: BLE001
                continue
            return

    # ------------------------------------------------------------------
    # Submit
    # ------------------------------------------------------------------

    def _collect(self) -> tuple[Optional[dict[str, Any]], list[str]]:
        """Return ``(values_dict_or_None, error_messages)``.

        ``values_dict`` is None when there's at least one error.
        """
        out: dict[str, Any] = {}
        errors: list[str] = []
        for arg in self._args:
            w = self._widgets.get(arg.name)
            if w is None:
                continue
            raw: Any
            if isinstance(w, Checkbox):
                raw = w.value
            elif isinstance(w, Select):
                raw = w.value if w.value is not _SELECT_EMPTY else None
            else:
                # Input
                raw = w.value
            value = _coerce_value(arg, raw)
            if arg.required:
                if value is None or (
                    isinstance(value, str) and value == ""
                ):
                    errors.append(f"{arg.name} is required")
                    continue
            if value is None and arg.type in _NUM_TYPES and raw not in (
                "", None
            ):
                errors.append(f"{arg.name} must be a valid {arg.type}")
                continue
            if value is not None:
                out[arg.name] = value
            elif self._preserve_optional_defaults and not arg.required and arg.default is not None:
                # Preserve default for optional fields the user cleared.
                out[arg.name] = arg.default
        return (None if errors else out), errors

    def _attempt_submit(self) -> None:
        values, errors = self._collect()
        if values is None:
            if self._error_label is not None:
                self._error_label.update("  ⚠  " + "; ".join(errors))
            return
        self.dismiss(values)

    @on(Input.Submitted)
    def _on_input_submitted(self, event: Input.Submitted) -> None:
        self._attempt_submit()

    @on(Button.Pressed, "#arg-prompt-submit")
    def _on_submit(self, event: Button.Pressed) -> None:
        self._attempt_submit()

    @on(Button.Pressed, "#arg-prompt-cancel")
    def _on_cancel(self, event: Button.Pressed) -> None:
        self.dismiss(None)


__all__ = ["ArgPromptModal", "_coerce_value"]
