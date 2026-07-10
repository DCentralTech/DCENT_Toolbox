# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Scrollable local reader for bundled TUI easter eggs."""

from __future__ import annotations

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Static

from ..assets.readings import Reading, load_reading
from ..assets.scene import scene_header


class ReadingModal(ModalScreen[None]):
    """Modal reader for bundled local texts.

    The text is packaged with the wheel and loaded through
    :mod:`importlib.resources`, so opening it never performs network I/O
    and never contacts a miner.
    """

    BINDINGS = [
        Binding("escape", "dismiss(None)", "Close", show=False),
        Binding("q", "dismiss(None)", "Close", show=False),
    ]

    DEFAULT_CSS = ""  # Styles live in tui.tcss.

    def __init__(self, reading_id: str) -> None:
        super().__init__(classes="reading-modal")
        self.reading_id = reading_id
        self.reading: Reading = load_reading(reading_id)

    def compose(self) -> ComposeResult:
        with Vertical(id="reading-modal-root", classes="reading-modal-root"):
            yield Static(
                f"{scene_header('library drop', 'dcent-magenta')}  "
                f"{self.reading.title}  ·  Esc/q close",
                classes="reading-modal-title",
            )
            yield Static(
                f"{self.reading.author}  ·  {self.reading.source_url}",
                classes="reading-modal-meta",
            )
            with VerticalScroll(classes="reading-modal-body"):
                yield Static(
                    Text(self.reading.text),
                    id="reading-modal-text",
                    classes="reading-modal-text",
                )
            yield Static(
                f"Local packaged copy · {self.reading.license}",
                classes="reading-modal-footer",
            )


__all__ = ["ReadingModal"]
