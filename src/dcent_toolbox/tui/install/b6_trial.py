# SPDX-License-Identifier: GPL-3.0-only
"""Local signed SD rehearsal from the install wizard."""
import asyncio
from pathlib import Path

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Select, Static

from dcent_toolbox.core.b6_signed_profile import TRIAL_CHANNELS
from dcent_toolbox.core.b6_trial_media import trial_copy, warning


class TrialMediaDialog(ModalScreen):
    def __init__(self, board):
        super().__init__()
        self.board = board
        self.running = False

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(f"Prepare signed SD media for {self.board}", markup=False)
            yield Select([(c, c) for c in TRIAL_CHANNELS], value="experimental",
                         allow_blank=False, id="trial-channel")
            yield Input(placeholder="Signed image or bundle path", id="trial-image")
            yield Input(placeholder="Installed hashboard selector", id="trial-selector")
            yield Input(placeholder="New output directory", id="trial-output")
            yield Static(warning(self.board, "experimental"), id="trial-warning", markup=False)
            yield Button("Accept risk and prepare image", id="trial-confirm")
            yield Button("Cancel", id="trial-cancel")
            yield Static("", id="trial-result", markup=False)

    def on_select_changed(self, event: Select.Changed) -> None:
        self.query_one("#trial-warning", Static).update(warning(self.board, str(event.value)))

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if self.running:
            return
        if event.button.id == "trial-cancel":
            self.dismiss()
            return
        channel = self.query_one("#trial-channel", Select).value
        image, selector, output = (
            self.query_one("#trial-" + key, Input).value.strip() for key in ("image", "selector", "output"))
        feedback = self.query_one("#trial-result", Static)
        if not all((image, selector, output)):
            feedback.update("Supply the signed input, exact selector and a new output directory.")
            return
        self.running = True
        event.button.disabled = True
        try:
            result = await asyncio.to_thread(trial_copy, self.board, Path(image), Path(output),
                                             selector=selector, version=None, channel=channel,
                                             acknowledged=True, dry_run=False)
            feedback.update(result["message"] + "\n" + result["next_step"])
            event.button.disabled = result["write_outcome"] == "file_copy_read_back"
        finally:
            self.running = False
