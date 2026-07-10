# Textual wiring for ChiptunePlayer

This is the contract for the TUI Architect lane. The chiptune lane owns
`audio/player.py`; the TUI lane owns the actual `App` subclass that binds keys
and renders the screen.

## Minimal wire-up

```python
from textual.app import App
from textual.binding import Binding

from dcent_toolbox.audio import ChiptunePlayer
from dcent_toolbox.audio.compose import asset_path


class DcentToolboxApp(App):
    BINDINGS = [
        Binding("m", "toggle_mute", "Mute"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.player = ChiptunePlayer(asset_path=asset_path())

    def on_mount(self) -> None:
        # start() is a no-op if the audio backend is unreachable.
        self.player.start()

    def on_unmount(self) -> None:
        self.player.stop()

    def action_toggle_mute(self) -> None:
        muted = self.player.toggle_mute()
        # Refresh whatever UI element shows the mute indicator.
        self.refresh(layout=False)
```

## Guarantees

* `ChiptunePlayer(force_mute=True)` is always safe to construct. CI runs and
  unit tests pass `force_mute=True` to skip audio entirely.
* `start()` and `stop()` are idempotent.
* The audio thread is a sounddevice/PortAudio callback — it does **not** run
  on the Textual event loop. Don't `await` on the player.
* The player auto-mutes when `NO_AUDIO=1`, `CI=1`, the process has no tty, or
  PortAudio reports no default output device.
* When auto-muted, `is_available` is `False`; the TUI can hide the mute
  indicator entirely.

## Volume

Map a slider widget to `player.set_volume(value)`. Range is `[0.0, 1.0]`; the
player clamps internally.

## "About" panel

The bundled `omega.it` (real Impulse Tracker module) lives at
`ChiptunePlayer.asset_path`. The TUI's About view should expose it as a
download button so the user can open it in OpenMPT — the scene-cred angle for
the keygen aesthetic.
