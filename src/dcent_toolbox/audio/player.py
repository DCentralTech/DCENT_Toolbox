# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ChiptunePlayer — public API for the TUI to start/stop/mute keygen music.

Design:
  * Streams OMEGA v2 via :mod:`dcent_toolbox.audio.synth` to the default
    output device using `sounddevice`.
  * Auto-mutes when no audio backend is reachable, the process is non-tty,
    ``NO_AUDIO=1`` is in the environment, or `sounddevice` / PortAudio is
    not importable. **Never raises** during construction.
  * The synth runs inside the sounddevice output callback (audio thread) —
    the Textual event loop is never touched. The caller only ever speaks
    to a tiny mutable state (mute flag + volume).
"""
from __future__ import annotations

import logging
import os
import sys
import threading
from pathlib import Path
from typing import Optional

import numpy as np

from .synth import DEFAULT_SAMPLE_RATE, STING_NAMES, OmegaSynth

_LOG = logging.getLogger(__name__)


def _env_disables_audio() -> bool:
    """True if an env kill-switch asks for silence.

    Truthiness rule (shared with ``boot_splash.py`` so the splash's
    "audio engine ready" line can never disagree with the player):
    **any non-empty value disables audio, EXCEPT the explicit
    opt-outs ``0`` / ``false`` (case-insensitive)**. This fails toward
    silence (correct for a 24/7 garage) while still letting
    ``NO_AUDIO=0`` mean "no, don't disable".
    """
    for var in ("NO_AUDIO", "DCENT_NO_AUDIO"):
        val = os.environ.get(var)
        if val is None:
            continue
        if val.strip().lower() in ("", "0", "false"):
            continue
        return True
    return False


# Process-level mute latch. The ``--no-audio`` / ``--mute`` CLI flag
# flips this before the TUI app constructs its player, so the env-var
# path and the CLI path converge on the SAME mute gate.
_PROCESS_MUTED: bool = False


def set_process_muted(muted: bool) -> None:
    """Force-mute (or un-mute) audio process-wide.

    Honoured by :func:`_audio_available`, every :class:`ChiptunePlayer`
    constructed afterwards, and the module-level :func:`trigger_sting`.
    Used by ``dcent tui --no-audio`` / ``--mute``.
    """
    global _PROCESS_MUTED
    _PROCESS_MUTED = bool(muted)


def is_process_muted() -> bool:
    return _PROCESS_MUTED


def _audio_available() -> bool:
    """Return True if we should try to open an output stream."""
    if _PROCESS_MUTED:
        return False
    if _env_disables_audio():
        return False
    if os.environ.get("CI"):
        return False
    # Suppress audio if either end is not a tty (piped stdout, redirected
    # stdin, or fully headless).  Using `or` so `dcent tui | tee log.txt`
    # doesn't blast audio on a piped-output terminal.
    try:
        if not sys.stdout.isatty() or not sys.stdin.isatty():
            return False
    except (AttributeError, OSError):
        return False
    try:
        import sounddevice  # noqa: F401
    except (ImportError, OSError):
        return False
    return True


class ChiptunePlayer:
    """Threadsafe keygen-style audio playback wrapper.

    Parameters
    ----------
    asset_path:
        Optional path to the bundled OMEGA v2 .it module. The player does
        not use it at runtime (it synthesises live) — this is kept for the
        TUI to surface in an "About" view as the canonical scene asset.
    force_mute:
        Skip audio backend setup. Useful for tests, CI, or any caller that
        already knows there's no output device.
    sample_rate:
        Output sample rate. Defaults to 44100.
    """

    def __init__(
        self,
        asset_path: Optional[Path] = None,
        *,
        force_mute: bool = False,
        sample_rate: int = DEFAULT_SAMPLE_RATE,
    ) -> None:
        self._asset_path = asset_path
        self._sample_rate = sample_rate
        self._lock = threading.Lock()
        self._muted = False
        self._volume = 0.85
        self._stream = None  # sounddevice.OutputStream | None
        self._synth: Optional[OmegaSynth] = None

        # Decide if we are "available" at all.
        if force_mute or not _audio_available():
            self._available = False
            self._muted = True
            _LOG.debug("ChiptunePlayer: audio disabled at construction")
        else:
            self._available = True
            try:
                import sounddevice as sd  # noqa: WPS433
                # Probe default device — raises if none configured.
                sd.check_output_settings(samplerate=sample_rate, channels=1, dtype="float32")
            except Exception as exc:  # noqa: BLE001 — we deliberately swallow
                _LOG.debug("ChiptunePlayer: audio probe failed: %s", exc)
                self._available = False
                self._muted = True

    # -- properties -----------------------------------------------------
    @property
    def is_available(self) -> bool:
        """True if the player has a working audio backend."""
        return self._available

    @property
    def is_muted(self) -> bool:
        return self._muted

    @property
    def asset_path(self) -> Optional[Path]:
        return self._asset_path

    # -- controls -------------------------------------------------------
    def set_volume(self, volume: float) -> None:
        """Set master volume in [0.0, 1.0]."""
        with self._lock:
            self._volume = max(0.0, min(1.0, float(volume)))
            if self._synth is not None:
                self._synth.volume = self._volume

    def toggle_mute(self) -> bool:
        """Flip the mute flag and return the new state."""
        with self._lock:
            self._muted = not self._muted
        return self._muted

    def set_muted(self, muted: bool) -> None:
        with self._lock:
            self._muted = bool(muted)

    # -- one-shot sting -------------------------------------------------
    def trigger_sting(self, name: str) -> None:
        """Fire a one-shot sting over the looping score.

        Safe no-op (never raises) when this player is unavailable, muted,
        process-muted, or not started. Non-blocking; the looping
        chiptune is never disturbed (the sting is mixed additively by
        the synth on its next render block).
        """
        try:
            if name not in STING_NAMES:
                return
            if not self._available or self._muted or _PROCESS_MUTED:
                return
            synth = self._synth
            if synth is None:
                return
            synth.trigger_sting(name)
        except Exception:  # noqa: BLE001 — the sting contract: never raise
            _LOG.debug("trigger_sting suppressed", exc_info=True)

    def start(self) -> None:
        """Begin streaming the score in a background audio thread.

        No-op if the player is unavailable or already started.
        """
        if not self._available:
            return
        with self._lock:
            if self._stream is not None:
                return
            try:
                import sounddevice as sd

                self._synth = OmegaSynth(sample_rate=self._sample_rate, volume=self._volume)

                def _callback(outdata, frames, time_info, status):  # noqa: ARG001
                    try:
                        if self._muted or self._synth is None:
                            outdata.fill(0.0)
                            return
                        block = self._synth.render(frames)
                        outdata[:, 0] = block
                    except Exception as exc:  # noqa: BLE001
                        _LOG.exception("ChiptunePlayer: render failed: %s", exc)
                        outdata.fill(0.0)

                self._stream = sd.OutputStream(
                    samplerate=self._sample_rate,
                    channels=1,
                    dtype="float32",
                    callback=_callback,
                    blocksize=0,
                )
                self._stream.start()
                _register_active_player(self)
            except Exception as exc:  # noqa: BLE001
                _LOG.debug("ChiptunePlayer: start failed, downgrading to mute: %s", exc)
                self._available = False
                self._muted = True
                self._stream = None
                self._synth = None

    def stop(self) -> None:
        """Stop the audio stream cleanly. Safe to call multiple times."""
        with self._lock:
            stream = self._stream
            self._stream = None
            self._synth = None
        _unregister_active_player(self)
        if stream is not None:
            try:
                stream.stop()
                stream.close()
            except Exception:  # noqa: BLE001
                _LOG.debug("ChiptunePlayer: stop suppressed exception", exc_info=True)

    # -- context manager convenience ------------------------------------
    def __enter__(self) -> "ChiptunePlayer":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Module-level one-shot sting API.
#
# CROSS-MODULE CONTRACT (load-bearing): C1-DROP / fleet code imports
# ``from dcent_toolbox.audio.player import trigger_sting`` and calls
# ``trigger_sting(name)`` fire-and-forget. It MUST:
#   * exist at module scope with signature ``trigger_sting(name: str) -> None``
#   * NEVER raise (any failure path → silent no-op)
#   * be a no-op when audio is unavailable / muted / process-muted /
#     ``NO_AUDIO`` / ``DCENT_NO_AUDIO`` / ``--no-audio`` / non-tty / CI /
#     sounddevice missing / no looping player running
#   * not block the caller (the synth pre-renders the short buffer and
#     hands it to the audio thread under a lock — fire-and-forget)
#   * not corrupt the looping background chiptune (the sting is mixed
#     additively by the running synth; no second stream is opened)
#
# It routes to the currently-running ``ChiptunePlayer`` (the one that
# owns the live audio stream). If none is running it is a clean no-op —
# it deliberately does NOT spin up its own stream (heavy + would fight
# the TUI's player). The accepted-share sting is "THE DROP" per
# feedback_accepted_share_must_be_the_drop.
# ---------------------------------------------------------------------------

_active_player_lock = threading.Lock()
_active_player: Optional["ChiptunePlayer"] = None


def _register_active_player(player: "ChiptunePlayer") -> None:
    global _active_player
    with _active_player_lock:
        _active_player = player


def _unregister_active_player(player: "ChiptunePlayer") -> None:
    global _active_player
    with _active_player_lock:
        if _active_player is player:
            _active_player = None


def trigger_sting(name: str) -> None:
    """Fire a one-shot keygen sting. Fire-and-forget; never raises.

    Valid names: ``"accepted_share"``, ``"boot_fanfare"``,
    ``"chain_dead"``, ``"disconnect"``. Unknown names, no running
    player, or any muted/headless/disabled state → silent no-op.
    """
    try:
        if name not in STING_NAMES:
            return
        if _PROCESS_MUTED or _env_disables_audio():
            return
        with _active_player_lock:
            player = _active_player
        if player is None:
            return
        player.trigger_sting(name)
    except Exception:  # noqa: BLE001 — the cross-module contract: never raise
        _LOG.debug("module trigger_sting suppressed", exc_info=True)


__all__ = [
    "ChiptunePlayer",
    "trigger_sting",
    "set_process_muted",
    "is_process_muted",
]
