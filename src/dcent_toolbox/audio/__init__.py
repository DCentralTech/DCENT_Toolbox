# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""OMEGA v2 chiptune audio engine for the DCENT_OS Toolbox TUI.

The runtime entrypoint is :class:`ChiptunePlayer` — a thread-safe wrapper that
streams a procedurally-synthesised 32-bar keygen score to the default output
device via PortAudio. The player auto-mutes when no audio backend is reachable
(CI, headless servers, ``NO_AUDIO=1``).

See ``docs/CHIPTUNE_DECISION.md`` for the engine rationale and
``MUTE_BINDING.md`` next to this file for how the TUI binds the mute key.
"""

from .player import ChiptunePlayer

__all__ = ["ChiptunePlayer"]
