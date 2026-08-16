# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tool Bridge — in-process async wrappers around every DCENT_Toolbox CLI command.

This is the foundational infrastructure layer that exposes the toolbox's
23 commands (and their sub-verbs, ~30 entries total) as async callables
the Textual TUI Command Surface can invoke.

Locked public API (consumed by the Command Surface agent in parallel):

    from dcent_toolbox.tui.tools import (
        ArgSpec, ToolSpec, ToolResult, Risk, ArgType,
        list_tools, run_tool, stream_tool, tool_applies_to,
    )

Conventions:
- Tool names match the CLI command name ("info", "flash", "install", ...).
  Multi-verb commands are split into separate ToolSpecs with a
  hyphen-suffixed name ("pools-get", "pools-set", "fan-auto", ...).
- The proof-ladder vocabulary is *not* invented here; we use the existing
  terms surfaced by the CLI (see the project docs RALPH waves 9A-9K).
- Every wrapper imports the existing CLI handler / core / exploits module
  directly. No command logic is reimplemented.

Firmware filtering (wave 5b):
- :attr:`ToolSpec.applies_to_firmware` is an optional whitelist of
  firmware-type strings the tool meaningfully targets. Empty tuple means
  "applies to ALL firmwares" (the default — back-compatible).
- Canonical firmware strings (verbatim from
  :class:`dcent_toolbox.core.miner.FirmwareType` values):

  * ``"stock"``              — Stock Bitmain Antminer
  * ``"braiinsos"``          — BraiinsOS / BraiinsOS+
  * ``"vnish"``              — VNish firmware
  * ``"dcentos"``            — DCENT_OS firmware
  * ``"luxos"``              — LuxOS firmware
  * ``"stock_whatsminer"``   — MicroBT WhatsMiner stock
  * ``"stock_canaan"``       — Canaan Avalon stock
  * ``"bitaxe"``             — BitAxe / DCENT_axe (AxeOS family)
  * ``"unknown"``            — un-fingerprinted target

- :func:`tool_applies_to` returns True when ``firmware`` is None (so
  un-fingerprinted miners surface every tool — the operator can still
  fingerprint first) or when the spec's tuple is empty or contains
  ``firmware``.
- We deliberately use plain ``str`` not the
  :class:`~dcent_toolbox.core.miner.FirmwareType` enum to keep the TUI
  ``tools`` tree free of any core-side import cycle. The literals are
  validated against the enum by ``tests/test_firmware_filter.py``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Callable, Literal, Optional

Risk = Literal["read", "write", "destructive", "lab"]
ArgType = Literal["str", "int", "float", "bool", "path", "ip", "cidr", "choice", "secret"]


@dataclass(frozen=True)
class ArgSpec:
    """Declarative argument descriptor for a wrapped tool."""

    name: str
    type: ArgType
    required: bool = False
    default: Any = None
    choices: tuple[str, ...] = ()
    description: str = ""
    sensitive: bool = False  # mask in UI (passwords, keys)


@dataclass(frozen=True)
class ToolSpec:
    """Public metadata for a wrapped CLI command."""

    name: str  # canonical command name, matches CLI ("info", "flash", "install", ...)
    title: str  # human-readable ("Show miner info", "Flash firmware")
    risk: Risk
    requires_target: bool  # True if a miner IP is needed
    supports_bulk: bool  # True if running across multiple targets is meaningful
    has_plan_mode: bool  # True if the tool supports --dry-run/--plan
    args: tuple[ArgSpec, ...] = ()
    description: str = ""  # 1-2 sentences for the palette
    category: str = "general"  # core|fleet|exploit|security|tuning|diagnostics|install|firmware|build|recon
    # Wave 5b — optional firmware whitelist. Empty tuple = applies to
    # ALL firmwares (back-compat default). Non-empty = only show this
    # tool in the DeviceActionMenu when the targeted miner's firmware
    # is in the tuple. See module docstring for the canonical strings.
    applies_to_firmware: tuple[str, ...] = ()
    is_dcent_os_install: bool = False


def tool_applies_to(spec: "ToolSpec", firmware: Optional[str]) -> bool:
    """True if the tool applies to a miner with the given firmware type.

    - An empty :attr:`ToolSpec.applies_to_firmware` tuple means
      "applies to ALL firmwares" (the default).
    - ``firmware=None`` (unknown / not-yet-fingerprinted) always
      returns True so operators can still discover tools and run
      fingerprint/detect first.
    - Otherwise, returns True only if ``firmware`` is in
      ``spec.applies_to_firmware``.

    Args:
        spec: The :class:`ToolSpec` to check.
        firmware: A canonical firmware string (see module docstring) or
            None for an un-fingerprinted target.

    Returns:
        Whether ``spec`` should be shown for a target on that firmware.
    """
    if not spec.applies_to_firmware:
        return True
    if firmware is None:
        return True
    return firmware in spec.applies_to_firmware


_SSH_READ_PLAN_FIRST = frozenset(
    {
        "backup-nand",
        "diagnose",
        "backup-save",
        "s99verify-fetch",
        "info",
        "pools-get",
        "fan-get",
        "tune-get",
        "audit",
        "fingerprint",
        "probe",
    }
)


def ssh_read_requires_plan(name: str) -> bool:
    """True when a tool name must not live-SSH from a silent invoke."""

    return str(name or "") in _SSH_READ_PLAN_FIRST


def tui_click_requires_confirm(spec: "ToolSpec") -> bool:
    """True when palette/click must go through ProofLadderConfirm.

    Non-read tools always confirm. Read tools historically executed
    immediately. SSH-contacting diagnostic tools that advertise plan
    mode (``backup-nand``, ``diagnose``, ``backup-save``) must plan
    first (``backup-nand``, ``diagnose``, ``backup-save``,
    ``s99verify-fetch``).
    """

    risk = getattr(spec, "risk", "read")
    if risk != "read":
        return True
    name = getattr(spec, "name", "")
    return ssh_read_requires_plan(name) and bool(
        getattr(spec, "has_plan_mode", False)
    )


@dataclass
class ToolResult:
    """Structured result returned by ``run_tool``.

    ``proof_ladder_state`` and ``proof_scope`` reuse the existing toolbox
    vocabulary. Wrappers MUST NOT invent new terms.
    """

    ok: bool
    proof_ladder_state: str
    proof_scope: str
    summary: str
    rows: list[dict] = field(default_factory=list)
    raw_output: str = ""
    error: Optional[str] = None
    device_contact: Literal["none", "read", "write", "destructive"] = "none"
    targets: list[str] = field(default_factory=list)


# Re-export module-level callables. They live in ``registry`` so that the
# wrapper modules can import the tool-result types without forming an
# import cycle through ``tui.tools.__init__``.
from dcent_toolbox.tui.tools.registry import (  # noqa: E402
    list_tools,
    run_tool,
    stream_tool,
)


__all__ = [
    "ArgSpec",
    "ToolSpec",
    "ToolResult",
    "Risk",
    "ArgType",
    "list_tools",
    "run_tool",
    "stream_tool",
    "tool_applies_to",
    "tui_click_requires_confirm",
    "ssh_read_requires_plan",
]
