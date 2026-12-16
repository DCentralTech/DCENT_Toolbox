# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Central registry + dispatch for the Tool Bridge.

This module is the only place the public ``run_tool`` / ``stream_tool``
callables live. Wrapper modules contribute lists of :class:`ToolEntry`
which we splat into a deterministic, alphabetically-sorted dispatch
table at import time.
"""

from __future__ import annotations

import asyncio
import difflib
from typing import Any, AsyncIterator, Callable, Optional

from dcent_toolbox.tui.tools import ToolResult, ToolSpec
from dcent_toolbox.tui.tools.wrappers import ToolEntry
from dcent_toolbox.tui.tools.wrappers import (
    core as _core,
    diagnostics as _diagnostics,
    extras as _extras,
    unlock as _unlock,
    firmware as _firmware,
    install as _install,
    recon as _recon,
    security as _security,
    tuning as _tuning,
)
# Add-on entries — kept in standalone modules so the install wizard lanes
# (install-wizard-dcentos, install-wizard-axe) could land independently.
# The integrator splices them into the dispatch table here.
from dcent_toolbox.tui.tools import wave4_install_registry as _wave4_install
from dcent_toolbox.tui.tools import wave4_axe_registry as _wave4_axe
# Additional entries: 14 fleet ops / BitAxe workflow / diagnostics + support entries.
from dcent_toolbox.tui.tools import wave5b_registry as _wave5b
# UART rescue (Developer Preview) — two read-only specs (list-ports + plan).
from dcent_toolbox.tui.tools import uart_registry as _uart
# BMU wizard meta entry (parse/verify/decrypt single guided front door
# over the existing extract-bmu/verify-bmu/decrypt-bmu-s21 CLI commands;
# the underlying ToolSpecs in extras.py stay unchanged).
from dcent_toolbox.tui.tools import (
    bmu_wizard_registry as _bmu_wizard_registry,
)
# NAND Backup Wizard. Splice-only meta entry; the
# real flow runs inside the TUI (`Ctrl+N` on MainScreen).
from dcent_toolbox.tui.tools import (
    nand_backup_wizard_registry as _nand_backup_wizard,
)
# SD-card wizard meta entry (Ctrl+D in the TUI).
from dcent_toolbox.tui.tools import sdcard_wizard_registry as _s2_02_sdcard
# SSH Enabler wizard meta entry (CLI dcent unlock is unchanged and stays
# surfaced by core wrappers; this entry routes the palette → TUI wizard flow).
from dcent_toolbox.tui.tools import ssh_enabler_registry as _s2_03_ssh
# 5 persona wizard markers (recovery / space-heater /
# fleet-onboarding / revert-to-stock / re-session). Each entry is a meta
# marker that opens the corresponding ModalScreen.
from dcent_toolbox.tui.tools import (
    persona_registry as _persona_registry,
)
from dcent_toolbox.tui.tools import readings_registry as _readings


# Order: by category then name. Deterministic so list_tools() output is
# stable for tests and for the fuzzy palette.
_CATEGORY_ORDER = (
    "core",
    "fleet",
    "unlock",
    "security",
    "recon",
    "tuning",
    "diagnostics",
    "install",
    "firmware",
    "build",
    "general",
)


# ---------------------------------------------------------------------------
# ToolSpec naming hygiene.
#
# Exactly 6 of the registered ToolSpecs use snake_case while the other
# 87 use kebab-case: the 5 persona-wizard markers + the
# `verify_mining_proof` spec. The `tui/tools/__init__.py` convention is
# kebab; a user who learned `bmu-wizard` and types `recovery-wizard`
# hit a zero-result cliff with the old exact-substring filter.
#
# The canonical `spec.name` for the 5 persona markers + verify proof is
# the DISPATCH KEY: `screens/main.py:_on_palette_pick` routes them by
# `spec.name == "recovery_wizard"` and `tui/install/wizard_steps/
# verify.py` calls `run_tool('verify_mining_proof', ...)` by literal
# string. Renaming the canonical name in place would silently break
# both of those un-owned call sites. So instead we make every snake
# spec ALSO addressable by its kebab form:
#
#   * a kebab ALIAS key is registered in `_REGISTRY` → same ToolEntry,
#   * `match_tools()` / the palette resolve kebab queries to it,
#   * `list_tools()` still returns ONE spec per tool (canonical only —
#     no palette duplicates),
#   * `run_tool()` accepts either form,
#   * the duplicate-detection guard treats a declared alias as
#     intentional (not a collision) and stays green.
#
# Net effect for the operator: typing the convention-correct kebab
# name (`recovery-wizard`, `verify-mining-proof`, …) now resolves,
# while the load-bearing snake dispatch keys stay byte-identical.
# ---------------------------------------------------------------------------

_KEBAB_ALIASES: dict[str, str] = {
    # canonical (dispatch key) -> kebab alias (convention-correct)
    "recovery_wizard": "recovery-wizard",
    "space_heater_wizard": "space-heater-wizard",
    "fleet_onboarding_wizard": "fleet-onboarding-wizard",
    "revert_to_stock_wizard": "revert-to-stock-wizard",
    "re_session_wizard": "re-session-wizard",
    "verify_mining_proof": "verify-mining-proof",
}


def _build_registry() -> dict[str, ToolEntry]:
    entries: list[ToolEntry] = []
    for module in (
        _core,
        _unlock,
        _security,
        _recon,
        _tuning,
        _diagnostics,
        _install,
        _firmware,
        _extras,
    ):
        entries.extend(module.ENTRIES)
    # Spliced entries: install-dcentos-wizard meta entry + DCENT_axe
    # (install-dcentaxe-wizard + axe-flash-usb + axe-ota).
    entries.extend(_wave4_install.ENTRIES)
    entries.extend(_wave4_axe.AXE_ENTRIES)
    entries.extend(_wave5b.ENTRIES)
    # UART rescue read-only specs (list-ports + plan).
    entries.extend(_uart.ENTRIES)
    entries.extend(_bmu_wizard_registry.ENTRIES)
    entries.extend(_nand_backup_wizard.ENTRIES)
    entries.extend(_s2_02_sdcard.ENTRIES)
    entries.extend(_s2_03_ssh.ENTRIES)
    # Persona wizards.
    entries.extend(_persona_registry.ENTRIES)
    # Local library/easter-egg readings opened inside the TUI. Read-risk,
    # no target contact, packaged with the wheel.
    entries.extend(_readings.ENTRIES)

    # Sort by (category-rank, name) for deterministic ordering.
    def _key(entry: ToolEntry) -> tuple[int, str]:
        try:
            rank = _CATEGORY_ORDER.index(entry.spec.category)
        except ValueError:
            rank = len(_CATEGORY_ORDER)
        return rank, entry.spec.name

    entries.sort(key=_key)

    registry: dict[str, ToolEntry] = {}
    for entry in entries:
        if entry.spec.name in registry:
            raise RuntimeError(
                f"duplicate ToolSpec name in registry: {entry.spec.name!r}"
            )
        registry[entry.spec.name] = entry

    # Register the kebab aliases for the 6 snake_case specs. These point
    # at the SAME ToolEntry as the canonical name — a deliberate alias,
    # not a duplicate. A collision here (alias shadowing a real distinct
    # spec) is still a hard error.
    for canonical, kebab in _KEBAB_ALIASES.items():
        if canonical not in registry:
            # Spec set changed and a mapping is stale — fail loud so the
            # alias table can't silently rot.
            raise RuntimeError(
                f"kebab-alias canonical missing from registry: {canonical!r}"
            )
        if kebab in registry and registry[kebab] is not registry[canonical]:
            raise RuntimeError(
                f"kebab alias {kebab!r} collides with a distinct ToolSpec"
            )
        registry[kebab] = registry[canonical]
    return registry


_REGISTRY: dict[str, ToolEntry] = _build_registry()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def list_tools() -> list[ToolSpec]:
    """Return every registered ToolSpec, sorted by (category, name).

    Kebab aliases (see ``_KEBAB_ALIASES``) point at an already-listed
    ToolEntry, so we dedupe by spec identity — the palette must show
    each tool exactly once, never twice.
    """
    seen: set[int] = set()
    out: list[ToolSpec] = []
    for entry in _REGISTRY.values():
        sid = id(entry.spec)
        if sid in seen:
            continue
        seen.add(sid)
        out.append(entry.spec)
    return out


# ---------------------------------------------------------------------------
# Ranked / fuzzy matcher.
#
# The old palette filter was a naive `q in haystack` substring test:
# no subsequence ("vmin" never found "verify-mining"), no rank (an
# exact name match could sort below a loose description hit), no typo
# tolerance, and `-`/`_` drift stranded searches. `match_tools()` is
# the canonical replacement: `-`↔`_`-normalized, scored
# (exact > prefix > substring > subsequence > other), with a stable
# tiebreak, plus `closest_tool_names()` for a "did you mean" row.
# ---------------------------------------------------------------------------


def _norm(s: str) -> str:
    """Lowercase + fold ``-``/``_``/space so naming drift never strands
    a query (snake vs kebab normalization)."""
    return s.lower().replace("-", " ").replace("_", " ").strip()


def _is_subsequence(needle: str, haystack: str) -> bool:
    """True if every char of *needle* appears in *haystack* in order."""
    it = iter(haystack)
    return all(ch in it for ch in needle)


def _score(query: str, spec: ToolSpec) -> Optional[int]:
    """Lower is better. ``None`` ⇒ no match.

    0 exact-name · 1 name-prefix · 2 name-substring · 3 category-exact ·
    4 title/category/desc substring · 5 name-subsequence · None otherwise.
    All comparisons are ``-``/``_``-insensitive.

    The category-exact tier (3) means typing a whole category name
    (``security`` / ``recon`` / ``install``) groups that category's tools
    together, ahead of incidental title/description substring hits.
    """
    if not query:
        return 6  # no query → keep everything, registry order preserved
    q = _norm(query)
    name = _norm(spec.name)
    if q == name:
        return 0
    if name.startswith(q):
        return 1
    if q in name:
        return 2
    if q == _norm(spec.category):
        return 3
    hay = _norm(f"{spec.title} {spec.category} {spec.description}")
    if q in hay:
        return 4
    if _is_subsequence(q.replace(" ", ""), name.replace(" ", "")):
        return 5
    return None


def match_tools(
    query: str, specs: Optional[list[ToolSpec]] = None
) -> list[ToolSpec]:
    """Return *specs* filtered + ranked for *query* (best first).

    Stable: ties keep registry/category order, then shorter name wins.
    """
    pool = specs if specs is not None else list_tools()
    scored: list[tuple[int, int, int, ToolSpec]] = []
    for idx, spec in enumerate(pool):
        s = _score(query, spec)
        if s is None:
            continue
        scored.append((s, len(_norm(spec.name)), idx, spec))
    scored.sort(key=lambda t: (t[0], t[1], t[2]))
    return [t[3] for t in scored]


def closest_tool_names(
    query: str, specs: Optional[list[ToolSpec]] = None, *, limit: int = 3
) -> list[str]:
    """Best-effort 'did you mean' names when a query matched nothing.

    Mirrors ``help_content.suggest_topics`` (difflib) so the palette is
    no less forgiving than the help surface.
    """
    pool = specs if specs is not None else list_tools()
    if not query.strip():
        return []
    names = [s.name for s in pool]
    norm_map = {_norm(n): n for n in names}
    hits = difflib.get_close_matches(
        _norm(query), list(norm_map.keys()), n=limit, cutoff=0.4
    )
    return [norm_map[h] for h in hits]


async def run_tool(
    name: str,
    targets: list[str],
    args: dict[str, Any],
    *,
    plan_only: bool = False,
    on_log: Optional[Callable[[str], None]] = None,
) -> ToolResult:
    """Run a single registered tool and return its :class:`ToolResult`.

    Unknown ``name`` raises ``KeyError``.
    """
    entry = _REGISTRY.get(name)
    if entry is None:
        raise KeyError(f"unknown tool: {name!r}")

    try:
        return await entry.handler(
            targets=list(targets or []),
            args=dict(args or {}),
            plan_only=plan_only,
            on_log=on_log,
        )
    except Exception as exc:  # pragma: no cover - safety net
        from dcent_toolbox.tui.tools._invoke import make_result

        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary=f"{name} crashed: {exc}",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=list(targets or []),
            error=str(exc),
        )


async def stream_tool(
    name: str,
    targets: list[str],
    args: dict[str, Any],
    *,
    plan_only: bool = False,
) -> AsyncIterator[str]:
    """Stream stdout/stderr lines from a running tool.

    The final line yielded is a sentinel ``__tool_result__:<json>`` with
    the JSON-serialized :class:`ToolResult`. Consumers can use that to
    grab the final structured result without having to call ``run_tool``
    again.

    Usage::

        async for line in stream_tool("info", ["192.168.1.10"], {}):
            print(line)
    """
    import json
    from dataclasses import asdict

    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[Any] = asyncio.Queue()
    _SENTINEL: object = object()

    def on_log(line: str) -> None:
        queue.put_nowait(line)

    async def _runner() -> ToolResult:
        try:
            return await run_tool(
                name,
                targets,
                args,
                plan_only=plan_only,
                on_log=on_log,
            )
        finally:
            # A worker can have queued its last on_log callback on this loop
            # even though its result is ready. Publish the sentinel after it.
            loop.call_soon(queue.put_nowait, _SENTINEL)

    task = asyncio.create_task(_runner())

    while True:
        item = await queue.get()
        if item is _SENTINEL:
            break
        yield item

    result = await task
    try:
        payload = json.dumps(asdict(result), default=str)
    except Exception:
        payload = json.dumps({"ok": result.ok, "summary": result.summary})
    yield f"__tool_result__:{payload}"


__all__ = [
    "list_tools",
    "run_tool",
    "stream_tool",
    "match_tools",
    "closest_tool_names",
]
