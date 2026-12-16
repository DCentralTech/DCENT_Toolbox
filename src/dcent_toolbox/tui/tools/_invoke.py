# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Shared helpers for invoking wrapped CLI handlers from the TUI.

The wrapped commands all accept an ``argparse.Namespace``. Instead of
reimplementing the argument plumbing or refactoring 23 ``run()`` handlers,
we construct a Namespace populated with the same attributes the CLI
parser would have produced, then call the handler under captured
stdout/stderr.

A small set of well-known defaults (``output_format``, ``yes``,
``concurrency``, ``timeout``, ``password``, ``verbose``, ``quiet``,
``dry_run``) is always present so handlers' ``getattr(args, ...)`` calls
do not blow up.

We also implement:
- A global concurrency semaphore (default 8) for multi-target runs.
- The lab unit soft-warning required by DEVELOPMENT.md
  for destructive commands.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import Any, Callable, Optional

from dcent_toolbox.tui.tools import ToolResult
from dcent_toolbox.tui.tools._output import capture_output


# Global concurrency cap for parallel target operations. Lives at module
# scope (not class scope) so tests can patch it and so it's shared across
# every wrapper.
_DEFAULT_CONCURRENCY = 8
_global_concurrency: int = _DEFAULT_CONCURRENCY

# Semaphores keyed by event-loop id so each loop gets its own bound
# instance.  asyncio.Semaphore in Python 3.9 binds to the running loop at
# construction time; a stale semaphore from a previous loop raises
# "Task got Future attached to a different loop" on the new loop.
_loop_semas: dict[int, asyncio.Semaphore] = {}


def get_global_semaphore() -> asyncio.Semaphore:
    """Return a semaphore for the current running loop, sized at the current
    concurrency cap.  Creates one on first call per loop; reuses it thereafter.
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        # No running loop (sync context / test setup).  Create a fresh
        # semaphore that will be bound when it first enters an async context.
        return asyncio.Semaphore(_global_concurrency)
    key = id(loop)
    if key not in _loop_semas:
        _loop_semas[key] = asyncio.Semaphore(_global_concurrency)
    return _loop_semas[key]


def set_global_concurrency(n: int) -> None:
    """Override the global concurrency cap. Used by tests and the TUI settings.

    Clears the per-loop cache so the next call to ``get_global_semaphore()``
    creates a fresh semaphore at the new size.
    """
    global _global_concurrency
    if n < 1:
        raise ValueError("concurrency must be >= 1")
    _global_concurrency = n
    _loop_semas.clear()


# Hosts the operator must explicitly authorize before destructive contact.
# Per DEVELOPMENT.md Phase Q closure: this is a
# SOFT warning surfaced via ``on_log`` — the actual block lives in the
# UI risk gate.
import os as _os

SAFEGUARDED_HOSTS: set[str] = {
    ip.strip()
    for ip in _os.environ.get("DCENT_SAFEGUARDED_HOSTS", "").split(",")
    if ip.strip()
}

DESTRUCTIVE_RISKS = {"destructive", "lab"}


def emit_safeguard_warning(
    targets: list[str], risk: str, on_log: Optional[Callable[[str], None]]
) -> None:
    """If any target is in the safeguard list and the risk is destructive,
    emit a one-line advisory line through ``on_log``.

    This is informational only — the UI risk gate decides whether to
    proceed.
    """
    if not on_log or risk not in DESTRUCTIVE_RISKS:
        return
    hot = [ip for ip in targets if ip in SAFEGUARDED_HOSTS]
    if not hot:
        return
    on_log(
        "[safeguard] destructive action requested against "
        f"{', '.join(hot)} — operator must explicitly authorize per "
        "DEVELOPMENT.md (Phase Q closure)."
    )


def build_namespace(**kwargs: Any) -> argparse.Namespace:
    """Construct an argparse Namespace pre-populated with the global
    CLI defaults so wrapped handlers' ``getattr`` calls always succeed.

    Any keyword overrides the default value.
    """
    base = dict(
        output_format="json",
        yes=False,
        concurrency=10,
        timeout=30.0,
        password=None,
        verbose=False,
        quiet=False,
        dry_run=False,
    )
    base.update(kwargs)
    return argparse.Namespace(**base)


def parse_json_results(captured: str) -> list[dict]:
    """Best-effort extraction of structured rows from captured stdout.

    Most commands print a JSON envelope ``{"results": [...]}`` (or a
    top-level scan envelope with ``results``). We walk the captured
    output line by line, splice together the largest valid JSON object
    that contains a ``results`` array, and return its contents.

    Returns ``[]`` if no parseable envelope is found — callers should
    treat that as "no rows", not an error.
    """
    if not captured.strip():
        return []
    # The captured stream may contain mixed plain-text + JSON output if a
    # rich Console wrote to it. Try to find a JSON object that contains
    # a "results" key.
    text = captured.strip()
    # Quick path: entire output is one JSON document.
    try:
        doc = json.loads(text)
        return _extract_rows(doc)
    except Exception:
        pass
    # Slow path: find substrings starting with `{` and try to parse them.
    candidates: list[dict] = []
    for start in _find_json_starts(text):
        slice_ = text[start:]
        decoder = json.JSONDecoder()
        try:
            obj, _ = decoder.raw_decode(slice_)
        except Exception:
            continue
        if isinstance(obj, dict):
            rows = _extract_rows(obj)
            if rows:
                candidates.append(rows)
    return candidates[0] if candidates else []


def _find_json_starts(text: str) -> list[int]:
    return [i for i, ch in enumerate(text) if ch == "{"]


def _extract_rows(doc: Any) -> list[dict]:
    if isinstance(doc, dict):
        for key in ("results", "rows", "miners", "findings"):
            value = doc.get(key)
            if isinstance(value, list):
                return [v for v in value if isinstance(v, dict)]
    if isinstance(doc, list):
        return [v for v in doc if isinstance(v, dict)]
    return []


def _extract_envelope(doc: Any) -> dict:
    """Wave-4 audit MED-5 — return the top-level envelope dict so
    callers can consume envelope-level proof_scope / proof_ladder_state
    when per-row data is absent. Returns an empty dict for list /
    non-dict payloads.
    """
    return doc if isinstance(doc, dict) else {}


def derive_states(
    rows: list[dict],
    *,
    fallback_state: str,
    fallback_scope: str,
    envelope: dict | None = None,
) -> tuple[str, str, bool]:
    """Derive ``(proof_ladder_state, proof_scope, ok)`` from row data.

    We pick the *first* row's proof_ladder_state / proof_scope when
    available (mirroring how CLI envelopes treat per-target rows).
    ``ok`` is the AND of every row's ``success`` (defaulting to True if
    no row has a ``success`` key).

    Wave-4 audit MED-5: when ``envelope`` is provided AND no rows are
    present, fall back to the envelope's top-level ``proof_scope`` /
    ``proof_ladder_state`` / ``scan_state`` before the wrapper's
    hardcoded ``fallback_*``. Today the hardcoded fallback coincidentally
    matches; this defends against drift.
    """
    env = envelope or {}
    if not rows:
        env_state = (
            env.get("proof_ladder_state")
            or env.get("scan_state")
            or env.get("install_state")
            or fallback_state
        )
        env_scope = env.get("proof_scope") or fallback_scope
        # Envelope ok signal — only treat top-level "success" key as
        # an opt-in. If absent, preserve the historical "no rows is
        # not OK" behaviour.
        env_ok = bool(env.get("success", False))
        return env_state, env_scope, env_ok
    first = rows[0]
    state = first.get("proof_ladder_state") or first.get(
        "install_state",
    ) or env.get("proof_ladder_state") or fallback_state
    scope = (
        first.get("proof_scope")
        or env.get("proof_scope")
        or fallback_scope
    )
    successes = [r.get("success", True) for r in rows]
    ok = bool(successes) and all(bool(s) for s in successes)
    return state, scope, ok


def parse_envelope_and_rows(captured: str) -> tuple[dict, list[dict]]:
    """Return both the envelope dict and the row list from captured stdout.

    Wave-4 audit MED-5 helper: ``parse_json_results`` returns only the
    rows. Callers that want the envelope's top-level ``proof_scope`` /
    ``proof_ladder_state`` for the no-rows case use this instead.
    """
    if not captured.strip():
        return {}, []
    text = captured.strip()
    try:
        doc = json.loads(text)
        return _extract_envelope(doc), _extract_rows(doc)
    except Exception:
        pass
    best: tuple[dict, list[dict]] = ({}, [])
    for start in _find_json_starts(text):
        slice_ = text[start:]
        decoder = json.JSONDecoder()
        try:
            obj, _ = decoder.raw_decode(slice_)
        except Exception:
            continue
        if isinstance(obj, dict):
            env = obj
            rows = _extract_rows(env)
            if rows:
                return env, rows
            # Keep the largest envelope we've seen so far in case there
            # are no rows anywhere — at least return SOMETHING.
            if not best[0]:
                best = (env, rows)
    return best


async def call_cli_handler(
    handler: Callable[[argparse.Namespace], Any],
    ns: argparse.Namespace,
    *,
    on_log: Optional[Callable[[str], None]],
    loop: Optional[asyncio.AbstractEventLoop] = None,
) -> str:
    """Run a synchronous CLI ``run(args)`` handler in a worker thread
    with stdout/stderr redirected into a :class:`LineStream`.

    Returns the full captured text.
    """

    used_loop = loop or asyncio.get_running_loop()

    def _runner() -> str:
        with capture_output(on_line=on_log, loop=used_loop) as stream:
            try:
                result = handler(ns)
                # Some commands are async — schedule on the loop if so.
                if asyncio.iscoroutine(result):
                    fut = asyncio.run_coroutine_threadsafe(result, used_loop)
                    fut.result()
            except SystemExit:
                pass
        return stream.getvalue()

    async with get_global_semaphore():
        return await asyncio.to_thread(_runner)


def make_result(
    *,
    ok: bool,
    proof_ladder_state: str,
    proof_scope: str,
    summary: str,
    rows: list[dict],
    raw_output: str,
    device_contact: str,
    targets: list[str],
    error: Optional[str] = None,
) -> ToolResult:
    """Construct a :class:`ToolResult` with defaults that satisfy the
    locked schema in ``__init__.py``."""
    return ToolResult(
        ok=ok,
        proof_ladder_state=proof_ladder_state,
        proof_scope=proof_scope,
        summary=summary,
        rows=rows,
        raw_output=raw_output,
        error=error,
        device_contact=device_contact,  # type: ignore[arg-type]
        targets=list(targets),
    )
