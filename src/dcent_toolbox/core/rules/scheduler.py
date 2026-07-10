# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Async scheduler loop for the rules engine.

5-min default tick. On each tick:

1. Reload the rule registry (so live edits via ``dcent rules add`` apply
   without a restart).
2. For each ``enabled`` rule, call :meth:`Engine.evaluate_and_fire`.
3. Per-rule ``cooldown_s`` prevents flap (a rule that fired at t=T0
   can't fire again until T0+cooldown_s).
4. Audit log catches every fire (success / failed / safety_blocked).

The scheduler is **opt-in**: the CLI runs it only when the operator
asks (``dcent rules run`` — out of scope for S4.1; this file ships
the runtime so a future S4 / S5 / S6 lane can wire a long-running
``dcent rules daemon``). For S4.1 the scheduler is exercised by tests
+ ``dcent rules run-once``, which calls ``Scheduler.tick_once`` for a
specific rule.
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import Callable, Iterable, Optional

from dcent_toolbox.core.rules.audit_log import AuditLog
from dcent_toolbox.core.rules.engine import (
    ActionResult,
    Engine,
    EvaluationContext,
    Rule,
    TriggerEvaluation,
    evaluate_trigger,
)
from dcent_toolbox.core.rules.storage import RuleStorage

DEFAULT_TICK_INTERVAL_S = 300  # 5 min — a safe fleet-wide polling cadence that avoids hammering SSH-backed backends


class Scheduler:
    """Async scheduler with pluggable ContextProvider + Engine."""

    def __init__(
        self,
        storage: RuleStorage,
        engine: Engine,
        *,
        context_provider: Callable[[], EvaluationContext],
        tick_interval_s: int = DEFAULT_TICK_INTERVAL_S,
        on_fire: Optional[Callable[[Rule, TriggerEvaluation, list[ActionResult]], None]] = None,
    ) -> None:
        self.storage = storage
        self.engine = engine
        self.context_provider = context_provider
        self.tick_interval_s = max(1, int(tick_interval_s))
        self.on_fire = on_fire
        self._stop_event = asyncio.Event()
        self._task: Optional[asyncio.Task] = None

    # ---------------- single-tick helpers ----------------

    async def tick(self, *, rules: Optional[Iterable[Rule]] = None) -> list[tuple[Rule, TriggerEvaluation, list[ActionResult]]]:
        """Run one tick over all enabled rules. Returns per-rule outcomes."""

        ctx = self.context_provider()
        active = list(rules) if rules is not None else self.storage.load()
        outcomes: list[tuple[Rule, TriggerEvaluation, list[ActionResult]]] = []
        for rule in active:
            if not rule.enabled:
                outcomes.append((rule, TriggerEvaluation(False, reason="disabled"), []))
                continue
            if rule.in_cooldown(ctx.now()):
                outcomes.append((rule, TriggerEvaluation(False, reason="in cooldown"), []))
                continue
            evaluation = evaluate_trigger(rule, ctx)
            results: list[ActionResult] = []
            if evaluation.matched:
                results = await self.engine.fire(rule, ctx, evaluation)
                # persist last_fired_at update via storage.update — keep registry
                # in sync without rewriting the whole file every empty tick.
                try:
                    self.storage.update(rule)
                except Exception:  # pragma: no cover — persistence non-fatal
                    pass
                if self.on_fire is not None:
                    try:
                        self.on_fire(rule, evaluation, results)
                    except Exception:  # pragma: no cover — defensive
                        pass
            outcomes.append((rule, evaluation, results))
        return outcomes

    async def tick_once(
        self,
        rule_id: str,
        *,
        ignore_cooldown: bool = True,
    ) -> tuple[Optional[Rule], TriggerEvaluation, list[ActionResult]]:
        """Manually fire a single rule (used by ``dcent rules run-once``).

        ``ignore_cooldown=True`` by default — the operator typed the
        command, so they explicitly want the rule to run NOW.
        """

        rule = self.storage.get(rule_id)
        if rule is None:
            return (None, TriggerEvaluation(False, reason="rule not found"), [])

        ctx = self.context_provider()
        evaluation, results = await self.engine.evaluate_and_fire(
            rule, ctx, ignore_cooldown=ignore_cooldown
        )
        if evaluation.matched:
            try:
                self.storage.update(rule)
            except Exception:  # pragma: no cover
                pass
            if self.on_fire is not None:
                try:
                    self.on_fire(rule, evaluation, results)
                except Exception:  # pragma: no cover
                    pass
        return rule, evaluation, results

    # ---------------- long-running loop ----------------

    async def run(self) -> None:
        """Tick forever until :meth:`stop` is called."""

        self._stop_event.clear()
        while not self._stop_event.is_set():
            try:
                await self.tick()
            except Exception:  # pragma: no cover — never crash the loop
                pass
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(), timeout=self.tick_interval_s
                )
            except asyncio.TimeoutError:
                pass

    def stop(self) -> None:
        self._stop_event.set()

    async def __aenter__(self) -> "Scheduler":
        self._task = asyncio.create_task(self.run())
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        self.stop()
        if self._task is not None:
            with contextlib.suppress(asyncio.CancelledError):
                self._task.cancel()
                await self._task


__all__ = ["DEFAULT_TICK_INTERVAL_S", "Scheduler"]
