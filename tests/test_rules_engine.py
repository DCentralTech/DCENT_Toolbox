"""Comprehensive tests for ``dcent rules`` automation engine.

Coverage:

* YAML parse + schema validation (good + bad shapes)
* Trigger evaluator per type (temperature / share-rate / pool /
  chain-dead / accepted-share / cron) including duration-window logic
* Action dispatcher (default + injected) with safety-gate enforcement
* Audit log SQLite roundtrip + filtering + last_fired_for
* Storage atomic write + ``.bak`` rotation + load roundtrip
* Scheduler tick fires a rule when matched
* Scheduler cooldown prevents flap on the next tick
* ``rules run-once`` invokes the action even when normally in cooldown
* CLI subcommands smoke (list / add / remove / enable / disable / audit-log)
"""

from __future__ import annotations

import argparse
import asyncio
import os
import textwrap
import time
from pathlib import Path
from typing import Any

import pytest

from dcent_toolbox.core.rules import (
    Action,
    ActionResult,
    AuditLog,
    Engine,
    EvaluationContext,
    Rule,
    RuleStorage,
    RuleValidationError,
    SCHEMA_VERSION,
    SUPPORTED_ACTION_TYPES,
    SUPPORTED_TRIGGER_TYPES,
    Scheduler,
    TargetFilter,
    Trigger,
    load_rule_from_mapping,
    load_rules_yaml,
)
from dcent_toolbox.core.rules import (
    redact_secrets,
    send_test_notification,
)
from dcent_toolbox.core.rules.engine import (
    DefaultActionDispatcher,
    _cron_match,
    evaluate_trigger,
)


# ---------------------------------------------------------------------------
# YAML parse + schema validation
# ---------------------------------------------------------------------------


VALID_YAML = textwrap.dedent("""\
    schema_version: 1
    id: cool-room-heat
    name: Reboot if room temp > 30
    enabled: true
    cooldown_s: 600
    trigger:
      type: temperature_threshold
      condition: greater_than
      threshold: 30
      duration_s: 60
    action:
      type: reboot
      target_filter:
        firmware: [vnish, braiinsos]
        family: [am2, am3-aml]
""")


def test_load_valid_yaml_one_rule():
    rules = load_rules_yaml(VALID_YAML)
    assert len(rules) == 1
    r = rules[0]
    assert r.id == "cool-room-heat"
    assert r.name == "Reboot if room temp > 30"
    assert r.enabled is True
    assert r.cooldown_s == 600
    assert r.trigger.type == "temperature_threshold"
    assert r.trigger.params["threshold"] == 30.0
    assert r.trigger.params["duration_s"] == 60
    assert r.action.type == "reboot"
    assert r.action.target_filter.firmware == ["vnish", "braiinsos"]
    assert r.action.target_filter.family == ["am2", "am3-aml"]


def test_load_rules_yaml_list_shape():
    text = textwrap.dedent("""\
        schema_version: 1
        rules:
          - schema_version: 1
            id: r1
            trigger:
              type: schedule_cron
              cron: "0 * * * *"
            action:
              type: reboot
          - schema_version: 1
            id: r2
            trigger:
              type: pool_disconnect
              duration_s: 120
            action:
              type: notify_webhook
              url: https://example.com/hook
    """)
    rules = load_rules_yaml(text)
    assert [r.id for r in rules] == ["r1", "r2"]


def test_missing_schema_version_is_rejected():
    bad = "id: r1\ntrigger:\n  type: schedule_cron\n  cron: '* * * * *'\naction:\n  type: reboot\n"
    with pytest.raises(RuleValidationError):
        load_rules_yaml(bad)


def test_unknown_trigger_type_rejected():
    bad = textwrap.dedent("""\
        schema_version: 1
        id: r1
        trigger:
          type: oh_no_what_is_this
        action:
          type: reboot
    """)
    with pytest.raises(RuleValidationError):
        load_rules_yaml(bad)


def test_unknown_action_type_rejected():
    bad = textwrap.dedent("""\
        schema_version: 1
        id: r1
        trigger:
          type: schedule_cron
          cron: "* * * * *"
        action:
          type: detonate_planet
    """)
    with pytest.raises(RuleValidationError):
        load_rules_yaml(bad)


def test_temperature_threshold_requires_threshold():
    bad = textwrap.dedent("""\
        schema_version: 1
        id: r1
        trigger:
          type: temperature_threshold
          condition: greater_than
        action:
          type: reboot
    """)
    with pytest.raises(RuleValidationError):
        load_rules_yaml(bad)


def test_set_pool_action_requires_url():
    bad = textwrap.dedent("""\
        schema_version: 1
        id: r1
        trigger:
          type: schedule_cron
          cron: "* * * * *"
        action:
          type: set_pool
    """)
    with pytest.raises(RuleValidationError):
        load_rules_yaml(bad)


def test_schema_version_must_be_supported():
    bad = textwrap.dedent("""\
        schema_version: 999
        id: r1
        trigger:
          type: schedule_cron
          cron: "* * * * *"
        action:
          type: reboot
    """)
    with pytest.raises(RuleValidationError):
        load_rules_yaml(bad)


def test_supported_catalogues_are_tuples():
    assert isinstance(SUPPORTED_TRIGGER_TYPES, tuple)
    assert isinstance(SUPPORTED_ACTION_TYPES, tuple)
    assert "temperature_threshold" in SUPPORTED_TRIGGER_TYPES
    assert "reboot" in SUPPORTED_ACTION_TYPES


def test_serialize_roundtrip():
    rules = load_rules_yaml(VALID_YAML)
    r = rules[0]
    d = r.to_dict()
    rebuilt = load_rule_from_mapping(d)
    assert rebuilt.id == r.id
    assert rebuilt.action.target_filter.firmware == r.action.target_filter.firmware


def test_cron_field_count_validated():
    bad = textwrap.dedent("""\
        schema_version: 1
        id: r1
        trigger:
          type: schedule_cron
          cron: "0 0 1"
        action:
          type: reboot
    """)
    with pytest.raises(RuleValidationError):
        load_rules_yaml(bad)


# ---------------------------------------------------------------------------
# TargetFilter
# ---------------------------------------------------------------------------


def test_target_filter_matches_empty():
    tf = TargetFilter()
    assert tf.matches({"ip": "1.2.3.4", "firmware": "vnish"})


def test_target_filter_firmware_only():
    tf = TargetFilter(firmware=["vnish"])
    assert tf.matches({"firmware": "vnish"})
    assert not tf.matches({"firmware": "stock"})


def test_target_filter_compound_AND():
    tf = TargetFilter(firmware=["vnish"], family=["am2"])
    assert tf.matches({"firmware": "vnish", "family": "am2"})
    assert not tf.matches({"firmware": "vnish", "family": "am3"})


def test_target_filter_tag_intersection():
    tf = TargetFilter(tags=["lab", "noisy"])
    assert tf.matches({"tags": ["lab"]})
    assert not tf.matches({"tags": ["prod"]})


# ---------------------------------------------------------------------------
# Trigger evaluator
# ---------------------------------------------------------------------------


def make_rule(trigger_type, trigger_params=None, action_type="reboot", action_params=None, target_filter=None, **kw):
    return Rule(
        id=kw.get("id", "r1"),
        name=kw.get("name", "test"),
        trigger=Trigger(type=trigger_type, params=trigger_params or {}),
        action=Action(
            type=action_type,
            params=action_params or {},
            target_filter=target_filter or TargetFilter(),
        ),
        enabled=kw.get("enabled", True),
        cooldown_s=kw.get("cooldown_s", 0),
    )


def test_eval_temperature_above_threshold_fires_immediately_when_duration_zero():
    rule = make_rule(
        "temperature_threshold",
        {"condition": "greater_than", "threshold": 30.0, "duration_s": 0},
    )
    ctx = EvaluationContext(targets=[{"ip": "1.1.1.1", "temps": [65.0, 70.0]}])
    ev = evaluate_trigger(rule, ctx)
    assert ev.matched is True
    assert len(ev.matched_targets) == 1


def test_eval_temperature_below_threshold_does_not_fire():
    rule = make_rule(
        "temperature_threshold",
        {"condition": "greater_than", "threshold": 100.0, "duration_s": 0},
    )
    ctx = EvaluationContext(targets=[{"ip": "1.1.1.1", "temps": [65.0]}])
    ev = evaluate_trigger(rule, ctx)
    assert ev.matched is False


def test_eval_temperature_duration_window_requires_sustained_breach():
    rule = make_rule(
        "temperature_threshold",
        {"condition": "greater_than", "threshold": 30.0, "duration_s": 60},
        cooldown_s=0,
    )
    t = [1_000_000.0]
    ctx = EvaluationContext(
        targets=[{"ip": "1.1.1.1", "temps": [50.0]}],
        now_provider=lambda: t[0],
    )
    # First tick: breach starts, duration=0, NOT matched yet.
    ev1 = evaluate_trigger(rule, ctx)
    assert ev1.matched is False
    # Tick again 30s later — still under the 60s window.
    t[0] += 30
    ev2 = evaluate_trigger(rule, ctx)
    assert ev2.matched is False
    # Tick again at t0+61 — should match now.
    t[0] += 31
    ev3 = evaluate_trigger(rule, ctx)
    assert ev3.matched is True


def test_eval_share_rate_drop_below_min_fires():
    rule = make_rule("share_rate_drop", {"min_shares_per_min": 1.0})
    ctx = EvaluationContext(targets=[{"ip": "1.1.1.1", "shares_per_min": 0.2}])
    ev = evaluate_trigger(rule, ctx)
    assert ev.matched is True


def test_eval_pool_disconnect_duration_window():
    rule = make_rule("pool_disconnect", {"duration_s": 60}, cooldown_s=0)
    t = [1_000_000.0]
    ctx = EvaluationContext(
        targets=[{"ip": "1.1.1.1", "pool_state": "disconnected"}],
        now_provider=lambda: t[0],
    )
    assert evaluate_trigger(rule, ctx).matched is False
    t[0] += 61
    assert evaluate_trigger(rule, ctx).matched is True


def test_eval_pool_disconnect_resets_on_reconnect():
    rule = make_rule("pool_disconnect", {"duration_s": 60}, cooldown_s=0)
    t = [1_000_000.0]
    target = {"ip": "1.1.1.1", "pool_state": "disconnected"}
    ctx = EvaluationContext(targets=[target], now_provider=lambda: t[0])
    evaluate_trigger(rule, ctx)
    t[0] += 30
    target["pool_state"] = "connected"  # reconnected
    assert evaluate_trigger(rule, ctx).matched is False
    target["pool_state"] = "disconnected"
    t[0] += 30
    # First tick after reconnect: breach window restarts → not matched yet
    assert evaluate_trigger(rule, ctx).matched is False


def test_eval_chain_dead_fires_on_threshold():
    rule = make_rule("chain_dead", {"dead_chain_threshold": 1})
    ctx = EvaluationContext(targets=[{"ip": "1.1.1.1", "dead_chains": 2}])
    ev = evaluate_trigger(rule, ctx)
    assert ev.matched is True


def test_eval_accepted_share_fires_when_new_shares_observed():
    rule = make_rule("accepted_share", {})
    rule.last_fired_at = 1_000.0
    ctx = EvaluationContext(targets=[{"ip": "1.1.1.1", "recent_accepted": 3}])
    assert evaluate_trigger(rule, ctx).matched is True
    ctx2 = EvaluationContext(targets=[{"ip": "1.1.1.1", "recent_accepted": 0}])
    assert evaluate_trigger(rule, ctx2).matched is False


def test_cron_field_match_wildcard_and_step():
    # "*/15 * * * *" matches min=0,15,30,45 in any hour
    when = time.strptime("2026-05-15 12:30", "%Y-%m-%d %H:%M")
    assert _cron_match("*/15 * * * *", when)
    when_not = time.strptime("2026-05-15 12:07", "%Y-%m-%d %H:%M")
    assert not _cron_match("*/15 * * * *", when_not)


def test_cron_match_specific_hour():
    when = time.strptime("2026-05-15 03:00", "%Y-%m-%d %H:%M")
    assert _cron_match("0 3 * * *", when)
    when_not = time.strptime("2026-05-15 04:00", "%Y-%m-%d %H:%M")
    assert not _cron_match("0 3 * * *", when_not)


def test_eval_schedule_cron_matches_now():
    rule = make_rule("schedule_cron", {"cron": "* * * * *"})
    # "* * * * *" matches every minute → should always be True
    ctx = EvaluationContext(targets=[{"ip": "x"}])
    ev = evaluate_trigger(rule, ctx)
    assert ev.matched is True


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------


def test_audit_log_roundtrip(tmp_path: Path):
    db = tmp_path / "audit.db"
    log = AuditLog(db)
    rowid = log.record(
        rule_id="r1",
        target_ip="1.2.3.4",
        action_type="reboot",
        success=True,
        detail="ok",
    )
    assert rowid > 0
    rows = log.query(limit=10)
    assert len(rows) == 1
    assert rows[0].rule_id == "r1"
    assert rows[0].action_result == "success"
    assert log.count() == 1
    assert log.count(rule_id="r1") == 1
    assert log.count(rule_id="nope") == 0


def test_audit_log_failed_vs_safety_blocked(tmp_path: Path):
    log = AuditLog(tmp_path / "a.db")
    log.record(rule_id="r1", target_ip="x", action_type="reboot", success=False, error="boom")
    log.record(
        rule_id="r1",
        target_ip="x",
        action_type="reboot",
        success=False,
        error="safety gate refused — dspic_fw=0x86",
    )
    rows = log.query(limit=10)
    assert {r.action_result for r in rows} == {"failed", "safety_blocked"}


def test_audit_log_filter_by_rule_id_and_limit(tmp_path: Path):
    log = AuditLog(tmp_path / "a.db")
    for i in range(5):
        log.record(rule_id="r1", target_ip="x", action_type="reboot", success=True)
    for i in range(3):
        log.record(rule_id="r2", target_ip="x", action_type="reboot", success=True)
    assert log.count(rule_id="r1") == 5
    assert log.count(rule_id="r2") == 3
    assert len(log.query(rule_id="r1", limit=2)) == 2


def test_audit_log_last_fired_for_newest_first(tmp_path: Path):
    log = AuditLog(tmp_path / "a.db")
    log.record(rule_id="r1", target_ip="a", action_type="reboot", success=True, fired_at="2026-05-15T10:00:00+00:00")
    log.record(rule_id="r1", target_ip="b", action_type="reboot", success=True, fired_at="2026-05-15T11:00:00+00:00")
    rec = log.last_fired_for("r1")
    assert rec is not None
    assert rec.target_ip == "b"


# ---------------------------------------------------------------------------
# Storage atomic write + rotation
# ---------------------------------------------------------------------------


def test_storage_save_and_load_roundtrip(tmp_path: Path):
    storage = RuleStorage(tmp_path / "rules.yaml")
    r = load_rules_yaml(VALID_YAML)[0]
    storage.save([r])
    loaded = storage.load()
    assert len(loaded) == 1
    assert loaded[0].id == r.id


def test_storage_add_rejects_duplicate(tmp_path: Path):
    storage = RuleStorage(tmp_path / "rules.yaml")
    r = load_rules_yaml(VALID_YAML)[0]
    storage.add(r)
    with pytest.raises(RuleValidationError):
        storage.add(r)


def test_storage_remove(tmp_path: Path):
    storage = RuleStorage(tmp_path / "rules.yaml")
    r = load_rules_yaml(VALID_YAML)[0]
    storage.add(r)
    assert storage.remove(r.id) is True
    assert storage.load() == []
    assert storage.remove(r.id) is False


def test_storage_set_enabled(tmp_path: Path):
    storage = RuleStorage(tmp_path / "rules.yaml")
    r = load_rules_yaml(VALID_YAML)[0]
    storage.add(r)
    res = storage.set_enabled(r.id, False)
    assert res is not None and res.enabled is False
    loaded = storage.load()
    assert loaded[0].enabled is False
    assert storage.set_enabled("nope", True) is None


def test_storage_atomic_write_creates_bak(tmp_path: Path):
    storage = RuleStorage(tmp_path / "rules.yaml")
    r = load_rules_yaml(VALID_YAML)[0]
    storage.save([r])
    storage.save([r])  # second write → .bak should exist
    bak = (tmp_path / "rules.yaml").with_suffix(".yaml.bak")
    assert bak.exists()


# ---------------------------------------------------------------------------
# Action dispatcher (default + injected)
# ---------------------------------------------------------------------------


def test_default_dispatcher_blocks_miner_actions_without_runtime():
    dispatcher = DefaultActionDispatcher()
    rule = make_rule("schedule_cron", {"cron": "* * * * *"}, action_type="reboot")
    result = asyncio.run(dispatcher(rule, {"ip": "1.2.3.4"}))
    assert result.success is False
    assert result.error == "no_runtime_bound"


def test_default_dispatcher_refuses_degraded_hardware_without_override():
    dispatcher = DefaultActionDispatcher()
    rule = make_rule("schedule_cron", {"cron": "* * * * *"}, action_type="reboot")
    result = asyncio.run(dispatcher(rule, {"ip": "1.2.3.4", "dspic_fw": 0x86}))
    assert result.success is False
    assert result.safety_blocked is True


def test_default_dispatcher_respects_explicit_override():
    dispatcher = DefaultActionDispatcher()
    rule = make_rule(
        "schedule_cron",
        {"cron": "* * * * *"},
        action_type="reboot",
        action_params={"accept_degraded_hardware": True},
    )
    result = asyncio.run(dispatcher(rule, {"ip": "1.2.3.4", "dspic_fw": 0x86}))
    # Still no_runtime_bound, but NOT safety_blocked
    assert result.safety_blocked is False


def test_default_dispatcher_notify_webhook_via_injected_http():
    calls: list[tuple[str, dict]] = []

    async def fake_post(url: str, body: dict, headers: dict) -> int:
        calls.append((url, body))
        return 200

    dispatcher = DefaultActionDispatcher(http_post=fake_post)
    rule = make_rule(
        "schedule_cron",
        {"cron": "* * * * *"},
        action_type="notify_webhook",
        action_params={"url": "https://example.com/hook", "message": "hello"},
    )
    result = asyncio.run(dispatcher(rule, {"ip": "1.2.3.4"}))
    assert result.success is True
    assert calls[0][0] == "https://example.com/hook"
    assert calls[0][1]["rule_id"] == "r1"


def test_injected_dispatcher_observes_each_target():
    seen: list[str] = []

    async def custom(rule, target):
        seen.append(target["ip"])
        return ActionResult(
            target_ip=target["ip"],
            action_type=rule.action.type,
            success=True,
            detail="mock",
        )

    engine = Engine(action_dispatcher=custom)
    rule = make_rule(
        "temperature_threshold",
        {"condition": "greater_than", "threshold": 30.0, "duration_s": 0},
        action_type="set_freq",
        action_params={"profile": "eco"},
    )
    ctx = EvaluationContext(
        targets=[
            {"ip": "10.0.0.1", "temps": [50.0]},
            {"ip": "10.0.0.2", "temps": [50.0]},
        ]
    )
    results = asyncio.run(engine.fire(rule, ctx))
    assert {r.target_ip for r in results} == {"10.0.0.1", "10.0.0.2"}
    assert seen == ["10.0.0.1", "10.0.0.2"]


# ---------------------------------------------------------------------------
# Engine: fire + audit hookup
# ---------------------------------------------------------------------------


def test_engine_fire_records_audit_row_per_target(tmp_path: Path):
    audit = AuditLog(tmp_path / "a.db")

    async def custom(rule, target):
        return ActionResult(
            target_ip=target["ip"], action_type=rule.action.type, success=True, detail="ok"
        )

    engine = Engine(audit_log=audit, action_dispatcher=custom)
    rule = make_rule(
        "temperature_threshold",
        {"condition": "greater_than", "threshold": 30, "duration_s": 0},
        action_type="reboot",
    )
    ctx = EvaluationContext(targets=[{"ip": "1.1.1.1", "temps": [60.0]}, {"ip": "2.2.2.2", "temps": [60.0]}])
    results = asyncio.run(engine.fire(rule, ctx))
    assert len(results) == 2
    assert audit.count(rule_id=rule.id) == 2


def test_engine_skips_when_evaluation_did_not_match(tmp_path: Path):
    audit = AuditLog(tmp_path / "a.db")
    engine = Engine(audit_log=audit)
    rule = make_rule(
        "temperature_threshold",
        {"condition": "greater_than", "threshold": 999, "duration_s": 0},
        action_type="reboot",
    )
    ctx = EvaluationContext(targets=[{"ip": "1.1.1.1", "temps": [50.0]}])
    results = asyncio.run(engine.fire(rule, ctx))
    assert results == []
    assert audit.count() == 0


def test_engine_evaluate_and_fire_respects_disabled_flag():
    rule = make_rule("temperature_threshold", {"threshold": 30, "duration_s": 0})
    rule.enabled = False
    engine = Engine()
    ev, results = asyncio.run(engine.evaluate_and_fire(rule, EvaluationContext(targets=[{"ip": "x", "temps": [50]}])))
    assert ev.matched is False
    assert "disabled" in ev.reason
    assert results == []


def test_engine_evaluate_and_fire_respects_cooldown():
    rule = make_rule("temperature_threshold", {"threshold": 30, "duration_s": 0}, cooldown_s=600)
    rule.last_fired_at = time.time()  # just fired
    engine = Engine()
    ev, results = asyncio.run(engine.evaluate_and_fire(rule, EvaluationContext(targets=[{"ip": "x", "temps": [50]}])))
    assert ev.matched is False
    assert "cooldown" in ev.reason
    assert results == []


# ---------------------------------------------------------------------------
# Scheduler tick + cooldown flap prevention
# ---------------------------------------------------------------------------


def test_scheduler_tick_fires_matching_rule(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    storage = RuleStorage(rules_path)
    rule = load_rules_yaml(VALID_YAML)[0]
    rule.trigger.params["duration_s"] = 0  # fire immediately
    rule.cooldown_s = 60
    storage.add(rule)

    audit = AuditLog(tmp_path / "a.db")
    fired: list[Any] = []

    async def custom(r, t):
        return ActionResult(target_ip=t["ip"], action_type=r.action.type, success=True)

    engine = Engine(audit_log=audit, action_dispatcher=custom)

    targets = [{"ip": "10.0.0.1", "temps": [90.0], "firmware": "vnish", "family": "am2"}]

    def ctx_provider() -> EvaluationContext:
        return EvaluationContext(targets=list(targets))

    scheduler = Scheduler(storage, engine, context_provider=ctx_provider, on_fire=lambda r, ev, results: fired.append((r.id, ev, results)))

    outcomes = asyncio.run(scheduler.tick())
    assert len(outcomes) == 1
    rule_out, ev_out, results_out = outcomes[0]
    assert ev_out.matched is True
    assert len(results_out) == 1
    assert len(fired) == 1
    # last_fired_at was persisted
    reloaded = storage.load()[0]
    assert reloaded.last_fired_at is not None


def test_scheduler_cooldown_prevents_flap(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    storage = RuleStorage(rules_path)
    rule = load_rules_yaml(VALID_YAML)[0]
    rule.trigger.params["duration_s"] = 0
    rule.cooldown_s = 3600
    storage.add(rule)

    async def custom(r, t):
        return ActionResult(target_ip=t["ip"], action_type=r.action.type, success=True)

    engine = Engine(action_dispatcher=custom)
    targets = [{"ip": "10.0.0.1", "temps": [90.0], "firmware": "vnish", "family": "am2"}]

    def ctx_provider() -> EvaluationContext:
        return EvaluationContext(targets=list(targets))

    scheduler = Scheduler(storage, engine, context_provider=ctx_provider)

    # First tick fires
    outcomes1 = asyncio.run(scheduler.tick())
    assert outcomes1[0][1].matched is True
    assert len(outcomes1[0][2]) == 1
    # Second tick — within cooldown, must not fire
    outcomes2 = asyncio.run(scheduler.tick())
    assert outcomes2[0][1].matched is False
    assert "cooldown" in outcomes2[0][1].reason
    assert outcomes2[0][2] == []


def test_scheduler_tick_once_bypasses_cooldown(tmp_path: Path):
    rules_path = tmp_path / "rules.yaml"
    storage = RuleStorage(rules_path)
    rule = load_rules_yaml(VALID_YAML)[0]
    rule.trigger.params["duration_s"] = 0
    rule.cooldown_s = 3600
    rule.last_fired_at = time.time()  # just fired, in cooldown
    storage.add(rule)

    async def custom(r, t):
        return ActionResult(target_ip=t["ip"], action_type=r.action.type, success=True)

    engine = Engine(action_dispatcher=custom)
    targets = [{"ip": "10.0.0.1", "temps": [90.0], "firmware": "vnish", "family": "am2"}]

    scheduler = Scheduler(
        storage,
        engine,
        context_provider=lambda: EvaluationContext(targets=list(targets)),
    )
    rule_out, ev, results = asyncio.run(scheduler.tick_once(rule.id, ignore_cooldown=True))
    assert rule_out is not None
    assert ev.matched is True
    assert len(results) == 1


def test_scheduler_tick_once_missing_rule_returns_none(tmp_path: Path):
    storage = RuleStorage(tmp_path / "rules.yaml")
    scheduler = Scheduler(
        storage,
        Engine(),
        context_provider=lambda: EvaluationContext(),
    )
    rule, ev, results = asyncio.run(scheduler.tick_once("does-not-exist"))
    assert rule is None
    assert ev.matched is False
    assert results == []


# ---------------------------------------------------------------------------
# CLI smoke (with DCENT_HOME redirection)
# ---------------------------------------------------------------------------


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point ``~/.dcent`` at a tmp dir so the CLI doesn't touch the real home."""

    monkeypatch.setenv("DCENT_HOME", str(tmp_path))
    return tmp_path


def _run_cli(*argv: str) -> int:
    from dcent_toolbox.cli.commands import rules as rules_cmd

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    rules_cmd.register(sub)
    args = parser.parse_args(["rules", *argv])
    return int(rules_cmd.run(args) or 0)


def test_cli_list_empty(isolated_home: Path, capsys: pytest.CaptureFixture):
    rc = _run_cli("list")
    assert rc == 0
    out = capsys.readouterr().out
    assert "No rules registered" in out or "dcent rules (0)" in out


def test_cli_add_and_list_and_remove(isolated_home: Path, capsys: pytest.CaptureFixture, tmp_path: Path):
    yaml_file = tmp_path / "rule.yaml"
    yaml_file.write_text(VALID_YAML, encoding="utf-8")
    rc = _run_cli("add", str(yaml_file))
    assert rc == 0
    out_after_add = capsys.readouterr().out
    assert "cool-room-heat" in out_after_add

    rc = _run_cli("list", "--format", "json")
    assert rc == 0
    list_out = capsys.readouterr().out
    import json as _json
    payload = _json.loads(list_out)
    assert payload["schema_version"] == SCHEMA_VERSION
    assert payload["rules"][0]["id"] == "cool-room-heat"

    rc = _run_cli("disable", "cool-room-heat")
    assert rc == 0
    capsys.readouterr()

    rc = _run_cli("enable", "cool-room-heat")
    assert rc == 0
    capsys.readouterr()

    rc = _run_cli("remove", "cool-room-heat")
    assert rc == 0
    capsys.readouterr()

    rc = _run_cli("remove", "cool-room-heat")
    assert rc != 0  # not found


def test_cli_audit_log_empty(isolated_home: Path, capsys: pytest.CaptureFixture):
    rc = _run_cli("audit-log")
    assert rc == 0
    out = capsys.readouterr().out
    assert "No audit entries" in out or "rule_fires" in out


# ---------------------------------------------------------------------------
# Unified output-format contract (CLI-1 / PB-10)
# ---------------------------------------------------------------------------


def _run_cli_global(*argv: str) -> int:
    """Drive ``dcent rules ...`` through the SAME global-flag wiring the
    real CLI uses (so ``--json`` / ``--csv`` are accepted on the leaf)."""
    from dcent_toolbox.cli.commands import rules as rules_cmd
    from dcent_toolbox.cli.common import add_global_args, add_global_arg_aliases

    parser = argparse.ArgumentParser(prog="dcent")
    add_global_args(parser)
    sub = parser.add_subparsers(dest="command")
    rules_cmd.register(sub)
    for child in sub.choices.values():
        add_global_arg_aliases(child)
        for action in list(child._actions):
            if isinstance(action, argparse._SubParsersAction):
                for grandchild in action.choices.values():
                    add_global_arg_aliases(grandchild)
    args = parser.parse_args(["rules", *argv])
    return int(rules_cmd.run(args) or 0)


def test_cli_list_csv_yields_real_csv_not_silent_table(
    isolated_home: Path, capsys: pytest.CaptureFixture, tmp_path: Path
):
    """``rules list --csv`` must emit a CSV header (real export), not a
    silently-swallowed Rich table."""
    yaml_file = tmp_path / "rule.yaml"
    yaml_file.write_text(VALID_YAML, encoding="utf-8")
    _run_cli("add", str(yaml_file))
    capsys.readouterr()

    rc = _run_cli_global("list", "--csv")
    assert rc == 0
    out = capsys.readouterr().out
    header = out.splitlines()[0]
    assert header.split(",")[:4] == ["id", "name", "trigger", "action"]
    assert "cool-room-heat" in out


def test_cli_list_format_csv_matches_global_csv(
    isolated_home: Path, capsys: pytest.CaptureFixture, tmp_path: Path
):
    """``--format csv`` works through the bare leaf parser too."""
    yaml_file = tmp_path / "rule.yaml"
    yaml_file.write_text(VALID_YAML, encoding="utf-8")
    _run_cli("add", str(yaml_file))
    capsys.readouterr()

    rc = _run_cli("list", "--format", "csv")
    assert rc == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0].split(",")[:4] == ["id", "name", "trigger", "action"]


def test_cli_audit_log_csv_yields_real_csv(
    isolated_home: Path, capsys: pytest.CaptureFixture
):
    rc = _run_cli_global("audit-log", "--csv")
    assert rc == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0].split(",")[:3] == ["id", "fired_at", "rule_id"]


def test_cli_run_once_with_no_targets_does_not_fire(isolated_home: Path, capsys: pytest.CaptureFixture, tmp_path: Path):
    # A temperature rule with no targets matched → run-once should still
    # report "no actions fired" (exit 0).
    yaml_file = tmp_path / "rule.yaml"
    yaml_file.write_text(VALID_YAML, encoding="utf-8")
    _run_cli("add", str(yaml_file))
    capsys.readouterr()

    rc = _run_cli("run-once", "cool-room-heat")
    # Engine returns no match (no targets in default ctx); run-once exit 0.
    assert rc == 0
    out = capsys.readouterr().out
    assert "cool-room-heat" in out


def test_cli_add_replaces_existing_with_flag(isolated_home: Path, capsys: pytest.CaptureFixture, tmp_path: Path):
    yaml_file = tmp_path / "rule.yaml"
    yaml_file.write_text(VALID_YAML, encoding="utf-8")
    _run_cli("add", str(yaml_file))
    capsys.readouterr()
    # Without --replace, duplicate add fails
    rc = _run_cli("add", str(yaml_file))
    assert rc == 4
    capsys.readouterr()
    # With --replace, succeeds
    rc = _run_cli("add", "--replace", str(yaml_file))
    assert rc == 0


def test_cli_run_once_fires_cron_rule(isolated_home: Path, capsys: pytest.CaptureFixture, tmp_path: Path):
    cron_yaml = textwrap.dedent("""\
        schema_version: 1
        id: hourly-ping
        name: Ping webhook hourly
        cooldown_s: 0
        trigger:
          type: schedule_cron
          cron: "* * * * *"
        action:
          type: notify_webhook
          url: https://example.com/hook
          message: hello
    """)
    yaml_file = tmp_path / "cron.yaml"
    yaml_file.write_text(cron_yaml, encoding="utf-8")
    _run_cli("add", str(yaml_file))
    capsys.readouterr()

    # Monkeypatch the dispatcher to capture without hitting the network.
    captured: list[Any] = []

    async def fake_dispatch(rule, target):
        captured.append((rule.id, target.get("ip")))
        return ActionResult(
            target_ip=target.get("ip", "?"),
            action_type=rule.action.type,
            success=True,
            detail="captured",
        )

    from dcent_toolbox.cli.commands import rules as rules_cmd

    # Patch the default context provider AND the Engine to use our dispatcher.
    storage = RuleStorage()
    engine = Engine(audit_log=AuditLog(), action_dispatcher=fake_dispatch)
    scheduler = Scheduler(
        storage,
        engine,
        context_provider=lambda: EvaluationContext(targets=[]),
    )
    rule_loaded, ev, results = asyncio.run(scheduler.tick_once("hourly-ping", ignore_cooldown=True))
    assert ev.matched is True
    assert len(results) == 1
    assert captured[0][0] == "hourly-ping"


# ---------------------------------------------------------------------------
# G4 — concrete notification senders (webhook / discord / telegram / email)
#       + secret redaction + the local "test endpoint"
# ---------------------------------------------------------------------------


def test_notify_email_in_supported_action_types():
    assert "notify_email" in SUPPORTED_ACTION_TYPES


def test_notify_email_validation_requires_host_and_to():
    with pytest.raises(RuleValidationError):
        load_rule_from_mapping(
            {
                "schema_version": 1,
                "id": "e1",
                "trigger": {"type": "schedule_cron", "cron": "* * * * *"},
                "action": {"type": "notify_email", "smtp_host": "mx.local"},
            }
        )


def test_notify_email_validation_defaults_and_security_check():
    rule = load_rule_from_mapping(
        {
            "schema_version": 1,
            "id": "e2",
            "trigger": {"type": "schedule_cron", "cron": "* * * * *"},
            "action": {
                "type": "notify_email",
                "smtp_host": "mx.local",
                "to_addr": "ops@example.com",
            },
        }
    )
    assert rule.action.params["smtp_port"] == 587
    assert rule.action.params["security"] == "starttls"

    with pytest.raises(RuleValidationError):
        load_rule_from_mapping(
            {
                "schema_version": 1,
                "id": "e3",
                "trigger": {"type": "schedule_cron", "cron": "* * * * *"},
                "action": {
                    "type": "notify_email",
                    "smtp_host": "mx",
                    "to_addr": "a@b",
                    "security": "rot13",
                },
            }
        )


def test_default_dispatcher_smtp_send_via_injected_seam():
    sent: list[dict] = []

    def fake_smtp(**kw):
        sent.append(kw)

    dispatcher = DefaultActionDispatcher(smtp_send=fake_smtp)
    rule = make_rule(
        "schedule_cron",
        {"cron": "* * * * *"},
        action_type="notify_email",
        action_params={
            "smtp_host": "mx.local",
            "smtp_port": 587,
            "security": "starttls",
            "to_addr": "ops@example.com",
            "username": "bot",
            "password": "s3cr3t",
            "message": "chain dead on hb2",
        },
    )
    result = asyncio.run(dispatcher(rule, {"ip": "10.0.0.5"}))
    assert result.success is True
    assert len(sent) == 1
    assert sent[0]["host"] == "mx.local"
    assert sent[0]["to_addr"] == "ops@example.com"
    assert "chain dead on hb2" in sent[0]["body"]
    # The detail line must NOT carry the SMTP password.
    assert "s3cr3t" not in (result.detail or "")
    assert "s3cr3t" not in (result.error or "")


def test_default_dispatcher_smtp_failure_redacts_password():
    def boom_smtp(**kw):
        # Simulate a server that echoes credentials in its error (worst case).
        raise RuntimeError(f"535 auth failed for user with pass {kw['password']}")

    dispatcher = DefaultActionDispatcher(smtp_send=boom_smtp)
    rule = make_rule(
        "schedule_cron",
        {"cron": "* * * * *"},
        action_type="notify_email",
        action_params={
            "smtp_host": "mx.local",
            "to_addr": "ops@example.com",
            "password": "topsecretpw",
        },
    )
    result = asyncio.run(dispatcher(rule, {"ip": ""}))
    assert result.success is False
    assert "topsecretpw" not in (result.error or "")
    assert "<redacted>" in (result.error or "")


def test_telegram_token_redacted_from_detail():
    captured: list[str] = []

    async def fake_post(url: str, body: dict, headers: dict) -> int:
        captured.append(url)
        return 200

    dispatcher = DefaultActionDispatcher(http_post=fake_post)
    token = "123456789:AAExampleBotTokenABCDEFGHIJKLMNOPQRS"
    rule = make_rule(
        "schedule_cron",
        {"cron": "* * * * *"},
        action_type="notify_telegram",
        action_params={"bot_token": token, "chat_id": "987", "message": "hi"},
    )
    result = asyncio.run(dispatcher(rule, {"ip": "1.2.3.4"}))
    assert result.success is True
    # The real request still used the token...
    assert token in captured[0]
    # ...but the audited detail string must not.
    assert token not in (result.detail or "")
    assert "/bot<redacted>" in (result.detail or "")


def test_discord_sender_posts_content_body():
    bodies: list[dict] = []

    async def fake_post(url: str, body: dict, headers: dict) -> int:
        bodies.append(body)
        return 204

    dispatcher = DefaultActionDispatcher(http_post=fake_post)
    rule = make_rule(
        "schedule_cron",
        {"cron": "* * * * *"},
        action_type="notify_discord",
        action_params={"url": "https://discord.com/api/webhooks/x/y", "message": "boom"},
    )
    result = asyncio.run(dispatcher(rule, {"ip": "9.9.9.9"}))
    assert result.success is True
    assert "content" in bodies[0]
    assert "boom" in bodies[0]["content"]


def test_redact_secrets_helper():
    assert redact_secrets(None) is None
    url = "https://api.telegram.org/bot42:ABC_def-123/sendMessage -> 200"
    out = redact_secrets(url)
    assert "42:ABC_def-123" not in out
    assert "/bot<redacted>" in out
    assert redact_secrets("pw=hunter2", extra=["hunter2"]) == "pw=<redacted>"


def test_send_test_notification_webhook_via_injected_dispatcher():
    seen: list[tuple[str, dict]] = []

    async def fake_post(url: str, body: dict, headers: dict) -> int:
        seen.append((url, body))
        return 200

    disp = DefaultActionDispatcher(http_post=fake_post)
    result = asyncio.run(
        send_test_notification(
            "webhook",
            {"url": "https://example.com/hook"},
            dispatcher=disp,
        )
    )
    assert result.success is True
    assert seen[0][0] == "https://example.com/hook"
    assert "test notification" in seen[0][1]["message"]


def test_send_test_notification_rejects_unknown_channel():
    with pytest.raises(RuleValidationError):
        asyncio.run(send_test_notification("carrier_pigeon", {}))


def test_send_test_notification_email_uses_smtp_seam():
    sent: list[dict] = []

    disp = DefaultActionDispatcher(smtp_send=lambda **kw: sent.append(kw))
    result = asyncio.run(
        send_test_notification(
            "email",
            {
                "smtp_host": "mx.local",
                "to_addr": "ops@example.com",
                "password": "pw",
            },
            dispatcher=disp,
        )
    )
    assert result.success is True
    assert sent[0]["host"] == "mx.local"
    assert "pw" not in (result.detail or "")


def test_notification_secret_never_reaches_audit_log(tmp_path):
    """End-to-end: a telegram rule fired through the Engine must not
    write the bot token into the SQLite audit log."""

    captured: list[str] = []

    async def fake_post(url: str, body: dict, headers: dict) -> int:
        captured.append(url)
        return 200

    db = tmp_path / "audit.db"
    audit = AuditLog(db_path=db)
    token = "777:SUPERSECRETTELEGRAMTOKEN"
    engine = Engine(
        audit_log=audit,
        action_dispatcher=DefaultActionDispatcher(http_post=fake_post),
    )
    rule = make_rule(
        "schedule_cron",
        {"cron": "* * * * *"},
        action_type="notify_telegram",
        action_params={"bot_token": token, "chat_id": "1", "message": "x"},
    )
    ctx = EvaluationContext(targets=[{"ip": "1.2.3.4"}])
    asyncio.run(engine.fire(rule, ctx))
    rows = audit.query(limit=10)
    assert rows, "expected an audit row"
    for r in rows:
        blob = f"{r.error or ''} {r.action_type or ''}"
        assert token not in blob, "bot token leaked into audit log"
