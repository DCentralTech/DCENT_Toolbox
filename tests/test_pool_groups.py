"""Supremacy S5.6 — PoolGroup model + serializer + CLI smoke.

W11 (Braiins parity) extends this with named-group persistence, group-level
+ intra-group failover materialization, per-vendor pool-cap mapping, and the
``pools group define|apply|remove|export|import`` CLI surface.
"""

from __future__ import annotations

import argparse
import json
import sys
import types

import pytest

from dcent_toolbox.cli.commands import pools as pools_cmd
from dcent_toolbox.core.miner import FirmwareType, Miner, PoolConfig
from dcent_toolbox.core.pool_groups import (
    MaterializedGroup,
    PoolGroup,
    PoolGroupEntry,
    PoolGroupStack,
    PoolGroupStore,
    PoolGroupStoreError,
    PoolGroupStrategy,
    default_store_path,
    firmware_pool_cap,
    materialize_group,
    materialize_stack,
    parse_pool_spec,
    roundtrip_dict,
    serialize_for_firmware,
)


# --- Model ---------------------------------------------------------------


def test_pool_group_default_strategy_is_failover():
    g = PoolGroup(name="x", entries=[PoolGroupEntry(url="u", worker="w")])
    assert g.strategy == PoolGroupStrategy.FAILOVER


def test_pool_group_accepts_string_strategy():
    g = PoolGroup(name="x", entries=[], strategy="round-robin")
    assert g.strategy == PoolGroupStrategy.ROUND_ROBIN


def test_pool_group_rejects_unknown_strategy():
    with pytest.raises(ValueError):
        PoolGroup(name="x", entries=[], strategy="bogus")


def test_pool_group_round_trip_through_dict():
    g = PoolGroup(
        name="home",
        entries=[
            PoolGroupEntry(url="u1", worker="w1", priority=0),
            PoolGroupEntry(url="u2", worker="w2", priority=1),
        ],
        strategy=PoolGroupStrategy.QUOTA,
    )
    g2 = roundtrip_dict(g)
    assert g2 == g


def test_pool_group_to_dict_serializes_strategy_as_value():
    g = PoolGroup(name="h", entries=[], strategy=PoolGroupStrategy.QUOTA)
    payload = g.to_dict()
    assert payload["strategy"] == "quota"


# --- parse_pool_spec ------------------------------------------------------


def test_parse_pool_spec_three_pools_with_passwords():
    entries = parse_pool_spec(
        "stratum+tcp://a:3333|w1|p1,stratum+tcp://b:3333|w2|p2,stratum+tcp://c:3333|w3"
    )
    assert len(entries) == 3
    assert entries[0].priority == 0
    assert entries[1].priority == 1
    assert entries[2].priority == 2
    assert entries[0].password == "p1"
    assert entries[2].password == "x"  # default fallback


def test_parse_pool_spec_strips_whitespace():
    entries = parse_pool_spec("  url1 | w1  ,url2|w2 ")
    assert entries[0].url == "url1"
    assert entries[0].worker == "w1"
    assert entries[1].url == "url2"


def test_parse_pool_spec_rejects_missing_worker():
    with pytest.raises(ValueError):
        parse_pool_spec("just-a-url-no-pipe")


# --- serialize_for_firmware: strategy semantics --------------------------


def test_failover_serializes_priority_ordered():
    g = PoolGroup(
        name="g",
        entries=[
            PoolGroupEntry(url="b", worker="w2", priority=1),
            PoolGroupEntry(url="a", worker="w1", priority=0),
        ],
        strategy=PoolGroupStrategy.FAILOVER,
    )
    out = serialize_for_firmware(g, firmware="stock")
    assert [pc.url for pc in out.pool_configs] == ["a", "b"]
    assert out.applied_strategy == PoolGroupStrategy.FAILOVER
    assert out.declared_strategy == PoolGroupStrategy.FAILOVER
    assert out.warnings == []


def test_round_robin_on_braiins_keeps_strategy():
    g = PoolGroup(
        name="g",
        entries=[PoolGroupEntry(url="u", worker="w")],
        strategy=PoolGroupStrategy.ROUND_ROBIN,
    )
    out = serialize_for_firmware(g, firmware="braiinsos")
    assert out.applied_strategy == PoolGroupStrategy.ROUND_ROBIN
    assert out.warnings == []


def test_round_robin_on_stock_bitmain_degrades_with_warning():
    g = PoolGroup(
        name="g",
        entries=[PoolGroupEntry(url="u", worker="w")],
        strategy=PoolGroupStrategy.ROUND_ROBIN,
    )
    out = serialize_for_firmware(g, firmware="stock")
    assert out.applied_strategy == PoolGroupStrategy.FAILOVER
    assert out.declared_strategy == PoolGroupStrategy.ROUND_ROBIN
    assert any("does not natively support round-robin" in w for w in out.warnings)


def test_quota_degrades_on_unknown_firmware():
    g = PoolGroup(
        name="g",
        entries=[PoolGroupEntry(url="u", worker="w")],
        strategy=PoolGroupStrategy.QUOTA,
    )
    out = serialize_for_firmware(g, firmware=None)
    assert out.applied_strategy == PoolGroupStrategy.FAILOVER
    assert out.warnings


def test_serialize_for_firmware_produces_pool_configs():
    g = PoolGroup(
        name="g",
        entries=[
            PoolGroupEntry(url="u", worker="w", password="pw"),
        ],
    )
    out = serialize_for_firmware(g, firmware="dcentos")
    assert isinstance(out.pool_configs[0], PoolConfig)
    assert out.pool_configs[0].password == "pw"


def test_serialize_for_firmware_empty_group_returns_warning():
    g = PoolGroup(name="empty", entries=[])
    out = serialize_for_firmware(g, firmware="braiinsos")
    assert out.pool_configs == []
    assert out.warnings


# --- CLI smoke -----------------------------------------------------------


def _build_args(**overrides):
    args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="set",
        targets=["192.168.1.10"],
        name="home-group",
        pools="stratum+tcp://a:3333|w1,stratum+tcp://b:3333|w2",
        strategy=PoolGroupStrategy.FAILOVER.value,
        dry_run=True,
        yes=False,
        output_format="json",
        password=None,
        concurrency=1,
    )
    for k, v in overrides.items():
        setattr(args, k, v)
    return args


def test_pools_group_set_dry_run_emits_rows(capsys):
    pools_cmd.run(_build_args())
    captured = capsys.readouterr()
    # JSON envelope shape
    assert '"results"' in captured.out
    assert "home-group" in captured.out
    assert "dry_run_ready" in captured.out


def test_pools_group_list_smoke(capsys):
    args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="list",
        output_format="json",
    )
    pools_cmd.run(args)
    captured = capsys.readouterr()
    assert "strategies" in captured.out
    assert "failover" in captured.out


def test_pools_group_set_rejects_bad_strategy(capsys):
    # Bypass argparse `choices` by injecting an invalid strategy directly.
    args = _build_args(strategy="bogus", dry_run=False)
    pools_cmd.run(args)
    captured = capsys.readouterr()
    assert "Bad --strategy" in captured.out or "is not a valid" in captured.out


def test_pools_group_set_handles_bad_pool_spec(capsys):
    args = _build_args(pools="no-pipe-here", dry_run=False, output_format="json")
    pools_cmd.run(args)
    captured = capsys.readouterr()
    assert "Bad --pools" in captured.out


# =========================================================================
# W11 — Braiins parity: per-vendor pool caps
# =========================================================================


def test_firmware_pool_cap_known_capped_vendors():
    assert firmware_pool_cap("stock") == 3
    assert firmware_pool_cap("stock_whatsminer") == 3
    assert firmware_pool_cap("vnish") == 3


def test_firmware_pool_cap_uncapped_vendors():
    assert firmware_pool_cap("braiinsos") is None
    assert firmware_pool_cap("dcentos") is None
    assert firmware_pool_cap("luxos") is None


def test_firmware_pool_cap_unknown_uses_conservative_default():
    assert firmware_pool_cap(None) == 3
    assert firmware_pool_cap("totally-made-up") == 3


# =========================================================================
# W11 — materialize_group: intra-group order + per-vendor cap mapping
# =========================================================================


def test_materialize_group_priority_ordered():
    g = PoolGroup(
        name="g",
        entries=[
            PoolGroupEntry(url="b", worker="w2", priority=1),
            PoolGroupEntry(url="a", worker="w1", priority=0),
        ],
    )
    mat = materialize_group(g, firmware="braiinsos")
    assert [pc.url for pc in mat.pool_configs] == ["a", "b"]
    assert mat.dropped == []
    assert mat.pool_cap is None


def test_materialize_group_caps_to_vendor_slots():
    g = PoolGroup(
        name="g",
        entries=[
            PoolGroupEntry(url=f"p{i}", worker=f"w{i}", priority=i)
            for i in range(5)
        ],
    )
    mat = materialize_group(g, firmware="stock")
    # Stock = 3 slots: kept highest-priority 3, dropped the other 2.
    assert [pc.url for pc in mat.pool_configs] == ["p0", "p1", "p2"]
    assert [pc.url for pc in mat.dropped] == ["p3", "p4"]
    assert mat.pool_cap == 3
    assert any("at most 3" in w for w in mat.warnings)


def test_materialize_group_under_cap_no_drop():
    g = PoolGroup(
        name="g",
        entries=[PoolGroupEntry(url="p0", worker="w0", priority=0)],
    )
    mat = materialize_group(g, firmware="stock")
    assert len(mat.pool_configs) == 1
    assert mat.dropped == []
    assert mat.warnings == []


def test_materialize_group_empty_warns():
    g = PoolGroup(name="empty", entries=[])
    mat = materialize_group(g, firmware="dcentos")
    assert mat.pool_configs == []
    assert mat.warnings


def test_materialize_group_preserves_password():
    g = PoolGroup(
        name="g",
        entries=[PoolGroupEntry(url="u", worker="w", password="secret")],
    )
    mat = materialize_group(g, firmware="dcentos")
    assert mat.pool_configs[0].password == "secret"
    assert isinstance(mat.pool_configs[0], PoolConfig)


# =========================================================================
# W11 — materialize_stack: group-level + intra-group failover
# =========================================================================


def test_materialize_stack_group_level_failover_order():
    primary = PoolGroup(
        name="primary",
        entries=[
            PoolGroupEntry(url="pa", worker="w", priority=0),
            PoolGroupEntry(url="pb", worker="w", priority=1),
        ],
    )
    backup = PoolGroup(
        name="backup",
        entries=[
            PoolGroupEntry(url="ba", worker="w", priority=0),
        ],
    )
    stack = PoolGroupStack(name="stk", groups=[primary, backup])
    mat = materialize_stack(stack, firmware="braiinsos")
    # group-0 (intra-group ordered) first, then group-1.
    assert [pc.url for pc in mat.pool_configs] == ["pa", "pb", "ba"]


def test_materialize_stack_respects_vendor_cap_across_groups():
    g1 = PoolGroup(
        name="g1",
        entries=[
            PoolGroupEntry(url="a", worker="w", priority=0),
            PoolGroupEntry(url="b", worker="w", priority=1),
        ],
    )
    g2 = PoolGroup(
        name="g2",
        entries=[
            PoolGroupEntry(url="c", worker="w", priority=0),
            PoolGroupEntry(url="d", worker="w", priority=1),
        ],
    )
    stack = PoolGroupStack(name="stk", groups=[g1, g2])
    mat = materialize_stack(stack, firmware="stock")  # cap 3
    assert [pc.url for pc in mat.pool_configs] == ["a", "b", "c"]
    assert [pc.url for pc in mat.dropped] == ["d"]


def test_pool_group_stack_round_trips_through_dict():
    stack = PoolGroupStack(
        name="stk",
        groups=[
            PoolGroup(
                name="g1",
                entries=[PoolGroupEntry(url="u", worker="w")],
                strategy=PoolGroupStrategy.QUOTA,
            ),
        ],
    )
    rebuilt = PoolGroupStack.from_dict(stack.to_dict())
    assert rebuilt.name == "stk"
    assert rebuilt.groups[0].name == "g1"
    assert rebuilt.groups[0].strategy == PoolGroupStrategy.QUOTA
    assert rebuilt.groups[0].entries[0].url == "u"


# =========================================================================
# W11 — PoolGroupStore persistence + import/export round-trip
# =========================================================================


@pytest.fixture()
def store_env(tmp_path, monkeypatch):
    """Point the store at an isolated tmp file via DCENT_POOL_GROUPS_PATH."""
    path = tmp_path / "pool_groups.json"
    monkeypatch.setenv("DCENT_POOL_GROUPS_PATH", str(path))
    # Clear DCENT_HOME so it can't interfere.
    monkeypatch.delenv("DCENT_HOME", raising=False)
    return path


def test_store_default_path_honors_env(store_env):
    assert default_store_path() == store_env


def test_store_load_missing_file_is_empty(store_env):
    store = PoolGroupStore.load()
    assert store.groups == {}
    assert not store_env.exists()  # load does not create


def test_store_define_save_load_round_trip(store_env):
    store = PoolGroupStore.load()
    store.define(PoolGroup(
        name="home",
        entries=[
            PoolGroupEntry(url="u1", worker="w1", priority=0),
            PoolGroupEntry(url="u2", worker="w2", priority=1),
        ],
        strategy=PoolGroupStrategy.FAILOVER,
    ))
    store.save()
    assert store_env.exists()

    reloaded = PoolGroupStore.load()
    grp = reloaded.get("home")
    assert grp is not None
    assert grp.name == "home"
    assert len(grp.entries) == 2
    assert grp.entries[0].url == "u1"


def test_store_define_overwrite_default(store_env):
    store = PoolGroupStore.load()
    store.define(PoolGroup(name="g", entries=[PoolGroupEntry(url="old", worker="w")]))
    store.define(PoolGroup(name="g", entries=[PoolGroupEntry(url="new", worker="w")]))
    assert store.get("g").entries[0].url == "new"


def test_store_define_no_overwrite_raises(store_env):
    store = PoolGroupStore.load()
    store.define(PoolGroup(name="g", entries=[PoolGroupEntry(url="x", worker="w")]))
    with pytest.raises(PoolGroupStoreError):
        store.define(
            PoolGroup(name="g", entries=[PoolGroupEntry(url="y", worker="w")]),
            overwrite=False,
        )


def test_store_define_requires_name(store_env):
    store = PoolGroupStore.load()
    with pytest.raises(PoolGroupStoreError):
        store.define(PoolGroup(name="", entries=[]))


def test_store_remove(store_env):
    store = PoolGroupStore.load()
    store.define(PoolGroup(name="g", entries=[PoolGroupEntry(url="x", worker="w")]))
    assert store.remove("g") is True
    assert store.remove("g") is False
    assert store.get("g") is None


def test_store_names_sorted(store_env):
    store = PoolGroupStore.load()
    store.define(PoolGroup(name="zebra", entries=[]))
    store.define(PoolGroup(name="alpha", entries=[]))
    assert store.names() == ["alpha", "zebra"]


def test_store_corrupt_file_raises(store_env):
    store_env.write_text("{ this is not valid json", encoding="utf-8")
    with pytest.raises(PoolGroupStoreError):
        PoolGroupStore.load()


def test_store_non_object_groups_raises(store_env):
    store_env.write_text(json.dumps({"groups": ["not", "an", "object"]}), encoding="utf-8")
    with pytest.raises(PoolGroupStoreError):
        PoolGroupStore.load()


def test_store_export_import_round_trip(store_env, tmp_path):
    store = PoolGroupStore.load()
    store.define(PoolGroup(
        name="g1",
        entries=[PoolGroupEntry(url="u", worker="w")],
        strategy=PoolGroupStrategy.ROUND_ROBIN,
    ))
    exported = store.export_dict()

    fresh = PoolGroupStore(groups={}, path=tmp_path / "other.json")
    imported = fresh.import_dict(exported)
    assert imported == ["g1"]
    assert fresh.get("g1").strategy == PoolGroupStrategy.ROUND_ROBIN


def test_store_import_no_overwrite_collision_raises(store_env):
    store = PoolGroupStore.load()
    store.define(PoolGroup(name="g", entries=[PoolGroupEntry(url="x", worker="w")]))
    payload = store.export_dict()
    with pytest.raises(PoolGroupStoreError):
        store.import_dict(payload, overwrite=False)


def test_store_import_rejects_non_dict():
    store = PoolGroupStore(groups={})
    with pytest.raises(PoolGroupStoreError):
        store.import_dict(["not", "a", "dict"])  # type: ignore[arg-type]


# =========================================================================
# W11 — CLI: define / apply / remove / export / import
# =========================================================================


def _define_args(**overrides):
    args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="define",
        name="home",
        pools="stratum+tcp://a:3333|w1,stratum+tcp://b:3333|w2",
        strategy=PoolGroupStrategy.FAILOVER.value,
        output_format="json",
    )
    for k, v in overrides.items():
        setattr(args, k, v)
    return args


def _apply_args(**overrides):
    args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="apply",
        targets=["192.168.1.10"],
        name="home",
        dry_run=True,
        yes=False,
        output_format="json",
        password=None,
        concurrency=1,
    )
    for k, v in overrides.items():
        setattr(args, k, v)
    return args


def test_cli_group_define_persists(store_env, capsys):
    pools_cmd.run(_define_args())
    captured = capsys.readouterr()
    assert '"result": "defined"' in captured.out
    assert "home" in captured.out
    # Persisted to disk.
    store = PoolGroupStore.load()
    assert store.get("home") is not None
    assert len(store.get("home").entries) == 2


def test_cli_group_define_bad_pool_spec(store_env, capsys):
    pools_cmd.run(_define_args(pools="no-pipe"))
    captured = capsys.readouterr()
    assert "error" in captured.out
    assert "Bad --pools" in captured.out
    # Nothing saved.
    assert PoolGroupStore.load().groups == {}


def test_cli_group_apply_unknown_group(store_env, capsys):
    pools_cmd.run(_apply_args(name="does-not-exist"))
    captured = capsys.readouterr()
    assert "No stored group" in captured.out


def test_cli_group_apply_dry_run_after_define(store_env, capsys):
    pools_cmd.run(_define_args())
    capsys.readouterr()  # drain
    pools_cmd.run(_apply_args())
    captured = capsys.readouterr()
    assert "dry_run_ready" in captured.out
    assert '"group_name": "home"' in captured.out


def test_cli_group_apply_requires_yes_in_structured(store_env, capsys, monkeypatch):
    """Apply without --yes (and not dry-run) must NOT write — fail closed."""
    pools_cmd.run(_define_args())
    capsys.readouterr()

    # Guard: if set_pools is ever called, the gate failed.
    called = {"set_pools": False}

    class _Backend:
        async def set_pools(self, miner, pools):
            called["set_pools"] = True
            return True

    async def _fake_detect(miner, password=None):
        miner.firmware = FirmwareType.DCENTOS
        return miner

    monkeypatch.setattr(pools_cmd, "get_backend", lambda m: _Backend())
    monkeypatch.setattr(pools_cmd, "detect_firmware", _fake_detect)

    pools_cmd.run(_apply_args(dry_run=False, yes=False))
    captured = capsys.readouterr()
    assert "confirmation_required" in captured.out
    assert called["set_pools"] is False


def test_cli_group_apply_with_yes_writes_and_maps_cap(store_env, capsys, monkeypatch):
    """With --yes, apply writes the materialized (capped) pool list."""
    # Define a 5-pool group; stock caps to 3.
    big_spec = ",".join(
        f"stratum+tcp://p{i}:3333|w{i}" for i in range(5)
    )
    pools_cmd.run(_define_args(pools=big_spec))
    capsys.readouterr()

    seen = {}

    class _Backend:
        async def set_pools(self, miner, pools):
            seen["pools"] = list(pools)
            return True

    async def _fake_detect(miner, password=None):
        miner.firmware = FirmwareType.STOCK_BITMAIN
        return miner

    monkeypatch.setattr(pools_cmd, "get_backend", lambda m: _Backend())
    monkeypatch.setattr(pools_cmd, "detect_firmware", _fake_detect)

    pools_cmd.run(_apply_args(dry_run=False, yes=True))
    captured = capsys.readouterr()
    assert "config_written" in captured.out
    # Stock cap = 3: only first 3 pools written.
    assert len(seen["pools"]) == 3
    assert seen["pools"][0].url == "stratum+tcp://p0:3333"


def test_cli_group_remove(store_env, capsys):
    pools_cmd.run(_define_args())
    capsys.readouterr()
    remove_args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="remove",
        name="home",
        output_format="json",
    )
    pools_cmd.run(remove_args)
    captured = capsys.readouterr()
    assert '"result": "removed"' in captured.out
    assert PoolGroupStore.load().get("home") is None


def test_cli_group_remove_missing(store_env, capsys):
    remove_args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="remove",
        name="ghost",
        output_format="json",
    )
    pools_cmd.run(remove_args)
    captured = capsys.readouterr()
    assert '"result": "not_found"' in captured.out


def test_cli_group_export_import_round_trip(store_env, tmp_path, capsys, monkeypatch):
    pools_cmd.run(_define_args())
    capsys.readouterr()

    export_file = tmp_path / "groups_export.json"
    export_args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="export",
        output=str(export_file),
        output_format="json",
    )
    pools_cmd.run(export_args)
    capsys.readouterr()
    assert export_file.exists()

    # Wipe the store, then import the export file back in.
    store_env.unlink()
    import_args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="import",
        json_file=str(export_file),
        no_overwrite=False,
        output_format="json",
    )
    pools_cmd.run(import_args)
    captured = capsys.readouterr()
    assert '"result": "imported"' in captured.out
    assert PoolGroupStore.load().get("home") is not None


def test_cli_group_export_stdout(store_env, capsys):
    pools_cmd.run(_define_args())
    capsys.readouterr()
    export_args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="export",
        output=None,
        output_format="table",
    )
    pools_cmd.run(export_args)
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert "home" in payload["groups"]


def test_cli_group_import_missing_file(store_env, capsys):
    import_args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="import",
        json_file=str(store_env.parent / "nope.json"),
        no_overwrite=False,
        output_format="json",
    )
    pools_cmd.run(import_args)
    captured = capsys.readouterr()
    assert "not found" in captured.out


def test_cli_group_list_includes_stored(store_env, capsys):
    pools_cmd.run(_define_args(name="heater"))
    capsys.readouterr()
    list_args = argparse.Namespace(
        pools_action="group",
        _pools_group_action="list",
        output_format="json",
    )
    pools_cmd.run(list_args)
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert any(g["name"] == "heater" for g in payload["stored_groups"])
