# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Cross-firmware config migration (pools + best-effort tuning), pure + offline."""

from __future__ import annotations

import json

from dcent_toolbox.core.config_migration import (
    migrate_config,
    to_dcentos_config,
)

_STOCK_CGMINER = json.dumps({
    "pools": [
        {"url": "stratum+tcp://pool.example:3333", "user": "wk.001", "pass": "x"},
        {"url": "stratum+tcp://backup.example:3333", "user": "wk.002", "pass": "y"},
    ],
    "api-listen": True,
})

_VNISH_NESTED = json.dumps({
    "miner": {"pools": [{"URL": "stratum+tcp://vnish.example:3333", "worker": "vn.1", "password": "p"}]},
})

_BRAIINS_TOML = """
[[group]]
name = "default"

[[group.pool]]
enabled = true
url = "stratum+tcp://braiins.example:3333"
user = "bos.worker"
password = "z"

[[group.pool]]
url = "stratum+tcp://braiins2.example:3333"
user = "bos.worker2"
password = "z2"

[tuner]
power_target = 3200

[hash_chain.6]
frequency = 525
"""


# ── per-firmware parsing ────────────────────────────────────────────────────
def test_stock_json_pools_migrate():
    r = migrate_config(_STOCK_CGMINER, "stock")
    assert r.ok and r.source_format == "json"
    assert [p.url for p in r.pools] == [
        "stratum+tcp://pool.example:3333", "stratum+tcp://backup.example:3333",
    ]
    assert r.pools[0].worker == "wk.001" and r.pools[0].password == "x"


def test_vnish_nested_json_pools_found():
    r = migrate_config(_VNISH_NESTED, "vnish")
    assert r.ok
    assert r.pools[0].url == "stratum+tcp://vnish.example:3333"
    assert r.pools[0].worker == "vn.1"  # matched via the "worker" key variant


def test_braiins_toml_pools_and_tuning():
    r = migrate_config(_BRAIINS_TOML, "braiinsos")
    assert r.source_format == "toml"
    assert [p.url for p in r.pools] == [
        "stratum+tcp://braiins.example:3333", "stratum+tcp://braiins2.example:3333",
    ]
    assert r.pools[0].worker == "bos.worker"
    assert r.tuning.get("power_target_w") == 3200
    assert r.tuning.get("frequency_mhz") == 525


def test_luxos_shaped_toml_reuses_the_same_parser():
    # LuxOS uses the same [[group.pool]] shape.
    r = migrate_config(_BRAIINS_TOML, "luxos")
    assert r.ok and r.source_format == "toml"


# ── format auto-detection ───────────────────────────────────────────────────
def test_autodetect_json_and_toml_without_firmware_hint():
    assert migrate_config(_STOCK_CGMINER).source_format == "json"
    assert migrate_config(_BRAIINS_TOML).source_format == "toml"


# ── robustness (never raises; honest warnings) ──────────────────────────────
def test_malformed_json_is_a_warning_not_a_crash():
    r = migrate_config("{not valid json", "stock")
    assert not r.ok
    assert r.pools == []
    assert any("json" in w.lower() for w in r.warnings)


def test_empty_config_warns():
    r = migrate_config("", "stock")
    assert not r.ok
    assert r.warnings


def test_pools_are_deduped():
    dup = json.dumps({"pools": [
        {"url": "stratum+tcp://a:3333", "user": "w", "pass": "x"},
        {"url": "stratum+tcp://a:3333", "user": "w", "pass": "x"},
    ]})
    r = migrate_config(dup, "stock")
    assert len(r.pools) == 1


def test_entries_without_url_are_skipped():
    r = migrate_config(json.dumps({"pools": [{"user": "w", "pass": "x"}]}), "stock")
    assert r.pools == []


# ── DCENT_OS envelope ───────────────────────────────────────────────────────
def test_to_dcentos_config_envelope():
    r = migrate_config(_BRAIINS_TOML, "braiinsos")
    env = to_dcentos_config(r)
    assert env["schema_version"] == 1
    assert env["kind"] == "dcentos_migrated_config"
    assert env["pools"][0]["url"] == "stratum+tcp://braiins.example:3333"
    assert env["pools"][0]["user"] == "bos.worker"  # DCENT_OS uses "user"
    assert env["tuning"]["power_target_w"] == 3200
    assert env["provenance"]["migrated_from"] == "braiinsos"


# ── the CLI ────────────────────────────────────────────────────────────────
def test_migrate_config_command(tmp_path, capsys):
    import argparse

    from dcent_toolbox.cli.commands import migrate_config as cmd

    cfg = tmp_path / "bosminer.toml"
    cfg.write_text(_BRAIINS_TOML, encoding="utf-8")
    ns = argparse.Namespace(config_file=str(cfg), source_firmware="braiinsos", output_format="json")
    rc = cmd.run(ns)
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["kind"] == "dcentos_migrated_config"
    assert out["pools"][0]["url"] == "stratum+tcp://braiins.example:3333"


def test_migrate_config_command_missing_file():
    import argparse

    from dcent_toolbox.cli.commands import migrate_config as cmd

    ns = argparse.Namespace(config_file="/no/such/file.toml", source_firmware="", output_format="json")
    assert cmd.run(ns) == 1


def test_migrate_config_registered_and_classified():
    import argparse

    from dcent_toolbox.cli.commands import migrate_config as cmd
    from dcent_toolbox.core import lifecycle as lc

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    cmd.register(sub)
    assert "migrate-config" in sub.choices
    assert lc.classify_command("migrate-config")  # is in the lifecycle map
