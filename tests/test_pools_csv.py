"""Tests for `dcent pools import` / `dcent pools export` CSV flows (S4.4).

LuxOS Commander parity: bulk pool config via CSV with versioned schema +
password obfuscation. Same proof-ladder vocabulary as the `pools set`
parent (config_write_acknowledged / config_write_failed /
target_unreachable / not_target_contacted / dry_run_ready /
confirmation_required), plus import-specific states `parsed` and
`config_written` and export-specific states `target_observed` /
`target_unreachable`.

CSV schema v1: `target,pool_url,worker,password,priority` (0=primary,
1=failover-1, 2=failover-2). Header comment `# dcent pool csv schema=1`
declares the version; unversioned CSVs are accepted with a warning.
Passwords are obfuscated as `***` on export by default;
`--include-passwords` opts in to real passwords. The importer accepts
both `***` (treated as default `x`) and real passwords.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path
from typing import Any

import pytest

from dcent_toolbox.cli.commands import pools
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import Miner, PoolConfig


# ---------------------------------------------------------------------------
# Pure parser / serialiser unit tests
# ---------------------------------------------------------------------------


def test_parse_pool_csv_v1_with_schema_header_round_trips_three_priorities():
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "192.168.1.10,stratum+tcp://primary.example:3333,bc1q.x,x,0\n"
        "192.168.1.10,stratum+tcp://backup.example:3333,bc1q.y,x,1\n"
        "192.168.1.10,stratum+tcp://fallback.example:3333,bc1q.z,x,2\n"
    )
    parsed, warnings = pools.parse_pool_csv(csv_text)

    assert warnings == []
    assert list(parsed.keys()) == ["192.168.1.10"]
    plist = parsed["192.168.1.10"]
    assert len(plist) == 3
    assert plist[0].url == "stratum+tcp://primary.example:3333"
    assert plist[0].worker == "bc1q.x"
    assert plist[0].password == "x"
    assert plist[1].url == "stratum+tcp://backup.example:3333"
    assert plist[2].url == "stratum+tcp://fallback.example:3333"


def test_parse_pool_csv_priority_orders_regardless_of_row_order():
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://b.example:3333,wb,x,1\n"
        "1.2.3.4,stratum+tcp://a.example:3333,wa,x,0\n"
    )
    parsed, _ = pools.parse_pool_csv(csv_text)

    assert [p.url for p in parsed["1.2.3.4"]] == [
        "stratum+tcp://a.example:3333",
        "stratum+tcp://b.example:3333",
    ]


def test_parse_pool_csv_groups_multiple_targets():
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "192.168.1.10,stratum+tcp://a.example:3333,a,x,0\n"
        "192.168.1.11,stratum+tcp://b.example:3333,b,x,0\n"
        "192.168.1.10,stratum+tcp://c.example:3333,c,x,1\n"
    )
    parsed, _ = pools.parse_pool_csv(csv_text)

    assert set(parsed.keys()) == {"192.168.1.10", "192.168.1.11"}
    assert len(parsed["192.168.1.10"]) == 2
    assert len(parsed["192.168.1.11"]) == 1


def test_parse_pool_csv_obfuscated_password_yields_default_x():
    # CE-387: the default now FAILS CLOSED on the `***` redaction marker;
    # the legacy default-x behaviour requires the opt-out flag. This test
    # keeps pinning the opt-out path.
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,w,***,0\n"
    )
    parsed, _ = pools.parse_pool_csv(csv_text, allow_redacted_passwords=True)
    assert parsed["1.2.3.4"][0].password == "x"


def test_parse_pool_csv_redacted_password_fails_closed():
    # CE-387: re-importing a redacted (`***`) CSV must fail closed rather
    # than silently downgrading the miner's real pool password to `x`.
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,w,***,0\n"
    )
    with pytest.raises(pools.PoolCsvError) as excinfo:
        pools.parse_pool_csv(csv_text)
    msg = str(excinfo.value)
    assert "***" in msg
    assert "--include-passwords" in msg


def test_parse_pool_csv_redacted_password_allowed_yields_default_x():
    # CE-387: the opt-out restores the legacy "treat `***` as default x".
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,w,***,0\n"
    )
    parsed, _ = pools.parse_pool_csv(csv_text, allow_redacted_passwords=True)
    assert parsed["1.2.3.4"][0].password == "x"


def test_parse_pool_csv_empty_password_yields_default_x():
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,w,,0\n"
    )
    parsed, _ = pools.parse_pool_csv(csv_text)
    assert parsed["1.2.3.4"][0].password == "x"


def test_parse_pool_csv_real_password_passes_through():
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,w,real-secret,0\n"
    )
    parsed, _ = pools.parse_pool_csv(csv_text)
    assert parsed["1.2.3.4"][0].password == "real-secret"


def test_parse_pool_csv_missing_schema_header_emits_warning():
    csv_text = (
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,w,x,0\n"
    )
    parsed, warnings = pools.parse_pool_csv(csv_text)

    assert parsed
    assert any("missing the `# dcent pool csv schema" in w for w in warnings)


def test_parse_pool_csv_unknown_schema_warns_but_imports():
    csv_text = (
        "# dcent pool csv schema=99\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,w,x,0\n"
    )
    parsed, warnings = pools.parse_pool_csv(csv_text)
    assert parsed
    assert any("schema v99" in w for w in warnings)


def test_parse_pool_csv_unknown_schema_strict_raises():
    csv_text = (
        "# dcent pool csv schema=99\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,w,x,0\n"
    )
    with pytest.raises(pools.PoolCsvError):
        pools.parse_pool_csv(csv_text, strict_schema=True)


def test_parse_pool_csv_missing_required_column_raises():
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,0\n"
    )
    with pytest.raises(pools.PoolCsvError) as excinfo:
        pools.parse_pool_csv(csv_text)
    assert "worker" in str(excinfo.value)


def test_parse_pool_csv_priority_out_of_range_raises():
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,w,x,5\n"
    )
    with pytest.raises(pools.PoolCsvError) as excinfo:
        pools.parse_pool_csv(csv_text)
    assert "priority" in str(excinfo.value).lower()


def test_parse_pool_csv_priority_non_int_raises():
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,w,x,first\n"
    )
    with pytest.raises(pools.PoolCsvError):
        pools.parse_pool_csv(csv_text)


def test_parse_pool_csv_duplicate_priority_raises():
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "1.2.3.4,stratum+tcp://a.example:3333,wa,x,0\n"
        "1.2.3.4,stratum+tcp://b.example:3333,wb,x,0\n"
    )
    with pytest.raises(pools.PoolCsvError) as excinfo:
        pools.parse_pool_csv(csv_text)
    assert "duplicate priority" in str(excinfo.value)


def test_parse_pool_csv_skips_rows_with_missing_required_fields():
    csv_text = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        ",stratum+tcp://x.example:3333,w,x,0\n"
        "1.2.3.4,,w,x,0\n"
        "1.2.3.4,stratum+tcp://y.example:3333,w,x,1\n"
    )
    parsed, warnings = pools.parse_pool_csv(csv_text)

    # Only the third valid row survives.
    assert "1.2.3.4" in parsed
    assert len(parsed["1.2.3.4"]) == 1
    assert parsed["1.2.3.4"][0].url == "stratum+tcp://y.example:3333"
    # Two skip warnings (missing target, missing pool_url).
    assert sum(1 for w in warnings if "skipped" in w) == 2


def test_serialize_pool_csv_default_obfuscates_passwords():
    rows = [
        ("1.2.3.4", PoolConfig(url="stratum+tcp://x.example:3333", worker="w", password="secret"), 0),
    ]
    out = pools.serialize_pool_csv(rows)

    assert out.startswith(pools.POOL_CSV_SCHEMA_HEADER)
    assert "***" in out
    assert "secret" not in out


def test_serialize_pool_csv_include_passwords_emits_real_password():
    rows = [
        ("1.2.3.4", PoolConfig(url="stratum+tcp://x.example:3333", worker="w", password="secret"), 0),
    ]
    out = pools.serialize_pool_csv(rows, include_passwords=True)

    assert "secret" in out
    assert "***" not in out


def test_serialize_pool_csv_round_trip_with_parser():
    original = [
        ("1.2.3.4", PoolConfig(url="stratum+tcp://a.example:3333", worker="wa", password="pa"), 0),
        ("1.2.3.4", PoolConfig(url="stratum+tcp://b.example:3333", worker="wb", password="pb"), 1),
        ("1.2.3.5", PoolConfig(url="stratum+tcp://c.example:3333", worker="wc", password="pc"), 0),
    ]
    csv_text = pools.serialize_pool_csv(original, include_passwords=True)
    parsed, warnings = pools.parse_pool_csv(csv_text)

    assert warnings == []
    assert set(parsed.keys()) == {"1.2.3.4", "1.2.3.5"}
    assert len(parsed["1.2.3.4"]) == 2
    assert parsed["1.2.3.4"][0].url == "stratum+tcp://a.example:3333"
    assert parsed["1.2.3.4"][0].password == "pa"
    assert parsed["1.2.3.5"][0].password == "pc"


def test_serialize_pool_csv_no_schema_header_when_disabled():
    rows = [("1.2.3.4", PoolConfig(url="u", worker="w", password="x"), 0)]
    out = pools.serialize_pool_csv(rows, include_schema_header=False)
    assert not out.startswith("# dcent pool csv schema")


# ---------------------------------------------------------------------------
# pools import — CLI flow (mocked SSH/backend)
# ---------------------------------------------------------------------------


def _import_args(
    csv_path: Path,
    *,
    output_format: str = "json",
    dry_run: bool = False,
    yes: bool = False,
    targets: str | None = None,
    allow_redacted_passwords: bool = False,
) -> argparse.Namespace:
    return argparse.Namespace(
        output_format=output_format,
        pools_action="import",
        csv_file=str(csv_path),
        targets=targets,
        dry_run=dry_run,
        yes=yes,
        password=None,
        allow_redacted_passwords=allow_redacted_passwords,
    )


def _write_csv(tmp_path: Path, content: str) -> Path:
    p = tmp_path / "pools.csv"
    p.write_text(content, encoding="utf-8")
    return p


SAMPLE_CSV = (
    "# dcent pool csv schema=1\n"
    "target,pool_url,worker,password,priority\n"
    "192.168.1.10,stratum+tcp://primary.example:3333,bc1q.x,x,0\n"
    "192.168.1.10,stratum+tcp://backup.example:3333,bc1q.y,x,1\n"
    "192.168.1.11,stratum+tcp://primary.example:3333,bc1q.z,x,0\n"
)


def test_run_import_missing_csv_file_emits_error_json(tmp_path, capsys):
    args = _import_args(tmp_path / "does-not-exist.csv")
    pools.run(args)
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["results"] == []
    assert any("not found" in w for w in payload["warnings"])


def test_run_import_redacted_csv_fails_closed_without_contact(
    tmp_path, capsys, monkeypatch
):
    # CE-387: a redacted (`***`) CSV re-import fails closed at parse time,
    # BEFORE any target is resolved or contacted (no detect, no backend).
    redacted_csv = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,worker,password,priority\n"
        "192.168.1.10,stratum+tcp://x.example:3333,w,***,0\n"
    )
    csv_path = _write_csv(tmp_path, redacted_csv)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run on a redacted import")

    monkeypatch.setattr(pools, "detect_firmware", fail_detect)
    monkeypatch.setattr(
        pools, "get_backend",
        lambda miner: pytest.fail("backend selection on a redacted import"),
    )

    pools.run(_import_args(csv_path, yes=True, allow_redacted_passwords=False))

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["results"] == []
    joined = " ".join(payload["warnings"]).lower()
    assert "parse error" in joined
    assert "redaction" in joined


def test_run_import_dry_run_does_not_contact_targets(tmp_path, capsys, monkeypatch):
    csv_path = _write_csv(tmp_path, SAMPLE_CSV)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    monkeypatch.setattr(pools, "detect_firmware", fail_detect)
    monkeypatch.setattr(
        pools, "get_backend",
        lambda miner: pytest.fail("backend selection during dry-run"),
    )

    pools.run(_import_args(csv_path, dry_run=True))

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert {row["ip"] for row in payload["results"]} == {
        "192.168.1.10", "192.168.1.11",
    }
    for row in payload["results"]:
        assert row["pools_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["confirmation_state"] == "not_required_dry_run"
        assert row["verification_state"] == "not_attempted"


def test_run_import_dry_run_records_per_target_pool_count(tmp_path, capsys):
    csv_path = _write_csv(tmp_path, SAMPLE_CSV)
    pools.run(_import_args(csv_path, dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    by_ip = {row["ip"]: row for row in payload["results"]}
    assert by_ip["192.168.1.10"]["pool_count"] == 2
    assert by_ip["192.168.1.11"]["pool_count"] == 1
    assert by_ip["192.168.1.10"]["primary_url"] == "stratum+tcp://primary.example:3333"


def test_run_import_missing_yes_in_json_mode_does_not_block_on_input(
    tmp_path, capsys, monkeypatch,
):
    csv_path = _write_csv(tmp_path, SAMPLE_CSV)

    def fail_input(*args, **kwargs):
        raise AssertionError("input() must not block in structured output modes")

    monkeypatch.setattr("builtins.input", fail_input)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run before confirmation")

    monkeypatch.setattr(pools, "detect_firmware", fail_detect)

    pools.run(_import_args(csv_path, yes=False))

    payload = json.loads(capsys.readouterr().out)
    for row in payload["results"]:
        assert row["pools_state"] == "confirmation_required"
        assert row["confirmation_state"] == "required"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["success"] is False


def test_run_import_success_path_emits_config_written_with_acknowledged_scope(
    tmp_path, capsys, monkeypatch,
):
    csv_path = _write_csv(tmp_path, SAMPLE_CSV)

    detect_calls: list[str] = []

    async def fake_detect(miner, password=None):
        detect_calls.append(miner.ip)

    captured: dict[str, list[PoolConfig]] = {}

    class _OkBackend:
        async def set_pools(self, miner, pool_list):
            captured[miner.ip] = pool_list
            return True

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _OkBackend())

    pools.run(_import_args(csv_path, yes=True))

    payload = json.loads(capsys.readouterr().out)
    by_ip = {row["ip"]: row for row in payload["results"]}

    assert set(detect_calls) == {"192.168.1.10", "192.168.1.11"}
    assert by_ip["192.168.1.10"]["pools_state"] == "config_written"
    assert by_ip["192.168.1.10"]["proof_scope"] == "config_write_acknowledged"
    assert by_ip["192.168.1.10"]["confirmation_state"] == "acknowledged_yes"
    assert by_ip["192.168.1.10"]["pool_count"] == 2

    # Backend received the right pool ordering.
    assert len(captured["192.168.1.10"]) == 2
    assert captured["192.168.1.10"][0].url == "stratum+tcp://primary.example:3333"
    assert captured["192.168.1.10"][1].url == "stratum+tcp://backup.example:3333"
    assert len(captured["192.168.1.11"]) == 1


def test_run_import_failure_path_distinguishes_unreachable_from_write_failed(
    tmp_path, capsys, monkeypatch,
):
    csv_path = _write_csv(tmp_path, SAMPLE_CSV)

    async def fake_detect(miner, password=None):
        return None

    class _FailBackend:
        def __init__(self, mode: str):
            self.mode = mode

        async def set_pools(self, miner, pool_list):
            if self.mode == "raise":
                raise RuntimeError("HTTP not reachable")
            return False

    def get_backend(miner):
        return _FailBackend("raise" if miner.ip == "192.168.1.10" else "false")

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", get_backend)

    pools.run(_import_args(csv_path, yes=True))

    payload = json.loads(capsys.readouterr().out)
    by_ip = {row["ip"]: row for row in payload["results"]}

    assert by_ip["192.168.1.10"]["proof_scope"] == "target_unreachable"
    assert by_ip["192.168.1.10"]["success"] is False
    assert "HTTP not reachable" in by_ip["192.168.1.10"]["detail"]

    assert by_ip["192.168.1.11"]["proof_scope"] == "config_write_failed"
    assert by_ip["192.168.1.11"]["success"] is False


def test_run_import_targets_override_filters_csv_set(
    tmp_path, capsys, monkeypatch,
):
    csv_path = _write_csv(tmp_path, SAMPLE_CSV)

    async def fake_detect(miner, password=None):
        return None

    seen: list[str] = []

    class _OkBackend:
        async def set_pools(self, miner, pool_list):
            seen.append(miner.ip)
            return True

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _OkBackend())

    pools.run(_import_args(csv_path, yes=True, targets="192.168.1.10"))

    payload = json.loads(capsys.readouterr().out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10"}
    assert seen == ["192.168.1.10"]


def test_run_import_targets_override_returns_empty_when_disjoint(
    tmp_path, capsys, monkeypatch,
):
    csv_path = _write_csv(tmp_path, SAMPLE_CSV)
    monkeypatch.setattr(
        pools, "detect_firmware",
        lambda *a, **k: pytest.fail("must not contact targets when nothing matches"),
    )

    pools.run(_import_args(csv_path, yes=True, targets="10.0.0.1"))

    payload = json.loads(capsys.readouterr().out)
    assert payload["results"] == []
    assert any("nothing to apply" in w for w in payload["warnings"])


def test_run_import_parse_error_emits_warning_envelope(tmp_path, capsys):
    bad_csv = (
        "# dcent pool csv schema=1\n"
        "target,pool_url,priority\n"
        "1.2.3.4,stratum+tcp://x.example:3333,0\n"
    )
    csv_path = _write_csv(tmp_path, bad_csv)

    pools.run(_import_args(csv_path))

    payload = json.loads(capsys.readouterr().out)
    assert payload["results"] == []
    assert any("parse error" in w.lower() for w in payload["warnings"])


def test_run_import_csv_mode_emits_csv_envelope(tmp_path, capsys, monkeypatch):
    csv_path = _write_csv(tmp_path, SAMPLE_CSV)

    async def fake_detect(miner, password=None):
        return None

    class _OkBackend:
        async def set_pools(self, miner, pool_list):
            return True

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _OkBackend())

    pools.run(_import_args(csv_path, yes=True, output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 2
    for row in parsed:
        assert row["pools_state"] == "config_written"
        assert row["proof_scope"] == "config_write_acknowledged"


# ---------------------------------------------------------------------------
# pools export — CLI flow (mocked SSH/backend)
# ---------------------------------------------------------------------------


def _export_args(
    ip: str,
    *,
    output: str | None = None,
    include_passwords: bool = False,
    output_format: str = "json",
) -> argparse.Namespace:
    return argparse.Namespace(
        output_format=output_format,
        pools_action="export",
        ip=ip,
        output=output,
        include_passwords=include_passwords,
        password=None,
    )


def test_run_export_success_writes_to_output_file_with_obfuscated_password(
    tmp_path, capsys, monkeypatch,
):
    out_path = tmp_path / "exported.csv"

    async def fake_detect(miner, password=None):
        return None

    pool_list = [
        PoolConfig(url="stratum+tcp://a.example:3333", worker="wa", password="real-pa"),
        PoolConfig(url="stratum+tcp://b.example:3333", worker="wb", password="real-pb"),
    ]

    class _OkBackend:
        async def get_pools(self, miner):
            return pool_list

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _OkBackend())

    pools.run(_export_args("192.168.1.10", output=str(out_path)))

    payload = json.loads(capsys.readouterr().out)
    assert payload["csv_path"] == str(out_path)
    assert payload["results"][0]["proof_scope"] == "target_observed"
    assert payload["results"][0]["pool_count"] == 2

    written = out_path.read_text(encoding="utf-8")
    assert written.startswith(pools.POOL_CSV_SCHEMA_HEADER)
    assert "stratum+tcp://a.example:3333" in written
    assert "real-pa" not in written
    assert "***" in written


def test_run_export_include_passwords_emits_real_passwords(
    tmp_path, monkeypatch,
):
    out_path = tmp_path / "exported.csv"

    async def fake_detect(miner, password=None):
        return None

    class _OkBackend:
        async def get_pools(self, miner):
            return [
                PoolConfig(
                    url="stratum+tcp://x.example:3333",
                    worker="w",
                    password="real-secret",
                ),
            ]

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _OkBackend())

    pools.run(_export_args(
        "192.168.1.10", output=str(out_path), include_passwords=True,
    ))

    written = out_path.read_text(encoding="utf-8")
    assert "real-secret" in written
    assert "***" not in written


def test_run_export_failure_emits_target_unreachable(monkeypatch, capsys):
    async def fake_detect(miner, password=None):
        return None

    class _FailBackend:
        async def get_pools(self, miner):
            raise RuntimeError("HTTP not reachable")

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _FailBackend())

    pools.run(_export_args("192.168.1.10"))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["proof_scope"] == "target_unreachable"
    assert row["pool_count"] == 0
    assert "HTTP not reachable" in row["detail"]


def test_run_export_no_output_path_inlines_csv_text_in_json(monkeypatch, capsys):
    async def fake_detect(miner, password=None):
        return None

    class _OkBackend:
        async def get_pools(self, miner):
            return [
                PoolConfig(url="stratum+tcp://x.example:3333", worker="w", password="x"),
            ]

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _OkBackend())

    pools.run(_export_args("192.168.1.10"))

    payload = json.loads(capsys.readouterr().out)
    assert payload["csv_path"] is None
    assert pools.POOL_CSV_SCHEMA_HEADER in payload["csv_text"]


def test_run_export_csv_mode_emits_status_table_not_pool_csv(monkeypatch, capsys):
    """In --csv mode, the per-miner status table goes to stdout; the
    pool CSV itself is only written when --output is supplied.
    """
    async def fake_detect(miner, password=None):
        return None

    class _OkBackend:
        async def get_pools(self, miner):
            return [
                PoolConfig(url="stratum+tcp://x.example:3333", worker="w", password="x"),
            ]

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _OkBackend())

    pools.run(_export_args("192.168.1.10", output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["pools_state"] == "target_observed"
    assert row["proof_scope"] == "target_observed"
    assert row["pool_count"] == "1"


def test_run_export_round_trip_to_import_succeeds(tmp_path, capsys, monkeypatch):
    """A pool CSV exported with --include-passwords should re-import
    losslessly: same pool ordering, same passwords, no warnings.
    """
    out_path = tmp_path / "round-trip.csv"

    async def fake_detect(miner, password=None):
        return None

    exported_pools = [
        PoolConfig(url="stratum+tcp://primary.example:3333", worker="bc1q.x", password="real-pa"),
        PoolConfig(url="stratum+tcp://backup.example:3333", worker="bc1q.y", password="real-pb"),
    ]

    class _ExportBackend:
        async def get_pools(self, miner):
            return list(exported_pools)

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _ExportBackend())

    pools.run(_export_args(
        "192.168.1.10", output=str(out_path), include_passwords=True,
    ))
    capsys.readouterr()  # drain export output

    # Parse the exported CSV directly (CLI re-import path covered elsewhere).
    parsed, warnings = pools.parse_pool_csv(out_path.read_text(encoding="utf-8"))
    assert warnings == []
    plist = parsed["192.168.1.10"]
    assert len(plist) == 2
    assert plist[0].url == "stratum+tcp://primary.example:3333"
    assert plist[0].password == "real-pa"
    assert plist[1].password == "real-pb"


# ---------------------------------------------------------------------------
# argparse wiring smoke tests
# ---------------------------------------------------------------------------


def test_pools_subparser_registers_import_and_export_subcommands():
    parser = argparse.ArgumentParser(prog="dcent")
    subparsers = parser.add_subparsers(dest="command")
    pools.register(subparsers)

    # `import` flow with required positional.
    args = parser.parse_args([
        "pools", "import", "mypools.csv",
        "--targets", "192.168.1.10",
        "--dry-run",
    ])
    assert args.pools_action == "import"
    assert args.csv_file == "mypools.csv"
    assert args.targets == "192.168.1.10"
    assert args.dry_run is True

    # `export` flow.
    args2 = parser.parse_args([
        "pools", "export", "192.168.1.10",
        "--output", "out.csv",
        "--include-passwords",
    ])
    assert args2.pools_action == "export"
    assert args2.ip == "192.168.1.10"
    assert args2.output == "out.csv"
    assert args2.include_passwords is True


def test_pools_run_no_action_prints_usage(capsys):
    # REL-41: group commands with no subcommand print help/usage and exit 2
    # (standardized to match `dcent asic`).
    args = argparse.Namespace(pools_action=None)
    with pytest.raises(SystemExit) as exc:
        pools.run(args)
    assert exc.value.code == 2
    captured = capsys.readouterr()
    # Console output may include Rich tags; check the canonical core.
    assert "Usage" in captured.out or "Usage" in captured.err
