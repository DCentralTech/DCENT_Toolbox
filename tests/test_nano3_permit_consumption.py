# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from dcent_toolbox.core import nano3_permit_consumption as consumption_module
from dcent_toolbox.core.nano3_permit_consumption import (
    Nano3PermitConsumptionError,
    consume_nano3_deployment_permit_once,
)


def _consume(tmp_path, **changes):
    values = {
        "operation_nonce": "1" * 64,
        "permit_sha256": "2" * 64,
        "manifest_sha256": "3" * 64,
        "unit_asset_id": "dcentral-nano3-unit-0001",
        "ledger_root": tmp_path,
        "consumed_at_utc": 2_000_000_000,
    }
    values.update(changes)
    return consume_nano3_deployment_permit_once(**values)


def test_first_claim_is_durable_and_canonical(tmp_path):
    result = _consume(tmp_path)
    record = json.loads(result.receipt_path.read_text(encoding="ascii"))

    assert result.replay_scope == "same-host-ledger-only"
    assert record["operation_nonce"] == "1" * 64
    assert record["permit_sha256"] == "2" * 64
    assert record["manifest_sha256"] == "3" * 64
    assert record["unit_asset_id"] == "dcentral-nano3-unit-0001"
    assert result.receipt_path.read_bytes().endswith(b"\n")


def test_receipt_directory_entry_is_fsynced_after_claim(tmp_path, monkeypatch):
    synced = []
    monkeypatch.setattr(
        consumption_module,
        "_fsync_directory",
        lambda path: synced.append(path),
    )

    _consume(tmp_path)

    assert synced == [tmp_path]


def test_default_ledger_root_ignores_profile_environment_redirects(monkeypatch):
    redirected = (
        "C:\\attacker-controlled-ledger"
        if consumption_module.os.name == "nt"
        else "/tmp/attacker-controlled-ledger"
    )
    monkeypatch.setenv("LOCALAPPDATA", redirected)
    monkeypatch.setenv("HOME", redirected)

    resolved = consumption_module.default_nano3_permit_ledger_root()

    assert redirected not in str(resolved)


def test_second_claim_of_same_nonce_fails_closed(tmp_path):
    _consume(tmp_path)

    with pytest.raises(Nano3PermitConsumptionError, match="already consumed"):
        _consume(tmp_path)


def test_concurrent_claim_has_exactly_one_winner(tmp_path):
    def attempt():
        try:
            _consume(tmp_path)
        except Nano3PermitConsumptionError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(lambda _: attempt(), range(16)))

    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 15


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("operation_nonce", "x" * 64, "operation_nonce"),
        ("permit_sha256", "2" * 63, "permit_sha256"),
        ("manifest_sha256", "3" * 65, "manifest_sha256"),
        ("unit_asset_id", "bad unit", "unit_asset_id"),
        ("consumed_at_utc", True, "consumed_at_utc"),
    ],
)
def test_invalid_claim_inputs_are_rejected_before_write(
    tmp_path, field, value, message
):
    with pytest.raises(Nano3PermitConsumptionError, match=message):
        _consume(tmp_path, **{field: value})
    assert not list(tmp_path.iterdir())
