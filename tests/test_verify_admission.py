# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""G12 Verify admission. No invented mining-proof on uncertain identity."""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path

import pytest

from dcent_toolbox.core.device_capabilities import observations_from_mapping
from dcent_toolbox.core.verify_admission import (
    VERIFY_STATUS_ADMITTED,
    VERIFY_STATUS_BLOCKED,
    plan_verify_admission,
)
from dcent_toolbox.core.wizard_identity import profile_bundle_for_target


def test_model_only_s19_verify_is_blocked():
    admit = plan_verify_admission(
        observations_from_mapping({"model": "Antminer S19", "firmware": "stock"})
    )
    assert admit.status == VERIFY_STATUS_BLOCKED
    assert admit.mining_proof_allowed is False
    assert admit.execution_allowed is False
    assert admit.ssh is False
    assert "--yes" not in admit.next_action
    assert admit.to_dict()["mining_proof_allowed"] is False


def test_am2_s19_evidence_gap_verify_is_blocked():
    admit = plan_verify_admission(
        observations_from_mapping(
            {
                "board_target": "am2-s19",
                "board_family": "am2",
                "model": "Antminer S19",
                "firmware": "stock",
            }
        )
    )
    assert admit.status == VERIFY_STATUS_BLOCKED
    assert admit.mining_proof_allowed is False
    assert "first_install" in admit.reason


def test_s9_unique_verify_is_admitted():
    admit = plan_verify_admission(
        observations_from_mapping({"board_target": "am1-s9"})
    )
    assert admit.status == VERIFY_STATUS_ADMITTED
    assert admit.mining_proof_allowed is True
    assert admit.execution_allowed is False
    assert "--yes" not in admit.next_action


def test_s19jpro_unique_verify_is_admitted_for_upgrade_lane():
    admit = plan_verify_admission(
        observations_from_mapping(
            {
                "board_target": "am2-s19jpro-zynq",
                "board_family": "am2",
                "model": "Antminer S19j Pro",
                "firmware": "dcentos",
            }
        )
    )
    assert admit.status == VERIFY_STATUS_ADMITTED
    assert admit.mining_proof_allowed is True


def test_unique_t21_verify_is_blocked_not_s21():
    admit = plan_verify_admission(
        observations_from_mapping(
            {
                "board_target": "amlogic-t21",
                "board_family": "amlogic",
                "model": "Antminer T21",
                "firmware": "stock",
            }
        )
    )
    assert admit.status == VERIFY_STATUS_BLOCKED
    assert admit.mining_proof_allowed is False
    assert admit.sku_class == "t21"
    assert admit.sku_class != "s21"
    assert "s21" not in admit.reason.lower() or "not s21" in admit.reason.lower()
    assert admit.yield_floor != 80
    assert "--yes" not in admit.next_action
    assert admit.to_dict()["mining_proof_allowed"] is False


def test_leftover_s21_aliases_verify_are_blocked():
    for mapping in (
        {
            "board_target": "cv1835-s21",
            "board_family": "cv1835",
            "model": "Antminer S21",
        },
        {
            "board_target": "s21-hydro-xil",
            "board_family": "am2",
            "model": "Antminer S21 Hydro",
        },
        {
            "board_target": "amlogic-s21",
            "board_family": "amlogic",
            "model": "Antminer S21",
        },
        {
            "board_target": "cv1835-t19",
            "board_family": "cv1835",
            "model": "Antminer T19",
        },
    ):
        admit = plan_verify_admission(observations_from_mapping(mapping))
        assert admit.status == VERIFY_STATUS_BLOCKED, mapping
        assert admit.mining_proof_allowed is False
        assert "not blocking" not in admit.reason
        assert "--yes" not in admit.next_action


def test_poisoned_first_install_stamp_cannot_admit_t21():
    from dcent_toolbox.core.device_capabilities import observations_from_mapping

    admit = plan_verify_admission(
        observations_from_mapping(
            {
                "board_target": "amlogic-t21",
                "board_family": "amlogic",
                "model": "Antminer T21",
            }
        ),
        first_install={"status": "ok", "sku_class": "t21"},
    )
    assert admit.status == VERIFY_STATUS_BLOCKED
    assert admit.mining_proof_allowed is False
    assert admit.sku_class == "t21"


def test_s19k_unique_refuses_s21_floor():
    admit = plan_verify_admission(
        observations_from_mapping(
            {
                "board_target": "amlogic-s19k",
                "board_family": "amlogic",
                "model": "S19k Pro",
            }
        )
    )
    assert admit.sku_class == "s19k"
    assert admit.yield_floor is None
    assert admit.yield_floor_status == "refused-s19k-s21-floor"
    assert admit.yield_floor != 80
    assert admit.status == VERIFY_STATUS_ADMITTED
    assert admit.mining_proof_allowed is True
    assert "s21" in admit.reason.lower()


def test_wizard_bundle_includes_verify_and_blocks_model_only_s19():
    bundle = profile_bundle_for_target(
        "203.0.113.40", {"model": "Antminer S19", "firmware_type": "stock"}
    )
    assert "verify" in bundle
    assert "first_install" in bundle
    assert bundle["verify"]["mining_proof_allowed"] is False
    assert bundle["verify"]["execution_allowed"] is False
    assert bundle["execution_allowed"] is False


def test_install_simple_json_includes_verify(capsys):
    from rich.console import Console

    from dcent_toolbox.cli.commands import install

    ns = argparse.Namespace(
        simple=True,
        board="am2-s19",
        from_facts=None,
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["verify"]["status"] == VERIFY_STATUS_BLOCKED
    assert payload["verify"]["mining_proof_allowed"] is False
    assert "--yes" not in json.dumps(payload)


def test_install_simple_t21_json_verify_is_blocked(capsys):
    from rich.console import Console

    from dcent_toolbox.cli.commands import install

    ns = argparse.Namespace(
        simple=True,
        board="amlogic-t21",
        from_facts=None,
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert payload["verify"]["status"] == VERIFY_STATUS_BLOCKED
    assert payload["verify"]["mining_proof_allowed"] is False
    assert payload["verify"]["sku_class"] == "t21"
    assert payload["first_install"]["sku_class"] == "t21"
    assert "--yes" not in json.dumps(payload)


def _live_verify_ns(target: str) -> argparse.Namespace:
    return argparse.Namespace(
        target=target,
        from_facts=None,
        wait=0,
        password=None,
        timeout=15.0,
        state_json=None,
        s99verify_json=None,
        output_format="json",
        chain_enum_budget_s=60,
        first_nonce_budget_s=120,
        first_share_budget_s=180,
        partial_yield_floor=None,
    )


def test_live_verify_mining_t21_blocks_without_ssh(monkeypatch, capsys):
    from dcent_toolbox.cli.commands import verify_mining as vm
    from dcent_toolbox.core.device_capabilities import observations_from_mapping

    monkeypatch.setattr(
        vm,
        "_observe_live_target",
        lambda ip: observations_from_mapping(
            {
                "ip": ip,
                "model": "Antminer T21",
                "board_target": "amlogic-t21",
                "board_family": "amlogic",
                "firmware": "stock",
            }
        ),
    )

    async def _must_not_ssh(*_a, **_k):
        raise AssertionError("live verify-mining must not SSH when admission is blocked")

    monkeypatch.setattr(vm, "_gather_artifacts", _must_not_ssh)
    ns = _live_verify_ns("203.0.113.91")
    vm.run(ns)
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == VERIFY_STATUS_BLOCKED
    assert payload["mining_proof_allowed"] is False
    assert payload["sku_class"] == "t21"
    assert payload["ssh"] is False
    assert "--yes" not in json.dumps(payload)


def test_live_verify_mining_leftover_s21_blocks_without_ssh(monkeypatch, capsys):
    from dcent_toolbox.cli.commands import verify_mining as vm
    from dcent_toolbox.core.device_capabilities import observations_from_mapping

    monkeypatch.setattr(
        vm,
        "_observe_live_target",
        lambda ip: observations_from_mapping(
            {
                "ip": ip,
                "model": "Antminer S21",
                "board_target": "cv1835-s21",
                "board_family": "cv1835",
            }
        ),
    )

    async def _must_not_ssh(*_a, **_k):
        raise AssertionError("leftover S21 must not SSH when admission is blocked")

    monkeypatch.setattr(vm, "_gather_artifacts", _must_not_ssh)
    vm.run(_live_verify_ns("203.0.113.82"))
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == VERIFY_STATUS_BLOCKED
    assert payload["mining_proof_allowed"] is False
    assert payload["sku_class"] == "s21"


def test_live_verify_with_wait_t21_is_unverifiable_not_proven(monkeypatch):
    from dcent_toolbox.cli.commands import verify_mining as vm
    from dcent_toolbox.core.device_capabilities import observations_from_mapping
    from dcent_toolbox.core.verifier import MiningProofStatus

    monkeypatch.setattr(
        vm,
        "_observe_live_target",
        lambda ip: observations_from_mapping(
            {
                "ip": ip,
                "model": "Antminer T21",
                "board_target": "amlogic-t21",
                "board_family": "amlogic",
            }
        ),
    )

    async def _must_not_ssh(*_a, **_k):
        raise AssertionError("TUI live path must not SSH a refused T21")

    monkeypatch.setattr(vm, "_gather_artifacts", _must_not_ssh)
    ns = _live_verify_ns("203.0.113.91")
    ns.wait = 180
    started = time.monotonic()
    result = asyncio.run(vm._verify_with_wait(ns))
    elapsed = time.monotonic() - started
    assert elapsed < 2.0
    assert result.status == MiningProofStatus.UNVERIFIABLE
    assert result.status != MiningProofStatus.PROVEN
    assert result.parse_errors


def test_live_verify_mining_csv_errors_before_detect(monkeypatch, capsys):
    from dcent_toolbox.cli.commands import verify_mining as vm

    def _must_not_observe(ip):
        raise AssertionError(f"csv must not detect {ip}")

    monkeypatch.setattr(vm, "_observe_live_target", _must_not_observe)
    ns = _live_verify_ns("1.2.3.4")
    ns.output_format = "csv"
    with pytest.raises(SystemExit) as exc:
        vm.run(ns)
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "csv unsupported" in err


def test_live_verify_mining_s9_is_not_blocked_by_t21_gate(monkeypatch, capsys):
    from dcent_toolbox.cli.commands import verify_mining as vm
    from dcent_toolbox.core.device_capabilities import observations_from_mapping
    from dcent_toolbox.core.verifier import MiningProofStatus, MiningProofVerification

    monkeypatch.setattr(
        vm,
        "_observe_live_target",
        lambda ip: observations_from_mapping(
            {"ip": ip, "model": "Antminer S9", "board_target": "am1-s9"}
        ),
    )

    async def _fake_verify(_args):
        return MiningProofVerification(status=MiningProofStatus.PARTIAL)

    monkeypatch.setattr(vm, "_verify_with_wait", _fake_verify)
    ns = _live_verify_ns("203.0.113.20")
    with pytest.raises(SystemExit) as exc:
        vm.run(ns)
    assert exc.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verification"]["status"] == "partial"
    assert payload["verification"]["status"] != "proven"


def test_verify_mining_from_facts_blocks_without_ssh(tmp_path: Path, capsys):
    facts = tmp_path / "s19.json"
    facts.write_text(
        json.dumps({"model": "Antminer S19", "firmware": "stock"}),
        encoding="utf-8",
    )
    from dcent_toolbox.cli.commands import verify_mining as vm

    ns = argparse.Namespace(
        target=None,
        from_facts=str(facts),
        wait=0,
        password=None,
        timeout=15.0,
        state_json=None,
        s99verify_json=None,
        output_format="json",
    )
    vm.run(ns)
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == VERIFY_STATUS_BLOCKED
    assert payload["mining_proof_allowed"] is False
    assert payload["ssh"] is False
    assert "--yes" not in json.dumps(payload)


@pytest.mark.asyncio
async def test_install_wizard_does_not_call_verify_tool_when_blocked():
    from dcent_toolbox.tui.widgets.install_wizard import InstallWizard

    calls: list[str] = []

    async def _bridge(name, targets, args, plan_only=False, on_log=None):
        calls.append(name)
        raise AssertionError("verify tool must not run when admission is blocked")

    w = InstallWizard(
        targets=["203.0.113.40"],
        contexts={"203.0.113.40": {"firmware_type": "stock", "model": "Antminer S19"}},
        run_tool_async=_bridge,
        catalog_scanner=lambda: [],
    )
    await w._run_verify.__wrapped__(w)  # type: ignore[attr-defined]
    assert calls == []
    result = w.state["verify_result"]
    assert result is not None
    assert result.ok is False
    assert w.state.get("verify_auto_dismiss_in") is None
    rows = result.rows or []
    assert rows and rows[0]["status"] == "unverifiable"
