# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""G17: first-install readiness is fail-closed and plan-only."""

from __future__ import annotations

from dcent_toolbox.core.first_install_readiness import (
    READINESS_BLOCKED,
    READINESS_OBSERVE,
    READINESS_PLAN_READY,
    plan_first_install_readiness,
    plan_first_install_readiness_from_mapping,
)


def _assert_plan_only(plan) -> None:
    assert plan.write_allowed is False
    assert plan.execution_allowed is False
    assert plan.destructive is False
    assert plan.fetch is False
    assert plan.ed25519_verified is False
    payload = plan.to_dict()
    assert payload["write_allowed"] is False
    assert payload["execution_allowed"] is False
    assert payload["ed25519_verified"] is False
    assert "--yes" not in (plan.next_action or "")


def test_s19j_pro_model_only_is_observe():
    plan = plan_first_install_readiness_from_mapping(
        {"ip": "203.0.113.25", "model": "Antminer S19j Pro"}
    )
    assert plan.status == READINESS_OBSERVE
    assert plan.ready_for_plan is False
    assert "identity" in plan.blockers
    assert plan.board_target == ""
    _assert_plan_only(plan)


def test_unique_am2_s19_is_blocked_evidence_gap():
    plan = plan_first_install_readiness_from_mapping(
        {
            "ip": "203.0.113.40",
            "model": "Antminer S19",
            "board_target": "am2-s19",
            "board_family": "am2",
            "firmware": "stock",
        }
    )
    assert plan.status == READINESS_BLOCKED
    assert plan.ready_for_plan is False
    assert "first_install" in plan.blockers
    assert plan.board_target == "am2-s19"
    _assert_plan_only(plan)


def test_s19k_unique_is_blocked_not_s21():
    plan = plan_first_install_readiness_from_mapping(
        {
            "ip": "203.0.113.78",
            "model": "Antminer S19k Pro",
            "board_family": "amlogic",
            "firmware": "stock",
        }
    )
    assert plan.status == READINESS_BLOCKED
    assert plan.ready_for_plan is False
    assert plan.board_target == "amlogic-s19k"
    assert "s21" not in plan.board_target
    _assert_plan_only(plan)


def test_unique_s21pro_first_install_is_write_blocked():
    plan = plan_first_install_readiness_from_mapping(
        {
            "model": "Antminer S21 Pro",
            "board_target": "amlogic-s21pro",
            "board_family": "amlogic",
            "firmware": "stock",
        }
    )
    assert plan.status == READINESS_BLOCKED
    assert "first_install" in plan.blockers
    assert plan.ready_for_plan is False
    assert plan.write_allowed is False


def test_unique_s21_first_install_is_write_blocked_not_plan_ready():
    plan = plan_first_install_readiness_from_mapping(
        {
            "ip": "203.0.113.80",
            "model": "Antminer S21",
            "board_target": "amlogic-s21",
            "board_family": "amlogic",
            "firmware": "stock",
            "ssh_authenticated": False,
            "ssh_port_open": False,
        }
    )
    assert plan.status == READINESS_BLOCKED
    assert plan.ready_for_plan is False
    assert "first_install" in plan.blockers
    assert plan.write_allowed is False
    assert "--yes" not in plan.next_action


def test_unique_s19j_pro_upgrade_lane_is_not_first_install_write_block():
    from dcent_toolbox.core.stock_s19_first_install import first_install_write_block
    from dcent_toolbox.core.stock_s19_first_install import plan_stock_s19_first_install_from_mapping

    fi = plan_stock_s19_first_install_from_mapping(
        {
            "model": "Antminer S19j Pro",
            "board_target": "am2-s19jpro-zynq",
            "board_family": "am2",
            "firmware": "stock",
        }
    )
    assert fi.status == "refused"
    assert fi.lane == "upgrade"
    assert first_install_write_block(fi.to_dict()) is None


def test_s21_model_only_is_observe_not_s19k():
    plan = plan_first_install_readiness_from_mapping({"model": "Antminer S21"})
    assert plan.status == READINESS_OBSERVE
    assert "amlogic-s19k" not in plan.board_target
    _assert_plan_only(plan)


def test_unique_t21_first_install_is_write_blocked():
    plan = plan_first_install_readiness_from_mapping(
        {
            "ip": "203.0.113.91",
            "model": "Antminer T21",
            "board_target": "amlogic-t21",
            "board_family": "amlogic",
            "firmware": "stock",
        }
    )
    assert plan.status == READINESS_BLOCKED
    assert plan.ready_for_plan is False
    assert "first_install" in plan.blockers
    assert plan.write_allowed is False
    assert "s19k" not in plan.board_target
    _assert_plan_only(plan)


def test_cv1835_s21_and_s21_hydro_first_install_are_write_blocked():
    for mapping in (
        {
            "model": "Antminer S21",
            "board_target": "cv1835-s21",
            "board_family": "cv1835",
            "firmware": "stock",
        },
        {
            "model": "Antminer S21 Hydro",
            "board_target": "s21-hydro-xil",
            "board_family": "am2",
            "firmware": "stock",
        },
    ):
        plan = plan_first_install_readiness_from_mapping(mapping)
        assert plan.status == READINESS_BLOCKED, mapping
        assert "first_install" in plan.blockers
        assert plan.write_allowed is False
        _assert_plan_only(plan)


def test_unique_s9_without_package_is_blocked_on_artifact():
    plan = plan_first_install_readiness_from_mapping(
        {
            "ip": "203.0.113.20",
            "model": "Antminer S9",
            "board_target": "am1-s9",
            "firmware": "stock",
            "ssh_authenticated": False,
            "ssh_port_open": False,
        }
    )
    assert plan.status == READINESS_BLOCKED
    assert plan.ready_for_plan is False
    assert plan.board_target == "am1-s9"
    assert "artifact" in plan.blockers
    assert plan.gates["identity"] == "pass"
    assert plan.gates["prepare"] == "pass"
    assert plan.gates["first_install"] == "pass"
    _assert_plan_only(plan)


def test_unique_s9_without_ssh_facts_stays_prepare_observe():
    plan = plan_first_install_readiness_from_mapping(
        {"board_target": "am1-s9", "model": "Antminer S9"}
    )
    assert plan.status == READINESS_OBSERVE
    assert "prepare" in plan.blockers
    assert plan.ready_for_plan is False
    _assert_plan_only(plan)


def test_invented_https_url_is_refused():
    plan = plan_first_install_readiness_from_mapping(
        {
            "ip": "203.0.113.20",
            "model": "Antminer S9",
            "board_target": "am1-s9",
            "firmware": "stock",
            "ssh_authenticated": False,
            "ssh_port_open": False,
        },
        url="https://github.com/DCentralTech/invented/releases/download/x/dcentos-sysupgrade-am1-s9.tar",
    )
    assert plan.status == READINESS_BLOCKED
    assert plan.ready_for_plan is False
    assert "artifact_url" in plan.blockers
    assert "invented" in plan.reason or "unpublished" in plan.reason
    assert plan.fetch is False
    payload = plan.to_dict()
    assert payload["fetch"] is False
    _assert_plan_only(plan)


def test_s19k_identity_refuses_s21_package_name():
    from dcent_toolbox.core.artifact_fetch import (
        ArtifactFetchPlan,
        ArtifactInspectResult,
        ArtifactStage,
        FETCH_STATUS_NOT_NEEDED,
        INSPECT_STATUS_OK,
    )
    from dcent_toolbox.core.artifact_locator import ArtifactLocateResult
    from dcent_toolbox.core.device_capabilities import (
        build_capability_profile,
        observations_from_mapping,
    )

    obs = observations_from_mapping(
        {
            "ip": "203.0.113.78",
            "model": "Antminer S19k Pro",
            "board_family": "amlogic",
            "firmware": "stock",
        }
    )
    profile = build_capability_profile(obs)
    locate = ArtifactLocateResult(
        status="found",
        board_target="amlogic-s19k",
        board_family="amlogic",
        expected_filenames=("dcentos-sysupgrade-am3-s21.tar",),
        search_roots=(),
        matches=(
            {
                "path": "dcentos-sysupgrade-am3-s21.tar",
                "filename": "dcentos-sysupgrade-am3-s21.tar",
            },
        ),
    )
    inspect = ArtifactInspectResult(
        present=True,
        inspected=True,
        inspect_ok=True,
        status=INSPECT_STATUS_OK,
        path="dcentos-sysupgrade-am3-s21.tar",
        signature_status="pin_hash_verified",
    )
    fetch = ArtifactFetchPlan(
        status=FETCH_STATUS_NOT_NEEDED,
        expected_filename="dcentos-sysupgrade-am3-s21.tar",
        expected_sha256="",
        url=None,
        url_status="not_applicable",
        reason="local",
        next_action="dcent install --plan",
    )
    plan = plan_first_install_readiness(
        obs,
        profile=profile,
        artifact=ArtifactStage(locate=locate, inspect=inspect, fetch=fetch),
    )
    assert plan.status == READINESS_BLOCKED
    assert plan.ready_for_plan is False
    assert "s19k-is-not-s21" in plan.blockers
    assert plan.board_target == "amlogic-s19k"
    _assert_plan_only(plan)


def test_install_simple_json_includes_readiness(capsys):
    import json
    from argparse import Namespace

    from rich.console import Console

    from dcent_toolbox.cli.commands import install as install_mod

    args = Namespace(
        simple=True,
        from_facts=None,
        board=None,
        assume_offline=False,
        output_format="json",
    )
    # Model-only S19j Pro via --board is unique-wrong; use facts through
    # _handle_simple_plan's board-less path is not valid. Use am2-s19.
    args = Namespace(
        simple=True,
        from_facts=None,
        board="am2-s19",
        assume_offline=False,
        output_format="json",
    )
    install_mod._handle_simple_plan(args, Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    ready = payload["readiness"]
    assert ready["status"] == READINESS_BLOCKED
    assert ready["write_allowed"] is False
    assert ready["execution_allowed"] is False
    assert ready["ed25519_verified"] is False
    assert ready["fetch"] is False
    assert "--yes" not in ready["next_action"]


def test_plan_ready_requires_inspect_ok(monkeypatch, tmp_path):
    from dcent_toolbox.core import first_install_readiness as mod
    from dcent_toolbox.core.artifact_fetch import (
        ArtifactFetchPlan,
        ArtifactInspectResult,
        ArtifactStage,
        FETCH_STATUS_NOT_NEEDED,
        INSPECT_STATUS_OK,
    )
    from dcent_toolbox.core.artifact_locator import ArtifactLocateResult

    def fake_stage(obs, profile=None, search_roots=None, url=None):
        locate = ArtifactLocateResult(
            status="found",
            board_target="am1-s9",
            board_family="am1",
            expected_filenames=("dcentos-sysupgrade-am1-s9.tar",),
            search_roots=(),
            matches=(
                {
                    "path": str(tmp_path / "dcentos-sysupgrade-am1-s9.tar"),
                    "filename": "dcentos-sysupgrade-am1-s9.tar",
                    "sha256": "ab",
                },
            ),
            next_action="dcent package inspect x",
        )
        inspect = ArtifactInspectResult(
            present=True,
            inspected=True,
            inspect_ok=True,
            status=INSPECT_STATUS_OK,
            path=str(tmp_path / "dcentos-sysupgrade-am1-s9.tar"),
            reason="pin",
            signature_status="pin_hash_verified",
        )
        fetch = ArtifactFetchPlan(
            status=FETCH_STATUS_NOT_NEEDED,
            expected_filename="dcentos-sysupgrade-am1-s9.tar",
            expected_sha256="ab",
            url=None,
            url_status="not_applicable",
            reason="local",
            next_action="dcent install --plan",
        )
        return ArtifactStage(locate=locate, inspect=inspect, fetch=fetch)

    monkeypatch.setattr(mod, "build_artifact_stage", fake_stage)
    plan = plan_first_install_readiness_from_mapping(
        {
            "ip": "203.0.113.20",
            "model": "Antminer S9",
            "board_target": "am1-s9",
            "firmware": "stock",
            "ssh_authenticated": False,
            "ssh_port_open": False,
        }
    )
    assert plan.status == READINESS_PLAN_READY
    assert plan.ready_for_plan is True
    assert plan.write_allowed is False
    assert plan.ed25519_verified is False
    assert plan.signature_proof == "pin_hash_verified"
    assert "--yes" not in plan.next_action
    _assert_plan_only(plan)
