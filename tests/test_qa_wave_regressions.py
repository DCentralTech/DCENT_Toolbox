"""Focused QA regression pins for the multi-agent integration wave."""

from __future__ import annotations

import csv
import io
import json

import pytest


def _passing_state_json() -> str:
    return json.dumps({
        "board_family": "zynq-bm3-am2",
        "board_target": "am2-s19j",
        "platform": "am2",
        "dcentrald_started_unix": 1715760000,
        "stratum_handshake_complete_unix": 1715760015,
        "first_nonce_unix": 1715760045,
        "first_accepted_share_unix": 1715760095,
        "unique_chip_replies": 28,
        "chips_active": 28,
        "chains_active": 3,
    })


def _s99_json(*, all_passed: bool, failures: list[str]) -> str:
    return json.dumps({
        "version": 2,
        "all_passed": all_passed,
        "board_family": "zynq-bm3-am2",
        "board_target": "am2-s19j",
        "platform": "am2",
        "checks": [
            {"id": f"V{i}", "passed": f"V{i}" not in failures, "detail": ""}
            for i in range(1, 15)
        ],
    })


def test_install_list_routes_json_stdout_is_single_machine_document(
    capsys,
    monkeypatch,
):
    """Full CLI entrypoint: JSON route registry has no banner/prose leak."""
    from dcent_toolbox.cli import app as cli_app

    monkeypatch.setenv("DCENT_NO_BANNER", "1")
    cli_app.main(["install", "--list-routes", "--json"])
    captured = capsys.readouterr()

    payload = json.loads(captured.out)
    assert captured.err == ""
    assert captured.out.lstrip().startswith("{")
    assert payload["success"] is True
    assert payload["mode"] == "route_registry"
    assert payload["routes"]
    assert "Route classes:" not in captured.out
    for route in payload["routes"]:
        assert route["route_class"]
        assert route["route_choice_guidance"]
        assert route["recovery_first_step"]
        assert route["artifact_guidance"]
        assert route["match_reason"] == ""


def test_install_list_routes_csv_stdout_is_csv_only(capsys, monkeypatch):
    """Full CLI entrypoint: CSV route registry is parseable and prose-free."""
    from dcent_toolbox.cli import app as cli_app

    monkeypatch.setenv("DCENT_NO_BANNER", "1")
    cli_app.main(["install", "--list-routes", "--csv"])
    captured = capsys.readouterr()

    rows = list(csv.DictReader(io.StringIO(captured.out)))
    assert captured.err == ""
    assert rows
    assert captured.out.splitlines()[0].startswith("route_id,class,")
    assert "Route classes:" not in captured.out
    assert "persistent_supported can execute" not in captured.out
    assert any(row["class"] == "rootfs_window_lab" for row in rows)


def test_install_unknown_route_json_is_clean_and_safety_guided(
    capsys,
    monkeypatch,
):
    """Unknown route errors stay machine-readable and repeat gate semantics."""
    from dcent_toolbox.cli import app as cli_app

    monkeypatch.setenv("DCENT_NO_BANNER", "1")
    with pytest.raises(SystemExit) as exc:
        cli_app.main([
            "install",
            "--route",
            "braiinsos-am2-bogus-key",
            "10.0.0.109",
            "--json",
        ])
    captured = capsys.readouterr()

    payload = json.loads(captured.out)
    details = payload["errors"][0]["details"]
    assert exc.value.code == 2
    assert captured.err == ""
    assert payload["success"] is False
    assert payload["state"] == "blocked"
    assert payload["errors"][0]["code"] == "unknown_route"
    assert details["did_you_mean"]
    assert "--yes gates" in details["safety_note"]
    assert "install --list-routes --explain" in details["next_action"]


def test_install_route_explain_only_json_surfaces_operator_guidance(
    capsys,
    monkeypatch,
):
    """Route explain-only is local-only and carries the guidance fields."""
    from dcent_toolbox.cli import app as cli_app

    monkeypatch.setenv("DCENT_NO_BANNER", "1")
    cli_app.main([
        "install",
        "--route",
        "amlogic-vnish-rootfs_window_lab",
        "--explain-only",
        "--json",
    ])
    captured = capsys.readouterr()

    payload = json.loads(captured.out)
    route = payload["route"]
    assert captured.err == ""
    assert payload["mode"] == "route_explain_only"
    assert route["route_class"] == "rootfs_window_lab"
    assert "restore_verified" in route["route_choice_guidance"]
    assert "prepare-lab" in route["recovery_first_step"]
    assert "40 MiB" in route["artifact_guidance"]


def test_cli_help_registration_does_not_touch_standalone_tool_loaders(
    monkeypatch,
):
    """Parser construction must survive a pruned wheel with no repo tools/."""
    from dcent_toolbox.cli.app import main
    from dcent_toolbox.core.asic import init_gen, pic_analyze
    from dcent_toolbox.core.stratum import proxy

    def _boom(*_args, **_kwargs):
        raise AssertionError("standalone tool loader must not run at registration")

    monkeypatch.setattr(init_gen, "_load_tool_module", _boom)
    monkeypatch.setattr(pic_analyze, "_load_tool", _boom)
    monkeypatch.setattr(proxy, "_load_standalone_proxy", _boom)

    with pytest.raises(SystemExit) as exc:
        main(["asic", "--help"])
    assert exc.value.code == 0


def test_partial_mining_proof_language_never_promotes_to_proven():
    from dcent_toolbox.core.verifier import (
        MiningProofStatus,
        next_action,
        status_explanation,
        verify_mining_proof,
    )

    verification = verify_mining_proof(
        _passing_state_json(),
        _s99_json(all_passed=False, failures=["V11"]),
    )

    assert verification.status == MiningProofStatus.PARTIAL
    assert "not PROVEN" in status_explanation(verification)
    assert "rerun verify-mining" in next_action(verification)


def test_tui_empty_fleet_hint_names_scan_targets_palette_and_help():
    from dcent_toolbox.tui.screens.main import MainScreen

    hint = MainScreen()._render_devices_empty_hint()
    assert "No miners loaded" in hint
    assert "Press [bold]R[/bold] to scan" in hint
    assert "--targets IP,IP" in hint
    assert "Ctrl+P" in hint
    assert "F1" in hint
