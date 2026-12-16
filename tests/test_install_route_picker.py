"""Tests for `dcent install --list-routes` / `--route` / `--explain-only`.

Supremacy S1-04 (2026-05-15): transparent install routing.

Covers:
* ``dcent install --list-routes`` lists ≥8 routes (text + json + md).
* ``--list-routes --explain <ip>`` shows match-reason per route when
  state gathering succeeds (mocked SSH).
* ``--route bogus-key <ip>`` exits non-zero with "did you mean..." hint.
* ``--route <key> <ip> --dry-run`` (mocked) without the matching
  ``--accept-*-lab`` flag still respects the safety gate.
* ``--route <key> --dry-run --explain-only`` prints the route's gates
  without contacting any target.
* The route_registry helpers (``list_routes``, ``find_route_by_id``,
  ``suggest_similar_route_ids``, ``render_route_table``) round-trip.
"""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core import installer
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.core.route_registry import (
    RouteInfo,
    find_route_by_id,
    list_routes,
    render_route_table,
    suggest_similar_route_ids,
)


# ---------------------------------------------------------------------------
# route_registry — pure data helpers
# ---------------------------------------------------------------------------


def test_list_routes_returns_at_least_eight_routes():
    routes = list_routes()
    assert len(routes) >= 8, f"expected >=8 install routes, got {len(routes)}"
    # Every entry is an immutable RouteInfo.
    for r in routes:
        assert isinstance(r, RouteInfo)
        assert r.route_id
        assert r.source_firmware
        assert r.board_family
        assert r.board_target


def test_list_routes_is_sorted_by_route_id():
    routes = list_routes()
    ids = [r.route_id for r in routes]
    assert ids == sorted(ids)


def test_find_route_by_id_exact_match():
    info = find_route_by_id("braiinsos-am1-s9-ubi_replace")
    assert info is not None
    assert info.source_firmware == "braiinsos"
    assert info.board_target == "am1-s9"


def test_find_route_by_id_unknown_returns_none():
    assert find_route_by_id("bogus-key-does-not-exist") is None
    assert find_route_by_id("") is None
    assert find_route_by_id("   ") is None or find_route_by_id("   ").route_id  # noqa: E501


def test_suggest_similar_route_ids_finds_close_match():
    # Typo in the persistent-lab key.
    hits = suggest_similar_route_ids("braiinsos-am2-s19jpro-persistent-lab", limit=3)
    assert any("persistent-lab" in h for h in hits), f"got {hits}"


def test_suggest_similar_route_ids_substring_fallback():
    # Empty difflib match path; verify substring fallback fires.
    hits = suggest_similar_route_ids("persistent-lab", limit=3)
    assert any("persistent-lab" in h for h in hits)


def test_suggest_similar_route_ids_empty_typo():
    assert suggest_similar_route_ids("") == []


def test_render_route_table_text_format():
    routes = list_routes()
    out = render_route_table(routes, fmt="table")
    # First row is the header.
    assert out.splitlines()[0].startswith("route_id")
    assert "proof_scope" in out.splitlines()[0]
    # Every route_id should appear in the rendered output.
    for r in routes:
        assert r.route_id in out


def test_render_route_table_json_format():
    routes = list_routes()
    out = render_route_table(routes, fmt="json")
    parsed = json.loads(out)
    assert isinstance(parsed, list)
    assert len(parsed) == len(routes)
    assert parsed[0]["route_id"] == routes[0].route_id


def test_render_route_table_md_format():
    routes = list_routes()[:3]
    out = render_route_table(routes, fmt="md")
    assert "| route_id |" in out
    assert "| --- |" in out
    for r in routes:
        assert r.route_id in out


def test_render_route_table_csv_format():
    routes = list_routes()[:3]
    out = render_route_table(routes, fmt="csv")
    lines = out.splitlines()
    assert lines[0].startswith("route_id,")
    assert len(lines) == 4  # header + 3 rows


def test_route_registry_surfaces_operator_guidance_fields():
    # Catalogued as a "py3.14 failure", but the diagnosis is admission-policy
    # drift, not Python-version drift: matrix regen 488ecb19a (2026-09-15)
    # retired the am3-s19jpro-aml row to package-only (L12 six-MTD writer
    # incompatibility), which makes this fact risk_gated — admitted only
    # behind the maturity-risk acknowledgement (operator policy 2026-10-06).
    # find_route_by_id() shows the default (tier-admitted) set, so the route
    # is filtered there and returns None on every host and Python version.
    # The operator-guidance surface itself is unchanged: resolve the fact
    # from the risk-acknowledged admission set and build the registry row
    # exactly the way list_routes() builds every row.
    fact = next(
        (
            fact
            for fact in installer.iter_install_support_facts(accept_risk=True)
            if fact.route_id == "amlogic-vnish-rootfs_window_lab"
        ),
        None,
    )
    assert fact is not None, (
        "risk-acknowledged admission set lost the vnish rootfs-window lab route"
    )
    rootfs = RouteInfo.from_fact(fact)
    payload = rootfs.to_dict()
    assert payload["route_class"] == "rootfs_window_lab"
    assert "restore_verified" in payload["route_choice_guidance"]
    assert "write/readback/no-auto-reboot" in payload["route_choice_guidance"]
    assert "prepare-lab" in payload["recovery_first_step"]
    assert "40 MiB" in payload["artifact_guidance"]


def test_route_registry_surfaces_dcentos_esp_guidance_fields():
    esp = find_route_by_id("dcentos-esp-bitaxe-hex-supra-ota-usb")
    assert esp is not None
    payload = esp.to_dict()
    assert payload["route_class"] == "esp32_ota_usb"
    assert (
        "dcent install --route dcentos-esp-bitaxe-hex-supra-ota-usb"
        in payload["route_choice_guidance"]
    )
    assert "dcent ota update" in payload["route_choice_guidance"]
    assert (
        "dcent install --route dcentos-esp-bitaxe-hex-supra-ota-usb"
        in payload["recovery_first_step"]
    )
    assert "dcent flash --serial" in payload["recovery_first_step"]
    assert "boardTarget/deviceModel" in payload["artifact_guidance"]
    assert payload["proof_scope"] == "upload_only_boot_pending"


def test_route_registry_csv_adds_plain_route_class_column():
    routes = [find_route_by_id("stock-am3-bb-sd_first_boot")]
    routes = [r for r in routes if r is not None]
    out = render_route_table(routes, fmt="csv")
    header = out.splitlines()[0]
    row = out.splitlines()[1]
    assert header.startswith("route_id,class,")
    assert "proof_scope" in header
    assert "sd_first_recovery" in row


def test_route_registry_table_surfaces_lab_proof_scope():
    route = find_route_by_id("braiinsos-am2-s19pro-zynq-persistent-lab")
    assert route is not None
    out = render_route_table([route], fmt="table")
    assert "proof_scope" in out.splitlines()[0]
    assert "exact_target_lab_only" in out


# ---------------------------------------------------------------------------
# Route table readability — compact default + --wide (Item 3)
# ---------------------------------------------------------------------------


def test_render_route_table_compact_default_hides_source_family_method():
    """Default terminal table drops source/family/method so the
    decision columns (class/outcome/proof_scope) stay readable."""
    routes = list_routes()
    header = render_route_table(routes, fmt="table").splitlines()[0]
    # Customer-critical decision columns are present...
    for col in (
        "route_id", "class", "target", "outcome", "availability", "maturity",
        "proof_scope",
    ):
        assert col in header, f"compact table missing {col!r}: {header!r}"
    # ...and the rarely-needed columns are hidden by default.
    for col in ("source", "family", "method"):
        assert col not in header, f"compact table should hide {col!r}: {header!r}"


def test_render_route_table_wide_restores_all_columns():
    routes = list_routes()
    header = render_route_table(routes, fmt="table", wide=True).splitlines()[0]
    for col in ("route_id", "class", "source", "family", "target",
                "outcome", "availability", "maturity", "proof_scope", "method"):
        assert col in header, f"wide table missing {col!r}: {header!r}"


def test_render_route_table_csv_md_keep_full_fidelity_regardless_of_wide():
    """csv/md always carry every column — ``wide`` only affects ``table``."""
    routes = list_routes()[:3]
    for fmt in ("csv", "md"):
        compact = render_route_table(routes, fmt=fmt)
        wide = render_route_table(routes, fmt=fmt, wide=True)
        assert compact == wide, f"{fmt} output changed with wide flag"
        header = compact.splitlines()[0]
        for col in ("source", "family", "availability", "maturity", "method"):
            assert col in header, f"{fmt} dropped full-fidelity column {col!r}"


def test_dcent_install_list_routes_wide_flag_runs(capsys):
    args = _make_install_args(list_routes=True, output_format="table", wide=True)
    install_command.run(args)
    out = capsys.readouterr().out
    assert "braiinsos-am1-s9-ubi_replace" in out


# ---------------------------------------------------------------------------
# Non-executable routes are evidence_gap_lab, not guarded_lab (Item 4)
# ---------------------------------------------------------------------------


def test_evidence_gap_lab_routes_are_not_optimistically_guarded_lab():
    """A fundamentally non-executable (planner_outcome=evidence-gap) route
    with a lab shape must report ``evidence_gap_lab`` with honest
    "needs a bench unit" guidance — NOT ``guarded_lab`` (which implies it
    becomes runnable once a lab gate is met)."""
    # `bcb100-s19jpro-passthrough-lab` was in this list until 2026-08-02. It
    # is now filtered out of the install-fact namespace entirely by the typed
    # `bcb100-s19jpro` all-`Denied` policy, so there is no route object left to
    # classify. Its correct absence is pinned by
    # `tests/test_install_bcb100_routes.py::
    # test_phase1f_bcb100_install_lane_is_denied_by_typed_policy`.
    for route_id in (
        "vnish-am2-s19pro-zynq-persistent-lab",
        "luxos-am2-s19jpro-zynq-persistent-lab",
    ):
        route = find_route_by_id(route_id)
        assert route is not None, route_id
        assert route.planner_outcome == "evidence-gap"
        assert route.route_class == "evidence_gap_lab", (
            f"{route_id} should be evidence_gap_lab, got {route.route_class}"
        )
        guidance = route.route_choice_guidance.lower()
        assert "not executable" in guidance and "bench unit" in guidance


def test_guarded_lab_is_reserved_for_executable_supported_routes():
    """Only supported (executable-after-gates) routes may carry the
    optimistic ``guarded_lab`` class."""
    for route in list_routes():
        if route.route_class == "guarded_lab":
            assert route.planner_outcome == "supported", (
                f"{route.route_id} is guarded_lab but planner_outcome="
                f"{route.planner_outcome!r} (should be evidence_gap_lab)"
            )


def test_classifier_family_keeps_base_am2_s19_distinct_from_s19_pro():
    assert install_command._classifier_family("am2", "am2-s19") == "am2-s19"
    assert install_command._classifier_family("am2", "am2-s19pro") == "am2-s19pro"


@pytest.mark.parametrize(
    ("target", "family"),
    [
        ("amlogic-s19jproplus", "am3-aml-s19jproplus"),
        ("amlogic-s19jxp", "am3-aml-s19jxp"),
        ("amlogic-s19xp", "am3-aml-s19xp"),
        ("amlogic-s19j", "am3-aml-s19jpro"),
        ("amlogic-s19k", "am3-aml-s19kpro"),
        ("amlogic-s21pro", "am3-aml-s21pro"),
        ("amlogic-s21xp", "am3-aml-s21xp"),
        ("amlogic-s21", "am3-aml-s21"),
        ("amlogic-t21", "am3-aml-t21"),
    ],
)
def test_classifier_family_preserves_exact_amlogic_target(target, family):
    assert install_command._classifier_family("amlogic", target) == family


# ---------------------------------------------------------------------------
# CLI integration — `dcent install --list-routes`
# ---------------------------------------------------------------------------


def _make_install_args(**overrides) -> argparse.Namespace:
    """Build a populated argparse.Namespace for `install.run`.

    All known install args default to safe / not-set values; the
    caller overrides only the fields the test cares about.
    """
    args = argparse.Namespace(
        targets=[],
        firmware=None,
        runtime_binary=None,
        runtime_only=False,
        runtime_config=None,
        artifact_dir=None,
        source="auto",
        skip_backup=False,
        revert_to_stock=False,
        skip_confirm=False,
        revert_timeout=300,
        revert_poll_interval=5.0,
        dry_run=False,
        install_concurrency=1,
        braiins_package=None,
        accept_degraded_hardware=False,
        accept_retired_target=False,
        accept_vendor_warnings=False,
        audit_live=False,
        circuit_profile=None,
        circuit_volts=None,
        circuit_amps=None,
        circuit_derate=None,
        accept_breaker_risk=False,
        accept_sku_psu_mismatch=False,
        psu_config=None,
        accept_partial_yield_lab_only=False,
        accept_ac_cycle_per_attempt_lab_only=False,
        accept_am2_persistent_beta=False,
        accept_bcb100_passthrough_lab=False,
        accept_unsigned_package_lab_only=False,
        confirm_non_fan_install=False,
        list_routes=False,
        explain=None,
        route=None,
        explain_only=False,
        password=None,
        output_format="table",
    )
    for k, v in overrides.items():
        setattr(args, k, v)
    return args


def test_dcent_install_list_routes_prints_table(capsys):
    args = _make_install_args(list_routes=True, output_format="json")
    install_command.run(args)
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["success"] is True
    assert payload["mode"] == "route_registry"
    assert len(payload["routes"]) >= 8
    # Each entry carries a match_reason field (empty when no --explain).
    for entry in payload["routes"]:
        assert "match_reason" in entry
        assert entry["match_reason"] == ""


def test_dcent_install_list_routes_table_format(capsys):
    args = _make_install_args(list_routes=True, output_format="table")
    install_command.run(args)
    out = capsys.readouterr().out
    # Rich tables include the route_id values somewhere in the output.
    assert "braiinsos-am1-s9-ubi_replace" in out


def test_dcent_install_list_routes_with_explain_uses_mocked_planner(
    monkeypatch, capsys,
):
    """`--list-routes --explain <ip>` populates the match_reason column
    from a mocked planner.
    """
    captured_plan_calls: list[str] = []

    async def _fake_detect(miner: Miner, password=None):
        miner.firmware = FirmwareType.BRAIINSOS
        miner.model = "Antminer S19j Pro"
        return miner

    async def _fake_create_install_plan(miner, package=None, password=""):
        captured_plan_calls.append(miner.ip)
        plan = installer.InstallPlan(miner=miner, method=None, source_firmware="braiinsos")
        plan.board_family = "am2"
        plan.board_target = "am2-s19jpro-zynq"
        plan.source_firmware = "braiinsos"
        plan.planner_outcome = "runtime-only"
        plan.route_id = "braiinsos-am2-s19jpro-zynq-runtime"
        plan.available_capabilities = ["auth-ssh", "root-ssh"]
        plan.artifact_state = ""
        return plan

    monkeypatch.setattr(install_command, "detect_firmware", _fake_detect)
    monkeypatch.setattr(install_command, "create_install_plan", _fake_create_install_plan)

    args = _make_install_args(
        list_routes=True,
        explain="203.0.113.109",
        output_format="json",
    )
    install_command.run(args)
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["explain_ip"] == "203.0.113.109"
    assert payload["explain"]["matched_route_id"] == "braiinsos-am2-s19jpro-zynq-runtime"
    # The matched route's reason starts with "matched (auto-picked):".
    matched_entry = next(
        r for r in payload["routes"]
        if r["route_id"] == "braiinsos-am2-s19jpro-zynq-runtime"
    )
    assert matched_entry["match_reason"].startswith("matched")

    # Other routes are tagged with skipped:* (source or target mismatch).
    other = next(
        r for r in payload["routes"]
        if r["route_id"] == "braiinsos-am1-s9-ubi_replace"
    )
    assert other["match_reason"].startswith("skipped:")

    assert captured_plan_calls == ["203.0.113.109"]


def test_dcent_install_list_routes_explain_xil25_refuses_before_probe(
    monkeypatch, capsys,
):
    async def _fail_detect(*args, **kwargs):
        raise AssertionError("--list-routes --explain lab unit must not contact target")

    monkeypatch.setattr(install_command, "detect_firmware", _fail_detect)

    args = _make_install_args(
        list_routes=True,
        explain="203.0.113.25",
        output_format="json",
    )
    install_command.run(args)
    payload = json.loads(capsys.readouterr().out)

    assert payload["success"] is False
    assert payload["state"] == "blocked"
    assert payload["errors"][0]["code"] == "xil25_non_fan_intent_required"
    assert payload["errors"][0]["details"]["targets"] == ["203.0.113.25"]


def test_dcent_install_list_routes_explain_evidence_gap_refuses_before_probe(
    monkeypatch, capsys,
):
    """`--list-routes --explain 203.0.113.78` (the lab unit evidence-gap unit)
    must refuse with the evidence-gap double-gate BEFORE any contact — the
    explain path runs detect_firmware + create_install_plan (the SSH
    GATHER_STATE dsPIC I2C probe), so it needs the same authorization the
    destructive flow does. Previously only lab unit was gated on this branch."""
    async def _fail_detect(*args, **kwargs):
        raise AssertionError(
            "--list-routes --explain lab unit must not contact the evidence-gap target"
        )

    async def _fail_plan(*args, **kwargs):
        raise AssertionError(
            "--list-routes --explain lab unit must not build a plan (SSH GATHER probe)"
        )

    monkeypatch.setattr(install_command, "detect_firmware", _fail_detect)
    monkeypatch.setattr(install_command, "create_install_plan", _fail_plan)

    args = _make_install_args(
        list_routes=True,
        explain="203.0.113.78",
        output_format="json",
    )
    install_command.run(args)
    payload = json.loads(capsys.readouterr().out)

    assert payload["success"] is False
    assert payload["errors"][0]["code"] == "evidence_gap_target_blocked"
    assert payload["errors"][0]["details"]["targets"] == ["203.0.113.78"]


def test_dcent_install_list_routes_explain_evidence_gap_allows_with_full_triad(
    monkeypatch, capsys,
):
    """With the full triad (--accept-evidence-gap-target + typed-ack + --yes)
    the operator has explicitly authorized contacting lab unit, so the explain probe
    proceeds to the (mocked) planner. Proves the new gate is an authorization
    gate, not a hard block."""
    captured_plan_calls: list[str] = []

    async def _fake_detect(miner: Miner, password=None):
        miner.firmware = FirmwareType.BRAIINSOS
        miner.model = "Antminer S19j Pro"
        return miner

    async def _fake_create_install_plan(miner, package=None, password=""):
        captured_plan_calls.append(miner.ip)
        plan = installer.InstallPlan(miner=miner, method=None, source_firmware="braiinsos")
        plan.board_family = "am2"
        plan.board_target = "am2-s19jpro-zynq"
        plan.source_firmware = "braiinsos"
        plan.planner_outcome = "runtime-only"
        plan.route_id = "braiinsos-am2-s19jpro-zynq-runtime"
        plan.available_capabilities = ["auth-ssh", "root-ssh"]
        plan.artifact_state = ""
        return plan

    monkeypatch.setattr(install_command, "detect_firmware", _fake_detect)
    monkeypatch.setattr(install_command, "create_install_plan", _fake_create_install_plan)

    args = _make_install_args(
        list_routes=True,
        explain="203.0.113.78",
        output_format="json",
        accept_evidence_gap_target=True,
        acknowledge_evidence_gap="INSTALL EVIDENCE-GAP 203.0.113.78",
        yes=True,
    )
    install_command.run(args)
    payload = json.loads(capsys.readouterr().out)

    assert payload["explain_ip"] == "203.0.113.78"
    assert payload["explain"]["matched_route_id"] == "braiinsos-am2-s19jpro-zynq-runtime"
    assert captured_plan_calls == ["203.0.113.78"]


# ---------------------------------------------------------------------------
# CLI integration — `--route <key>`
# ---------------------------------------------------------------------------


def test_dcent_install_route_bogus_key_exits_nonzero_with_suggestion(capsys):
    args = _make_install_args(
        route="braiinsos-am2-bogus-key",
        targets=["203.0.113.109"],
        output_format="json",
    )
    with pytest.raises(SystemExit) as ctx:
        install_command.run(args)
    assert ctx.value.code == 2
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["success"] is False
    assert payload["errors"][0]["code"] == "unknown_route"
    suggestions = payload["errors"][0]["details"]["did_you_mean"]
    # The persistent-lab route shares a long prefix.
    assert any("braiinsos-am2" in s for s in suggestions), suggestions


def test_dcent_install_route_explain_only_prints_gates(capsys):
    args = _make_install_args(
        route="braiinsos-am2-s19jpro-zynq-persistent-lab",
        explain_only=True,
        output_format="json",
    )
    install_command.run(args)
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["success"] is True
    assert payload["mode"] == "route_explain_only"
    route = payload["route"]
    assert route["route_id"] == "braiinsos-am2-s19jpro-zynq-persistent-lab"
    # Gates surface as required_capabilities and proof scope.
    assert "root-ssh" in route["required_capabilities"]
    assert "restore-verified" in route["required_capabilities"]
    assert route["proof_scope"] == "exact_target_lab_only"


def test_dcent_install_route_explain_only_unknown_key_exits_nonzero(capsys):
    args = _make_install_args(
        route="braiinsos-am2-not-a-real-route",
        explain_only=True,
        output_format="json",
    )
    with pytest.raises(SystemExit) as ctx:
        install_command.run(args)
    assert ctx.value.code == 2


# ---------------------------------------------------------------------------
# Planner-level: route_id_override + safety gates
# ---------------------------------------------------------------------------


def test_create_install_plan_route_override_unknown_key_blocks_before_ssh():
    """Pinning a bogus route_id must short-circuit before any SSH probe."""

    plan = asyncio.run(installer.create_install_plan(
        Miner(ip="203.0.113.109"),
        package=None,
        password="",
        route_id_override="not-a-real-route-id",
    ))
    assert plan.is_blocked
    assert any("Unknown --route key" in b for b in plan.blockers)


def test_create_install_plan_persistent_lab_route_blocked_without_accept_flag(
    monkeypatch,
):
    """Pinning the AM2 persistent-lab route_id without
    `--accept-am2-persistent-lab --i-have-recovery` must still leave the plan blocked.

    This guards the contract: ``route_id_override`` NEVER bypasses
    safety gates. The route is in the registry, but the matched-fact
    selector + downstream gates still require restore-verified +
    root-ssh + the explicit accept flag.
    """

    # Mock SSH so the create_install_plan path doesn't try to connect.
    async def _ssh_open(ip, timeout=3.0):
        return True

    async def _ssh_connect(ip, password):
        # Returning None makes _handle_missing_ssh_access run, which is
        # acceptable — the route_id_override blocker is added BEFORE
        # the SSH probe so it dominates regardless.
        return None

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _ssh_connect)

    plan = asyncio.run(installer.create_install_plan(
        Miner(ip="203.0.113.109"),
        package=None,
        password="",
        accept_am2_persistent_beta=False,
        route_id_override="braiinsos-am2-s19jpro-zynq-persistent-lab",
    ))

    # Either the persistent-lab gate or the SSH-auth-rejected gate
    # blocks the plan — both are acceptable safety outcomes. The
    # negative assertion is the load-bearing one: no
    # ``planner_outcome=supported`` is reachable without the accept flag.
    assert plan.planner_outcome != "supported"


def test_create_install_plan_route_override_recorded_in_evidence():
    plan = asyncio.run(installer.create_install_plan(
        Miner(ip="203.0.113.109"),
        package=None,
        password="",
        route_id_override="braiinsos-am1-s9-ubi_replace",
    ))
    # The override is recorded as evidence regardless of whether the
    # plan ultimately succeeds. The miner is unreachable here, so we
    # only check the evidence ledger.
    assert any(
        e.startswith("route_override:braiinsos-am1-s9-ubi_replace")
        for e in plan.planner_evidence
    )


# ---------------------------------------------------------------------------
# tui.install.routes — match_reason field
# ---------------------------------------------------------------------------


def test_route_override_wrong_target_fails_closed():
    plan = installer.InstallPlan(
        miner=Miner(ip="192.0.2.10"),
        method=installer.InstallMethod.UBI_REPLACE,
        source_firmware="braiinsos",
        board_family="am2",
        board_target="am2-s19jpro-zynq",
    )
    plan._route_id_override = "braiinsos-am1-s9-ubi_replace"

    finalized = installer._finalize_plan(plan)

    assert finalized.is_blocked
    assert any("--route braiinsos-am1-s9-ubi_replace does not match" in b for b in finalized.blockers)
    assert any("route_override:mismatch=braiinsos-am1-s9-ubi_replace" == e for e in finalized.planner_evidence)


def test_route_override_generic_amlogic_route_refuses_s19j_specific_target():
    plan = installer.InstallPlan(
        miner=Miner(ip="192.0.2.133"),
        method=installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-stock",
        artifact_state="restore_verified",
    )
    plan.identity = installer.MinerIdentity(model="Antminer S19j Pro")
    plan.available_capabilities = [
        "detect",
        "auth-ssh",
        "root-ssh",
        "backup",
        "restore-verified",
        "persistent-install",
    ]
    plan._route_id_override = "stock-amlogic-stock-rootfs_window_lab"

    finalized = installer._finalize_plan(plan)

    assert finalized.is_blocked
    assert any("amlogic-s19jpro-stock-rootfs_window_lab" in b for b in finalized.blockers)
    assert finalized.route_id != "stock-amlogic-stock-rootfs_window_lab"


def test_route_plan_carries_match_reason():
    from dcent_toolbox.tui.install import RouteContext, classify_routes

    ctx = RouteContext(firmware_type="braiinsos", family="am1-s9")
    plans = classify_routes(ctx)
    assert plans
    for p in plans:
        assert p.match_reason
        assert "braiinsos" in p.match_reason
        assert "am1-s9" in p.match_reason


def test_replace_route_plan_helper():
    """`replace_route_plan` clones a frozen RoutePlan with overrides."""
    from dcent_toolbox.tui.install import (
        RoutePlan,
        replace_route_plan,
    )

    original = RoutePlan(
        route_key="test",
        family="test",
        label="test",
        risk="safe",
    )
    updated = replace_route_plan(original, match_reason="hello")
    assert updated.route_key == "test"
    assert updated.match_reason == "hello"
    # Frozen dataclass: original is unchanged.
    assert original.match_reason == ""
