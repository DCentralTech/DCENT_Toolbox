# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Unit tests for ``dcent preflight`` (``core/install_preflight.py``).

Every check is exercised offline with **no real network**: the TCP probe is
injected, the import probe is injected, and Python/OS facts are passed as
values. The support-tier derivation is additionally pinned against the
committed generated SUPPORT_MATRIX_GENERATED.md whenever the monorepo is
co-located (skip otherwise — same pattern as test_support_matrix_drift).

Named ``_ux`` to avoid the pre-existing ``test_install_preflight.py``
(vendor-IOC decision matrix, W5-E) — different module, different concern.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
from pathlib import Path

import pytest

from dcent_toolbox.core.install_preflight import (
    PreflightStatus,
    check_model_support,
    check_network_reachability,
    check_operating_system,
    check_optional_extras,
    check_origin_firmware,
    check_python_version,
    check_ssh_transport,
    load_route_catalog,
    normalize_origin_firmware,
    run_install_preflight,
    support_tier_for,
)

# ── local environment checks ─────────────────────────────────────────────────


def test_python_version_pass():
    assert check_python_version((3, 9, 0)).status == PreflightStatus.PASS
    assert check_python_version((3, 14, 1)).status == PreflightStatus.PASS


def test_python_version_fix_on_old_python():
    check = check_python_version((3, 8, 10))
    assert check.status == PreflightStatus.FIX
    assert "3.9" in check.summary
    assert check.guidance  # says what to do next
    assert check.detail  # technical detail kept after the guidance


def test_operating_system_pass():
    for system in ("Windows", "Linux", "Darwin"):
        assert check_operating_system(system).status == PreflightStatus.PASS
    assert "macOS" in check_operating_system("Darwin").summary


def test_operating_system_warn_unknown():
    check = check_operating_system("Haiku")
    assert check.status == PreflightStatus.WARN
    assert check.guidance


def test_ssh_transport_pass():
    check = check_ssh_transport(import_probe=lambda name: __import__("rich"))
    assert check.status == PreflightStatus.PASS


def test_ssh_transport_fix_with_actionable_guidance():
    def boom(name):
        raise ImportError(name)

    check = check_ssh_transport(import_probe=boom)
    assert check.status == PreflightStatus.FIX
    assert "paramiko" in check.summary
    assert check.guidance
    assert "pip" in check.next_command


def test_optional_extras_info_never_fails():
    check = check_optional_extras(import_probe=lambda name: __import__("rich"))
    assert check.status == PreflightStatus.INFO

    def boom(name):
        raise ImportError(name)

    assert check_optional_extras(import_probe=boom).status == PreflightStatus.INFO


# ── model support (generated matrix join) ────────────────────────────────────


def test_model_support_installable_s9():
    check, board_target = check_model_support("am1-s9")
    assert check.status == PreflightStatus.PASS
    assert board_target == "am1-s9"
    assert "INSTALLABLE" in check.detail


def test_model_support_engine_beta_is_warn_not_fix():
    # Synthetic ENGINE-BETA row (channel=beta, public_beta_install=False) exercises
    # the engine-beta WARN path without assuming a permanently unpromoted SKU.
    from dataclasses import replace
    from dcent_toolbox.core.dcentos_install_matrix import load_enablement_matrix

    row = next(r for r in load_enablement_matrix() if r.board_target == "am2-s19j")
    engine_only = [replace(row, public_beta_install=False, install_authorization="denied")]
    routes = {"am2-s19j": {"board_target": "am2-s19j", "channel": "beta"}}
    check, board_target = check_model_support("am2-s19j", engine_only, routes)
    assert check.status == PreflightStatus.WARN
    assert board_target == "am2-s19j"
    assert "first install" in check.summary.lower()


def test_model_support_management_only_is_fix():
    check, board_target = check_model_support("am3-t21")
    assert check.status == PreflightStatus.FIX
    assert board_target == "am3-t21"
    assert "NO-PUBLISHED-ROUTE" in check.detail
    assert check.guidance


@pytest.mark.parametrize("channel", ["experimental", "lab-preview"])
def test_trial_preflight_discloses_the_reviewed_channel_for_model_and_stock_origin(channel):
    target = "am3-t21"
    rows = {target: {"channel": channel}}
    model, selected = check_model_support(target, [], rows)
    origin = check_origin_firmware(target, "stock", [], rows)
    assert selected == target
    assert model.status == origin.status == PreflightStatus.WARN
    assert channel.upper() in model.detail and channel.upper() in origin.detail


def test_model_support_unknown_model_is_fix_with_fingerprint_pointer():
    check, board_target = check_model_support("Zingzang 9000")
    assert check.status == PreflightStatus.FIX
    assert board_target == ""
    assert "fingerprint" in check.guidance


def test_model_support_empty_model_skips_with_info():
    check, board_target = check_model_support("")
    assert check.status == PreflightStatus.INFO
    assert board_target == ""


def test_model_support_ambiguous_model_never_guesses():
    # A model string spanning multiple control-board families must stay
    # ambiguous (same policy as `dcent install --simple`), never guessed.
    check, board_target = check_model_support("S19j Pro")
    if check.status == PreflightStatus.WARN:
        assert board_target == ""
        assert "control board" in check.summary.lower()
        assert check.next_command.startswith("dcent fingerprint")
    else:
        # The catalog resolved it unambiguously — fine, but then the tier
        # must still be derivable and honest.
        assert board_target in {"am2-s19jpro-zynq", "am3-s19jpro-aml", "am3-bb-s19jpro", "am3-s19jproplus"}
        assert support_tier_for(board_target) in ("INSTALLABLE", "ENGINE-BETA", "NO-PUBLISHED-ROUTE")


# ── origin firmware hook ─────────────────────────────────────────────────────


def test_origin_stock_on_installable_passes_with_ssh_note():
    check = check_origin_firmware("am1-s9", "stock")
    assert check.status == PreflightStatus.PASS
    assert "public-beta route" in check.summary
    assert "unlock" in check.summary  # stock SSH-disabled expectation surfaced


def test_origin_stock_on_engine_beta_warns():
    from dataclasses import replace
    from dcent_toolbox.core.dcentos_install_matrix import load_enablement_matrix

    row = next(r for r in load_enablement_matrix() if r.board_target == "am2-s19j")
    engine_only = [replace(row, public_beta_install=False, install_authorization="denied")]
    routes = {"am2-s19j": {"board_target": "am2-s19j", "channel": "beta"}}
    check = check_origin_firmware("am2-s19j", "stock", engine_only, routes)
    assert check.status == PreflightStatus.WARN
    assert "experimental first install" in check.summary


def test_origin_stock_on_management_only_is_fix():
    check = check_origin_firmware("am3-t21", "stock")
    assert check.status == PreflightStatus.FIX


def test_origin_dcentos_means_self_update_not_first_install():
    check = check_origin_firmware("am1-s9", "dcentos")
    assert check.status == PreflightStatus.INFO
    assert "self-update" in check.summary.lower()


def test_origin_unknown_board_is_info_not_crash():
    check = check_origin_firmware("", "stock")
    assert check.status == PreflightStatus.INFO
    assert check.guidance


def test_origin_label_normalization():
    assert normalize_origin_firmware("BraiinsOS+") == "BraiinsOS"
    assert normalize_origin_firmware("stock-bitmain") == "stock Bitmain firmware"
    check = check_origin_firmware("am1-s9", "martian-os")
    assert check.status == PreflightStatus.INFO
    assert "detect" in check.guidance


# ── network reachability (probe-injected — NO real network) ─────────────────


def _probe(open_ports):
    async def fake(ip: str, port: int, timeout: float):
        return port in open_ports

    return fake


def test_reachability_ssh_open_passes():
    check = asyncio.run(check_network_reachability("192.0.2.10", _probe({22, 80})))
    assert check.status == PreflightStatus.PASS
    assert "22" in check.summary


def test_reachability_web_without_ssh_warns_and_points_at_unlock():
    check = asyncio.run(check_network_reachability("192.0.2.10", _probe({80})))
    assert check.status == PreflightStatus.WARN
    assert "SSH" in check.summary
    assert "unlock" in check.guidance
    assert check.next_command.startswith("dcent unlock")


def test_reachability_nothing_answers_is_fix_with_scan_pointer():
    check = asyncio.run(check_network_reachability("192.0.2.10", _probe(set())))
    assert check.status == PreflightStatus.FIX
    assert "scan" in check.guidance


def test_reachability_probe_exception_degrades_to_warn():
    async def boom(ip, port, timeout):
        raise OSError("boom")

    check = asyncio.run(check_network_reachability("192.0.2.10", boom))
    assert check.status == PreflightStatus.WARN
    assert "boom" in check.detail


def test_reachability_no_target_is_info():
    check = asyncio.run(check_network_reachability("", None))
    assert check.status == PreflightStatus.INFO


# ── orchestrator + envelope ──────────────────────────────────────────────────


def _fake_import_ok(name):
    return __import__("rich")


def test_run_install_preflight_local_only_never_touches_network():
    report = asyncio.run(
        run_install_preflight(
            import_probe=_fake_import_ok,
            python_version_info=(3, 11, 2),
            platform_system="Linux",
        )
    )
    names = [c.name for c in report.checks]
    assert "python_version" in names and "ssh_transport" in names
    assert "network_reachability" not in names
    assert report.exit_code == 0


def test_run_install_preflight_full_path_with_mocked_probe():
    report = asyncio.run(
        run_install_preflight(
            target="192.0.2.10",
            model="am1-s9",
            origin="stock",
            port_probe=_probe({22}),
            import_probe=_fake_import_ok,
            python_version_info=(3, 12, 0),
            platform_system="Linux",
        )
    )
    assert report.support_tier == "INSTALLABLE"
    assert report.exit_code == 0
    by_name = {c.name: c for c in report.checks}
    assert by_name["model_support"].status == PreflightStatus.PASS
    assert by_name["origin_firmware"].status == PreflightStatus.PASS
    assert by_name["network_reachability"].status == PreflightStatus.PASS


def test_run_install_preflight_exit_codes_fix_and_warn():
    report = asyncio.run(
        run_install_preflight(
            target="192.0.2.10",
            port_probe=_probe(set()),  # nothing answers → FIX
            import_probe=_fake_import_ok,
            python_version_info=(3, 12, 0),
        )
    )
    assert report.exit_code == 2

    report = asyncio.run(
        run_install_preflight(
            target="192.0.2.10",
            model="am2-s19j",
            port_probe=_probe({80}),  # web open, SSH closed → WARN
            import_probe=_fake_import_ok,
            python_version_info=(3, 12, 0),
        )
    )
    assert report.exit_code == 1


def test_report_json_envelope_shape():
    report = asyncio.run(
        run_install_preflight(
            model="am1-s9",
            import_probe=_fake_import_ok,
            python_version_info=(3, 12, 0),
        )
    )
    payload = json.loads(report.to_json())
    assert payload["schema"] == "dcent-install-preflight/1"
    assert payload["support_tier"] == "INSTALLABLE"
    assert set(payload["counts"]) == {"pass", "fix", "warn", "info"}
    assert payload["exit_code"] == 0
    for check in payload["checks"]:
        assert {"name", "status", "summary"} <= set(check)


# ── tier derivation honesty: pinned against the generated matrix ────────────


def _find_repo_root():
    for parent in Path(__file__).resolve().parents:
        if (parent / "projects" / "dcentos" / "docs" / "SUPPORT_MATRIX_GENERATED.md").is_file():
            return parent
    return None


REPO_ROOT = _find_repo_root()

needs_generated = pytest.mark.skipif(
    REPO_ROOT is None,
    reason="generated SUPPORT_MATRIX_GENERATED.md not co-located (wheel/standalone export)",
)


@pytest.mark.parametrize(
    "board_target,expected",
    [
        ("am1-s9", "INSTALLABLE"),
        ("am2-s19j", "INSTALLABLE"),
        ("am2-s19", "INSTALLABLE"),
        ("am3-t21", "NO-PUBLISHED-ROUTE"),
        ("am3-s19kpro", "INSTALLABLE"),
        ("cv1835-s19jpro", "NO-PUBLISHED-ROUTE"),
        # am-s9-family lane (2026-10-11): S9-generation completion rows —
        # capture-first / unbuilt NO-PUBLISHED-ROUTE targets must resolve through
        # the bundled enablement data (not "" unknown).
        ("am1-t9", "NO-PUBLISHED-ROUTE"),
        ("am1-s9d", "NO-PUBLISHED-ROUTE"),
        ("am1-t9plus", "NO-PUBLISHED-ROUTE"),
        # am-hydro-rows lane (2026-10-11): published Zynq hydro targets vs
        # uncaptured/container/R4 rows.
        ("am2-s21-hydro", "INSTALLABLE"),
        ("am2-s19pro-hydro", "INSTALLABLE"),
        ("amlogic-s21ehydro", "NO-PUBLISHED-ROUTE"),
        ("amlogic-s21plusplus", "NO-PUBLISHED-ROUTE"),
        ("am2-u3s21exph", "NO-PUBLISHED-ROUTE"),
        ("cv1835-u3s19xph", "NO-PUBLISHED-ROUTE"),
        ("am1-r4", "NO-PUBLISHED-ROUTE"),
        # C9 lane (2026-10-12): T19 Pro Hydro — published Zynq hydro target.
        ("am2-t19pro-hydro", "INSTALLABLE"),
        # r-queue-rows lane (2026-10-13): catalog-sweep R1-R7.
        ("amlogic-s21imm", "NO-PUBLISHED-ROUTE"),
        ("am2-s19xp-plus-hydro", "NO-PUBLISHED-ROUTE"),
        ("am2-s19apro", "INSTALLABLE"),
        ("am2-s19exp-hydro", "INSTALLABLE"),
        ("am2-t19-hydro", "INSTALLABLE"),
        ("am3-s19jplus", "NO-PUBLISHED-ROUTE"),
        ("am2-s19proa", "NO-PUBLISHED-ROUTE"),
    ],
)
def test_support_tier_known_targets(board_target, expected):
    assert support_tier_for(board_target) == expected


@needs_generated
def test_support_tier_matches_generated_matrix_all_rows():
    """The plain-language tier must reproduce the generated table honestly.

    When the bundled route catalog is WP-60 channels-bound (``channels_sha256``),
    every target published in CHANNELS.json must match SUPPORT_MATRIX_GENERATED.md
    exactly, while targets absent from CHANNELS.json (including unbuilt engine
    targets) must fail closed to ``NO-PUBLISHED-ROUTE`` — preflight may never
    claim an unbuilt target is installable today.
    """
    generated = {}
    text = (REPO_ROOT / "projects" / "dcentos" / "docs" / "SUPPORT_MATRIX_GENERATED.md").read_text(
        encoding="utf-8"
    )
    for line in text.splitlines():
        m = re.match(r"\| (INSTALLABLE|ENGINE-BETA|EXPERIMENTAL|LAB-PREVIEW|NO-PUBLISHED-ROUTE) \| ([a-z0-9-]+) \|", line)
        if m:
            generated[m.group(2)] = m.group(1)
    assert len(generated) >= 69

    cat_path = (
        REPO_ROOT
        / "projects"
        / "dcent-toolbox"
        / "src"
        / "dcent_toolbox"
        / "data"
        / "install_route_catalog.json"
    )
    cat_doc = json.loads(cat_path.read_text(encoding="utf-8"))
    if cat_doc.get("channels_sha256"):
        published = {str(r["board_target"]) for r in cat_doc["routes"]}
        mismatches = {}
        for bt, matrix_tier in generated.items():
            got = support_tier_for(bt)
            want = matrix_tier if bt in published else "NO-PUBLISHED-ROUTE"
            if got != want:
                mismatches[bt] = (got, want)
        assert not mismatches, "preflight tier drifted from channels-bound matrix: %s" % mismatches
        assert sum(1 for bt in generated if support_tier_for(bt) == "INSTALLABLE") == 46
        unbuilt_engine = sorted(
            bt for bt, t in generated.items() if t == "INSTALLABLE" and bt not in published
        )
        assert unbuilt_engine == [
            "am1-t9plus",
            "am3-t21",
            "cv1835-s19jpro",
            "cv1835-s19jxp",
            "cv1835-s19kpro",
            "cv1835-s19xp",
            "cv1835-s21plus-hydro",
            "cv1835-t21",
        ]
    else:
        mismatches = {
            bt: (support_tier_for(bt), want)
            for bt, want in generated.items()
            if support_tier_for(bt) != want
        }
        assert not mismatches, "preflight tier drifted from generated matrix: %s" % mismatches


def test_route_catalog_loads_from_bundled_data():
    catalog = load_route_catalog()
    assert catalog, "bundled install_route_catalog.json must load"
    assert "channel" in next(iter(catalog.values()))


# ── CLI registration smoke ───────────────────────────────────────────────────


def test_cli_registers_preflight_subcommand():
    from dcent_toolbox.cli.commands import preflight as preflight_cmd

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="cmd")
    preflight_cmd.register(subparsers)
    args = parser.parse_args(["preflight", "--model", "am1-s9", "--json"])
    assert args.func is preflight_cmd.run
    assert args.model == "am1-s9"
    # --model alone must not require a target (offline support lookup).
    args = parser.parse_args(["preflight", "--model", "am1-s9"])
    assert args.target is None
