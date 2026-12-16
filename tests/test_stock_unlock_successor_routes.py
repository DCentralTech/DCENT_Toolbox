# SPDX-License-Identifier: GPL-3.0-only
"""I06 successor5 + baseline2: successor-route fallback controls.

Pins the finite, version-specific fallback law for the five
successor-generation routes (exact stock version fingerprint -> exact
adapter) and the two baseline expected-failure controls:

* BASELINE-1 — an unmatched version resolves NO route (never a generic
  version guess; near-miss labels refuse).
* BASELINE-2 — a model-only observation (no exact version fingerprint)
  never yields a route, and the route table validator refuses any
  registered route keyed without one.

Desk-only: every adapter postcondition here is verified on desk fixtures
(synthetic boot files, captured-shape probe responses, pinned /proc/mtd
table rows). No device, SSH, USB or network contact.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import stock_unlock as cli
from dcent_toolbox.core import am2_stock_recovery, am2_stock8_executor
from dcent_toolbox.core import stock_unlock_strategy as sus
from dcent_toolbox.core.stock_nand_writer_contract import (
    FAMILY_BB_AM335X,
    STOCK_FAMILY_MAPS,
    VERDICT_LAYOUT_CAPTURE_INVALID,
    VERDICT_LAYOUT_MATCH,
    VERDICT_LAYOUT_MISMATCH,
    match_stock_nand_map,
)

ROUTE_IDS = {route.route_id for route in sus.SUCCESSOR_FALLBACK_ROUTES}

EXPECTED_FIVE = {
    "zynq-sd-boot-fallback",
    "aml-official-upgrade-escape-fallback",
    "bb-nand-map-fallback",
    "am2-stock8-migration-fallback",
    "cv-overlay-package-fallback",
}

# (name, size) for every BB partition, dtb-pinned (test_stock_nand_writer_contract pins the same decode).
_BB_ROWS = tuple(
    (part.label, part.size) for part in STOCK_FAMILY_MAPS[FAMILY_BB_AM335X].partitions
)


def _bb_capture() -> str:
    return "\n".join(
        f'mtd{i}: {size:08x} 00020000 "{name}"'
        for i, (name, size) in enumerate(_BB_ROWS)
    )


def _route(route_id: str) -> sus.SuccessorRoute:
    return next(r for r in sus.SUCCESSOR_FALLBACK_ROUTES if r.route_id == route_id)


# --- successor5: the finite route table --------------------------------------


def test_route_table_is_exactly_the_five_successor_routes():
    assert ROUTE_IDS == EXPECTED_FIVE
    sus.validate_successor_route_table()  # the finite-fallback law holds


def test_route_table_dicts_carry_the_law_and_never_authorize():
    for payload in sus.list_successor_routes():
        assert payload["kind"] == "stock_successor_fallback_route"
        assert payload["fail_closed_on_unmatched_version"] is True
        assert payload["authorizes_execution"] is False
        assert payload["device_contact"] == "none"
        # version-specific: every route keys on at least one exact
        # fingerprint kind beyond the board family
        exact = set(payload["fingerprint_keys"]) - {"board_family"}
        assert exact, payload["route_id"]
        assert payload["fingerprint_law"].strip()


@pytest.mark.parametrize("route_id", sorted(EXPECTED_FIVE))
def test_every_route_adapter_is_the_exact_importable_callable(route_id: str):
    route = _route(route_id)
    adapter = sus.load_route_adapter(route)
    assert callable(adapter)
    module_path, _, attribute = route.adapter.partition(":")
    assert attribute and module_path
    # a malformed adapter string must fail loudly, never silently
    broken = dataclasses.replace(route, adapter="dcent_toolbox.core.nope")
    with pytest.raises(sus.SuccessorRouteError, match="not 'module:callable'"):
        sus.load_route_adapter(broken)
    missing = dataclasses.replace(
        route, adapter="dcent_toolbox.core.stock_unlock_strategy:definitely_not_a_symbol"
    )
    with pytest.raises(sus.SuccessorRouteError, match="not importable"):
        sus.load_route_adapter(missing)


# --- successor5 route 1: zynq SD-boot fallback (registered, desk-verified) ----


def _zynq_boot_fixture(boot_dir: Path) -> None:
    boot_dir.mkdir(parents=True, exist_ok=True)
    boot = bytearray(0x100)
    boot[0x20:0x28] = b"\x66\x55\x99\xaa\x58\x4e\x4c\x58"  # Zynq BootROM image
    (boot_dir / "BOOT.bin").write_bytes(bytes(boot))
    (boot_dir / "image.ub").write_bytes(b"\xd0\x0d\xfe\xed" + b"fit" * 64)


def test_zynq_sd_fallback_builds_and_readback_verifies_on_desk_fixtures(tmp_path: Path):
    route = _route("zynq-sd-boot-fallback")
    assert route.registration == sus.ROUTE_REGISTERED
    assert route.status == sus.STATUS_READY
    build_sd_image = sus.load_route_adapter(route)
    boot_dir = tmp_path / "boot"
    _zynq_boot_fixture(boot_dir)
    # the successor window is the S19j Pro XIL era — deliberately NOT an
    # S9-class target (those demand the SHA-pinned private-beta chain), so
    # the SD-ADV-H3 pin law requires naming the desk-fixture boot file for
    # this deliberately unpinned lab build
    image = build_sd_image(boot_dir, tmp_path / "successor-fallback.img",
                           target_model="S19j Pro", image_size_mb=32,
                           backend="handrolled", verify=True,
                           allow_unpinned_boot="BOOT.bin")
    assert (tmp_path / "successor-fallback.img").is_file()
    assert image.verified is True


def test_zynq_sd_fallback_refuses_unnamed_unpinned_boot_chain(tmp_path: Path):
    """SD-ADV-H3: without the named override the same desk fixture is
    refused at the door — a Zynq header alone must not build green."""
    route = _route("zynq-sd-boot-fallback")
    build_sd_image = sus.load_route_adapter(route)
    boot_dir = tmp_path / "boot"
    _zynq_boot_fixture(boot_dir)
    with pytest.raises(ValueError, match="unpinned boot chain refused"):
        build_sd_image(boot_dir, tmp_path / "refused.img",
                       target_model="S19j Pro", image_size_mb=32,
                       backend="handrolled", verify=True)
    assert not (tmp_path / "refused.img").exists()


def test_zynq_sd_fallback_resolves_only_inside_the_exact_successor_window():
    # inside the window: >= 2019-08-01 (successor generations)
    for raw in ("2021-03-02", "2023-11-15", "2019-08-01"):
        assert sus.resolve_successor_fallback(raw, "zynq") == _route(
            "zynq-sd-boot-fallback"
        ), raw
    # outside the window: exact/earlier/early-Jul builds get NO route
    for raw in ("2019-07-31 15:11:14", "2019-07-15", "2019-06-11"):
        assert sus.resolve_successor_fallback(raw, "xil") is None, raw
    assert sus.resolve_successor_fallback("unknown-version", "zynq") is None


def test_dispatch_binds_the_sd_fallback_only_in_its_window():
    inside = sus.dispatch_stock_unlock("2021-03-02", "zynq")
    assert inside.fallback_route is not None
    assert inside.fallback_route["route_id"] == "zynq-sd-boot-fallback"
    assert inside.fallback_route["registration"] == "registered"
    early_jul = sus.dispatch_stock_unlock("2019-07-15", "zynq")
    # per-label primary lane, but NO registered fallback below the window
    assert early_jul.strategy_id == "zynq-current-gen-per-label"
    assert early_jul.fallback_route is None
    exact = sus.dispatch_stock_unlock("2019-07-31 15:11:14", "zynq")
    assert exact.fallback_route is None
    prejul = sus.dispatch_stock_unlock("2019-06-11 17:20:51", "zynq")
    assert prejul.fallback_route is None


# --- successor5 route 2: aml official-upgrade escape (registered, gated) ------


def test_aml_escape_fallback_is_registered_and_operator_gated():
    route = _route("aml-official-upgrade-escape-fallback")
    assert route.registration == sus.ROUTE_REGISTERED
    assert route.status == sus.STATUS_OPERATOR_GATED
    # DCENT's registered part is the read-only verify loop, never a stock push
    assert route.adapter_kind == "verify"
    verify = sus.load_route_adapter(route)
    probe = verify(
        {
            "/cgi-bin/get_system_info.php": (
                '{"api_ver":"1.0","fw_ver":"FR-1.76(251015-S5ff)",'
                '"platform":"Amlogic"}'
            )
        },
        {},
    )
    assert probe["label"] == "FR-1.76(251015-S5ff)"
    assert probe["board_family_hint"] == "amlogic"
    # the re-dispatch after the probe is plan-only and resolves the label
    redispatch = sus.dispatch_stock_unlock(probe["label"], probe["board_family_hint"])
    assert redispatch.to_dict()["plan_only"] is True
    assert redispatch.status == sus.STATUS_RE_PENDING


def test_aml_escape_fallback_resolves_for_locked_and_unknown_current_gen():
    escape = _route("aml-official-upgrade-escape-fallback")
    assert sus.resolve_successor_fallback("2024-06-01", "aml") == escape
    assert sus.resolve_successor_fallback("FR-9.99(260701-S7zz)", "amlogic") == escape
    # pre-lock and proven labels never fall back
    assert sus.resolve_successor_fallback("2023-11-15", "amlogic") is None
    assert sus.resolve_successor_fallback("FR-1.76(251015-S5ff)", "amlogic") is None
    # undated labels fail closed (BASELINE-2: no fingerprint, no route)
    assert sus.resolve_successor_fallback("unknown-version", "amlogic") is None


def test_dispatch_carries_the_escape_fallback_but_stays_fail_closed():
    locked = sus.dispatch_stock_unlock("2024-06-01", "amlogic")
    assert locked.fallback_route["route_id"] == "aml-official-upgrade-escape-fallback"
    assert locked.fallback_route["status"] == "operator_gated"
    unknown = sus.dispatch_stock_unlock("FR-9.99(260701-S7zz)", "amlogic")
    # the strategy itself still fails closed; only the gated escape binds
    assert unknown.status == sus.STATUS_NO_STRATEGY
    assert unknown.fallback_route["route_id"] == "aml-official-upgrade-escape-fallback"
    assert unknown.to_dict()["authorizes_execution"] is False


# --- successor5 route 3: bb nand-map fallback (registered, desk-verified) -----


def test_bb_map_fallback_matches_only_the_pinned_partition_fingerprint():
    route = _route("bb-nand-map-fallback")
    assert route.registration == sus.ROUTE_REGISTERED
    assert route.status == sus.STATUS_READY
    assert route.fingerprint_keys == ("board_family", "proc_mtd_map")
    match = sus.load_route_adapter(route)
    report = match(_bb_capture(), "bb")
    assert report.verdict == VERDICT_LAYOUT_MATCH
    # any pinned-field delta fails closed
    mutated = _bb_capture().replace('"kernel"', '"kernl"', 1)
    assert match(mutated, "bb").verdict == VERDICT_LAYOUT_MISMATCH
    truncated = "\n".join(_bb_capture().splitlines()[:-1])
    assert match(truncated, "bb").verdict == VERDICT_LAYOUT_MISMATCH
    malformed = _bb_capture() + "\ngarbage\n"
    assert match(malformed, "bb").verdict == VERDICT_LAYOUT_CAPTURE_INVALID


def test_bb_dispatch_binds_the_map_fallback():
    result = sus.dispatch_stock_unlock("any", "bb")
    assert result.fallback_route["route_id"] == "bb-nand-map-fallback"
    assert result.fallback_route["registration"] == "registered"
    assert result.strategy_id == "bb-22322-root-privesc"


# --- successor5 route 4: am2 stock8 migration (registered; regression pinned) -


def test_stock8_fallback_binds_the_registered_executor_and_exact_map():
    route = _route("am2-stock8-migration-fallback")
    assert route.registration == sus.ROUTE_REGISTERED
    assert route.status == sus.STATUS_READY
    assert route.fingerprint_keys == ("proc_mtd_map", "hwid_derivation")
    execute = sus.load_route_adapter(route)
    assert execute is am2_stock8_executor.execute_am2_stock8_first_install
    # the exact partition-map fingerprint stays sha-pinned in the executor's
    # live-identity gate (executor tests own the behaviour; this binds it)
    assert am2_stock_recovery.PROC_MTD.startswith(b"dev:    size   erasesize  name\n")
    assert am2_stock_recovery._sha(am2_stock_recovery.PROC_MTD) == (
        am2_stock_recovery.PROC_MTD_SHA256
    )
    # the exact resumed terminal states the route's postcondition names
    # (pinned by test_am2_stock8_resume_postconditions.py)
    from dcent_toolbox.core.am2_stock8_executor import resume_am2_stock8_first_install

    assert resume_am2_stock8_first_install is not None
    assert "kernel_committed" in route.postcondition
    assert "stock_boot_window_restored" in route.postcondition


# --- successor5 route 5: cv overlay package (PREPARED, never ready) -----------


def test_cv_fallback_stays_prepared_and_unregistered():
    route = _route("cv-overlay-package-fallback")
    assert route.registration == sus.ROUTE_PREPARED
    assert route.status == sus.STATUS_RE_PENDING
    # the desk builder exists, but the route's postcondition is explicitly
    # NOT an unlock postcondition
    builder = sus.load_route_adapter(route)
    assert callable(builder)
    assert "NOT an unlock postcondition" in route.postcondition
    # it names exactly the evidence still needed
    assert "cv1835 promotion gate" in route.evidence_needed
    assert "/etc/subtype" in route.evidence_needed


def test_cv_prepared_route_cannot_be_marked_registered_or_ready():
    """Expected-failure control: promoting the CV route while its payload
    gate is open violates the finite-fallback law and must be refused."""
    import dcent_toolbox.core.stock_unlock_strategy as m

    route = _route("cv-overlay-package-fallback")
    original = m.SUCCESSOR_FALLBACK_ROUTES

    # registering it as-is is refused: its re_pending status is illegal
    # for a registered route
    promoted = dataclasses.replace(route, registration=sus.ROUTE_REGISTERED)
    m.SUCCESSOR_FALLBACK_ROUTES = tuple(
        promoted if r.route_id == route.route_id else r for r in original
    )
    try:
        with pytest.raises(sus.SuccessorRouteError,
                           match="neither ready nor operator_gated"):
            m.validate_successor_route_table()
    finally:
        m.SUCCESSOR_FALLBACK_ROUTES = original

    # marking a prepared route ready is refused outright
    ready_prepared = dataclasses.replace(route, status=sus.STATUS_READY)
    m.SUCCESSOR_FALLBACK_ROUTES = tuple(
        ready_prepared if r.route_id == route.route_id else r for r in original
    )
    try:
        with pytest.raises(sus.SuccessorRouteError, match="never be ready"):
            m.validate_successor_route_table()
    finally:
        m.SUCCESSOR_FALLBACK_ROUTES = original
    sus.validate_successor_route_table()  # the real table still holds


def test_cv_dispatch_binds_only_the_prepared_route():
    result = sus.dispatch_stock_unlock("any", "cv")
    assert result.fallback_route["route_id"] == "cv-overlay-package-fallback"
    assert result.fallback_route["registration"] == "prepared"
    # the prepared route is never surfaced as runnable
    assert result.fallback_route["status"] != "ready"
    assert result.status == sus.STATUS_RE_PENDING
    assert result.to_dict()["authorizes_execution"] is False


# --- BASELINE-1: unmatched versions resolve no route (expected-failure) -------


@pytest.mark.parametrize(
    "raw,family",
    (
        ("2019-07-15", "zynq"),  # non-exact early-Jul-2019 build
        ("2019-07-31 15:11:14", "zynq"),  # exact primary; no fallback needed
        ("2019-06-11 17:20:51", "zynq"),  # pre-lock primary
        ("unknown-version", "zynq"),  # undated
        ("2023-11-15", "amlogic"),  # pre-lock primary
        ("unknown-version", "amlogic"),  # undated, no FR tag
    ),
)
def test_baseline1_unmatched_version_resolves_no_route(raw: str, family: str):
    assert sus.resolve_successor_fallback(raw, family) is None
    result = sus.dispatch_stock_unlock(raw, family)
    assert result.fallback_route is None


def test_baseline1_near_miss_labels_never_generic_match():
    # FR-1.77 is NOT FR-1.76: no proven-label lane, no executor — the
    # only binding is the operator-gated escape, never a DCENT executor.
    near_miss = sus.dispatch_stock_unlock("FR-1.77(251015-S5ff)", "amlogic")
    assert near_miss.status == sus.STATUS_NO_STRATEGY
    assert near_miss.third_party_proven is False
    assert near_miss.fallback_route["status"] == "operator_gated"
    # substring confusions refuse: FR-1.1 does not match FR-1.12/1.104
    for raw in ("FR-1.1(251009-S3a2b)", "FR-1.10(251202-S19k)"):
        assert sus.resolve_successor_fallback(raw, "amlogic") == _route(
            "aml-official-upgrade-escape-fallback"
        ), raw
        assert sus.dispatch_stock_unlock(raw, "amlogic").third_party_proven is False


# --- BASELINE-2: model-only observations never route (expected-failure) -------


def test_baseline2_model_only_label_never_resolves_a_route():
    # a model name with NO FR version and NO build date is not a fingerprint
    for raw, family in (
        ("S21-Pro+", "amlogic"),
        ("S19j Pro", "zynq"),
        ("Antminer S21", "aml"),
    ):
        assert sus.resolve_successor_fallback(raw, family) is None, (raw, family)
        result = sus.dispatch_stock_unlock(raw, family)
        assert result.status == sus.STATUS_NO_STRATEGY
        assert result.fallback_route is None


def test_baseline2_validator_refuses_a_model_only_registered_route():
    """The no-model-only-persistent-route law, enforced mechanically."""
    registered = _route("bb-nand-map-fallback")
    family_only = dataclasses.replace(
        registered, route_id="bb-family-only", fingerprint_keys=("board_family",)
    )
    import dcent_toolbox.core.stock_unlock_strategy as m

    original = m.SUCCESSOR_FALLBACK_ROUTES
    m.SUCCESSOR_FALLBACK_ROUTES = tuple(original) + (family_only,)
    try:
        with pytest.raises(sus.SuccessorRouteError, match="version fingerprint"):
            m.validate_successor_route_table()
    finally:
        m.SUCCESSOR_FALLBACK_ROUTES = original
    sus.validate_successor_route_table()


def test_baseline2_validator_refuses_duplicate_ready_in_prepared_and_bad_registration():
    route = _route("cv-overlay-package-fallback")
    import dcent_toolbox.core.stock_unlock_strategy as m

    original = m.SUCCESSOR_FALLBACK_ROUTES
    ready_prepared = dataclasses.replace(route, status=sus.STATUS_READY)
    m.SUCCESSOR_FALLBACK_ROUTES = tuple(
        ready_prepared if r.route_id == route.route_id else r for r in original
    )
    try:
        with pytest.raises(sus.SuccessorRouteError, match="never be ready"):
            m.validate_successor_route_table()
    finally:
        m.SUCCESSOR_FALLBACK_ROUTES = original
    bad_registration = dataclasses.replace(route, registration="half_registered")
    m.SUCCESSOR_FALLBACK_ROUTES = tuple(
        bad_registration if r.route_id == route.route_id else r for r in original
    )
    try:
        with pytest.raises(sus.SuccessorRouteError, match="unknown registration"):
            m.validate_successor_route_table()
    finally:
        m.SUCCESSOR_FALLBACK_ROUTES = original


# --- the dispatch surface stays plan-only end to end --------------------------


@pytest.mark.parametrize(
    "raw,family",
    (
        ("2021-03-02", "zynq"),
        ("2024-06-01", "amlogic"),
        ("FR-9.99(260701-S7zz)", "amlogic"),
        ("any", "bb"),
        ("any", "cv"),
    ),
)
def test_every_fallback_carrying_dispatch_is_plan_only(raw: str, family: str):
    payload = sus.dispatch_stock_unlock(raw, family).to_dict()
    assert payload["authorizes_execution"] is False
    assert payload["device_contact"] == "none"
    assert payload["plan_only"] is True
    if payload["fallback_route"]:
        assert payload["fallback_route"]["authorizes_execution"] is False
        assert payload["fallback_route"]["device_contact"] == "none"


def test_cli_plan_table_renders_registered_and_prepared_fallbacks(capsys, monkeypatch):
    import argparse

    # keep rich from soft-wrapping the asserted lines at the 80-col default
    monkeypatch.setenv("COLUMNS", "200")

    def _args(**kwargs):
        defaults = {
            "mode": "plan",
            "label": None,
            "board_family": None,
            "inspect_kit": None,
            "ip": None,
            "user": "root",
            "password": "root",
            "timeout": 6.0,
            "output_format": "table",
        }
        defaults.update(kwargs)
        return argparse.Namespace(**defaults)

    assert cli.run(_args(label="2021-03-02", board_family="zynq")) == 0
    out = capsys.readouterr().out
    assert "successor fallback: zynq-sd-boot-fallback (registered, ready)" in out
    assert "adapter: dcent_toolbox.unlocks.sd_card_builder:build_sd_image (build)" in out

    assert cli.run(_args(label="any", board_family="cv")) == 0
    out = capsys.readouterr().out
    assert "successor fallback: cv-overlay-package-fallback (prepared, re_pending)" in out
    assert "not ready — evidence still needed" in out
    assert "cv1835 promotion gate" in out
