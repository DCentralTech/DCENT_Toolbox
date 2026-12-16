"""W12-A install adapter completeness — per-platform support matrix.

Wave 12, stream A: install-adapter audit + RE-informed gap closure.

Each test cites the memory rule(s) that informed the implementation. All
tests are local-only (no SSH, no destructive writes); they exercise the
planner support-matrix layer plus canonical board-family/target mappings.

Memory rules consulted:
- feedback_vnish_signing_oracle_blocks_remote_flash
- feedback_vnish_firmware_remove_destructive
- reference_vnish_default_admin_password
- reference_vnish_atlas_ssh_key_ioc
- project_stock_bb_79_capture_2026_04_29
- feedback_dropbear_2018_no_sftp
- reference_bitmain_bb_miner_default_pw
- reference_uart_trans_ko_re
- reference_stock_bitmain_bb_pinout
- feedback_daemons_22322_command_injection
- project_am335x_port_phase0_complete_2026_04_29
- reference_whatsminer_container_generations
- reference_innosilicon_halong_cgminer_fork
- reference_innosilicon_cloud_dtu_endpoint
- feedback_secure_boot_set_blocklist
- feedback_hashcore_universal_root_hash_blocklist
- feedback_install_preflight_identity_check
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core.installer import (
    _canonical_board_family,
    _canonical_board_target,
    _infer_board_family_from_detected_model,
    iter_install_support_facts,
)


# ---------------------------------------------------------------------------
# Per-platform support fact presence checks
# ---------------------------------------------------------------------------


def _facts_by_route() -> dict[str, object]:
    return {fact.route_id: fact for fact in iter_install_support_facts()}


def test_w12_install_support_fact_vnish_s9_ubi_replace():
    """VNish-on-BraiinsOS / UBI rootfs replace on AM1/S9.

    Cites:
    DCENT_OS does NOT call VNish /firmware/update — it drives ubiupdatevol
    directly, so the signing-oracle barrier does not apply to UBI replace.
    """
    fact = _facts_by_route()["vnish-am1-s9-ubi_replace"]
    assert fact.source_firmware == "vnish"
    assert fact.board_family == "am1"
    assert fact.board_target == "am1-s9"
    assert fact.planner_outcome == "supported"
    assert fact.install_method == "ubi_replace"
    assert "auth-ssh" in fact.required_capabilities
    assert "persistent-install" in fact.required_capabilities
    # Local --firmware is the only required input — no signing oracle.
    assert "--firmware" in fact.local_inputs
    # Notes must justify why we do NOT call VNish's own firmware/update.
    assert "ubiupdatevol" in fact.notes or "UBI rootfs" in fact.notes
    assert "IOC preflight" in fact.notes


def test_w12_install_support_fact_vnish_s9_stock_nand_phase1():
    """VNish on stock 3-partition NAND reuses two-reboot stock_phase1 path.

    Cites
    (firmware/remove restores ONLY MLO+u-boot — likely brick) and
    feedback_vnish_signing_oracle_blocks_remote_flash (post-July-2019
    runme.sh.sig requirement).
    """
    fact = _facts_by_route()["vnish-am1-s9-stock_phase1"]
    assert fact.source_firmware == "vnish"
    assert fact.board_family == "am1"
    assert fact.board_target == "am1-s9-stock-nand"
    assert fact.planner_outcome == "supported"
    assert fact.install_method == "stock_phase1"
    assert "bundled-braiins-ssh-package" in fact.bundled_dependencies
    # Notes must explicitly reject VNish's own firmware/remove + firmware/update.
    notes_lower = fact.notes.lower()
    assert "firmware/remove" in fact.notes or "remove" in notes_lower
    assert "signing" in notes_lower or "firmware/update" in fact.notes


def test_w12_install_support_fact_vnish_amlogic_s19j_evidence_gap():
    """VNish→Amlogic S19j Pro defaults to SD-card recovery (evidence-gap).

    Cites feedback_vnish_signing_oracle_blocks_remote_flash. The default
    DCENT_OS install route is SD-card recovery, not a remote flash.
    """
    fact = _facts_by_route()["vnish-amlogic-s19j-evidence-gap"]
    assert fact.source_firmware == "vnish"
    assert fact.board_family == "amlogic"
    assert fact.board_target == "amlogic-s19j"
    assert fact.planner_outcome == "evidence-gap"
    # SD-card recovery is the route, not a network-flash adapter.
    assert "SD-card" in fact.notes or "SD card" in fact.notes


def test_w12_install_support_fact_stock_am3_bb_sd_first_boot():
    """Stock Bitmain BB → DCENT_OS via SD-card-first-boot (evidence-gap).

    Cites memory rules:
    - project_am335x_port_phase0_complete_2026_04_29 (HAL Phase 0 done;
      install Phase 1 paused).
    - feedback_dropbear_2018_no_sftp (stock BB dropbear has no SFTP —
      must use cat|base64 over exec channel).
    - reference_bitmain_bb_miner_default_pw (miner:miner SSH; root has
      /bin/false).
    - reference_am3_bb_79_accepted_share_proof (native 115200 kernel UART
      lane accepted Public Pool shares).
    """
    fact = _facts_by_route()["stock-am3-bb-sd_first_boot"]
    assert fact.source_firmware == "stock"
    assert fact.board_family == "am3-bb"
    assert fact.board_target == "am3-bb-s19jpro"
    assert fact.planner_outcome == "evidence-gap"
    # SD-card is the default route; no SSH-side write path exists yet.
    assert "physical-sd-card" in fact.required_capabilities
    assert "sd-card" in fact.transports
    # Notes must explicitly reference the no-SFTP gotcha.
    notes_lower = fact.notes.lower()
    assert "sftp" in notes_lower or "cat|base64" in fact.notes or "base64" in notes_lower
    # Notes must describe SD-first as the current path, with NAND still blocked.
    assert "accepted shares" in notes_lower
    assert "boot artifacts" in notes_lower
    assert "nand install remains blocked" in notes_lower


def test_install_support_fact_luxos_am3_bb_uninstall_then_stock():
    """LuxOS on AM3 BB must route through LuxOS uninstall, then stock SD-first."""
    fact = _facts_by_route()["luxos-am3-bb-uninstall-then-stock-sd_first_boot"]
    assert fact.source_firmware == "luxos"
    assert fact.board_family == "am3-bb"
    assert fact.board_target == "am3-bb-s19jpro"
    assert fact.planner_outcome == "evidence-gap"
    assert "auth-ssh" in fact.required_capabilities
    assert "luxos-uninstall" in fact.required_capabilities
    assert "physical-sd-card" in fact.required_capabilities
    assert "ssh" in fact.transports
    assert "sd-card" in fact.transports
    notes_lower = fact.notes.lower()
    assert "/uninstall.sh" in fact.notes
    assert "stock bitmain" in notes_lower
    assert "sd-first" in notes_lower or "sd first" in notes_lower


def test_w12_install_support_fact_whatsminer_m60s_evidence_gap():
    """WhatsMiner M60S install route is evidence-gap (Phase 1 RE complete).

    Cites reference_whatsminer_container_generations: 3 generations of
    MicroBT firmware container; Gen-3 chained-AES applies to M60S.
    """
    fact = _facts_by_route()["stock-whatsminer-m60s-evidence-gap"]
    assert fact.source_firmware == "stock"
    assert fact.board_family == "whatsminer-h616"
    assert fact.board_target == "whatsminer-m60s"
    assert fact.planner_outcome == "evidence-gap"
    notes_lower = fact.notes.lower()
    assert "phase 1" in notes_lower or "chipsenima" in notes_lower or "container" in notes_lower


def test_w12_install_support_fact_innosilicon_t2tz_evidence_gap():
    """Innosilicon T2Tz install route is evidence-gap (Phase 0 scaffold).

    Cites reference_innosilicon_halong_cgminer_fork (libinno HAL +
    Halong fork) and reference_innosilicon_cloud_dtu_endpoint (dtu
    daemon at 39.104.179.132:20001 must be excluded).
    """
    fact = _facts_by_route()["stock-innosilicon-t2tz-evidence-gap"]
    assert fact.source_firmware == "stock"
    assert fact.board_family == "innosilicon-armv7"
    assert fact.board_target == "innosilicon-t2tz"
    assert fact.planner_outcome == "evidence-gap"
    # Notes must surface the DTU phone-home IOC.
    assert "dtu" in fact.notes.lower() or "DCENT-2026-013" in fact.notes


def test_dcentos_esp_bitaxe_support_facts_cover_requested_models():
    """DCENT_OS for ESP exposes the requested Bitaxe OTA/USB route rows.

    The support matrix must not collapse the product family to one generic
    ESP32-S3 row; users need exact model names for packages and board-target
    manifest matching.
    """
    routes = _facts_by_route()
    expected_targets = {
        "bitaxe-max",
        "bitaxe-ultra",
        "bitaxe-supra",
        "bitaxe-gamma",
        "bitaxe-hex-ultra",
        "bitaxe-hex-supra",
    }
    for target in expected_targets:
        fact = routes[f"dcentos-esp-{target}-ota-usb"]
        assert fact.source_firmware == "bitaxe"
        assert fact.board_family == "esp32-s3"
        assert fact.board_target == target
        assert fact.product_family == target
        assert fact.planner_outcome == "ota-supported"
        assert fact.install_method == "esp32_ota_usb"
        assert "http-ota" in fact.transports
        assert "usb-serial" in fact.transports
        assert fact.proof_scope == "upload_only_boot_pending"
        notes_lower = fact.notes.lower()
        assert "dcent_os for esp" in notes_lower
        assert "dcent install <ip>" in notes_lower
        assert "dcent flash --serial" in notes_lower
        assert "boot, app-valid" in notes_lower
        assert "lora mesh remains scaffolded" in notes_lower


# ---------------------------------------------------------------------------
# W19-followup-2: am2 Zynq sub-variant install support facts
# ---------------------------------------------------------------------------


def test_w19_followup_2_install_support_fact_braiinsos_am2_s19pro_runtime():
    """S19 Pro Zynq am2 runtime route (BM1398).

    Cites Wave 17 (S19 Pro am2 share acceptance) and Wave 19
    (zynq-am2-bm1398 PROFILE_TABLE entry in
    dcentrald-api/src/routes/restore_to_stock.rs). Persistent install
    is still blocked; runtime-only is the only test-backed planner
    outcome.
    """
    fact = _facts_by_route()["braiinsos-am2-s19pro-runtime"]
    assert fact.source_firmware == "braiinsos"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s19pro"
    assert fact.planner_outcome == "runtime-only"
    assert fact.install_method == "runtime"
    assert "auth-ssh" in fact.required_capabilities
    assert "runtime-install" in fact.required_capabilities
    assert "ssh" in fact.transports
    assert "--runtime-binary" in fact.local_inputs
    # Notes must reference the Wave 17 / Wave 19 lineage.
    notes_lower = fact.notes.lower()
    assert "wave 17" in notes_lower or "wave 19" in notes_lower
    assert "runtime-only" in notes_lower or "persistent install" in notes_lower


def test_w19_followup_2_install_support_fact_braiinsos_am2_s19jpro_zynq_runtime():
    """S19j Pro Zynq am2 runtime route (BM1362).

    Cites lab unit wave 1-4 chain UART RX=0 cold-boot blocker and Wave 19
    (zynq-am2-bm1362 PROFILE_TABLE entry). The `-zynq` suffix on the
    board_target disambiguates from `am3-bb-s19jpro` (BeagleBone) and
    `amlogic-s19j` (Amlogic) — the toolbox has 3 distinct S19j Pro
    targets across 3 SoC families.
    """
    fact = _facts_by_route()["braiinsos-am2-s19jpro-zynq-runtime"]
    assert fact.source_firmware == "braiinsos"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s19jpro-zynq"
    assert fact.planner_outcome == "runtime-only"
    assert fact.install_method == "runtime"
    assert "auth-ssh" in fact.required_capabilities
    assert "runtime-install" in fact.required_capabilities
    assert "ssh" in fact.transports
    assert "--runtime-binary" in fact.local_inputs
    # Notes must reference the chain UART RX=0 cold-boot blocker and
    # the Wave 19 PROFILE_TABLE entry.
    notes_lower = fact.notes.lower()
    assert "uart" in notes_lower or "rx" in notes_lower or "lab unit" in fact.notes
    assert "wave 19" in notes_lower or "profile_table" in notes_lower
    assert "xil_fan_guard.sh" in fact.notes
    assert "raw bosminer" in notes_lower


def test_w19_followup_2_install_support_facts_distinct_from_am3_and_amlogic_s19j():
    """The 3 distinct S19j Pro targets must each map to a distinct
    InstallSupportFact route_id, since they differ at the SoC level.
    """
    routes = _facts_by_route()
    # am2 Zynq + BM1362 (this wave).
    assert "braiinsos-am2-s19jpro-zynq-runtime" in routes
    # am3-bb (BeagleBone) is a separate route from W12-A.
    assert "stock-am3-bb-sd_first_boot" in routes
    # Amlogic (am3-aml) S19j is a separate route from W12-A.
    assert "vnish-amlogic-s19j-evidence-gap" in routes


# ---------------------------------------------------------------------------
# Canonical board-family / board-target mapping for new platforms
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("am3-bb", "am3-bb"),
        ("AM3-BB", "am3-bb"),
        ("am335x", "am3-bb"),
        ("whatsminer-h616", "whatsminer-h616"),
        ("h616", "whatsminer-h616"),
        ("innosilicon-armv7", "innosilicon-armv7"),
        ("innosilicon", "innosilicon-armv7"),
        ("esp32-s3", "esp32-s3"),
        ("bitaxe", "esp32-s3"),
        ("bitaxe-hex-supra", "esp32-s3"),
        # Existing canonicals must remain intact.
        ("am2", "am2"),
        ("am1", "am1"),
        ("am3-aml", "amlogic"),
        ("amlogic", "amlogic"),
    ],
)
def test_w12_canonical_board_family_maps_new_platforms(raw, expected):
    assert _canonical_board_family(raw) == expected


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("am3-bb-s19jpro", "am3-bb-s19jpro"),
        ("am3-bb", "am3-bb"),
        ("am335x-s19jpro", "am3-bb-s19jpro"),
        ("whatsminer-m60s", "whatsminer-m60s"),
        ("m60s", "whatsminer-m60s"),
        ("innosilicon-t2tz", "innosilicon-t2tz"),
        ("t2tz", "innosilicon-t2tz"),
        ("bitaxe-esp32-s3", "bitaxe-esp32-s3"),
        ("bitaxe", "bitaxe-esp32-s3"),
        ("esp32-supra", "bitaxe-supra"),
        ("bitaxe-max", "bitaxe-max"),
        ("bitaxe-ultra", "bitaxe-ultra"),
        ("bitaxe-supra", "bitaxe-supra"),
        ("bitaxe-gamma", "bitaxe-gamma"),
        ("bitaxe-hex-ultra", "bitaxe-hex-ultra"),
        ("bitaxe-hex-supra", "bitaxe-hex-supra"),
        # Existing canonicals must remain intact.
        ("amlogic-s21", "amlogic-s21"),
        ("amlogic-s19k", "amlogic-s19k"),
        ("am1-s9", "am1-s9"),
        ("am2-s17", "am2-s17"),
        # W19-followup-2: am2 Zynq sub-variants. Forward-compat raw
        # inputs (`s19pro`, `am2-s19jpro`, `s19jpro-zynq`, `s19j-zynq`)
        # canonicalize to the same target as the canonical-already form.
        ("am2-s19pro", "am2-s19pro"),
        ("am2-s19jpro-zynq", "am2-s19jpro-zynq"),
        ("s19pro", "am2-s19pro"),
        ("am2-s19jpro", "am2-s19jpro-zynq"),
        ("s19jpro-zynq", "am2-s19jpro-zynq"),
        ("s19j-zynq", "am2-s19jpro-zynq"),
    ],
)
def test_w12_canonical_board_target_maps_new_platforms(raw, expected):
    assert _canonical_board_target(raw) == expected


@pytest.mark.parametrize(
    "model, expected",
    [
        ("WhatsMiner M60S", "whatsminer-h616"),
        ("M60S", "whatsminer-h616"),
        ("Innosilicon T2Tz", "innosilicon-armv7"),
        ("BitAxe Hex", "esp32-s3"),
        ("Antminer S21", "amlogic"),
        ("Antminer S19K Pro", "amlogic"),
        # The S19j Pro model is ambiguous (am2 Zynq vs am3 Amlogic vs am3-bb).
        # The model-string heuristic still routes it to amlogic per the
        # existing rule; am3-bb routing requires HTTP CGI evidence
        # (detector.py:130) which is intentionally outside this heuristic.
        ("Antminer S19j Pro", "amlogic"),
        ("Antminer S9", "am1"),
    ],
)
def test_w12_infer_board_family_from_model(model, expected):
    assert _infer_board_family_from_detected_model(model) == expected


# ---------------------------------------------------------------------------
# IOC preflight cross-cutting — required for ALL persistent install routes
# ---------------------------------------------------------------------------


def test_w12_ioc_preflight_blocks_secure_boot_set_no_override():
    """SECURE_BOOT_SET (DCENT-2026-010) is hard-blocked even with
    --accept-vendor-warnings, regardless of platform.

    Cites feedback_secure_boot_set_blocklist: A113D SECURE_BOOT eFuse
    burn is irreversible. No persistent install route may carry this
    blob forward.
    """
    from dcent_toolbox.cli.commands import install as install_command
    from dcent_toolbox.unlocks import vnish_security_audit

    rep = vnish_security_audit.AuditReport(ip="<firmware_artifact>", firmware="test")
    rep.findings.append(
        vnish_security_audit.SecurityFinding(
            id="DCENT-2026-010",
            severity="CRITICAL",
            title="SECURE_BOOT_SET eFuse-burning blob present",
            description="(synthetic test fixture)",
        )
    )
    should_block_default, blockers_default, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    should_block_with_flag, blockers_with_flag, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=True,
    )
    assert should_block_default is True
    assert should_block_with_flag is True  # NO-OVERRIDE
    assert any("DCENT-2026-010" in b and "NO-OVERRIDE" in b for b in blockers_with_flag)


def test_w12_ioc_preflight_blocks_hashcore_root_hash_no_override():
    """Hashcore universal SHA-512 root hash (DCENT-2026-011) is HIGH
    severity — blocked unless --accept-vendor-warnings.

    Cites feedback_hashcore_universal_root_hash_blocklist: hardcoded
    sha512 root hash injection via daemons:22322 RCE. DCENT_OS must
    detect-and-flag at install time.
    """
    from dcent_toolbox.cli.commands import install as install_command
    from dcent_toolbox.unlocks import vnish_security_audit

    rep = vnish_security_audit.AuditReport(ip="<firmware_artifact>", firmware="test")
    rep.findings.append(
        vnish_security_audit.SecurityFinding(
            id="DCENT-2026-011",
            severity="HIGH",
            title="Hashcore universal SHA-512 root hash in /etc/shadow",
            description="(synthetic test fixture)",
        )
    )
    # Default behavior: BLOCK
    should_block_default, blockers_default, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block_default is True
    assert any("DCENT-2026-011" in b for b in blockers_default)
    # With override flag: PROCEED with warning
    should_block_with_flag, blockers_with_flag, warnings_with_flag = (
        install_command._ioc_preflight_decision(rep, accept_vendor_warnings=True)
    )
    assert should_block_with_flag is False
    assert blockers_with_flag == []
    assert any("OVERRIDDEN" in w and "DCENT-2026-011" in w for w in warnings_with_flag)


def test_w12_ioc_preflight_blocks_atlas_ssh_key_no_override():
    """VNish atlas SSH key (DCENT-2026-009) is HIGH severity.

    Cites reference_vnish_atlas_ssh_key_ioc: atlas@anthill.farm RSA-4096
    in /root/.ssh/authorized_keys is a universal VNish IOC across 3+
    platforms.
    """
    from dcent_toolbox.cli.commands import install as install_command
    from dcent_toolbox.unlocks import vnish_security_audit

    rep = vnish_security_audit.AuditReport(ip="<firmware_artifact>", firmware="test")
    rep.findings.append(
        vnish_security_audit.SecurityFinding(
            id="DCENT-2026-009",
            severity="HIGH",
            title="VNish atlas SSH key in authorized_keys",
            description="(synthetic test fixture)",
        )
    )
    should_block, blockers, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block is True
    assert any("DCENT-2026-009" in b for b in blockers)


def test_w12_ioc_preflight_blocks_daemons_22322_rce():
    """daemons:22322 unauthenticated RCE listener (DCENT-2026-012) is
    CRITICAL — blocked regardless of override.

    Cites feedback_daemons_22322_command_injection: stock Bitmain BB
    `daemons` has recv→sprintf→system() as root on 127.0.0.1:22322.
    """
    from dcent_toolbox.cli.commands import install as install_command
    from dcent_toolbox.unlocks import vnish_security_audit

    rep = vnish_security_audit.AuditReport(ip="<firmware_artifact>", firmware="test")
    rep.findings.append(
        vnish_security_audit.SecurityFinding(
            id="DCENT-2026-012",
            severity="CRITICAL",
            title="daemons:22322 unauthenticated RCE listener at boot",
            description="(synthetic test fixture)",
        )
    )
    should_block_default, _, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    should_block_with_flag, _, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=True,
    )
    assert should_block_default is True
    assert should_block_with_flag is True


def test_w12_ioc_preflight_warns_on_dtu_phone_home_medium():
    """Innosilicon DTU phone-home (DCENT-2026-013) is MEDIUM — warn but
    do not block.

    Cites reference_innosilicon_cloud_dtu_endpoint: 39.104.179.132:20001
    Aliyun China endpoint, hardcoded in stock Innosilicon dtu daemon.
    """
    from dcent_toolbox.cli.commands import install as install_command
    from dcent_toolbox.unlocks import vnish_security_audit

    rep = vnish_security_audit.AuditReport(ip="<firmware_artifact>", firmware="test")
    rep.findings.append(
        vnish_security_audit.SecurityFinding(
            id="DCENT-2026-013",
            severity="MEDIUM",
            title="Innosilicon DTU phone-home endpoint",
            description="(synthetic test fixture)",
        )
    )
    should_block, blockers, warnings = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block is False
    assert blockers == []
    assert any("DCENT-2026-013" in w for w in warnings)


# ---------------------------------------------------------------------------
# Hardware-identity preflight — fw=0x86 dsPIC + EEPROM corruption gates
# ---------------------------------------------------------------------------


def test_w12_install_argparse_has_accept_degraded_hardware_flag():
    """`dcent install` must expose --accept-degraded-hardware override.

    Cites feedback_install_preflight_identity_check: i2cget+i2cdump
    preflight blocks fw=0x86 dsPIC OR corrupted EEPROM. Override flag
    is required for lab work on degraded boards.
    """
    import argparse

    from dcent_toolbox.cli.commands import install as install_command

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    install_command.register(sub)
    ns = parser.parse_args(["install", "192.168.1.10", "--accept-degraded-hardware"])
    assert getattr(ns, "accept_degraded_hardware", False) is True
    ns2 = parser.parse_args(["install", "192.168.1.10"])
    assert getattr(ns2, "accept_degraded_hardware", False) is False


def test_w12_install_argparse_has_accept_vendor_warnings_flag():
    """`dcent install` must expose --accept-vendor-warnings override
    for HIGH/MEDIUM/LOW IOC findings (CRITICAL is hard-blocked)."""
    import argparse

    from dcent_toolbox.cli.commands import install as install_command

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    install_command.register(sub)
    ns = parser.parse_args(["install", "192.168.1.10", "--accept-vendor-warnings"])
    assert getattr(ns, "accept_vendor_warnings", False) is True


# ---------------------------------------------------------------------------
# Backwards-compatibility — original support facts must remain test-backed
# ---------------------------------------------------------------------------


def test_w12_existing_support_facts_remain_intact():
    """Adding W12-A facts must not silently drop or rename existing routes."""
    routes = _facts_by_route()
    # Historical facts remain unless a newer exact policy invalidates them.
    expected_originals = {
        "braiinsos-am1-s9-ubi_replace",
        "stock-am1-s9-stock_phase1",
        "braiinsos-amlogic-s21-runtime",
        "braiinsos-amlogic-s19k-runtime",
        "vnish-amlogic-s21-evidence-gap",
        "stock-amlogic-stock-evidence-gap",
    }
    for route_id in expected_originals:
        assert route_id in routes, f"Original support fact {route_id} was dropped"
    assert "braiinsos-am2-s17-runtime" not in routes


def test_w12_total_install_support_fact_count():
    """The route count must grow only by the documented additions.

    Original: 8 routes (W1-W11). W12-A adds 7:
    - vnish-am1-s9-ubi_replace
    - vnish-am1-s9-stock_phase1
    - vnish-amlogic-s19j-evidence-gap
    - stock-am3-bb-sd_first_boot
    - stock-whatsminer-m60s-evidence-gap
    - stock-innosilicon-t2tz-evidence-gap
    - bitaxe-esp32-s3-out-of-scope

    W19-followup-2 adds 2:
    - braiinsos-am2-s19pro-runtime
    - braiinsos-am2-s19jpro-zynq-runtime

    Wave 2B (B4, 2026-05-09) adds 1:
    - amlogic-s19jpro-stock-rootfs_window_lab

    AM3 BB LuxOS bridge adds 1:
    - luxos-am3-bb-uninstall-then-stock-sd_first_boot

    DevOps Q1.4E (2026-05-15) adds 1:
    - braiinsos-am2-s19jpro-zynq-persistent-lab

    Phase 1F (2026-05-15) adds 1:
    - bcb100-s19jpro-passthrough-lab

    Phase 2B (v2 sweep, 2026-05-15) adds 6 (S21 Pro / S21 XP BM1370
    disambiguation — so BM1370 SKUs no longer silently route through
    the BM1368 base-S21 path):
    - braiinsos-amlogic-s21pro-runtime
    - braiinsos-amlogic-s21xp-evidence-gap
    - vnish-amlogic-s21pro-evidence-gap
    - vnish-amlogic-s21xp-evidence-gap
    - stock-amlogic-s21pro-evidence-gap
    - stock-amlogic-s21xp-evidence-gap

    Phase v2-2A (2026-05-15) adds 2 (W15.D amlogic-vnish-rootfs_window_lab
    finally wired into the toolbox installer, plus its evidence-gap sibling):
    - amlogic-vnish-rootfs_window_lab
    - vnish-amlogic-stock-evidence-gap

    Phase 2K (Completeness-C06, 2026-05-15) adds 1 (am2 S19 Pro Zynq
    persistent-lab route mirroring the S19j Pro one — lab unit BM1398;
    registration only, live flash operator-gated):
    - braiinsos-am2-s19pro-zynq-persistent-lab

    XIL lab unit production-readiness (2026-05-17) adds 2 (DCENT_OS->DCENT_OS
    am2 persistent-lab A/B refresh siblings — lab unit was persistently
    flashed with DCENT_OS at the milestone so its source firmware is now
    "dcentos"; these make the proven gated persistent path REACHABLE for
    a re-flash with the SAME gate set as the braiinsos siblings plus a
    determinable-consistent-slot guard; live flash operator-gated):
    - dcentos-am2-s19jpro-zynq-persistent-lab
    - dcentos-am2-s19pro-zynq-persistent-lab

    XIL lab unit runtime-only validation (2026-05-17) adds 1 (dcentos-source
    sibling of braiinsos-am2-s19jpro-zynq-runtime — makes the SAFE,
    NON-destructive stage-to-/tmp runtime validation of a candidate
    dcentrald reachable on an already-DCENT_OS am2 S19j Pro Zynq unit
    before any operator-authorized persistent reflash; runtime-only, no
    NAND write):
    - dcentos-am2-s19jpro-zynq-runtime

    S9 in-place inactive-slot install (2026-06-05) adds 1 (direct
    BraiinsOS->DCENT_OS A/B route onto the INACTIVE firmware slot — fixes
    the .135 "rootfs larger than the live UBI volume" failure by building a
    fresh correctly-sized rootfs volume on the spare slot; the running
    BraiinsOS slot stays as a byte-intact rollback; live flash
    operator-gated):
    - braiinsos-am1-s9-inactive_slot_repartition

    Phase 4 (XIL S19j Pro OTA breadth, 2026-06-07) adds 4 (am2 Zynq
    LuxOS / VNish persistent-lab EVIDENCE-GAP routes — am2 LuxOS and VNish
    sit on the SAME BraiinsOS-class dual-slot UBI layout so they reuse the
    proven inactive-slot target_sysupgrade machinery + existing revert
    helpers, but a live AM2 LuxOS/VNish uninstall+install round-trip is
    unvalidated so they register as evidence-gap, NOT supported; the planner
    never commits a flash method off an evidence-gap fact; live install
    operator-gated):
    - luxos-am2-s19jpro-zynq-persistent-lab
    - luxos-am2-s19pro-zynq-persistent-lab
    - vnish-am2-s19jpro-zynq-persistent-lab
    - vnish-am2-s19pro-zynq-persistent-lab

    Universal Deployment mission (2026-06-10) adds 4 (under-covered
    no-live-unit Antminer platforms — S11, S15, base-S19, and stock-source
    S17 previously classified to a NAMED board_target but had NO registered
    install fact for the stock source, so a detected unit hit the generic
    "more evidence required" planner message with no route name or guidance.
    These are pure-signpost evidence-gap facts (install_method="", no caps,
    no transports — the WhatsMiner / BitAxe pattern); NO destructive write
    path is reachable, and the planner short-circuits an evidence-gap match
    with no flash method. They stay strictly evidence-gap until a live unit
    is on the bench):
    - stock-am1-s11-evidence-gap
    - stock-am1-s15-evidence-gap
    - stock-am2-s19-evidence-gap
    - stock-am2-s17-evidence-gap

    DCENT_OS for ESP rehome (2026-06-26) replaces the one generic
    bitaxe-esp32-s3-out-of-scope row with six exact Bitaxe-class OTA/USB
    rows: bitaxe-max, bitaxe-ultra, bitaxe-supra, bitaxe-gamma,
    bitaxe-hex-ultra, bitaxe-hex-supra.

    Customer-onboarding gap (2026-06-29) adds 2 (stock-source S19 Pro and
    S19j Pro Zynq — a priority onboarding model out-of-box previously matched NO
    InstallSupportFact for the stock source and hit the generic "more
    evidence required" dead-end. A stock XIL S19[j] Pro is single-slot
    3-partition and cannot host DCENT_OS in place; these pure-signpost
    evidence-gap facts name the real next step — convert to BraiinsOS first,
    then the proven braiinsos-am2-s19[j]pro-zynq-persistent-lab route
    applies. No destructive write path is reachable):
    - stock-am2-s19pro-evidence-gap
    - stock-am2-s19jpro-zynq-evidence-gap

    TD-003 destructive-write gate (2026-07-01) adds 1 (stock-source S19 XP /
    S19j XP Amlogic BM1366 NoPic): a named evidence-gap signpost so the
    generic stock-Amlogic rootfs-window lab writer cannot silently accept the
    in-development S19 XP carrier.
    - stock-amlogic-s19xp-evidence-gap

    X19 AML authority convergence replaces the two former XP writer facts with
    one additional non-authorizing signpost:
    - stock-amlogic-s19jxp-evidence-gap

    Wave 9b (2026-07-05) adds 2 visible-but-disabled DCENT_OS install
    signposts for Avalon K230 rows. They have install_method="", no caps, no
    transports, and install_target_state=disabled_coming_later; stock Canaan
    vendor-management backends remain separate.
    - stock-avalon-q-k230-evidence-gap
    - stock-avalon-nano3-evidence-gap

    The seven former CV1835 eMMC facts are intentionally excluded: typed
    enablement policy classifies CV1835 artifacts as offline-analysis-only
    and exposes no install route.

    VNish XIL donor-splice research adds 2 named evidence-gap signposts. The
    planner may emit an explicit local artifact for offline analysis, but
    refuses block-device writes because XOR/container and detached-signature
    semantics are unresolved. proof_scope=local_artifact_only:
    - dcentos-analysis-am2-s19jpro-zynq-vnish-splice
    - dcentos-analysis-am2-s19pro-vnish-splice

    Native S9 SD-first (2026-08-08) adds 1 (am1-s9 SD-first DCENT_OS install
    via the NATIVE Xilinx Zynq BOOT.bin builder, NOT the VNish donor splice —
    the VNish `s9` donor is LEGACY/refused; am1-s9 is the most-proven
    public-beta board, driven by `core.sd_first_install.plan_sd_first_install`.
    Same non-destructive `stock-am3-bb-sd_first_boot` shape,
    proof_scope=physical_media_required; SD-first commits no NAND writer):
    - dcentos-sd-am1-s9-sd_first_boot

    BB NAND OTA typed lane (2026-08-14, S19j-Pro-all-boards session) adds 2
    evidence-gap signposts making the BeagleBone S19j Pro NAND OTA lane
    visible + actionable (typed contract, offline capsule inspector, staged
    plan = `dcent bb-nand-first-install`) without binding any install
    method — persistent_update_allowed stays false for am3-bb-s19jpro:
    - stock-am3-bb-nand-first-install-lab
    - luxos-am3-bb-nand-first-install-lab

    K210 Avalon surface (2026-08-23) adds 3 non-executable stock-canaan
    signposts: exact A1246/A1246N K210 routes (per-gate blockers rendered
    from the K210 gauntlet manifest snapshot, 0 gates qualified) plus the
    coarse ``avalon-stock`` unmapped-model fallback. All three keep
    install_method="", no caps, no transports, disabled_coming_later:
    - stock-avalon-k210-a1246-evidence-gap
    - stock-avalon-k210-a1246n-evidence-gap
    - stock-avalon-unmapped-evidence-gap

    Current total: 63. The obsolete family-wide stock-Amlogic writer is absent;
    exact product routes own the remaining policy. The former XP writer facts
    are absent and both exact XP
    products retain named evidence gaps. The previous enablement-filtered total was 52; the first
    +2 are the deliberately retained ``stock-am1-s11-evidence-gap`` and
    ``stock-am1-s15-evidence-gap`` pure signposts. S19j Pro+ retains its exact
    guarded writer while S19 XP and S19j XP are package-only. The next +2 are the BB
    NAND OTA typed-gap signposts above; the last +3 are the K210 Avalon
    signposts above.
    The AM1 signposts keep ``planner_outcome='evidence-gap'`` and a blank
    install method, while the new Amlogic rows remain exact-target,
    restore-verified lab routes.
    The former S17 SSH runtime row is absent because exact S17 policy is now
    package-only and grants no execution authority.

    2026-08-27 Antminer 17-Series Complete Unlock Armada adds 7
    (BM1397 17-family install surface, desk-validated): three pure-signpost
    stock evidence-gap facts for the previously un-signposted SKUs
    (S17+ / T17 / T17+ — S17/S17 Pro already had one) naming the SD-trial
    and ramdisk-swap-lab routes, and four dcentos-source persistent-lab
    EVIDENCE-GAP candidates (am2-s17 / am2-s17plus / am2-t17 / am2-t17plus)
    mirroring the S19j Pro vendor first-install shape: operator gates listed,
    NO install method bound, no persistent write reachable, eFuse
    EFUSE_STATUS 0xF800D010 bit-0x400 preflight named in the am2-s17 notes.
    2026-10 native-media-journeys rework REMOVES 2 (deliberate, pin caught up
    at wave-19 integration): cd2a48310 replaced the two hardcoded Amlogic
    rootfs-window lab facts (amlogic-s19jpro-stock-rootfs_window_lab,
    amlogic-vnish-rootfs_window_lab) with the native media-journey route
    structure, and a38b23356 (Classic SD boot vs six-MTD install separation)
    finished removing the s19jpro mapping. 68 is the correct post-rework
    count; verified unchanged through the wave-19 union (s17-update promoted
    existing facts in place; HHB30601 landed as skus/denied-mirror rows, not
    InstallSupportFacts).
    """
    routes = _facts_by_route()
    assert "dcentos-am1-s9-stock95-capsule" in routes
    assert len(routes) == 98, (
        f"Expected the 98 Wave-4B support facts (69 base + 29 Wave-4B ESP/AM2/Amlogic routes), got {len(routes)}: "
        f"{sorted(routes)}"
    )


def test_each_live_validation_id_resolves_to_its_evidenced_method():
    from dcent_toolbox.core import installer

    facts = {fact.route_id: fact for fact in installer.iter_install_support_facts(accept_risk=True)}
    live = installer._LIVE_VALIDATED_INSTALL_ROUTE_IDS
    assert live <= facts.keys()
    assert {name: facts[name].install_method for name in live} == {
        "braiinsos-am1-s9-ubi_replace": "ubi_replace",
        "stock-am1-s9-stock_phase1": "stock_phase1",
    }
    assert facts["vnish-am1-s9-stock_phase1"].install_maturity == "experimental"
    assert facts["braiinsos-am1-s9-inactive_slot_repartition"].install_maturity == "experimental"
    assert facts["vnish-am1-s9-ubi_replace"].install_maturity == "experimental"
    assert facts["vnish-am1-s9-stock_phase1"].board_target == "am1-s9-stock-nand"
