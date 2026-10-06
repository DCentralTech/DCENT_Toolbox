"""Tests for generated support matrix output."""

import argparse
import io
import json
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from rich.console import Console


def _require_monorepo_dcentos() -> Path:
    """Return the monorepo root, or skip when this is not the development
    monorepo (a standalone/public export has no sibling dcentos/).

    These cross-project doc-mirror assertions read sibling
    dcentos/ files and the monorepo-only the project docs; they are
    meaningful only inside the development monorepo.
    """
    here = Path(__file__).resolve()
    repo_root = here.parents[3]
    # Treat this as the dev monorepo only when BOTH the sibling firmware tree
    # exists AND this very test file sits at the canonical monorepo location
    # tests/. A standalone/public export skips — even
    # one unpacked *inside* another monorepo checkout (e.g. the committed
    # ``public-releases/`` mirror), where ``parents[3]`` would otherwise climb
    # to the outer monorepo root and wrongly satisfy the sibling-exists check.
    # Build the sibling paths by segments (NOT a "dcentos" string
    # literal) so the public-export scrub — which rewrites that literal — can't
    # subvert this guard.
    canonical_self = repo_root / "projects" / "dcent-toolbox" / "tests" / here.name
    if not (repo_root / "projects" / "dcentos").exists() or canonical_self != here:
        pytest.skip("monorepo sibling DCENT_OS firmware tree not present (standalone checkout)")
    return repo_root

from dcent_toolbox.cli.commands import support as support_command
from dcent_toolbox.core.antminer_roadmap import build_antminer_roadmap_dict
from dcent_toolbox.core.flash_readiness import build_flash_readiness, build_flash_readiness_dict
from dcent_toolbox.core.support_matrix import build_support_matrix, build_support_matrix_dict


def test_build_support_matrix_emits_registered_backend_rows():
    rows = build_support_matrix()
    backend_rows = [row for row in rows if row.kind == "backend"]
    backend_ids = {row.backend_id for row in backend_rows}

    assert backend_ids == {
        "stock-antminer",
        "braiinsos",
        "luxos",
        "vnish",
        "dcentos",
        "bitaxe",
        "whatsminer",
        # W7/W8: Canaan/Avalon is now a registered, test-backed backend.
        "canaan",
    }


def test_build_support_matrix_emits_only_test_backed_install_rows():
    rows = build_support_matrix()
    install_rows = [row for row in rows if row.kind == "install"]
    route_ids = {row.route_id for row in install_rows}

    assert route_ids == {
        "braiinsos-am1-s9-ubi_replace",
        "braiinsos-am1-s9-inactive_slot_repartition",
        "stock-am1-s9-stock_phase1",
        "braiinsos-amlogic-s21-runtime",
        "braiinsos-amlogic-s19k-runtime",
        "vnish-am1-s9-ubi_replace",
        "vnish-am1-s9-stock_phase1",
        "vnish-amlogic-s21-evidence-gap",
        "vnish-amlogic-s19j-evidence-gap",
        "stock-amlogic-stock-evidence-gap",
        "stock-am3-bb-sd_first_boot",
        "luxos-am3-bb-uninstall-then-stock-sd_first_boot",
        # Exact BB NAND first-install evidence-gap signposts. Both have an empty
        # install_method and publish no executable writer authority.
        "stock-am3-bb-nand-first-install-lab",
        "luxos-am3-bb-nand-first-install-lab",
        # VNish XIL donor-splice research signposts. These may emit an explicit
        # local artifact for offline analysis, but unresolved XOR/container and
        # signature semantics keep every block-device/install claim refused.
        "dcentos-analysis-am2-s19jpro-zynq-vnish-splice",
        "dcentos-analysis-am2-s19pro-vnish-splice",
        # Native S9 SD-first (2026-08-08): am1-s9 SD-first DCENT_OS install via
        # the NATIVE Xilinx Zynq BOOT.bin builder (unlocks.sd_card_builder), NOT
        # the VNish donor splice — the VNish `s9` donor is LEGACY/refused. Driven
        # by core.sd_first_install.plan_sd_first_install. Same non-destructive
        # stock-am3-bb-sd_first_boot shape; proof_scope=physical_media_required;
        # SD-first commits no NAND writer; JP4 boot-mode jumper required.
        "dcentos-sd-am1-s9-sd_first_boot",
        # Universal Deployment mission (2026-06-10): under-covered no-live-unit
        # Antminer platforms — pure-signpost evidence-gap facts so a detected
        # S11/S15/base-S19/stock-S17 resolves to a NAMED route (no destructive
        # write path reachable) instead of the generic planner fall-through.
        "stock-am1-s11-evidence-gap",
        # A registered Denied BoardDesc may retain this *pure signpost* because
        # planner_outcome=evidence-gap + install_method="" grants no runtime or
        # write authority. The narrower filter still removes BCB100's runtime
        # passthrough lane and every executable writer on a denied target.
        "stock-am1-s15-evidence-gap",
        "stock-am2-s19-evidence-gap",
        "stock-am2-s17-evidence-gap",
        # S17/T17 generation: exact target signposts plus guarded DCENT_OS
        # persistent-lab registrations. These rows are deliberately pinned so
        # expanding family coverage cannot silently collapse to base S17.
        "stock-am2-s17plus-evidence-gap",
        "stock-am2-t17-evidence-gap",
        "stock-am2-t17plus-evidence-gap",
        "dcentos-am2-s17-persistent-lab",
        "dcentos-am2-s17plus-persistent-lab",
        "dcentos-am2-t17-persistent-lab",
        "dcentos-am2-t17plus-persistent-lab",
        # Customer-onboarding gap (2026-06-29): the priority model out-of-box —
        # a STOCK S19 Pro / S19j Pro Zynq — previously matched no fact and hit
        # the generic dead-end. These pure-signpost facts retain the
        # authenticated first-install capsule evidence gap. Single-slot stock
        # Zynq cannot host DCENT_OS in place; no write path is reachable.
        "stock-am2-s19pro-evidence-gap",
        "stock-am2-s19jpro-zynq-evidence-gap",
        "stock-whatsminer-m60s-evidence-gap",
        "stock-avalon-q-k230-evidence-gap",
        "stock-avalon-nano3-evidence-gap",
        # K210 Avalon surface (2026-08-23): exact A1246/A1246N stock-canaan
        # signposts + the coarse avalon-stock unmapped-model fallback. All
        # non-executable (install_method="", no caps, no transports).
        "stock-avalon-k210-a1246-evidence-gap",
        "stock-avalon-k210-a1246n-evidence-gap",
        "stock-avalon-unmapped-evidence-gap",
        "stock-innosilicon-t2tz-evidence-gap",
        "dcentos-esp-bitaxe-max-ota-usb",
        "dcentos-esp-bitaxe-ultra-ota-usb",
        "dcentos-esp-bitaxe-supra-ota-usb",
        "dcentos-esp-bitaxe-gamma-ota-usb",
        "dcentos-esp-bitaxe-hex-ultra-ota-usb",
        "dcentos-esp-bitaxe-hex-supra-ota-usb",
        # W19-followup-2: am2 Zynq sub-variants (S19 Pro BM1398, S19j Pro BM1362).
        "braiinsos-am2-s19pro-runtime",
        "braiinsos-am2-s19jpro-zynq-runtime",
        # Wave 2B (B4, 2026-05-09): S19j Pro Amlogic rootfs-window lab route.
        "amlogic-s19jpro-stock-rootfs_window_lab",
        # DevOps Q1.4E (2026-05-15): am2 S19j Pro Zynq persistent-lab route.
        "braiinsos-am2-s19jpro-zynq-persistent-lab",
        # Phase 2K (Completeness-C06, 2026-05-15): am2 S19 Pro Zynq
        # persistent-lab route mirroring the S19j Pro one (lab unit`
        # BM1398; registration only, live flash operator-gated).
        "braiinsos-am2-s19pro-zynq-persistent-lab",
        # XIL lab unit production-readiness (2026-05-17): DCENT_OS->DCENT_OS
        # am2 persistent-lab A/B refresh siblings. lab unit was persistently
        # flashed with DCENT_OS at the milestone so its source firmware
        # is now "dcentos" — these make the proven gated persistent path
        # REACHABLE for a re-flash (same gate set as the braiinsos
        # siblings + a determinable-consistent-slot guard; live flash
        # operator-gated).
        "dcentos-am2-s19jpro-zynq-persistent-lab",
        "dcentos-am2-s19pro-zynq-persistent-lab",
        # XIL lab unit runtime-only validation (2026-05-17): dcentos-source
        # sibling of braiinsos-am2-s19jpro-zynq-runtime. Makes the SAFE,
        # NON-destructive (stage-to-/tmp, NO NAND write) runtime
        # validation of a candidate dcentrald reachable on an
        # already-DCENT_OS am2 S19j Pro Zynq unit before any
        # operator-authorized persistent reflash.
        "dcentos-am2-s19jpro-zynq-runtime",
        # Phase 1F (2026-05-15): BCB100 STM32MP15 passthrough lab route.
        # REMOVED 2026-08-02 — DCENT_OS registered `bcb100-s19jpro` as an
        # all-`Denied` `BoardDesc` row, so `iter_install_support_facts` no
        # longer publishes an install lane for it and the support matrix
        # correctly has no row. Correct absence is pinned by
        # `tests/test_install_bcb100_routes.py::
        # test_phase1f_bcb100_install_lane_is_denied_by_typed_policy`.
        # Do NOT re-add it here to make this set match.
        # Phase 2B (v2 sweep, 2026-05-15): S21 Pro / S21 XP BM1370
        # disambiguation — six new facts so BM1370 SKUs no longer
        # silently route through the BM1368 base-S21 path. See
        # `internal development notes
        # axis-toolbox.md` §3 BM1370 routing gap.
        "braiinsos-amlogic-s21pro-runtime",
        "braiinsos-amlogic-s21xp-evidence-gap",
        "vnish-amlogic-s21pro-evidence-gap",
        "vnish-amlogic-s21xp-evidence-gap",
        "stock-amlogic-s21pro-evidence-gap",
        "stock-amlogic-s21xp-evidence-gap",
            # X19 AML package targets resolve only to named evidence gaps; no
            # rootfs-window writer survives the typed package-only policy.
            "stock-amlogic-s19xp-evidence-gap",
            "stock-amlogic-s19jxp-evidence-gap",
            # 2026-08-09 exact S19j Pro+ Amlogic promotion: distinct
            # am3-s19jproplus package and guarded rootfs-window lab route.
            "amlogic-s19jproplus-stock-rootfs_window_lab",
            # 2026-08-09 exact Amlogic package-ready route surface: expose the
            # remaining package-backed lab routes instead of forcing operators
            # through the historical generic stock-Amlogic fallback.
            "amlogic-s19k-stock-rootfs_window_lab",
            "amlogic-s21-stock-rootfs_window_lab",
            "amlogic-s21pro-stock-rootfs_window_lab",
            "amlogic-t21-stock-evidence-gap",
            # Phase v2-2A (2026-05-15): W15.D VNish-on-Amlogic rootfs-window
        # lab route + its evidence-gap sibling (the classifier maps a
        # VNish-AML S19j Pro to board_target=amlogic-stock because VNish
        # preserves Bitmain's canonical 7-partition NAND layout).
        "amlogic-vnish-rootfs_window_lab",
        "vnish-amlogic-stock-evidence-gap",
        # Phase 4 (XIL S19j Pro OTA breadth, 2026-06-07): am2 Zynq LuxOS /
        # VNish persistent-lab EVIDENCE-GAP routes. am2 LuxOS and VNish sit
        # on the SAME BraiinsOS-class dual-slot UBI layout, so they reuse the
        # proven inactive-slot target_sysupgrade machinery + existing revert
        # helpers (LuxOS /uninstall.sh, VNish remove_firmware / REST
        # firmware/remove), but a live AM2 LuxOS/VNish uninstall+install
        # round-trip is unvalidated (revert helpers proven on AM3-BB only) so
        # they register evidence-gap, NOT supported — the planner never
        # commits a flash method off an evidence-gap fact; live install
        # operator-gated. Stock-am2 S19[j] Pro is single-slot 3-partition and
        # cannot host DCENT_OS in place; it now resolves to the named
        # stock-am2-s19[j]pro evidence-gap signpost (above) whose next step is
        # "convert to BraiinsOS first", rather than a generic dead-end.
        "luxos-am2-s19jpro-zynq-persistent-lab",
        "luxos-am2-s19pro-zynq-persistent-lab",
        "vnish-am2-s19jpro-zynq-persistent-lab",
        "vnish-am2-s19pro-zynq-persistent-lab",
    }


def test_build_support_matrix_dict_is_deterministic():
    data = build_support_matrix_dict()

    assert data["schema_version"] == 2
    assert data["rows"] == sorted(
        data["rows"],
        key=lambda row: (
            row["kind"],
            row["firmware"],
            row["board_family"],
            row["board_target"],
            row["route_id"],
            row["backend_id"],
        ),
    )


def test_build_support_matrix_does_not_emit_unregistered_or_unproven_rows():
    rows = build_support_matrix_dict()["rows"]
    backend_firmwares = {row["firmware"] for row in rows if row["kind"] == "backend"}
    install_routes = {row["route_id"] for row in rows if row["kind"] == "install"}

    assert "luxos" in backend_firmwares
    # W7/W8: Canaan/Avalon is now a registered, test-backed backend, so it is
    # truthfully listed; only genuinely unregistered firmwares stay absent.
    assert "stock_canaan" in backend_firmwares
    assert "unknown" not in backend_firmwares
    assert "dcentos-am1-sysupgrade" not in install_routes
    assert "vnish-am1-ubi_create" not in install_routes


def test_build_support_matrix_notes_disclose_local_prerequisites():
    rows = build_support_matrix_dict()["rows"]
    stock_row = next(row for row in rows if row["route_id"] == "stock-am1-s9-stock_phase1")

    assert "--firmware" in stock_row["notes"]
    assert "Braiins SSH package" in stock_row["notes"]
    assert not any(row["route_id"] == "braiinsos-am2-s17-runtime" for row in rows)


def test_build_support_matrix_structured_prerequisites_and_scope():
    rows = build_support_matrix_dict()["rows"]
    stock_row = next(row for row in rows if row["route_id"] == "stock-am1-s9-stock_phase1")
    runtime_row = next(row for row in rows if row["route_id"] == "braiinsos-amlogic-s21-runtime")
    backend_row = next(row for row in rows if row["kind"] == "backend" and row["backend_id"] == "stock-antminer")

    assert stock_row["local_inputs"] == ["--firmware"]
    assert stock_row["bundled_dependencies"] == ["bundled-braiins-ssh-package"]
    assert runtime_row["local_inputs"] == ["--runtime-binary"]
    assert runtime_row["proof_scope"] == "exact_target"
    assert backend_row["proof_scope"] == "registry_metadata"


def test_support_table_renders_expected_columns():
    output = io.StringIO()
    console = Console(file=output, force_terminal=False, color_system=None, width=180)

    support_command._print_support_table(console)
    rendered = output.getvalue()

    assert "Kind" in rendered
    assert "Firmware" in rendered
    assert "Status" in rendered
    assert "Identifier" in rendered
    assert "stock-am1-s9-stock_phase1" in rendered
    assert "shipped-backend" in rendered


def test_support_csv_emits_expected_header_and_rows():
    csv_text = support_command._format_support_csv()

    assert "kind,firmware,backend_id,board_family,device_family,board_target,planner_outcome,route_id,install_method,is_dcent_os_install,install_target_state,install_availability,install_maturity,capabilities,transports,local_inputs,bundled_dependencies,proof_scope,notes,proof" in csv_text
    assert "backend,bitaxe,bitaxe" in csv_text
    assert "install,stock,,am1,antminer,am1-s9,supported,stock-am1-s9-stock_phase1,stock_phase1,true,enabled" in csv_text


def test_support_run_json_writes_parseable_stdout():
    output = io.StringIO()

    with redirect_stdout(output):
        support_command.run(argparse.Namespace(output_format="json"))

    data = json.loads(output.getvalue())
    assert data["schema_version"] == 2
    assert any(row["route_id"] == "stock-am1-s9-stock_phase1" for row in data["rows"])


def test_support_run_csv_writes_plain_stdout():
    output = io.StringIO()

    with redirect_stdout(output):
        support_command.run(argparse.Namespace(output_format="csv"))

    csv_text = output.getvalue()
    assert csv_text.startswith("kind,firmware,backend_id")
    assert "vnish-amlogic-s21-evidence-gap" in csv_text
    assert "stock-amlogic-stock-evidence-gap" in csv_text
    assert "amlogic-s19k-stock-rootfs_window_lab" in csv_text


def test_build_flash_readiness_covers_active_dcentos_lanes():
    from dcent_toolbox.core.am2_xilinx_held_media_census import (
        held_xilinx_media_profiles,
    )

    rows = build_flash_readiness()
    keys = {(row.model, row.control_board) for row in rows}

    expected = {
        ("Antminer S9", "Xilinx Zynq AM1"),
        ("Antminer S9i", "Xilinx Zynq AM1 / C5-class"),
        ("Antminer S9j", "Xilinx Zynq AM1 / C5-class"),
        # 2026-09-10 native C43 SD reconciliation: S9k resolves to the exact
        # Ctrl_C43 / XC7Z007S 256 MiB descriptor via _native_c43_sd_row, not
        # the old "exact production revision unresolved" placeholder.
        ("Antminer S9k", "Ctrl_C43 / XC7Z007S 256 MiB"),
        ("Antminer S9D / S9 Dual", "Xilinx Zynq AM1 / C5-class"),
        ("Antminer T9+", "Xilinx Zynq AM1 / C5-class"),
        ("Antminer S11", "Xilinx 7010 or Xilinx 7007"),
        ("Antminer S15", "Ctrl_C43 / XC7Z007SCLG225"),
        ("Antminer T15", "unresolved"),
        ("Antminer S9 SE", "Ctrl_C43 / XC7Z007S 256 MiB"),
        ("Bitaxe Max", "ESP32-S3 / BM1397"),
        ("Bitaxe Ultra", "ESP32-S3 / BM1366"),
        ("Bitaxe Supra", "ESP32-S3 / BM1368"),
        ("Bitaxe Gamma", "ESP32-S3 / BM1370"),
        ("Bitaxe Hex Ultra", "ESP32-S3 / 6x BM1366"),
        ("Bitaxe Hex Supra", "ESP32-S3 / 6x BM1368"),
        ("Antminer S17", "Xilinx Zynq AM2"),
        ("Antminer S17 Pro", "Xilinx Zynq AM2"),
        ("Antminer T17", "Xilinx Zynq AM2 (exact target profile)"),
        ("Antminer S19", "Xilinx Zynq AM2 (base S19 evidence gap)"),
        ("Antminer S19 Pro", "Xilinx Zynq AM2"),
        ("Antminer S19j Pro", "Xilinx Zynq AM2"),
        ("Antminer S19j", "Xilinx Zynq AM2 (exact target profile)"),
        ("Antminer S19 XP", "Xilinx Zynq AM2 (exact target profile)"),
        ("Antminer T19", "Xilinx Zynq AM2 (exact target profile)"),
        ("Antminer T19", "Cvitek CV1835"),
        ("Antminer S19 88T", "AM335x BeagleBone BB"),
        ("Antminer S19j", "AM335x BeagleBone BB"),
        ("Antminer S19j Pro", "AM335x BeagleBone BB"),
        ("Antminer S19j Pro", "Amlogic A113D / AMLCtrl"),
        ("Antminer S19j Pro", "Cvitek CV1835"),
        ("Antminer S19 XP", "Amlogic A113D / AMLCtrl"),
        ("Antminer S19j XP", "Amlogic A113D / AMLCtrl"),
        ("Antminer S19j Pro+", "Amlogic A113D / AMLCtrl"),
        ("Antminer S19 XP", "Cvitek CV1835"),
        ("Antminer S19k Pro", "Amlogic A113D / AMLCtrl"),
        ("Antminer S19k Pro", "Cvitek CV1835"),
        ("Antminer S21", "Amlogic A113D"),
        ("Antminer S21 Pro", "Amlogic A113D / AMLCtrl"),
        ("Antminer S21 XP", "Amlogic A113D / AMLCtrl"),
        ("Antminer T21", "Amlogic A113D / AMLCtrl"),
        ("Antminer T21", "Xilinx Zynq AM2 (exact target profile)"),
        ("Antminer T21", "Cvitek CV1835"),
        ("Antminer S21", "Cvitek CV1835"),
        ("Antminer S21 Hydro", "Xilinx Zynq AM2 (exact target profile)"),
        # F-7 (Sweep-v3 PR-084): BCB100 was previously omitted entirely
        # from the readiness matrix; it is now an honest (blocked) row.
        (
            "Antminer S19 family (BCB100 control board)",
            "Braiins BCB100 / STM32MP157",
        ),
    }
    from dcent_toolbox.core.am2_xilinx_recovery import (
        AM2_XILINX_RECOVERY_PROFILES,
    )

    expected.update(
        (
            profile.model,
            (
                "Xilinx Zynq AM2 (exact target profile)"
                if profile.board_target in AM2_XILINX_RECOVERY_PROFILES
                else "Xilinx Zynq AM2 (held-media evidence only)"
            ),
        )
        for profile in held_xilinx_media_profiles()
    )
    assert keys == expected


def test_flash_readiness_keeps_only_s9_as_ready_for_persistent_flash():
    data = build_flash_readiness_dict()
    rows = data["rows"]

    ready = [row for row in rows if row["verdict"] == "ready"]
    assert ready == []
    s9 = next(row for row in rows if row["board_target"] == "am1-s9")
    assert s9["verdict"] == "route-ready-capstone-gated"
    assert s9["public_install_state"] == "route-ready-public-artifact-live-capstone-gated"
    assert "braiinsos-am1-s9-inactive_slot_repartition" in s9["toolbox_routes"]
    assert s9["artifacts"] == [
        "dcentos/output/beta-xil-20260617/DCENTOS_XIL1_S9_beta20260617.tar"
    ]
    assert "live-install capstone" in ";".join(s9["blockers"])
    assert any("sdcard install --board-target am1-s9" in c for c in s9["sdcard_commands"])
    assert not any("sd_nand_install.sh" in c for c in s9["sdcard_commands"])
    assert "zero-mutation compatibility stub" in ";".join(s9["next_steps"])

    for target in ("am1-s9i", "am1-s9j", "am1-s9d", "am1-t9plus"):
        sibling = next(row for row in rows if row["board_target"] == target)
        assert sibling["toolbox_state"] == "experimental-host-artifact-builder"
        assert sibling["sdcard_state"] == (
            "experimental-image-and-guarded-media-writer-ready"
        )
        assert sibling["toolbox_routes"] == []
        assert any("sdcard am1-artifact" in c for c in sibling["sdcard_commands"])
        assert any("sdcard write" in c for c in sibling["sdcard_commands"])
        assert sibling["toolbox_install_class"] == (
            "Experimental installable with explicit acknowledgement"
        )
        assert sibling["verdict"] == "experimental-removable-boot-route-ready"
        assert sibling["public_install_state"] == "experimental-installable-unwitnessed"

    for target in ("am1-s11", "am1-s15", "am1-t15"):
        sibling = next(row for row in rows if row["board_target"] == target)
        assert sibling["toolbox_state"] == (
            "experimental-host-artifact-builder-untrusted-source"
        )
        assert sibling["sdcard_state"] == (
            "typed-bundle-host-image-builder-media-write-denied"
        )
        assert sibling["artifacts"]
        assert sibling["toolbox_install_class"] == (
            "No raw-media or persistent install authority"
        )
        assert any(f"am1-sibling-evidence {target}" in c for c in sibling["sdcard_commands"])
        assert any("sdcard am1-sibling-artifact" in c for c in sibling["sdcard_commands"])

    s19 = next(row for row in rows if row["model"] == "Antminer S19")
    assert s19["toolbox_state"] == "evidence-gap-plus-exact-vendor-codec-analysis"
    assert s19["board_target"] == "am2-s19"
    assert "stock-am2-s19-evidence-gap" in s19["toolbox_routes"]
    assert s19["sdcard_state"] == (
        "exact-xilinx-codec-verified-no-dcent-build-target"
    )
    assert not any("sdcard xilinx-dcent" in c for c in s19["sdcard_commands"])
    assert any("recovery xilinx am2-xil-s19" in c for c in s19["sdcard_commands"])
    assert "Plain S19 must not be inferred" in ";".join(s19["blockers"])

    s17 = next(row for row in rows if row["model"] == "Antminer S17")
    assert s17["board_target"] == "am2-s17"
    assert s17["toolbox_state"] == (
        "package-only-host-artifact-plus-exact-recovery-analysis"
    )
    assert s17["toolbox_routes"] == ["stock-am2-s17-evidence-gap"]
    assert s17["toolbox_install_class"] == "No runtime or persistent install authority"
    assert s17["sdcard_state"] == "exact-loose-files-verified-first-stage-missing"
    assert any("recovery xilinx am2-xil-s17" in c for c in s17["sdcard_commands"])

    s17pro = next(row for row in rows if row["model"] == "Antminer S17 Pro")
    assert s17pro["board_target"] == "am2-s17p"
    assert s17pro["toolbox_state"] == "experimental-sd-builder"
    assert s17pro["toolbox_routes"] == []
    assert s17pro["sdcard_state"] == "builder-implemented-boot-unproven"
    assert any(
        "am2-build --board-target am2-s17p" in c
        for c in s17pro["sdcard_commands"]
    )
    assert s17pro["artifacts"] == [
        "expected build output: dcentos/output/dcentos-s17p-sd.img"
    ]

    s19pro = next(row for row in rows if row["board_target"] == "am2-s19pro")
    assert s19pro["toolbox_state"] == "runtime-lab-only"
    assert "dcentos-am2-s19pro-zynq-persistent-lab" in s19pro["toolbox_routes"]

    s19jpro = next(row for row in rows if row["board_target"] == "am2-s19jpro-zynq")
    assert s19jpro["toolbox_state"] == "self-update-lab-gated"
    assert "vendor-first-install-evidence-gap" in s19jpro["public_install_state"]
    assert s19jpro["verdict"] == "lab-gated"
    assert s19jpro["sdcard_state"] == "artifact-generated-signature-untrusted-boot-blocked"
    assert (
        "dcentos/output/beta-xil-20260617/DCENTOS_XIL3_S19jPro_beta20260617.tar"
        in s19jpro["artifacts"]
    )
    assert any("am2-s19jpro-sd-recovery" in a for a in s19jpro["artifacts"])
    assert "dcentos-am2-s19jpro-zynq-runtime" in s19jpro["toolbox_routes"]
    assert "dcentos-am2-s19jpro-zynq-persistent-lab" in s19jpro["toolbox_routes"]
    # Host SD construction is artifact-only until target boot trust is proven.
    assert s19jpro.get("sd_boot_class") == "Artifact generation only; operator boot unauthorized"

    esp = [row for row in rows if row["board_family"] == "esp32-s3"]
    assert [row["board_target"] for row in esp] == [
        "bitaxe-max",
        "bitaxe-ultra",
        "bitaxe-supra",
        "bitaxe-gamma",
        "bitaxe-hex-ultra",
        "bitaxe-hex-supra",
    ]
    assert all(row["toolbox_state"] == "ota-usb-supported" for row in esp)
    assert all(row["verdict"] == "upload-supported-boot-pending" for row in esp)
    gamma = next(row for row in esp if row["board_target"] == "bitaxe-gamma")
    assert "Legacy BM1370 lab evidence" in ";".join(gamma["next_steps"])
    assert "not a public install target" in ";".join(gamma["next_steps"])

    bb = next(row for row in rows if row["board_target"] == "am3-bb-s19jpro")
    assert bb["toolbox_state"] == "sd-first-experimental-lab-only"
    assert bb["sdcard_state"] == "experimental-builder-ready-cold-boot-pending"
    assert bb["verdict"] == "experimental-cold-boot-witness-pending"
    assert any("--accept-lab-only-external-media" in c for c in bb["sdcard_commands"])
    assert "not cold-booted" in ";".join(bb["blockers"])

    aml = next(row for row in rows if row["board_target"] == "amlogic-s19j")
    # F-7 (Sweep-v3 PR-084): was "not-supported-stock-amlctrl" — that
    # label conflated "structurally impossible" with "not done". Amlogic
    # SDC-burn is AES-signed by per-SoC OTP, so an SD rail can never
    # exist: the canonical state is now `structural-na`.
    assert aml["sdcard_state"] == "structural-na"
    # 2026-09-10 native-journeys reconciliation: the generic Amlogic
    # rootfs-window lab routes were retired from this row. The exact
    # am3-s19jpro-aml recipe resolves to package-only + named VNish
    # evidence-gap signposts; no rootfs-window writer is advertised.
    assert "amlogic-s19jpro-stock-rootfs_window_lab" not in aml["toolbox_routes"]
    assert "amlogic-vnish-rootfs_window_lab" not in aml["toolbox_routes"]
    assert "stock-amlogic-stock-rootfs_window_lab" not in aml["toolbox_routes"]
    assert aml["toolbox_state"] == "package-only-install-denied"
    assert aml["verdict"] == "package-only"
    assert "vnish-amlogic-s19j-evidence-gap" in aml["toolbox_routes"]
    assert "vnish-amlogic-stock-evidence-gap" in aml["toolbox_routes"]

    cv = next(row for row in rows if row["board_target"] == "cv1835-s19jpro")
    assert cv["toolbox_state"] == "candidate-plus-external-janitor-experimental"
    assert cv["toolbox_routes"] == []
    assert "dcentos-offline-analysis-cv1835-s19jpro.tar" in cv["artifacts"]
    assert "never starts the staged DCENT candidate" in ";".join(cv["blockers"])
    assert "hash-pinned vendor-overlay helper" in ";".join(cv["blockers"])
    assert "NOT_IMPLEMENTED" in ";".join(cv["blockers"])
    assert cv["verdict"] == "experimental-candidate-and-vendor-reinjection"
    assert any("cv1835-runtime reinject" in step for step in cv["next_steps"])

    s19xp = next(row for row in rows if row["board_target"] == "amlogic-s19xp")
    assert s19xp["toolbox_state"] == "package-only-install-denied"
    assert s19xp["verdict"] == "package-only"
    assert s19xp["artifacts"] == [
        "expected build output: dcentos/output/dcentos-sysupgrade-am3-s19xp.tar",
    ]
    assert s19xp["install_path_class"] == "Experimental package only; install denied"
    assert s19xp["toolbox_install_class"] == "No persistent install authority"

    for target in (
        "amlogic-s19jproplus",
        "amlogic-s21pro",
    ):
        package_row = next(row for row in rows if row["board_target"] == target)
        assert package_row["toolbox_state"] == "exact-route-selection-lab-only"
        assert package_row["sdcard_state"] == "structural-na"
        assert package_row["verdict"] == "lab-only"
        assert package_row["install_path_class"] == (
            "Experimental guarded rootfs-window (hardware witness pending)"
        )
        assert package_row["toolbox_install_class"] == (
            "Exact no-contact route selector; destructive lab gate remains separate"
        )

    for target in ("amlogic-s19xp", "amlogic-s19jxp", "amlogic-s21xp", "amlogic-t21"):
        package_only = next(row for row in rows if row["board_target"] == target)
        assert package_only["toolbox_state"] == "package-only-install-denied"
        assert package_only["verdict"] == "package-only"
        assert package_only["install_route_available"] is False
        assert package_only["install_path_class"] == "Experimental package only; install denied"
        assert package_only["toolbox_install_class"] == "No persistent install authority"

    for target in ("s21-hydro-xil", "t21-xil"):
        recovery_row = next(row for row in rows if row["board_target"] == target)
        assert recovery_row["toolbox_state"] == "vendor-recovery-media-only"
        assert (
            recovery_row["sdcard_state"]
            == "exact-xilinx-codec-verified-no-dcent-build-target"
        )
        assert recovery_row["toolbox_install_class"] == "No DCENT_OS install route"
        assert not any("sdcard xilinx-dcent" in c for c in recovery_row["sdcard_commands"])
        assert any("recovery xilinx" in c for c in recovery_row["sdcard_commands"])

    bcb100 = next(row for row in rows if row["board_target"] == "bcb100-s19jpro")
    assert bcb100["toolbox_state"] == "host-evidence-analyzer-only-policy-denied"
    assert bcb100["sdcard_state"] == "boot-selection-evidenced-executable-chain-missing"
    assert bcb100["artifacts"] == []
    assert any("package bcb100-evidence" in c for c in bcb100["sdcard_commands"])
    assert "No install authority" == bcb100["toolbox_install_class"]

    cv_s19k = next(row for row in rows if row["board_target"] == "cv1835-s19kpro")
    assert cv_s19k["toolbox_state"] == "host-evidence-analyzer-only"
    assert cv_s19k["toolbox_routes"] == []
    assert cv_s19k["verdict"] == "exact-held-components-install-denied"
    assert any(
        "cv1835-variant-evidence" in command
        for command in cv_s19k["sdcard_commands"]
    )

    s19k_aml = next(row for row in rows if row["board_target"] == "amlogic-s19k")
    assert s19k_aml["toolbox_state"] == "runtime-only-persistent-evidence-gap"
    assert "held exact S19k factory-SD package" in ";".join(s19k_aml["blockers"])
    assert "no bound install method" in ";".join(s19k_aml["blockers"])
    support_rows = build_support_matrix_dict()["rows"]
    s19k_route = next(row for row in support_rows if row["route_id"] == "braiinsos-amlogic-s19k-runtime")
    assert "stock Bitmain/non-root" in s19k_route["notes"]
    assert "no live flash has been attempted" in s19k_route["notes"]
    assert "Live-validated on lab unit" not in s19k_route["notes"]

    cv_s21 = next(row for row in rows if row["board_target"] == "cv1835-s21")
    assert cv_s21["toolbox_state"] == "exact-negative-control-no-cv-artifact"
    assert cv_s21["toolbox_routes"] == []
    assert cv_s21["verdict"] == "exact-cv-artifact-gap"


def test_public_dcentos_docs_mirror_flash_readiness_boundaries():
    data = build_flash_readiness_dict()
    rows = data["rows"]

    ready_targets = [row["board_target"] for row in rows if row["verdict"] == "ready"]
    assert ready_targets == []
    assert any(row["verdict"] == "route-ready-capstone-gated" for row in rows)
    assert any(row["verdict"] == "lab-gated" for row in rows)
    assert any(row["verdict"] == "upload-supported-boot-pending" for row in rows)

    repo_root = _require_monorepo_dcentos()
    readme = (repo_root / "dcentos/README.md").read_text(encoding="utf-8")
    llms = (repo_root / "dcentos/llms.txt").read_text(encoding="utf-8")
    platforms = (repo_root / "dcentos/docs/PLATFORMS.md").read_text(encoding="utf-8")
    toolbox_docs = [
        repo_root / "README.md",
        repo_root / "docs/FAQ.md",
        repo_root / "docs/PLATFORMS.md",
        repo_root / "llms.txt",
        repo_root / "DEVELOPMENT.md",
    ]
    toolbox_text = "\n".join(path.read_text(encoding="utf-8") for path in toolbox_docs)

    for text in (readme, platforms):
        assert "Public install readiness" in text
        assert "Lab-gated" in text or "lab-gated" in text
        assert "evidence gap" in text.lower() or "evidence-gap" in text.lower()
        assert "blanket" in text
        assert "production-install promise" in text
    assert "Install readiness boundary" in llms
    assert "family/status coverage" in llms
    assert "evidence/lab gated" in llms

    assert "no customer write route" in readme
    assert "does not inherit S19 Pro install readiness" in platforms
    assert "stock AMLCtrl in-place install remains blocked" in readme
    assert "stock AMLCtrl in-place install remains blocked" in platforms
    assert "**Antminer S19j Pro+ (Amlogic)** | BM1362" in readme
    assert "**Antminer S19k Pro** | BM1366" in readme
    assert "**Antminer S19j Pro+ (Amlogic)** | BM1362" in platforms
    assert "**Antminer S19k Pro** | BM1366" in platforms
    assert "**Antminer S19j Pro (Amlogic) / S19k Pro** | BM1368" not in readme
    for text in (readme, platforms):
        assert "**Antminer S9 SE** | BM1393" in text
        assert "**Antminer S21 XP** | BM1370" in text
        assert "Package-only" in text or "package-only" in text
    assert "ESP release-gated" in readme
    assert "factory/OTA/live-share proof pending" in readme
    assert "Bitaxe Gamma / GT" not in readme
    assert "Gamma/GT class live-verified" not in toolbox_text
    assert "Bitaxe Max/Ultra/Supra/Gamma/GT" not in llms
    assert "S9 is ready" not in toolbox_text
    assert "S9 persistent-ready" not in toolbox_text
    assert "S9 has a route-backed install rail" in toolbox_text
    assert "public-artifact/live-capstone gated" in toolbox_text
    assert "| **DCENT_OS** | ✅ | ✅ | ✅ | ✅ (A/B sysupgrade) |" not in toolbox_text
    assert "A/B sysupgrade is self-update" in toolbox_text


def test_am2_s19jpro_guide_does_not_recommend_retired_25_framed_reset_recipe():
    repo_root = _require_monorepo_dcentos()
    guide = (
        repo_root / "dcentos/docs/DCENT_OS_INSTALL_GUIDE_AM2_S19JPRO.md"
    ).read_text(encoding="utf-8")

    assert "Wave-54 bosminer-handoff runbook" in guide
    assert "do not set PIC reset/warmup env vars" in guide
    assert "DCENT_AM2_PIC_RESET_STRACE_DERIVED=1" not in guide
    assert "Wave-28+28b recipe" not in guide
    assert "run_wave28_full_25.sh` remains in-tree only as a" in guide
    assert "retired/fail-closed historical artifact" in guide


def test_support_run_flash_readiness_json_writes_parseable_stdout():
    output = io.StringIO()

    with redirect_stdout(output):
        support_command.run(argparse.Namespace(output_format="json", flash_readiness=True))

    data = json.loads(output.getvalue())
    assert data["kind"] == "flash_readiness"
    assert any(row["board_target"] == "am2-s19jpro-zynq" for row in data["rows"])
    assert any(
        row["sdcard_state"]
        == "exact-xilinx-codec-verified-no-dcent-build-target"
        for row in data["rows"]
    )


def test_support_flash_readiness_csv_emits_readiness_header_and_rows():
    csv_text = support_command._format_flash_readiness_csv()

    assert csv_text.startswith("model,control_board,board_family,board_target,toolbox_state")
    assert "public_install_state" in csv_text.splitlines()[0]
    assert "Antminer S9,Xilinx Zynq AM1,am1,am1-s9,route-ready-capstone-gated" in csv_text
    assert "route-ready-public-artifact-live-capstone-gated" in csv_text
    assert "Antminer S21,Amlogic A113D,amlogic,amlogic-s21,runtime-or-rootfs-window-lab" in csv_text


def test_support_flash_readiness_s17_names_only_experimental_output():
    rows = build_flash_readiness()
    s17 = next(row for row in rows if row.board_target == "am2-s17p")

    assert s17.artifacts == (
        "expected build output: dcentos/output/dcentos-s17p-sd.img",
    )
    assert s17.sdcard_state == "builder-implemented-boot-unproven"
    assert any("no matching detached donor signature" in blocker for blocker in s17.blockers)
    assert any("not a NAND installer" in blocker for blocker in s17.blockers)


def test_build_antminer_roadmap_is_planning_only_and_covers_s9_to_s23():
    data = build_antminer_roadmap_dict()
    rows = data["rows"]

    assert data["kind"] == "antminer_roadmap"
    assert data["scope"] == "planning_only_not_flash_support"
    assert [row["generation"] for row in rows] == [
        "s9",
        "s17",
        "s19",
        "s19j",
        "s19xp",
        "s21",
        "t21",
        "s23",
    ]

    s9 = next(row for row in rows if row["generation"] == "s9")
    assert s9["flash_policy"] == "s9-supported-s9i-s9j-experimental"
    assert (
        s9["firmware_image_state"]
        == "s9-route-ready-s9i-s9j-experimental-removable-boot"
    )
    assert "production-ready" not in s9["firmware_image_state"]
    assert "am1-s9" in s9["board_targets"]

    s19 = next(row for row in rows if row["generation"] == "s19")
    assert "S19 Pro native cold-boot mining is proven" in ";".join(s19["blockers"])
    assert "S19 Pro-unit signed persistent flash" in ";".join(s19["next_steps"])

    s19j = next(row for row in rows if row["generation"] == "s19j")
    assert "XIL native accepted-share proof exists" in ";".join(s19j["blockers"])
    assert "public artifact/live capstone proof" in ";".join(s19j["next_steps"])

    t21 = next(row for row in rows if row["generation"] == "t21")
    assert t21["firmware_image_state"] == "noninstallable-amlogic-package-recipe"
    assert t21["flash_policy"] == "no-amlogic-write-authority-or-dcent-install-route"
    assert "rootfs window" in ";".join(t21["next_steps"])

    s23 = next(row for row in rows if row["generation"] == "s23")
    assert s23["toolbox_state"] == "named-only"
    assert s23["flash_policy"] == "future-do-not-flash"


def test_support_run_antminer_roadmap_json_writes_parseable_stdout():
    output = io.StringIO()

    with redirect_stdout(output):
        support_command.run(argparse.Namespace(output_format="json", antminer_roadmap=True))

    data = json.loads(output.getvalue())
    assert data["kind"] == "antminer_roadmap"
    assert any(row["generation"] == "s19j" for row in data["rows"])
    assert any(row["generation"] == "s23" for row in data["rows"])


def test_support_antminer_roadmap_csv_emits_header_and_planning_rows():
    csv_text = support_command._format_antminer_roadmap_csv()

    assert csv_text.startswith("generation,model_line,representative_models,control_board_families")
    assert "s19j,S19j / S19j Pro / S19j Pro+ / S19j+" in csv_text
    assert "s23,S23,Antminer S23" in csv_text
