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
        "braiinsos-am2-s17-runtime",
        "braiinsos-amlogic-s21-runtime",
        "braiinsos-amlogic-s19k-runtime",
        "vnish-am1-s9-ubi_replace",
        "vnish-am1-s9-stock_phase1",
        "vnish-amlogic-s21-evidence-gap",
        "vnish-amlogic-s19j-evidence-gap",
        "stock-amlogic-stock-evidence-gap",
        "stock-amlogic-stock-rootfs_window_lab",
        "stock-am3-bb-sd_first_boot",
        "luxos-am3-bb-uninstall-then-stock-sd_first_boot",
        # Universal Deployment mission (2026-06-10): under-covered no-live-unit
        # Antminer platforms — pure-signpost evidence-gap facts so a detected
        # S11/S15/base-S19/stock-S17 resolves to a NAMED route (no destructive
        # write path reachable) instead of the generic planner fall-through.
        "stock-am1-s11-evidence-gap",
        "stock-am1-s15-evidence-gap",
        "stock-am2-s19-evidence-gap",
        "stock-am2-s17-evidence-gap",
        # Customer-onboarding gap (2026-06-29): the #2 beta model out-of-box —
        # a STOCK S19 Pro / S19j Pro Zynq — previously matched no fact and hit
        # the generic dead-end. These pure-signpost evidence-gap facts name the
        # real next step (convert to BraiinsOS first, then the proven
        # braiinsos-am2-s19[j]pro-zynq-persistent-lab route applies). Single-
        # slot stock Zynq cannot host DCENT_OS in place; no write path reachable.
        "stock-am2-s19pro-evidence-gap",
        "stock-am2-s19jpro-zynq-evidence-gap",
        "stock-whatsminer-m60s-evidence-gap",
        "stock-avalon-q-k230-evidence-gap",
        "stock-avalon-nano3-evidence-gap",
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
        # Phase 1C (2026-05-15): CV1835 eMMC lab route scaffold.
        "cv1835-s19jpro-emmc-lab",
        # Phase 1F (2026-05-15): BCB100 STM32MP15 passthrough lab route.
        "bcb100-s19jpro-passthrough-lab",
        # Phase 2B (v2 sweep, 2026-05-15): S21 Pro / S21 XP BM1370
        # disambiguation — six new facts so BM1370 SKUs no longer
        # silently route through the BM1368 base-S21 path. See
        # `internal development notes
        # axis-toolbox.md` §3 BM1370 routing gap.
        "braiinsos-amlogic-s21pro-runtime",
        "braiinsos-amlogic-s21xp-runtime",
        "vnish-amlogic-s21pro-evidence-gap",
        "vnish-amlogic-s21xp-evidence-gap",
        "stock-amlogic-s21pro-evidence-gap",
        "stock-amlogic-s21xp-evidence-gap",
        # TD-003 (2026-07-01): S19 XP / S19j XP Amlogic BM1366 NoPic must
        # resolve to a named evidence-gap route so the generic stock-Amlogic
        # rootfs-window lab writer cannot silently accept it.
        "stock-amlogic-s19xp-evidence-gap",
        # Phase v2-2A (2026-05-15): W15.D VNish-on-Amlogic rootfs-window
        # lab route + its evidence-gap sibling (the classifier maps a
        # VNish-AML S19j Pro to board_target=amlogic-stock because VNish
        # preserves Bitmain's canonical 7-partition NAND layout).
        "amlogic-vnish-rootfs_window_lab",
        "vnish-amlogic-stock-evidence-gap",
        # Phase v2-2C (2026-05-15): CV1835 sub-SKU classifier closure —
        # the classifier emits 5 board_targets (s19jpro / s19kpro / s19xp
        # / t21 / s21) but previously only s19jpro had an install fact.
        # The 4 new facts stay gated on DCENT_CV1835_EMMC_PROVEN + the
        # existing --accept-cv1835-emmc-lab flag (evidence-gap until a
        # bench CV1835 carrier lands — Tier-1 procurement).
        "cv1835-s19kpro-emmc-lab",
        "cv1835-s19xp-emmc-lab",
        "cv1835-t21-emmc-lab",
        "cv1835-s21-emmc-lab",
        # Phase 2K (Completeness-C03 + QA-F003, 2026-05-15): two more
        # CV1835 sub-SKU evidence-gap facts so the classifier output
        # set is fully covered — `cv1835-t19` (W12.6 PIC1704
        # sealed-trait CV-only variant) and `cv1835-s19i` (CV S19i
        # sub-SKU that previously resolved to `unknown` and fell
        # through silently with no named route).
        "cv1835-t19-emmc-lab",
        "cv1835-s19i-emmc-lab",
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

    assert data["schema_version"] == 1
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
    runtime_row = next(row for row in rows if row["route_id"] == "braiinsos-am2-s17-runtime")

    assert "--firmware" in stock_row["notes"]
    assert "Braiins SSH package" in stock_row["notes"]
    assert "--runtime-binary" in runtime_row["notes"]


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

    assert "kind,firmware,backend_id,board_family,device_family,board_target,planner_outcome,route_id,install_method,is_dcent_os_install,install_target_state,capabilities,transports,local_inputs,bundled_dependencies,proof_scope,notes,proof" in csv_text
    assert "backend,bitaxe,bitaxe" in csv_text
    assert "install,stock,,am1,antminer,am1-s9,supported,stock-am1-s9-stock_phase1,stock_phase1,true,enabled" in csv_text


def test_support_run_json_writes_parseable_stdout():
    output = io.StringIO()

    with redirect_stdout(output):
        support_command.run(argparse.Namespace(output_format="json"))

    data = json.loads(output.getvalue())
    assert data["schema_version"] == 1
    assert any(row["route_id"] == "stock-am1-s9-stock_phase1" for row in data["rows"])


def test_support_run_csv_writes_plain_stdout():
    output = io.StringIO()

    with redirect_stdout(output):
        support_command.run(argparse.Namespace(output_format="csv"))

    csv_text = output.getvalue()
    assert csv_text.startswith("kind,firmware,backend_id")
    assert "vnish-amlogic-s21-evidence-gap" in csv_text
    assert "stock-amlogic-stock-evidence-gap" in csv_text
    assert "stock-amlogic-stock-rootfs_window_lab" in csv_text


def test_build_flash_readiness_covers_active_dcentos_lanes():
    rows = build_flash_readiness()
    keys = {(row.model, row.control_board) for row in rows}

    assert keys == {
        ("Antminer S9", "Xilinx Zynq AM1"),
        ("Bitaxe Max", "ESP32-S3 / BM1397"),
        ("Bitaxe Ultra", "ESP32-S3 / BM1366"),
        ("Bitaxe Supra", "ESP32-S3 / BM1368"),
        ("Bitaxe Gamma", "ESP32-S3 / BM1370"),
        ("Bitaxe Hex Ultra", "ESP32-S3 / 6x BM1366"),
        ("Bitaxe Hex Supra", "ESP32-S3 / 6x BM1368"),
        ("Antminer S17 / S17 Pro", "Xilinx Zynq AM2"),
        ("Antminer S19", "Xilinx Zynq AM2 (base S19 evidence gap)"),
        ("Antminer S19 Pro", "Xilinx Zynq AM2"),
        ("Antminer S19j Pro", "Xilinx Zynq AM2"),
        ("Antminer S19j Pro", "AM335x BeagleBone BB"),
        ("Antminer S19j Pro", "Amlogic A113D / AMLCtrl"),
        ("Antminer S19j Pro", "Cvitek CV1835"),
        ("Antminer S19k Pro", "Amlogic A113D / AMLCtrl"),
        ("Antminer S19k Pro", "Cvitek CV1835"),
        ("Antminer S21", "Amlogic A113D"),
        ("Antminer S21", "Cvitek CV1835"),
        ("Antminer S21 Hydro", "Xilinx Zynq AM2"),
        # F-7 (Sweep-v3 PR-084): BCB100 was previously omitted entirely
        # from the readiness matrix; it is now an honest (blocked) row.
        (
            "Antminer S19 family (BCB100 control board)",
            "Braiins BCB100 / STM32MP157",
        ),
    }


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

    s19 = next(row for row in rows if row["model"] == "Antminer S19")
    assert s19["toolbox_state"] == "evidence-gap"
    assert s19["board_target"] == "am2-s19"
    assert "stock-am2-s19-evidence-gap" in s19["toolbox_routes"]
    assert s19["sdcard_state"] == "not-implemented"
    assert "Plain S19 must not be inferred" in ";".join(s19["blockers"])

    s17 = next(row for row in rows if row["model"] == "Antminer S17 / S17 Pro")
    assert s17["toolbox_state"] == "runtime-evidence-gap"
    assert "braiinsos-am2-s17-runtime" in s17["toolbox_routes"]
    assert "stock-am2-s17-evidence-gap" in s17["toolbox_routes"]

    s19pro = next(row for row in rows if row["board_target"] == "am2-s19pro")
    assert s19pro["toolbox_state"] == "runtime-lab-only"
    assert "dcentos-am2-s19pro-zynq-persistent-lab" in s19pro["toolbox_routes"]

    s19jpro = next(row for row in rows if row["board_target"] == "am2-s19jpro-zynq")
    assert s19jpro["toolbox_state"] == "persistent-lab-gated"
    assert s19jpro["verdict"] == "lab-gated"
    assert s19jpro["sdcard_state"] == "complete-signed-boot-unproven"
    assert (
        "dcentos/output/beta-xil-20260617/DCENTOS_XIL3_S19jPro_beta20260617.tar"
        in s19jpro["artifacts"]
    )
    assert any("am2-s19jpro-sd-recovery" in a for a in s19jpro["artifacts"])
    assert "dcentos-am2-s19jpro-zynq-runtime" in s19jpro["toolbox_routes"]
    assert "dcentos-am2-s19jpro-zynq-persistent-lab" in s19jpro["toolbox_routes"]
    # Host SD complete+signed is Experimental, not Supported install GO.
    assert "Experimental" in (s19jpro.get("sd_boot_class") or "")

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

    bb = next(row for row in rows if row["control_board"] == "AM335x BeagleBone BB")
    assert bb["toolbox_state"] == "sd-first-evidence-gap"
    assert bb["sdcard_state"] == "under-investigation"
    assert bb["verdict"] == "sd-boot-blocked"

    aml = next(row for row in rows if row["board_target"] == "amlogic-s19j")
    # F-7 (Sweep-v3 PR-084): was "not-supported-stock-amlctrl" — that
    # label conflated "structurally impossible" with "not done". Amlogic
    # SDC-burn is AES-signed by per-SoC OTP, so an SD rail can never
    # exist: the canonical state is now `structural-na`.
    assert aml["sdcard_state"] == "structural-na"
    assert "amlogic-s19jpro-stock-rootfs_window_lab" in aml["toolbox_routes"]
    assert "stock-amlogic-stock-rootfs_window_lab" not in aml["toolbox_routes"]

    cv = next(row for row in rows if row["board_target"] == "cv1835-s19jpro")
    assert cv["toolbox_state"] == "emmc-lab-evidence-gap"
    assert "cv1835-s19jpro-emmc-lab" in cv["toolbox_routes"]
    assert cv["verdict"] == "blocked"

    cv_s19k = next(row for row in rows if row["board_target"] == "cv1835-s19kpro")
    assert cv_s19k["toolbox_state"] == "emmc-lab-evidence-gap"
    assert "cv1835-s19kpro-emmc-lab" in cv_s19k["toolbox_routes"]

    s19k_aml = next(row for row in rows if row["board_target"] == "amlogic-s19k")
    assert s19k_aml["toolbox_state"] == "runtime-or-rootfs-window-lab"
    support_rows = build_support_matrix_dict()["rows"]
    s19k_route = next(row for row in support_rows if row["route_id"] == "braiinsos-amlogic-s19k-runtime")
    assert "stock Bitmain/non-root" in s19k_route["notes"]
    assert "no live flash has been attempted" in s19k_route["notes"]
    assert "Live-validated on lab unit" not in s19k_route["notes"]

    cv_s21 = next(row for row in rows if row["board_target"] == "cv1835-s21")
    assert cv_s21["toolbox_state"] == "emmc-lab-evidence-gap"
    assert "cv1835-s21-emmc-lab" in cv_s21["toolbox_routes"]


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
        assert "Evidence gap" in text
        assert "blanket" in text
        assert "production-install promise" in text
    assert "Install readiness boundary" in llms
    assert "family/status coverage" in llms
    assert "evidence/lab gated" in llms

    assert "does not inherit S19 Pro install readiness" in readme
    assert "does not inherit S19 Pro install readiness" in platforms
    assert "stock AMLCtrl in-place install remains blocked" in readme
    assert "stock AMLCtrl in-place install remains blocked" in platforms
    assert "**Antminer S19j Pro (Amlogic)** | BM1362" in readme
    assert "**Antminer S19k Pro** | BM1366" in readme
    assert "**Antminer S19j Pro (Amlogic)** | BM1362" in platforms
    assert "**Antminer S19k Pro** | BM1366" in platforms
    assert "**Antminer S19j Pro (Amlogic) / S19k Pro** | BM1368" not in readme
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
    assert any(row["sdcard_state"] == "not-implemented" for row in data["rows"])


def test_support_flash_readiness_csv_emits_readiness_header_and_rows():
    csv_text = support_command._format_flash_readiness_csv()

    assert csv_text.startswith("model,control_board,board_family,board_target,toolbox_state")
    assert "public_install_state" in csv_text.splitlines()[0]
    assert "Antminer S9,Xilinx Zynq AM1,am1,am1-s9,route-ready-capstone-gated" in csv_text
    assert "route-ready-public-artifact-live-capstone-gated" in csv_text
    assert "Antminer S21,Amlogic A113D,amlogic,amlogic-s21,runtime-or-rootfs-window-lab" in csv_text


def test_support_flash_readiness_s17_does_not_name_missing_artifact():
    rows = build_flash_readiness()
    s17 = next(row for row in rows if row.board_target == "am2-s17")

    assert s17.artifacts == ()
    assert any("No signed or retained S17 artifact exists" in blocker for blocker in s17.blockers)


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
    assert s9["flash_policy"] == "s9-enabled-siblings-evidence-gap"
    assert s9["firmware_image_state"] == "s9-route-ready-capstone-gated"
    assert "production-ready" not in s9["firmware_image_state"]
    assert "am1-s9" in s9["board_targets"]

    s19 = next(row for row in rows if row["generation"] == "s19")
    assert "S19 Pro native cold-boot mining is proven" in ";".join(s19["blockers"])
    assert "S19 Pro-unit signed persistent flash" in ";".join(s19["next_steps"])

    s19j = next(row for row in rows if row["generation"] == "s19j")
    assert "XIL native accepted-share proof exists" in ";".join(s19j["blockers"])
    assert "public artifact/live capstone proof" in ";".join(s19j["next_steps"])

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
