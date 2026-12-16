# SPDX-License-Identifier: GPL-3.0-only
"""Test exact offline Cvitek stock role dispatch and real artifact custody."""

import argparse
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dcent_toolbox.cli.commands import sdcard_boot_inputs
from dcent_toolbox.core import cv1835_stock_boot_inputs as inputs
from dcent_toolbox.core.flash_readiness import build_flash_readiness, stock_boot_input_preview
from dcent_toolbox.core import sd_first_install
from dcent_toolbox.core import zynq_stock_boot_inputs as zynq


REPO = Path(__file__).resolve().parents[3]
ARCHIVE = REPO / ("research/firmware-archive/acquisition-20261106/s21plus-hydro/"
                  "Antminer-S21+-Hyd.-merge-release-20250219073020.bmu")
FOREIGN = REPO / ("research/extractions/asicminingsupplies/t21-merge-20240926/merge-split/"
                  "01_Antminer_T21_CVCtrl_BHB6870X.bmu")
TARGET = "cv1835-s21plus-hydro"
XP_STOCK = REPO / "Latest Bitmain FW" / inputs.S19J_XP_SOURCE
XP_SIBLING = XP_STOCK.with_name(inputs.S19_XP_SOURCE)
STOCK_X19 = REPO / "research/firmware-archive/vnish-farm-2026-05-01/stock/x19"
S19_FAMILY = STOCK_X19 / "s19" / inputs.S19_FAMILY_SOURCE
PRO_A = STOCK_X19 / "s19jpro-a" / inputs.S19J_PRO_A_SOURCE
PRO = REPO / "Latest Bitmain FW" / inputs.S19J_PRO_SOURCE
PLUS = STOCK_X19 / "s19jpro-plus" / inputs.S19J_PRO_PLUS_SOURCE
HYDRO_2023 = STOCK_X19 / "s19xp-hydro" / inputs.S19_XP_HYDRO_SOURCES[1]
HYDRO_2024 = REPO / "Latest Bitmain FW" / inputs.S19_XP_HYDRO_SOURCES[0]


class Cv1835BootInputTests(unittest.TestCase):
    def test_shared_cli_dispatches_cvitek_without_altering_zynq_dispatch(self):
        parser = argparse.ArgumentParser()
        sdcard_boot_inputs.register(parser.add_subparsers(required=True))
        for target, module in ((TARGET, inputs), (inputs.S19J_XP.target, inputs),
                               (inputs.S19_XP.target, inputs),
                               (inputs.S19_FAMILY.target, inputs),
                               (inputs.S19J_PRO_PLUS.target, inputs), (inputs.S19_XP_HYDRO.target, inputs),
                               *((profile.target, inputs) for profile in inputs.NOPIC_STOCK_INPUTS),
                               ("am2-s21plus-hydro", sdcard_boot_inputs)):
            args = parser.parse_args(["boot-inputs", "inspect", "--board-target", target, "--stock-bmu", "source.bmu"])
            args.output_format = "json"
            with (patch.object(module, "process_stock_boot_inputs", return_value={"state": "verified"}) as run,
                  redirect_stdout(io.StringIO()) as stdout):
                self.assertEqual(args.func(args), 0)
            run.assert_called_once_with(target, Path("source.bmu"), "inspect", None)
            report = json.loads(stdout.getvalue())
            self.assertEqual(report["board_target"], target)
            self.assertFalse(report["boot_or_install_authority"])
            self.assertEqual(report["device_contact"], "none")

    @unittest.skipUnless(PRO.is_file() and PLUS.is_file() and zynq.ordinary._backend_available(),
                         "requires both signed Cvitek S19j stock roles")
    def test_nopic_topology_is_bound_to_its_exact_pro_or_plus_release(self):
        selections = ((inputs.S19J_PRO_NOPIC.target, PRO, ("BHB42603", "BHB42631", "BHB42651"), 126),
                      (inputs.S19J_PRO_PLUS_NOPIC.target, PLUS, ("BHB42612",), 120))
        for target, stock, boards, chips in selections:
            with self.subTest(target=target):
                receipt = inputs.process_stock_boot_inputs(target, stock, "inspect")["receipt"]
                witness = receipt["nopic_variant_evidence"]
                self.assertEqual(witness["stock_hashboard_selectors"], list(boards))
                self.assertEqual(set(witness["stock_geometry"]), set(boards))
                self.assertTrue(all(board["chips_per_chain"] == chips for board in witness["stock_geometry"].values()))
                self.assertTrue(receipt["selected_inner_bmu_and_component_signatures_verified"])
                self.assertFalse(receipt["boot_or_install_authority"])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "wrong-pro"
            with self.assertRaises(zynq.BootInputExportError) as failure:
                inputs.process_stock_boot_inputs(inputs.S19J_PRO_NOPIC.target, PLUS, "export", output)
            self.assertFalse(failure.exception.output_created)
            self.assertFalse(output.exists())

    @unittest.skipUnless(S19_FAMILY.is_file() and PRO_A.is_file() and zynq.ordinary._backend_available(),
                         "requires held generic S19 and S19j Pro-A Cvitek parents")
    def test_generic_stock_cv_kernel_has_its_own_parent_and_receipt(self):
        target = inputs.S19_FAMILY.target
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "roles"
            with self.assertRaises(zynq.BootInputExportError) as failure:
                inputs.process_stock_boot_inputs(target, PRO_A, "export", output)
            self.assertFalse(failure.exception.output_created)
            exported = inputs.process_stock_boot_inputs(target, S19_FAMILY, "export", output)
            receipt = exported["receipt"]
            sibling = inputs.process_stock_boot_inputs(inputs.S19J_PRO_A.target, PRO_A, "inspect")["receipt"]
            self.assertEqual(receipt["selected_inner_bmu"]["board_label"], "Antminer S19")
            self.assertEqual(receipt["selected_inner_bmu"]["sha256"], sibling["selected_inner_bmu"]["sha256"])
            self.assertEqual(receipt["files"]["uImage"], sibling["files"]["uImage"])
            self.assertNotEqual(receipt["source_bmu"], sibling["source_bmu"])
            self.assertFalse(receipt["physical_controller_identity_verified"])
            self.assertFalse(receipt["boot_or_install_authority"])
            self.assertEqual(inputs.process_stock_boot_inputs(target, S19_FAMILY, "verify", output)["receipt"], receipt)

    @unittest.skipUnless(PRO.is_file() and zynq.ordinary._backend_available(),
                         "requires the held S19j Pro Cvitek stock parent")
    def test_s19j_pro_retail_topology_is_additive_to_the_exact_shared_cvitek_carrier(self):
        profile, nopic = inputs.S19J_PRO, inputs.S19J_PRO_NOPIC
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "roles"
            receipt = inputs.process_stock_boot_inputs(profile.target, PRO, "export", output)["receipt"]
            peer = inputs.process_stock_boot_inputs(nopic.target, PRO, "inspect")["receipt"]
            self.assertEqual(receipt["selected_inner_bmu"], peer["selected_inner_bmu"])
            self.assertEqual(receipt["files"], peer["files"])
            self.assertEqual(receipt["stock_hashboard_topology"]["stock_hashboard_selectors"],
                             ["BHB42601", "BHB42621", "BHB42641"])
            self.assertEqual(peer["nopic_variant_evidence"]["stock_hashboard_selectors"],
                             ["BHB42603", "BHB42631", "BHB42651"])
            self.assertFalse(receipt["physical_controller_identity_verified"])
            self.assertFalse(receipt["boot_or_install_authority"])
            body = (output / profile.receipt).read_bytes()
            historical = json.loads(body)
            historical.pop("stock_hashboard_topology")
            encoded = zynq.ordinary._encoded(historical)
            (output / profile.receipt).write_bytes(encoded)
            self.assertEqual(inputs.process_stock_boot_inputs(profile.target, PRO, "verify", output)["receipt"], receipt)
            self.assertEqual((output / profile.receipt).read_bytes(), encoded)
            with self.assertRaisesRegex(ValueError, "namespace differs"):
                inputs.process_stock_boot_inputs(nopic.target, PRO, "verify", output)

    @unittest.skipUnless(ARCHIVE.is_file() and zynq.ordinary._backend_available(), "requires the held stock BMU on Linux")
    def test_exact_same_merge_controller_outputs_remain_distinct(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cv = root / "cv"
            xil = root / "xil"
            exported = inputs.process_stock_boot_inputs(TARGET, ARCHIVE, "export", cv)
            receipt = exported["receipt"]
            self.assertEqual(receipt["stock_subtype"], "CVCtrl_H6HB70701")
            self.assertEqual(receipt["bundled_root"], "s19j-pro")
            self.assertTrue(receipt["selected_inner_bmu_and_component_signatures_verified"])
            self.assertEqual(receipt["files"]["BOOT.bin"], receipt["stock_p3_reference"])
            self.assertEqual(receipt["stock_fit"]["embedded_hash_verified_count"], 6)
            self.assertEqual(receipt["stock_fit"]["signature_cryptographically_verified_count"], 0)
            self.assertEqual(receipt["role_contents"]["devicetree.dtb"], "stock PEM-format metadata")
            self.assertEqual(len(receipt["files"]), 8)
            self.assertFalse(receipt["boot_or_install_authority"])
            checked = inputs.process_stock_boot_inputs(TARGET, ARCHIVE, "verify", cv)
            self.assertEqual(checked["receipt"], receipt)
            other = zynq.process_stock_boot_inputs("am2-s21plus-hydro", ARCHIVE, "export", xil)
            self.assertEqual(other["receipt"]["bundled_root"], "s21-hyd")
            with self.assertRaisesRegex(ValueError, "Ordinary stock boot-input namespace differs"):
                inputs.process_stock_boot_inputs(TARGET, ARCHIVE, "verify", xil)
            with self.assertRaisesRegex(ValueError, "Ordinary stock boot-input namespace differs"):
                zynq.process_stock_boot_inputs("am2-s21plus-hydro", ARCHIVE, "verify", cv)

    @unittest.skipUnless(FOREIGN.is_file() and zynq.ordinary._backend_available(), "requires the held T21 CV peer on Linux")
    def test_genuine_other_cv_board_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "absent"
            with self.assertRaisesRegex(zynq.BootInputExportError, r"Exact qualified S21\+ Hydro Cvitek") as failure:
                inputs.process_stock_boot_inputs(TARGET, FOREIGN, "export", output)
            self.assertFalse(failure.exception.output_created)
            self.assertFalse(output.exists())

    @unittest.skipUnless(XP_STOCK.is_file() and XP_SIBLING.is_file() and zynq.ordinary._backend_available(),
                         "requires both held Cvitek BHB56XXX merge releases on Linux")
    def test_s19j_xp_binds_exact_cvitek_member_under_the_shared_subtype(self):
        target = inputs.S19J_XP.target
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "roles"
            with self.assertRaises(zynq.BootInputExportError) as failure:
                inputs.process_stock_boot_inputs(target, XP_SIBLING, "export", output)
            self.assertFalse(failure.exception.output_created)
            exported = inputs.process_stock_boot_inputs(target, XP_STOCK, "export", output)
            receipt = exported["receipt"]
            self.assertEqual(receipt["stock_release"], "20250213")
            self.assertEqual(receipt["stock_subtype"], "CVCtrl_BHB56XXX")
            self.assertEqual(receipt["selected_inner_bmu"]["board_label"], "Antminer S19j XP")
            self.assertEqual(receipt["bundled_root"], "s19j-pro")
            self.assertEqual(receipt["files"]["BOOT.bin"], receipt["stock_p3_reference"])
            witness = receipt["stock_hashboard_topology"]
            self.assertEqual(witness["stock_hashboard_selectors"], ["BHB56804"])
            self.assertEqual(witness["source_component_sha256"], receipt["files"]["BOOT.bin"]["sha256"])
            self.assertEqual(witness["topology_members"]["etc/topol.conf"]["sha256"],
                             "b98c5cdb35bd8da2916dee167feda52b48719accd777f136ef0f49758d89831b")
            geometry = witness["stock_geometry"]["BHB56804"]
            self.assertEqual((geometry["asic"], geometry["chips_per_chain"], geometry["declared_slots"],
                              geometry["stock_psu_family"]), ("BM1366", 110, 3, "APW17"))
            self.assertEqual(receipt["stock_fit"]["embedded_hash_verified_count"], 6)
            self.assertEqual(len(receipt["files"]), 8)
            signature = output / "uImage.sig"
            original = signature.read_bytes()
            signature.write_bytes(original[:19])
            resumed = inputs.process_stock_boot_inputs(target, XP_STOCK, "resume", output)
            self.assertEqual(resumed["retained_prefix_bytes"]["uImage.sig"], 19)
            self.assertEqual(signature.read_bytes(), original)
            checked = inputs.process_stock_boot_inputs(target, XP_STOCK, "verify", output)
            self.assertEqual(checked["receipt"], receipt)
            self.assertFalse(receipt["boot_or_install_authority"])

            receipt_file = output / inputs.S19J_XP.receipt
            crossed = {**receipt, "stock_hashboard_topology": {**witness, "stock_hashboard_selectors": ["BHB56804-"]}}
            receipt_file.write_bytes(zynq.ordinary._encoded(crossed))
            with self.assertRaises(ValueError):
                inputs.process_stock_boot_inputs(target, XP_STOCK, "verify", output)

            previous = zynq.ordinary._encoded({key: value for key, value in receipt.items()
                                              if key != "stock_hashboard_topology"})
            receipt_file.write_bytes(previous)
            self.assertEqual(inputs.process_stock_boot_inputs(target, XP_STOCK, "verify", output)["receipt"], receipt)
            self.assertEqual(inputs.process_stock_boot_inputs(target, XP_STOCK, "resume", output)["receipt"], receipt)
            self.assertEqual(receipt_file.read_bytes(), previous)

    @unittest.skipUnless(XP_STOCK.is_file() and XP_SIBLING.is_file() and zynq.ordinary._backend_available(),
                         "requires both held Cvitek BHB56XXX merge releases on Linux")
    def test_s19_xp_stock_distinguishes_primary_geometry_from_mixed_board_list(self):
        profile = inputs.S19_XP
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "roles"
            with self.assertRaises(zynq.BootInputExportError) as failure:
                inputs.process_stock_boot_inputs(profile.target, XP_STOCK, "export", output)
            self.assertFalse(failure.exception.output_created)
            self.assertFalse(output.exists())

            exported = inputs.process_stock_boot_inputs(profile.target, XP_SIBLING, "export", output)
            receipt = exported["receipt"]
            self.assertEqual(receipt["stock_release"], "20250207")
            self.assertTrue(receipt["selected_inner_bmu_and_component_signatures_verified"])
            self.assertEqual(receipt["selected_inner_bmu"]["board_label"], "Antminer S19 XP")
            self.assertEqual(receipt["bundled_root"], "s19j-pro")
            witness = receipt["stock_hashboard_topology"]
            self.assertEqual(witness["stock_hashboard_selectors"], ["BHB56801", "BHB56802"])
            self.assertEqual(witness["mixed_hashboard_selectors"], witness["stock_hashboard_selectors"])
            self.assertEqual(witness["mixed_hashboard_primary"], "BHB56801")
            self.assertEqual(witness["source_component_sha256"], receipt["files"]["BOOT.bin"]["sha256"])
            self.assertEqual(set(witness["stock_geometry"]), {"BHB56801"})
            geometry = witness["stock_geometry"]["BHB56801"]
            self.assertEqual((geometry["asic"], geometry["chips_per_chain"], geometry["declared_slots"],
                              geometry["stock_psu_family"]), ("BM1366", 110, 3, "APW12"))
            self.assertFalse(receipt["boot_or_install_authority"])
            self.assertEqual(inputs.process_stock_boot_inputs(profile.target, XP_SIBLING, "verify", output)["receipt"], receipt)
            witness["mixed_hashboard_selectors"][1] = "BHB56802-"
            (output / profile.receipt).write_bytes(zynq.ordinary._encoded(receipt))
            with self.assertRaises(ValueError):
                inputs.process_stock_boot_inputs(profile.target, XP_SIBLING, "verify", output)

    def test_s19_xp_readiness_surfaces_stock_and_held_analyzer_routes(self):
        target = inputs.S19_XP.target
        row = next(row for row in build_flash_readiness() if row.board_target == target)
        preview = stock_boot_input_preview(target)
        self.assertEqual(preview["stock_hashboard_selectors"], ["BHB56801", "BHB56802"])
        self.assertIn(preview["export_command"], row.sdcard_commands)
        self.assertIn("dcent package cv1835-variant-evidence --json", row.sdcard_commands)
        self.assertTrue(row.evidence_route_host_file_materialization_available)
        self.assertFalse(row.flash_allowed)

    @unittest.skipUnless(all(path.is_file() for path in (PLUS, HYDRO_2023, HYDRO_2024))
                         and zynq.ordinary._backend_available(), "requires held Cvitek stock merges on Linux")
    def test_ordinary_install_reopens_exact_model_and_release(self):
        fixtures = ((inputs.S19J_PRO_PLUS, PLUS), (inputs.S19_XP_HYDRO_20230908, HYDRO_2023),
                    (inputs.S19_XP_HYDRO, HYDRO_2024))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for profile, source in fixtures:
                with self.subTest(target=profile.target, release=profile.release):
                    output = root / profile.release
                    preview = sd_first_install.plan_sd_first_install(
                        board_target=profile.target, payload_path=source, dry_run=True)
                    self.assertEqual(preview["sd_first_state"], "vendor_inputs_verified")
                    self.assertFalse(preview["supported"])
                    authored = sd_first_install.plan_sd_first_install(
                        board_target=profile.target, payload_path=source, output_path=output, dry_run=False)
                    self.assertEqual(authored["sd_first_state"], "vendor_inputs_exported")
                    verified = inputs.process_stock_boot_inputs(profile.target, source, "verify", output)["receipt"]
                    self.assertEqual(verified, preview["build_plan"])
                    self.assertEqual(verified["stock_release"], profile.release)
                    self.assertEqual(verified.get("signed_header_firmware_version"), profile.header_firmware_version)
                    self.assertEqual(verified["selected_inner_bmu"]["board_label"], profile.merge.board_label)
                    self.assertTrue(verified["selected_inner_bmu_and_component_signatures_verified"])
                    self.assertFalse(verified["boot_or_install_authority"])
                    self.assertEqual(verified["stock_fit"]["embedded_hash_verified_count"], 6)
                    self.assertEqual(verified["files"]["BOOT.bin"], verified["stock_p3_reference"])
                    self.assertEqual(len(list(output.iterdir())), 9)
                    if profile == inputs.S19J_PRO_PLUS:
                        topology = verified["stock_hashboard_topology"]
                        self.assertEqual(topology["stock_hashboard_selectors"], ["BHB42612"])
                        self.assertEqual(topology["stock_geometry"]["BHB42612"]["chips_per_chain"], 120)
                        self.assertEqual(stock_boot_input_preview(profile.target)["stock_hashboard_selectors"], ["BHB42612"])
                        self.assertNotIn("nopic_variant_evidence", verified)
                        document = output / profile.receipt
                        previous = zynq.ordinary._encoded({k: v for k, v in verified.items() if k != "stock_hashboard_topology"})
                        document.write_bytes(previous)
                        self.assertEqual(inputs.process_stock_boot_inputs(profile.target, source, "verify", output)["receipt"], verified)
                        self.assertEqual(document.read_bytes(), previous)
                    blocked = sd_first_install.plan_sd_first_install(
                        board_target=profile.target, payload_path=source, device="/dev/null", dry_run=False)
                    self.assertEqual(blocked["sd_first_state"], "device_write_not_authorized")
            with self.assertRaises(ValueError):
                inputs.process_stock_boot_inputs(inputs.S19_XP_HYDRO.target, HYDRO_2024, "verify", root / "20230908")
            with self.assertRaisesRegex(ValueError, "Exact qualified"):
                inputs.process_stock_boot_inputs(inputs.S19J_PRO_PLUS.target, HYDRO_2024, "inspect")

    @unittest.skipUnless(PRO_A.is_file() and PRO.is_file() and zynq.ordinary._backend_available(),
                         "requires both held December 2022 Pro Cvitek stock merges on Linux")
    def test_equal_inner_bmu_does_not_make_the_outer_stock_release_interchangeable(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            reports = []
            for profile, source, sibling in ((inputs.S19J_PRO_A, PRO_A, PRO), (inputs.S19J_PRO, PRO, PRO_A)):
                with self.subTest(target=profile.target):
                    output = directory / profile.target
                    refuse = sd_first_install.plan_sd_first_install(
                        profile.target, sibling, dry_run=False, output_path=output)
                    self.assertEqual(refuse["sd_first_state"], "payload_invalid")
                    self.assertFalse(output.exists())
                    exported = sd_first_install.plan_sd_first_install(
                        profile.target, source, dry_run=False, output_path=output)
                    self.assertEqual(exported["sd_first_state"], "vendor_inputs_exported")
                    receipt = inputs.process_stock_boot_inputs(profile.target, source, "verify", output)["receipt"]
                    self.assertFalse(receipt["boot_or_install_authority"])
                    self.assertEqual(receipt["board_target"], profile.target)
                    self.assertEqual(receipt["selected_inner_bmu"]["board_label"], profile.merge.board_label)
                    reports.append(receipt)
            pro_a, pro = reports
            self.assertEqual(pro_a["files"], pro["files"])
            self.assertEqual(pro_a["selected_inner_bmu"]["sha256"], pro["selected_inner_bmu"]["sha256"])
            self.assertNotEqual(pro_a["source_bmu"], pro["source_bmu"])
            with self.assertRaises(ValueError):
                inputs.process_stock_boot_inputs(
                    inputs.S19J_PRO_A.target, PRO_A, "verify", directory / inputs.S19J_PRO.target)


if __name__ == "__main__":
    unittest.main()
