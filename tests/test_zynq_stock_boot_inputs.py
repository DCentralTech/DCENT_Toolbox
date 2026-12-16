# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the Linux ordinary-file boundary of exact Zynq stock receipts."""

import argparse
from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from dcent_toolbox.cli.commands import sdcard_boot_inputs
from dcent_toolbox.core import zynq_stock_boot_inputs as inputs
from dcent_toolbox.core.flash_readiness import build_flash_readiness, stock_boot_input_preview


STOCK_DIRECTORY = Path(__file__).resolve().parents[3] / "Latest Bitmain FW"
S19_XP_MERGE = STOCK_DIRECTORY / inputs.S19_XP_SOURCE
S19J_XP_MERGE = STOCK_DIRECTORY / inputs.S19J_XP_SOURCE_FILENAMES[0]
S19J_MERGE = STOCK_DIRECTORY / inputs.S19J_SOURCE
S19J_PRO_MERGE = STOCK_DIRECTORY / inputs.S19J_PRO_PIC_SOURCE
AIR_STOCK_DIRECTORY = STOCK_DIRECTORY.parent / "research/firmware-archive/vnish-farm-2026-05-01/stock/x19"
S19J_PRO_PLUS_MERGE = AIR_STOCK_DIRECTORY / "s19jpro-plus" / inputs.S19J_PRO_PLUS_SOURCE
S19A_STOCK = AIR_STOCK_DIRECTORY / "s19a" / inputs.S19A_SOURCE
S19A_PRO_STOCK = AIR_STOCK_DIRECTORY / "s19apro" / inputs.S19A_PRO_SOURCE


@unittest.skipUnless(inputs.ordinary._backend_available(), "requires Linux anchored ordinary files")
class StockBootInputsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "stock.bmu"
        self.directory = self.root / "output"
        self.target = inputs.S21_HYDRO.target
        self.receipt = inputs.S21_HYDRO.receipt

    def test_exact_profiles_refuse_nonpinned_source_before_signature_check(self):
        self.source.write_bytes(b"different source under an operator-selected target")
        with patch.object(inputs, "verify_bmu") as verify:
            for target in inputs.SUPPORTED_TARGETS:
                with self.subTest(target=target), self.assertRaises(inputs.BootInputExportError) as caught:
                    inputs.process_stock_boot_inputs(target, self.source, "export", self.directory)
                self.assertFalse(caught.exception.output_created)
        verify.assert_not_called()
        self.assertFalse(self.directory.exists())

    def test_inspect_creates_no_export_and_verify_reconstructs_receipt(self):
        source_file = Mock()
        report = {"board_target": self.target}
        members = {"uImage": b"authenticated firmware role"}
        with (patch.object(inputs, "_open_release", return_value=(source_file, inputs.S21_HYDRO)),
              patch.object(inputs, "_authenticate", return_value=(report, members)) as auth):
            observed = inputs.process_stock_boot_inputs(self.target, self.source, "inspect")
            self.assertFalse(observed["output_readback_matches"])
            self.assertFalse(self.directory.exists())
            inputs.process_stock_boot_inputs(self.target, self.source, "export", self.directory)
            (self.directory / self.receipt).write_bytes(b"{}\n")
            with self.assertRaisesRegex(ValueError, self.receipt):
                inputs.process_stock_boot_inputs(self.target, self.source, "verify", self.directory)
        self.assertEqual(auth.call_count, 3)

    def test_shared_stock_subtype_selects_separate_exact_release_profiles(self):
        xp_plus = inputs.S19_XP_PLUS_HYDRO
        self.assertEqual(xp_plus.target, "am2-s19xp-plus-hydro")
        self.assertIn(xp_plus.target, inputs.SUPPORTED_TARGETS)
        self.assertEqual(xp_plus.subtype, inputs.S21_HYDRO.subtype)
        self.assertNotEqual(xp_plus.source_pin, inputs.S21_HYDRO.source_pin)
        self.assertIsNone(xp_plus.selector)
        data = b"synthetic exact release"
        self.source.write_bytes(data)
        profile = replace(xp_plus, source_bytes=len(data), source_sha256=inputs._pin(data)["sha256"])
        with (patch.dict(inputs._PROFILES, {profile.target: (profile,)}),
              patch.object(inputs, "_authenticate", return_value=({}, {})) as authenticate):
            inputs.process_stock_boot_inputs(xp_plus.target, self.source, "inspect")
        self.assertIs(authenticate.call_args.args[1], profile)

    def test_hydro_signed_topology_preserves_absent_pic_and_excludes_other_selectors(self):
        topology = inputs.hydro_stock_topology
        body = b"pinned stock filesystem"
        row = {
            "machine": "H6HB70801", "asic": {"asic_id": "BM1370", "asic_addr_interval": 1},
            "chain": {"chain_asic_num": 85, "chain_num": 3},
            "processor": {"type": "ZYNQ7007"}, "power": {"type": "APW11"},
        }
        data = json.dumps({"config": [row, {**row, "machine": "H6HB70802"}]}).encode()
        witness = topology.HydroTopologyWitness(
            inputs._pin(body)["sha256"], inputs._pin(data)["sha256"], ("H6HB70801",),
        )
        with (patch.object(topology, "_validate_uboot", return_value=({}, b"gzip")),
              patch.object(topology, "_bounded_gzip", return_value=b"ext2"),
              patch.object(topology, "_Ext2Reader") as reader):
            reader.return_value.read_file.return_value = data
            observed = topology.read_from_zynq(body, witness, "S21e Hydro FR-1.42")
            self.assertEqual(observed["stock_hashboard_selectors"], ["H6HB70801"])
            self.assertEqual(set(observed["stock_geometry"]), {"H6HB70801"})
            self.assertIsNone(observed["stock_geometry"]["H6HB70801"]["pic_type"])
            self.assertFalse(observed["physical_controller_binding_verified"])
            reader.return_value.read_file.assert_called_once_with("/etc/topol.conf")
            reader.return_value.read_file.return_value = data + b" "
            with self.assertRaisesRegex(ValueError, "stock topology differs"):
                topology.read_from_zynq(body, witness, "S21e Hydro FR-1.42")

    @unittest.skipUnless(S19_XP_MERGE.is_file() and S19J_XP_MERGE.is_file(),
                         "requires both exact held Zynq BHB56XXX merges")
    def test_s19_xp_zynq_mixed_stock_list_preserves_primary_geometry(self):
        profile = inputs.S19_XP
        with self.assertRaises(inputs.BootInputExportError) as error:
            inputs.process_stock_boot_inputs(profile.target, S19J_XP_MERGE, "export", self.directory)
        self.assertFalse(error.exception.output_created)
        self.assertFalse(self.directory.exists())

        receipt = inputs.process_stock_boot_inputs(profile.target, S19_XP_MERGE, "export", self.directory)["receipt"]
        self.assertTrue(receipt["selected_inner_bmu_and_component_signatures_verified"])
        self.assertEqual(receipt["selected_inner_bmu"]["board_label"], "Antminer S19 XP")
        self.assertEqual(receipt["bootgen_verified_signature_count"], 4)
        self.assertEqual(len(receipt["files"]), 9)
        topology = receipt["stock_hashboard_topology"]
        self.assertEqual(topology["stock_hashboard_selectors"], ["BHB56801", "BHB56802"])
        self.assertEqual(topology["mixed_hashboard_selectors"], topology["stock_hashboard_selectors"])
        self.assertEqual(topology["mixed_hashboard_primary"], "BHB56801")
        self.assertEqual(set(topology["stock_geometry"]), {"BHB56801"})
        primary = topology["stock_geometry"]["BHB56801"]
        self.assertEqual((primary["asic"], primary["chips_per_chain"], primary["pic_type"]), ("BM1366", 110, "PIC1704"))
        self.assertFalse(receipt["boot_or_install_authority"])
        self.assertFalse(topology["physical_controller_binding_verified"])
        checked = inputs.process_stock_boot_inputs(profile.target, S19_XP_MERGE, "verify", self.directory)
        self.assertEqual(checked["receipt"], receipt)
        topology["mixed_hashboard_selectors"][1] = "BHB56803"
        (self.directory / profile.receipt).write_bytes(inputs.ordinary._encoded(receipt))
        with self.assertRaisesRegex(ValueError, profile.receipt):
            inputs.process_stock_boot_inputs(profile.target, S19_XP_MERGE, "verify", self.directory)

    def test_s19_xp_stock_advisor_keeps_the_separate_vendor_recovery_route(self):
        target = inputs.S19_XP.target
        row = next(row for row in build_flash_readiness() if row.board_target == target)
        preview = stock_boot_input_preview(target)
        self.assertEqual(preview["stock_hashboard_selectors"], ["BHB56801", "BHB56802"])
        self.assertIn(preview["export_command"], row.sdcard_commands)
        self.assertIn(f"dcent recovery xilinx {target} --json", row.sdcard_commands)
        self.assertTrue(row.evidence_route_host_file_materialization_available)
        self.assertFalse(row.flash_allowed)

    @unittest.skipUnless(S19J_MERGE.is_file() and S19J_PRO_MERGE.is_file(),
                         "requires both held S19j and S19j Pro Zynq stock merges")
    def test_s19j_shared_signed_member_requires_the_exact_model_parent(self):
        profile = inputs.S19J
        peer = inputs.process_stock_boot_inputs(inputs.S19J_PRO_NOPIC.target, S19J_PRO_MERGE, "inspect")["receipt"]
        with self.assertRaises(inputs.BootInputExportError) as caught:
            inputs.process_stock_boot_inputs(profile.target, S19J_PRO_MERGE, "export", self.directory)
        self.assertFalse(caught.exception.output_created)
        self.assertFalse(self.directory.exists())

        receipt = inputs.process_stock_boot_inputs(profile.target, S19J_MERGE, "export", self.directory)["receipt"]
        self.assertEqual(receipt["selected_inner_bmu"]["sha256"], peer["selected_inner_bmu"]["sha256"])
        self.assertEqual(receipt["selected_inner_bmu"]["board_label"], "Antminer S19j")
        self.assertNotEqual(receipt["source_bmu"], peer["source_bmu"])
        topology = receipt["stock_hashboard_topology"]
        self.assertEqual(topology["stock_hashboard_selectors"], ["BHB42701"])
        self.assertEqual(set(topology["stock_geometry"]), {"BHB42701"})
        geometry = topology["stock_geometry"]["BHB42701"]
        self.assertEqual((geometry["asic"], geometry["chips_per_chain"], geometry["declared_slots"]), ("BM1362", 108, 4))
        self.assertFalse(receipt["boot_or_install_authority"])
        self.assertEqual(inputs.process_stock_boot_inputs(profile.target, S19J_MERGE, "verify", self.directory)["receipt"], receipt)
        self.assertEqual(stock_boot_input_preview(profile.target)["stock_hashboard_selectors"], ["BHB42701"])

    def test_s21_xp_hydro_has_distinct_pins_for_both_signed_releases(self):
        current = inputs.S21_XP_HYDRO
        archived = inputs.S21_XP_HYDRO_20241011
        self.assertEqual(inputs._PROFILES[current.target], (current, archived))
        self.assertEqual(archived.subtype, current.subtype)
        self.assertEqual(archived.release, "20241011")
        self.assertNotEqual(archived.source_pin, current.source_pin)
        self.assertNotEqual(archived.source_pin, inputs.S21E_XP_HYDRO_H6.source_pin)
        self.assertNotEqual(archived.receipt, current.receipt)

    def test_base_s21_hydro_keeps_may_and_fr120_as_separate_exact_releases(self):
        current = inputs.S21_HYDRO
        archived = inputs.S21_HYDRO_20240519
        self.assertEqual(inputs._PROFILES["am2-s21-hydro"], (current, archived))
        self.assertEqual(archived.subtype, current.subtype)
        self.assertEqual(archived.release, "20240519")
        self.assertNotEqual(archived.source_pin, current.source_pin)
        self.assertNotEqual(archived.source_pin, inputs.S19_XP_PLUS_HYDRO.source_pin)
        self.assertNotEqual(archived.receipt, current.receipt)

    def test_s21e_xp_hydro_h6_keeps_independent_release_and_sibling_pins(self):
        archived = inputs.S21E_XP_HYDRO_H6
        current = inputs.S21E_XP_HYDRO_H6_FR156
        self.assertEqual(inputs._PROFILES[archived.target], (archived, current))
        self.assertEqual(current.subtype, archived.subtype)
        self.assertEqual(current.selector, "H6HB70602")
        self.assertEqual(current.release, "20260227")
        self.assertNotEqual(current.source_pin, archived.source_pin)
        self.assertNotEqual(current.source_pin, inputs.S21_XP_HYDRO.source_pin)
        self.assertNotEqual(current.source_pin, inputs.U3S21EXPH.source_pin)
        self.assertNotEqual(current.receipt, archived.receipt)

    def test_xp_hydro_uses_the_rooted_zynq_record_inside_its_own_merge(self):
        xp = inputs.S19_XP_HYDRO
        older = inputs.S19_XP_HYDRO_20230908
        self.assertIn("am2-s19xp-hydro", inputs.SUPPORTED_TARGETS)
        self.assertNotIn("am2-xil-s19xp-hydro", inputs.SUPPORTED_TARGETS)
        self.assertEqual(xp.subtype, "zynq7007_HHB56XXX")
        self.assertEqual(xp.release, "20240923")
        self.assertEqual(xp.merge.inner_offset, 12737610)
        self.assertEqual(xp.merge.board_label, "Antminer S19 XP Hyd.")
        self.assertNotEqual(xp.source_pin, xp.merge.pin)
        self.assertIsNone(inputs.S19_XP_PLUS_HYDRO.merge)
        self.assertEqual(inputs._PROFILES[xp.target], (xp, older))
        self.assertEqual(older.subtype, xp.subtype)
        self.assertEqual(older.release, "20230908041025")
        self.assertEqual(older.header_firmware_version, "")
        self.assertEqual(older.merge.inner_offset, 16384)
        self.assertNotEqual(xp.source_pin, older.source_pin)
        self.assertNotEqual(xp.merge.pin, older.merge.pin)
        self.assertNotEqual(xp.receipt, older.receipt)

    def test_merged_profile_keeps_separate_parent_and_inner_pins(self):
        hydro = inputs.S21_PLUS_HYDRO
        self.assertIn(hydro.target, inputs.SUPPORTED_TARGETS)
        self.assertEqual(hydro.subtype, "zynq7007_H6HB70701")
        self.assertEqual(hydro.selector, "H6HB70701")
        self.assertEqual(hydro.merge.inner_offset, 16384)
        self.assertNotEqual(hydro.source_pin, hydro.merge.pin)
        earlier = inputs.S21_PLUS_HYDRO_20250219
        self.assertEqual((earlier.target, earlier.subtype), (hydro.target, hydro.subtype))
        self.assertEqual(earlier.merge.inner_offset, 12753000)
        self.assertNotEqual(earlier.merge.pin, hydro.merge.pin)
        latest = inputs.S21_PLUS_HYDRO_FR1135
        self.assertIn(latest, inputs._PROFILES[hydro.target])
        self.assertNotEqual(latest.merge.pin, hydro.merge.pin)
        self.assertEqual(latest.merge.inner_offset, 16384)
        s21e = inputs.S21E_HYDRO
        self.assertIn(s21e.target, inputs.SUPPORTED_TARGETS)
        self.assertNotIn("amlogic-s21ehydro", inputs.SUPPORTED_TARGETS)
        self.assertEqual(s21e.subtype, "zynq7007_HHB70801")
        self.assertNotIn(s21e, inputs._PROFILES[hydro.target])
        self.assertIsNone(inputs.S21_XP_HYDRO.merge)

    def test_hydro_hv_variants_keep_stock_custody_and_model_receipts_separate(self):
        profiles = ((inputs.S21_XP_HYDRO_HV, inputs.S21_XP_HYDRO, "H6HB70502"),
                    (inputs.S21_PLUS_HYDRO_HV, inputs.S21_PLUS_HYDRO_FR1135, "H6HB70704"),
                    (inputs.S21_PLUS_HYDRO_HV_FR123, inputs.S21_PLUS_HYDRO, "H6HB70704"))
        for variant, base, hashboard in profiles:
            with self.subTest(variant=variant.identifier):
                self.assertEqual(variant.source_pin, base.source_pin)
                self.assertEqual(variant.merge, base.merge)
                self.assertEqual(variant.selector, hashboard)
                self.assertEqual(variant.hydro_variant.original_psu_from_publisher, "APW11G0")
                self.assertNotEqual(variant.target, base.target)
                self.assertNotEqual(variant.receipt, base.receipt)
                self.assertIn(variant, inputs._PROFILES[variant.target])

    def test_nopic_stock_inputs_bind_exact_selectors_and_separate_receipts(self):
        self.assertEqual(inputs.S19_88_NOPIC.merge, inputs.S19_88.merge)
        self.assertEqual(inputs.S19_126_NOPIC.merge, inputs.S19_88.merge)
        profiles = inputs.S19_NOPIC_STOCK_INPUTS
        self.assertEqual(len({stock.receipt for stock in (*profiles, inputs.S19_88)}), len(profiles) + 1)
        self.assertEqual({hashboard for stock in profiles for hashboard in stock.nopic_variant.hashboard_ids},
                         {"BHB42811", "BHB42821", "BHB42831", "BHB42841", "BHB42603", "BHB42631",
                          "BHB42651", "BHB42612", "BHB56902"})
        self.assertEqual(inputs.S19K_PRO_BHB56902.nopic_variant.hashboard_ids, ("BHB56902",))

    @unittest.skipUnless(S19J_PRO_PLUS_MERGE.is_file(), "requires the held S19j Pro+ merge")
    def test_s19j_pro_plus_and_nopic_keep_distinct_stock_receipts(self):
        normal, nopic = inputs.S19J_PRO_PLUS, inputs.S19J_PRO_PLUS_NOPIC
        regular = inputs.process_stock_boot_inputs(normal.target, S19J_PRO_PLUS_MERGE, "export", self.directory)["receipt"]
        variant = inputs.process_stock_boot_inputs(nopic.target, S19J_PRO_PLUS_MERGE, "inspect")["receipt"]
        self.assertEqual(regular["selected_inner_bmu"], variant["selected_inner_bmu"])
        self.assertEqual(regular["files"], variant["files"])
        self.assertEqual(regular["stock_hashboard_topology"]["stock_hashboard_selectors"], ["BHB42612"])
        self.assertEqual(variant["nopic_variant_evidence"]["stock_hashboard_selectors"], ["BHB42612"])
        self.assertNotEqual(regular["schema"], variant["schema"])
        self.assertFalse(regular["boot_or_install_authority"])
        with self.assertRaisesRegex(ValueError, "namespace differs"):
            inputs.process_stock_boot_inputs(nopic.target, S19J_PRO_PLUS_MERGE, "verify", self.directory)

    @unittest.skipUnless(S19J_PRO_MERGE.is_file(), "requires the held S19j Pro merge")
    def test_s19j_pro_pic_stock_binds_the_exact_member_and_its_three_selectors(self):
        pic, nopic = inputs.S19J_PRO_PIC, inputs.S19J_PRO_NOPIC
        exact = inputs.process_stock_boot_inputs(pic.target, S19J_PRO_MERGE, "export", self.directory)["receipt"]
        generic = inputs.process_stock_boot_inputs(nopic.target, S19J_PRO_MERGE, "inspect")["receipt"]
        self.assertEqual(exact["source_bmu"], generic["source_bmu"])
        self.assertEqual(exact["selected_inner_bmu"]["variant"], "zynq7007_BHB42601")
        self.assertEqual(generic["selected_inner_bmu"]["variant"], "zynq7007_BHB42XXX")
        self.assertNotEqual(exact["selected_inner_bmu"]["sha256"], generic["selected_inner_bmu"]["sha256"])
        topology = exact["stock_hashboard_topology"]
        self.assertEqual(topology["stock_hashboard_selectors"], ["BHB42601", "BHB42621", "BHB42641"])
        self.assertTrue(all(row["asic"] == "BM1362" and row["chips_per_chain"] == 126
                            for row in topology["stock_geometry"].values()))
        self.assertEqual(generic["nopic_variant_evidence"]["stock_hashboard_selectors"],
                         ["BHB42603", "BHB42631", "BHB42651"])
        self.assertEqual(exact["bootgen_verified_signature_count"], 4)
        self.assertFalse(exact["boot_or_install_authority"])
        self.assertFalse(topology["physical_controller_binding_verified"])
        self.assertEqual(inputs.process_stock_boot_inputs(pic.target, S19J_PRO_MERGE, "verify", self.directory)["receipt"], exact)
        with self.assertRaisesRegex(ValueError, "namespace differs"):
            inputs.process_stock_boot_inputs(nopic.target, S19J_PRO_MERGE, "verify", self.directory)

    def test_same_board_release_changes_receipt_even_with_identical_role_bytes(self):
        target = inputs.S21_PLUS_HYDRO.target
        current = b"current carrier"
        earlier = b"earlier carrier"
        self.assertEqual(len(current), len(earlier))
        self.source.write_bytes(current)
        renamed = self.root / "FR-1.23.bmu"
        renamed.write_bytes(earlier)
        profiles = tuple(
            replace(profile, source_bytes=len(data), source_sha256=inputs._pin(data)["sha256"])
            for profile, data in ((inputs.S21_PLUS_HYDRO, current), (inputs.S21_PLUS_HYDRO_20250219, earlier))
        )

        def authenticate(held, profile):
            self.assertEqual(held.sha, profile.source_sha256)
            return {"stock_release": profile.release}, {"uImage": b"shared boot role"}

        with (patch.dict(inputs._PROFILES, {target: profiles}),
              patch.object(inputs, "_authenticate", side_effect=authenticate) as authenticated):
            exported = inputs.process_stock_boot_inputs(target, renamed, "export", self.directory)
            self.assertEqual(exported["state"], profiles[1].success_state)
            self.assertTrue((self.directory / profiles[1].receipt).is_file())
            self.assertFalse((self.directory / profiles[0].receipt).exists())
            self.assertTrue(inputs.process_stock_boot_inputs(target, renamed, "verify", self.directory)[
                "output_readback_matches"])
            with self.assertRaisesRegex(ValueError, "namespace differs"):
                inputs.process_stock_boot_inputs(target, self.source, "verify", self.directory)
        self.assertEqual([call.args[1] for call in authenticated.call_args_list],
                         [profiles[1], profiles[1], profiles[0]])

    def test_merge_requires_exact_zynq_record_and_inner_extent(self):
        hydro = inputs.S21_PLUS_HYDRO
        good = b"publisher-selected Zynq BMU extent"
        raw = b"head" + good + b"separate sibling"
        merge = replace(hydro.merge, inner_offset=4, size_bytes=len(good), sha256=inputs._pin(good)["sha256"])
        record = Mock(variant_name=hydro.subtype, hw_version=merge.board_label,
                      filename="update.bmu", bmu_offset=4, part_size=len(good))
        sibling = Mock(variant_name="AMLCtrl_H6HB70701")
        parent = Mock(partitions=[record, sibling])
        self.source.write_bytes(raw)
        with inputs.ordinary._resources() as resources, patch.object(inputs, "parse_bmu", return_value=parent) as parse:
            directory = inputs.ordinary._Directory(self.root)
            resources.append(directory)
            held = inputs.ordinary._File(directory, self.source.name, len(raw))
            resources.append(held)
            with patch.object(held, "chunks", wraps=held.chunks) as chunks:
                selected, pin = inputs._selected_inner_bmu(held, merge, hydro.subtype)
            parse.assert_called_once_with(Path(f"/proc/self/fd/{held.fd}"))
            chunks.assert_called_once_with(merge.inner_offset, merge.inner_offset + merge.size_bytes)
            self.assertEqual(selected, good)
            self.assertEqual(pin, {**inputs._pin(good), "offset": 4, "variant": hydro.subtype,
                                   "board_label": merge.board_label})
            changed = replace(merge, sha256=inputs._pin(b"-" * len(good))["sha256"])
            with self.assertRaisesRegex(ValueError, "independent pin"):
                inputs._selected_inner_bmu(held, changed, hydro.subtype)
            parent.partitions = [record, record]
            with self.assertRaisesRegex(ValueError, "Exactly one qualified"):
                inputs._selected_inner_bmu(held, merge, hydro.subtype)

    def test_s19_88_host_profile_scopes_the_large_source_and_pins_before_selection(self):
        refresh = inputs.S19_88
        self.assertEqual(inputs._PROFILES["am2-s19-88"], (refresh,))
        self.assertNotIn("am2-s19", inputs.SUPPORTED_TARGETS)
        self.assertNotIn("am2-xil-s19-88", inputs.SUPPORTED_TARGETS)
        self.assertEqual(refresh.subtype, "zynq7007_BHB42801")
        self.assertEqual(refresh.header_firmware_version, "")
        self.assertEqual(refresh.merge.inner_offset, 77_794_037)
        self.assertNotEqual(refresh.source_pin, refresh.merge.pin)
        self.assertEqual(stock_boot_input_preview(refresh.target)["stock_hashboard_selectors"], ["BHB42801"])
        sibling = stock_boot_input_preview(inputs.S19_88_NOPIC.target)
        self.assertEqual(sibling["stock_hashboard_selectors"], ["BHB42811", "BHB42821", "BHB42831"])
        with self.source.open("wb") as stream:
            stream.truncate(refresh.source_bytes)
        with patch.object(inputs, "parse_bmu") as parse:
            with self.assertRaisesRegex(inputs.BootInputExportError, "Exact qualified S19"):
                inputs.process_stock_boot_inputs(refresh.target, self.source, "export", self.directory)
            with self.assertRaises(inputs.BootInputExportError):
                inputs.process_stock_boot_inputs(inputs.S19I.target, self.source, "export", self.directory)
            held = Mock(size=refresh.source_bytes, sha="wrong")
            with self.assertRaisesRegex(ValueError, "outer stock release pin required"):
                inputs._authenticate(held, refresh)
        parse.assert_not_called()
        self.assertFalse(self.directory.exists())

    def test_legacy_pro_hydro_uses_exact_empty_header_and_distinct_catalog_release(self):
        hydro = inputs.S19_PRO_HYDRO
        self.assertIn(hydro.target, inputs.SUPPORTED_TARGETS)
        self.assertNotIn("am2-s19pro-hydro-120", inputs.SUPPORTED_TARGETS)
        self.assertEqual(hydro.release, "202402021734")
        self.assertEqual(hydro.header_firmware_version, "")
        self.assertIsNone(inputs.S21_HYDRO.header_firmware_version)

        raw = b"exact synthetic legacy source"
        self.source.write_bytes(raw)
        pin = inputs._pin(raw)
        selected = replace(hydro, source_bytes=pin["bytes"], source_sha256=pin["sha256"])
        single = Mock(root_key_id="s21-hyd", miner_type_match=True, firmware_version=hydro.release)
        verified = Mock(single_bmu=single)
        verified.overall_status.return_value = "PASS_SINGLE_BMU"
        with (inputs.ordinary._resources() as resources,
              patch.object(inputs, "verify_bmu", return_value=verified),
              patch.object(inputs, "inspect_zynq_bmu_boot") as inspect):
            with self.assertRaisesRegex(ValueError, "Independently rooted"):
                inputs.authenticate_profile(selected, self.source, resources)
        inspect.assert_not_called()

    def test_pro_plus_hydro_uses_its_own_legacy_header_and_release(self):
        standard = inputs.S19_PRO_HYDRO
        pro_plus = inputs.S19_PRO_PLUS_HYDRO
        self.assertIn("am2-s19pro-plus-hydro", inputs.SUPPORTED_TARGETS)
        self.assertNotIn("am2-xil-s19pro-plus-hydro", inputs.SUPPORTED_TARGETS)
        self.assertEqual(pro_plus.subtype, "zynq7007_HHB42XXX")
        self.assertEqual(pro_plus.release, "202303081530")
        self.assertEqual(pro_plus.header_firmware_version, "")
        self.assertNotEqual(standard.subtype, pro_plus.subtype)
        self.assertNotEqual(standard.source_pin, pro_plus.source_pin)
        self.assertNotEqual(standard.receipt, pro_plus.receipt)

    def test_pro_hydro_mar2023_and_feb2024_reject_each_others_exact_receipt(self):
        current, archived = inputs.S19_PRO_HYDRO, inputs.S19_PRO_HYDRO_20230308
        self.assertEqual(inputs._PROFILES[current.target], (current, archived))
        self.assertEqual(current.subtype, archived.subtype)
        self.assertEqual(archived.release, "202303081529")
        self.assertEqual(current.header_firmware_version, archived.header_firmware_version)
        self.assertEqual(archived.header_firmware_version, "")
        self.assertNotEqual(current.source_pin, archived.source_pin)
        self.assertNotEqual(inputs.S19_PRO_PLUS_HYDRO.source_pin, archived.source_pin)

        files = (self.root / "march-name.bmu", self.root / "february-name.bmu")
        # Filename deliberately contradicts the release identity of each source.
        data = (b"exclusive 2024 source", b"exclusive 2023 source")
        profiles = tuple(
            replace(profile, source_bytes=len(payload), source_sha256=inputs._pin(payload)["sha256"])
            for profile, payload in zip((current, archived), data)
        )
        for file, payload in zip(files, data):
            file.write_bytes(payload)

        def authenticate(held, profile):
            self.assertEqual(held.sha, profile.source_sha256)
            return {"stock_release": profile.release, "source_bmu": profile.source_pin}, {"uImage": b"shared role"}

        with (patch.dict(inputs._PROFILES, {current.target: profiles}),
              patch.object(inputs, "_authenticate", side_effect=authenticate)):
            for index, profile in enumerate(profiles):
                with self.subTest(release=profile.release):
                    output = self.root / profile.identifier
                    result = inputs.process_stock_boot_inputs(current.target, files[index], "export", output)
                    self.assertEqual(result["state"], profile.success_state)
                    self.assertTrue((output / profile.receipt).is_file())
                    self.assertTrue(inputs.process_stock_boot_inputs(
                        current.target, files[index], "verify", output)["output_readback_matches"])
                    with self.assertRaisesRegex(ValueError, "namespace differs"):
                        inputs.process_stock_boot_inputs(current.target, files[1 - index], "verify", output)

    def test_s19e_xp_hydro_has_its_own_release_in_the_shared_hhb56xxx_family(self):
        exact = inputs.S19E_XP_HYDRO
        sibling = inputs.S19_XP_HYDRO
        self.assertIn("am2-s19exp-hydro", inputs.SUPPORTED_TARGETS)
        self.assertNotIn("am2-xil-s19e-xp-hydro", inputs.SUPPORTED_TARGETS)
        self.assertEqual(exact.subtype, sibling.subtype)
        self.assertEqual(exact.release, "20240624")
        self.assertEqual(exact.selector, "H6HB56702")
        self.assertIsNone(exact.merge)
        self.assertNotEqual(exact.source_pin, sibling.source_pin)
        self.assertNotEqual(exact.receipt, sibling.receipt)

    def test_t19_pro_hydro_keeps_the_exact_source_separate_from_s19e_xp_hydro(self):
        t19_pro = inputs.T19_PRO_HYDRO
        s19e_xp = inputs.S19E_XP_HYDRO
        self.assertEqual(inputs._PROFILES["am2-t19pro-hydro"], (t19_pro,))
        self.assertEqual(inputs._PROFILES["am2-s19exp-hydro"], (s19e_xp,))
        self.assertNotIn("am2-xil-t19pro-hydro", inputs.SUPPORTED_TARGETS)
        self.assertEqual(inputs._PROFILES["am2-t19-hydro"], (inputs.T19_HYDRO,))
        self.assertEqual(t19_pro.subtype, s19e_xp.subtype)
        self.assertEqual(t19_pro.release, "20240417")
        self.assertIsNone(t19_pro.merge)
        self.assertNotEqual(t19_pro.source_pin, s19e_xp.source_pin)
        self.assertNotEqual(t19_pro.receipt, s19e_xp.receipt)

    def test_legacy_base_t19_hydro_requires_its_raw_signed_header_identity(self):
        t19 = inputs.T19_HYDRO
        self.assertNotIn("am2-xil-t19-hydro", inputs.SUPPORTED_TARGETS)
        self.assertEqual(t19.legacy_header_miner_type, b"S19\0\0\0\0\0")
        self.assertIsNone(inputs.T19_PRO_HYDRO.legacy_header_miner_type)
        self.assertEqual(t19.header_firmware_version, "")
        self.assertEqual(t19.selector, "HHB28602")

        raw = b"pinned synthetic legacy BMU"
        self.source.write_bytes(raw)
        profile = replace(t19, source_bytes=len(raw), source_sha256=inputs._pin(raw)["sha256"])
        single = Mock(root_key_id="s21-hyd", miner_type_match=None, firmware_version="")
        verification = Mock(single_bmu=single)
        verification.overall_status.return_value = "PASS_SINGLE_BMU"
        with (inputs.ordinary._resources() as resources,
              patch.object(inputs, "verify_bmu", return_value=verification) as verify,
              patch.object(inputs, "inspect_zynq_bmu_boot", side_effect=ValueError("signed boot inspection")) as inspect):
            single.miner_type_header_hash = int.from_bytes(b"T19\0\0\0\0\0", "little")
            with self.assertRaisesRegex(ValueError, "Independently rooted"):
                inputs.authenticate_profile(profile, self.source, resources)
            inspect.assert_not_called()

            single.miner_type_header_hash = int.from_bytes(t19.legacy_header_miner_type, "little")
            with self.assertRaisesRegex(ValueError, "signed boot inspection"):
                inputs.authenticate_profile(profile, self.source, resources)
            inspect.assert_called_once_with(raw, check_bootgen_signatures=True)
            self.assertTrue(all(call.kwargs == {"miner_type": None, "root_key_ids": ["s21-hyd"]}
                                for call in verify.call_args_list))

    def test_legacy_s19_hydro_uses_its_own_package_pin_and_selector(self):
        s19 = inputs.S19_HYDRO
        t19 = inputs.T19_HYDRO
        self.assertEqual(inputs._PROFILES["am2-s19-hydro"], (s19,))
        self.assertEqual(inputs._PROFILES["am2-t19-hydro"], (t19,))
        self.assertNotIn("am2-xil-s19-hydro", inputs.SUPPORTED_TARGETS)
        self.assertEqual(s19.legacy_header_miner_type, t19.legacy_header_miner_type)
        self.assertEqual(s19.header_firmware_version, "")
        self.assertEqual(s19.selector, "HHB28601")
        self.assertEqual(s19.release, "202212170935")
        self.assertNotEqual(s19.source_pin, t19.source_pin)
        self.assertNotEqual(s19.receipt, t19.receipt)

    def test_s19a_family_keeps_exact_numeric_headers_and_board_routes(self):
        base = inputs.S19A
        pro = inputs.S19A_PRO
        for profile, selector, prefix, release in ((base, "BHB28611", "02", "202212061830"),
                                                   (pro, "BHB28501", "03", "202212061831")):
            with self.subTest(target=profile.target):
                self.assertEqual(inputs._PROFILES[profile.target], (profile,))
                self.assertNotIn(profile.target.replace("am2-", "am2-xil-"), inputs.SUPPORTED_TARGETS)
                self.assertEqual(profile.legacy_header_miner_type.hex(), prefix + "00" * 7)
                self.assertEqual(profile.header_firmware_version, "")
                self.assertEqual(profile.selector, selector)
                self.assertEqual(profile.release, release)
                self.assertEqual(stock_boot_input_preview(profile.target)["stock_hashboard_selectors"], [selector])

    @unittest.skipUnless(S19A_STOCK.is_file() and S19A_PRO_STOCK.is_file(), "requires both held S19a stock releases")
    def test_s19a_stock_reauthenticates_both_rosters_and_historical_pro_receipt(self):
        candidates = ((inputs.S19A, S19A_STOCK, S19A_PRO_STOCK, 72), (inputs.S19A_PRO, S19A_PRO_STOCK, S19A_STOCK, 100))
        for profile, source, wrong_source, chips in candidates:
            with self.subTest(target=profile.target):
                output = self.root / profile.target
                with self.assertRaises(inputs.BootInputExportError) as error:
                    inputs.process_stock_boot_inputs(profile.target, wrong_source, "export", output)
                self.assertFalse(error.exception.output_created)
                self.assertFalse(output.exists())
                receipt = inputs.process_stock_boot_inputs(profile.target, source, "export", output)["receipt"]
                self.assertTrue(receipt["whole_container_and_component_signatures_verified"])
                witness = receipt["stock_hashboard_topology"]
                self.assertEqual(witness["stock_hashboard_selectors"], [profile.selector])
                self.assertEqual(witness["stock_geometry"][profile.selector]["chips_per_chain"], chips)
                self.assertFalse(receipt["boot_or_install_authority"])
                if profile == inputs.S19A_PRO:
                    prior = inputs.ordinary._encoded({k: v for k, v in receipt.items() if k != "stock_hashboard_topology"})
                    (output / profile.receipt).write_bytes(prior)
                verified = inputs.process_stock_boot_inputs(profile.target, source, "verify", output)
                self.assertEqual(verified["receipt"], receipt)
                if profile == inputs.S19A_PRO:
                    self.assertEqual((output / profile.receipt).read_bytes(), prior)

    def test_s19i_has_its_own_exact_pin_with_the_shared_legacy_s19_header(self):
        s19i = inputs.S19I
        s19_hydro = inputs.S19_HYDRO
        self.assertEqual(inputs._PROFILES["am2-s19i"], (s19i,))
        self.assertNotIn("am2-xil-s19i", inputs.SUPPORTED_TARGETS)
        self.assertEqual(s19i.legacy_header_miner_type, s19_hydro.legacy_header_miner_type)
        self.assertEqual(s19i.header_firmware_version, "")
        self.assertEqual(s19i.selector, "NBS2003")
        self.assertEqual(s19i.release, "202104272304")
        self.assertNotEqual(s19i.source_pin, s19_hydro.source_pin)
        self.assertNotEqual(s19i.receipt, s19_hydro.receipt)

    def test_partial_write_reports_output_without_receipt(self):
        report = {"board_target": self.target}
        with (patch.object(inputs, "_open_release", return_value=(Mock(), inputs.S21_HYDRO)),
              patch.object(inputs, "_authenticate", return_value=(report, {"uImage": b"original"})),
              patch.object(inputs.ordinary, "_write", side_effect=OSError("store fault"))):
            with self.assertRaisesRegex(inputs.BootInputExportError, "store fault") as caught:
                inputs.process_stock_boot_inputs(self.target, self.source, "export", self.directory)
        self.assertTrue(caught.exception.output_created)
        self.assertTrue(self.directory.is_dir())
        self.assertFalse((self.directory / self.receipt).exists())

    def test_existing_output_stays_intact(self):
        self.directory.mkdir()
        original = self.directory / "keep"
        original.write_bytes(b"original")
        with patch.object(inputs, "_open_release") as auth:
            with self.assertRaisesRegex(inputs.BootInputExportError, "Select a new ordinary"):
                inputs.process_stock_boot_inputs(self.target, self.source, "export", self.directory)
        auth.assert_not_called()
        self.assertEqual(original.read_bytes(), b"original")

    def test_refusal_json_retains_ordinary_file_authority_scope(self):
        self.source.write_bytes(b"wrong source")
        parser = argparse.ArgumentParser()
        parser.set_defaults(output_format="json")
        sdcard_boot_inputs.register(parser.add_subparsers(required=True))
        args = parser.parse_args(["boot-inputs", "export", "--board-target", self.target,
                                  "--stock-bmu", str(self.source), "--directory", str(self.directory)])
        with redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(args.func(args), 2)
        result = json.loads(stdout.getvalue())
        self.assertFalse(result["output_created"])
        self.assertFalse(result["boot_or_install_authority"])
        self.assertFalse(result["resident_loader_admission_verified"])
        self.assertEqual(result["device_contact"], "none")


if __name__ == "__main__":
    unittest.main()
