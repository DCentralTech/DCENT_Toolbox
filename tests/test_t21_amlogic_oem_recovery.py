# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Original T21 OEM recovery preview trust and output boundaries."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from dcent_toolbox.core.amlogic_stock_sd import AmlogicStockSdError
from dcent_toolbox.core.t21_amlogic_oem_recovery import ARCHIVE_BYTES, inspect_t21_amlogic_oem_recovery


class T21AmlogicOemRecoveryTests(unittest.TestCase):
    def test_refuses_other_bytes_at_the_exact_length_and_filename(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "t21-flash-card-aml.zip"
            with source.open("xb") as handle:
                handle.truncate(ARCHIVE_BYTES)
            with self.assertRaisesRegex(AmlogicStockSdError, "Exact March 2024 Bitmain T21"):
                inspect_t21_amlogic_oem_recovery(source)
            from dcent_toolbox.cli.commands import recovery

            parser = argparse.ArgumentParser()
            recovery.register(parser.add_subparsers())
            args = parser.parse_args(["recovery", "t21-amlogic-inspect", "--source", str(source)])
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(args.func(args), 2)
            result = json.loads(output.getvalue())
            self.assertEqual(result["state"], "refused")
            self.assertIs(result["output_created"], False)
            self.assertEqual(list(source.parent.iterdir()), [source])

    def test_inspects_original_oem_zip_without_granting_authority(self):
        fixture = os.environ.get("DCENT_T21_OEM_RECOVERY_FIXTURE")
        if fixture is None:
            self.skipTest("requires the original Bitmain download")
        report = inspect_t21_amlogic_oem_recovery(Path(fixture))
        self.assertEqual(report["board_target"], "am3-t21")
        self.assertEqual(report["bundle_alignment"], 8)
        self.assertEqual(report["bundle_item_offset_space"], "aml-image-pack-relative")
        self.assertEqual(len(report["bundle_items"]), 19)
        self.assertEqual(
            report["container_partition_checksums_verified"], ["_aml_dtb", "boot", "bootloader", "recovery"]
        )
        self.assertEqual(
            report["declared_burn_effects"],
            {"erase_bootloader": True, "erase_flash": True, "automatic_reboot": True},
        )
        self.assertFalse(report["outer_loader_matches_embedded_loader"])
        for authority in (
            "stock_issuer_signature_verified", "physical_controller_identity_verified",
            "physical_storage_geometry_verified", "boot_selector_verified", "rollback_verified",
            "output_created", "media_write_authorized", "device_boot_authorized", "install_authorized",
        ):
            self.assertIs(report[authority], False)
        self.assertEqual((report["device_contact"], report["network_contact"]), ("none", "none"))


if __name__ == "__main__":
    unittest.main()
