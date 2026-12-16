# SPDX-License-Identifier: GPL-3.0-only
"""S21 Pro+ preview leaves exact stock and export authority at separate levels."""

from argparse import Namespace
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dcent_toolbox.cli.commands import bmu
from dcent_toolbox.core import s21_pro_plus_stock_preview as preview


@unittest.skipUnless(preview.ordinary._backend_available(), "requires Linux anchored ordinary files")
class S21ProPlusPreviewTests(unittest.TestCase):
    def test_expected_name_cannot_select_unpinned_bytes(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(preview, "verify_rooted_amlogic_bmu") as verify:
            path = Path(directory) / "FR-1.106(261109-S21-Pro+).bmu"
            path.write_bytes(b"some other stock bytes")
            with self.assertRaisesRegex(ValueError, r"Exact catalog-matched S21 Pro\+ stock release bytes"):
                preview.inspect_s21_pro_plus_stock(path)
            verify.assert_not_called()

    def test_pro_plus_mode_refuses_export_and_enc_flags(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(preview, "inspect_s21_pro_plus_stock") as inspect:
            root = Path(directory)
            for enc, requested in ((True, None), (False, str(root / "export"))):
                args = Namespace(image_path=str(root / "stock.bmu"), output_format="json", stock_s21_pro_plus=True,
                                 enc_prefix=enc, extract_regions=requested)
                with self.subTest(enc=enc), redirect_stdout(io.StringIO()) as stdout:
                    self.assertEqual(bmu.run_describe_amlsecu_boot(args), 2)
                payload = json.loads(stdout.getvalue())
                self.assertFalse(payload["output_created"])
                self.assertFalse(payload["boot_role_exported"])
                self.assertFalse(payload["install_authorized"])
            self.assertFalse((root / "export").exists())
            inspect.assert_not_called()

    def test_command_retains_issuer_and_device_admission_flags(self):
        expected = {"state": "proof", "stock_issuer_signature_verified": False,
                    "embedded_master_signature_verified": True, "resident_loader_admission_verified": False}
        with patch.object(preview, "inspect_s21_pro_plus_stock", return_value=expected) as inspect:
            with redirect_stdout(io.StringIO()) as stdout:
                args = Namespace(image_path="stock.bmu", output_format="json", enc_prefix=False,
                                 extract_regions=None, stock_s21_pro_plus=True)
                self.assertEqual(bmu.run_describe_amlsecu_boot(args), 0)
            self.assertEqual(json.loads(stdout.getvalue()), expected)
        inspect.assert_called_once_with(Path("stock.bmu"))


if __name__ == "__main__":
    unittest.main()
