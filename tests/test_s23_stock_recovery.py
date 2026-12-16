# SPDX-License-Identifier: GPL-3.0-only
"""Exact S23 recovery copy and publication controls."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dcent_toolbox.core import s23_stock_recovery as s23


ARCHIVE = Path(__file__).resolve().parents[3] / "research/firmware-archive/acquisition-20261018"
STOCK = {
    "amlogic-s23": ARCHIVE / "s23-hydro/FR-1.29(260819-S23 Hyd.).bmu",
    "amlogic-u3s23h": ARCHIVE / "u3s23h/FR-1.38(260817-U3S23H).bmu",
}


@unittest.skipUnless(s23.ordinary._backend_available(), "Linux anchored copy backend required")
class StockRecoveryTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.source = self.root / "source.bmu"
        self.source.write_bytes(b"ordinary stock media test fixture")
        self.output = self.root / "prepared"
        self.media_name = "original-stock.bmu"
        self.proof = {"stock_artifact": {"name": self.media_name}}

    @unittest.skipUnless(all(path.is_file() for path in STOCK.values()), "requires both held S23 stock fixtures")
    def test_exact_stock_receipts_keep_issuer_and_device_admission_separate(self):
        for board, source in STOCK.items():
            with self.subTest(board=board):
                destination = self.root / board
                result = s23.prepare_s23_stock_recovery(source, board, destination)
                copied = Path(result["output_artifact"])
                receipt = json.loads(Path(result["readback_receipt"]).read_bytes())
                self.assertTrue(result["output_synced"])
                self.assertEqual(copied.name, source.name)
                self.assertEqual(copied.read_bytes(), source.read_bytes())
                self.assertEqual(set(destination.iterdir()), {copied, destination / s23.RECEIPT})
                self.assertEqual(receipt["stock_board_target"], board)
                self.assertEqual(receipt["stock_artifact"]["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
                self.assertTrue(receipt["full_output_readback"])
                self.assertTrue(receipt["embedded_master_signature_verified"])
                self.assertTrue(receipt["embedded_component_signature_verified"])
                self.assertTrue(receipt["stock_issuer_signature_verified"])
                self.assertEqual(receipt["matched_issuer_key_id"], s23.STOCK_ROOT_ID)
                self.assertFalse(receipt["device_admission_verified"])
                self.assertFalse(receipt["recovery_authorized"])
                self.assertFalse(receipt["transfer_performed"])
                transferred = self.root / f"transferred kit {board}"
                shutil.copytree(destination, transferred)
                verified = s23.verify_s23_stock_recovery(transferred, board)
                self.assertEqual(verified["status"], "stock_recovery_kit_verified")
                self.assertEqual(verified["stock_artifact"], receipt["stock_artifact"])
                self.assertTrue(verified["stock_issuer_signature_verified"])
                self.assertFalse(verified["legacy_issuer_receipt"])
                self.assertFalse(verified["device_admission_verified"])
                self.assertEqual(verified["readback_receipt_sha256"],
                                 hashlib.sha256((destination / s23.RECEIPT).read_bytes()).hexdigest())

                legacy = s23.ordinary._encoded({**receipt, "stock_issuer_signature_verified": False,
                                                "matched_issuer_key_id": None})
                sidecar = transferred / s23.RECEIPT
                sidecar.write_bytes(legacy)
                inode = sidecar.stat().st_ino
                verified = s23.verify_s23_stock_recovery(transferred, board)
                self.assertTrue(verified["legacy_issuer_receipt"])
                self.assertTrue(verified["stock_issuer_signature_verified"])
                complete = s23.prepare_s23_stock_recovery(source, board, transferred, resume=True)
                self.assertTrue(complete["already_complete"] and complete["legacy_issuer_receipt"])
                self.assertEqual(sidecar.read_bytes(), legacy)
                self.assertEqual(sidecar.stat().st_ino, inode)

                pending = transferred / s23.PENDING_RECEIPT
                sidecar.rename(pending)
                pending.write_bytes(legacy[:-12])
                resumed = s23.prepare_s23_stock_recovery(source, board, transferred, resume=True)
                self.assertTrue(resumed["legacy_issuer_receipt"] and resumed["full_output_readback"])
                self.assertEqual(sidecar.read_bytes(), legacy)
                self.assertEqual(sidecar.stat().st_ino, inode)

    def test_existing_kit_requires_full_canonical_receipt_and_exact_file_inventory(self):
        with patch.object(s23, "_qualify_source", return_value=self.proof):
            s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output)
            verification = s23.verify_s23_stock_recovery(self.output, "amlogic-s23")
            self.assertEqual(verification["status"], "stock_recovery_kit_verified")
            receipt = self.output / s23.RECEIPT
            original = receipt.read_bytes()
            receipt.write_bytes(original.replace(b"true", b"null"))
            with self.assertRaisesRegex(ValueError, "receipt differs"):
                s23.verify_s23_stock_recovery(self.output, "amlogic-s23")
            receipt.write_bytes(original)
            (self.output / s23.PENDING_RECEIPT).touch()
            with self.assertRaisesRegex(ValueError, "must contain one BMU and its published readback receipt"):
                s23.verify_s23_stock_recovery(self.output, "amlogic-s23")

    @unittest.skipUnless(all(path.is_file() for path in STOCK.values()), "requires both held S23 stock fixtures")
    def test_renaming_either_sibling_does_not_match_the_other_board(self):
        for board, sibling in (("amlogic-s23", "amlogic-u3s23h"), ("amlogic-u3s23h", "amlogic-s23")):
            with self.subTest(board=board):
                misleading = self.root / STOCK[board].name
                shutil.copyfile(STOCK[sibling], misleading)
                with self.assertRaisesRegex(s23.ordinary.CopyError, "does not match the pinned BMU"):
                    s23.prepare_s23_stock_recovery(misleading, board, self.output)
                self.assertFalse(self.output.exists())

    def test_s23e_is_outside_the_exact_recovery_targets(self):
        with self.assertRaisesRegex(s23.ordinary.CopyError, "Select the exact S23 Amlogic stock board"):
            s23.prepare_s23_stock_recovery(self.source, "am2-s23e-u2h", self.output)
        self.assertFalse(self.output.exists())

    def test_s21_pro_plus_stock_kit_requires_exact_release_for_prepare_and_verify(self):
        target = s23.pro_plus.TARGET
        newest, previous = "20261109", "20260814"
        proof = {"stock_release": newest, "stock_subtype": s23.pro_plus.SUBTYPE,
                 "stock_issuer_signature_verified": False, "stock_issuer_root_id": None}
        with patch.object(s23.pro_plus, "inspect_held_s21_pro_plus_stock", return_value=proof) as inspect:
            with self.assertRaisesRegex(ValueError, "S21 Pro\\+ requires --expect-stock-release"):
                s23.prepare_amlogic_stock_recovery(self.source, target, self.output)
            inspect.assert_not_called()
            self.assertFalse(self.output.exists())
            with self.assertRaisesRegex(ValueError, "differs from the selected exact release"):
                s23.prepare_amlogic_stock_recovery(self.source, target, self.output, expected_release=previous)
            self.assertFalse(self.output.exists())
            staged = s23.prepare_amlogic_stock_recovery(self.source, target, self.output, expected_release=newest)
            artifact = Path(staged["output_artifact"])
            self.assertEqual(artifact.name, s23.pro_plus.RELEASE_FILENAMES[newest])
            self.assertEqual(artifact.read_bytes(), self.source.read_bytes())
            receipt = self.output / s23.RECEIPT
            previous_receipt = receipt.read_bytes()
            with self.assertRaisesRegex(ValueError, "differs from the selected exact release"):
                s23.verify_amlogic_stock_recovery(self.output, target, expected_release=previous)
            verified = s23.verify_amlogic_stock_recovery(self.output, target, expected_release=newest)
            self.assertEqual(verified["status"], "stock_recovery_kit_verified")
            self.assertEqual(verified["stock_firmware_date"], newest)
            self.assertFalse(verified["stock_issuer_signature_verified"])
            self.assertFalse(verified["recovery_authorized"])
            self.assertEqual(receipt.read_bytes(), previous_receipt)

    def test_s23_existing_selection_refuses_pro_plus_release_selector(self):
        with self.assertRaisesRegex(ValueError, "applies only to S21 Pro"):
            s23.prepare_amlogic_stock_recovery(self.source, "amlogic-s23", self.output,
                                              expected_release="20261109")
        self.assertFalse(self.output.exists())

    def test_same_length_output_corruption_has_no_custody_receipt(self):
        write = s23.ordinary._write

        def damaged_artifact(directory, name, chunks):
            if name == self.media_name:
                chunks = (b"X" * self.source.stat().st_size,)
            write(directory, name, chunks)

        with patch.object(s23, "_qualify_source", return_value=self.proof), \
             patch.object(s23.ordinary, "_write", damaged_artifact):
            with self.assertRaisesRegex(s23.ordinary.CopyError, "Complete stock BMU readback differs") as raised:
                s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output)
        self.assertTrue(raised.exception.outcome["partial_output_preserved"])
        self.assertFalse(raised.exception.outcome["full_output_readback"])
        self.assertFalse((self.output / s23.RECEIPT).exists())

    def test_incomplete_pending_receipt_is_never_published(self):
        write = s23.ordinary._write

        def incomplete_receipt(directory, name, chunks):
            write(directory, name, (b"{",) if name == s23.PENDING_RECEIPT else chunks)

        with patch.object(s23, "_qualify_source", return_value=self.proof), \
             patch.object(s23.ordinary, "_write", incomplete_receipt):
            with self.assertRaisesRegex(s23.ordinary.CopyError, "Stock recovery receipt readback differs") as raised:
                s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output)
        self.assertTrue(raised.exception.outcome["full_output_readback"])
        self.assertFalse(raised.exception.outcome["output_synced"])
        self.assertFalse((self.output / s23.RECEIPT).exists())

    def test_final_directory_sync_failure_revokes_owned_receipt(self):
        fsync = os.fsync

        def fail_commit_sync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode) and (self.output / s23.RECEIPT).exists():
                raise OSError("fixture receipt commit sync failed")
            fsync(fd)

        with patch.object(s23, "_qualify_source", return_value=self.proof), patch.object(os, "fsync", fail_commit_sync):
            with self.assertRaisesRegex(s23.ordinary.CopyError, "fixture receipt commit sync failed") as raised:
                s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output)
        self.assertTrue(raised.exception.outcome["full_output_readback"])
        self.assertFalse(raised.exception.outcome["output_synced"])
        self.assertFalse((self.output / s23.RECEIPT).exists())
        self.assertEqual((self.output / self.media_name).read_bytes(), self.source.read_bytes())

    def test_resume_preserves_verified_prefixes_and_completed_file_inodes(self):
        self.output.mkdir(mode=0o700)
        artifact = self.output / self.media_name
        original = self.source.read_bytes()
        artifact.write_bytes(original[:11])
        artifact.chmod(0o600)
        original_inode = artifact.stat().st_ino
        encoded = s23.ordinary._encoded({**self.proof, "full_output_readback": True})
        partial_kit = self.root / "partial-receipt"
        partial_kit.mkdir(mode=0o700)
        complete = partial_kit / self.media_name
        complete.write_bytes(original)
        complete.chmod(0o600)
        pending = partial_kit / s23.PENDING_RECEIPT
        pending.write_bytes(encoded[:13])
        pending.chmod(0o600)
        receipt_inode = pending.stat().st_ino
        with patch.object(s23, "_qualify_source", return_value=self.proof):
            dry = s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output, dry_run=True, resume=True)
            self.assertEqual(dry["retained_prefix_bytes"], {self.media_name: 11})
            self.assertEqual(artifact.read_bytes(), original[:11])
            self.assertFalse((self.output / s23.RECEIPT).exists())
            resumed = s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output, resume=True)
            self.assertTrue(resumed["full_output_readback"])
            self.assertTrue(resumed["output_synced"])
            self.assertEqual(artifact.read_bytes(), original)
            self.assertEqual(artifact.stat().st_ino, original_inode)
            s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", partial_kit, resume=True)
            receipt = partial_kit / s23.RECEIPT
            self.assertEqual(receipt.read_bytes(), encoded)
            self.assertEqual(receipt.stat().st_ino, receipt_inode)
            self.assertFalse(pending.exists())
            repeated = s23.prepare_s23_stock_recovery(complete, "amlogic-s23", partial_kit, resume=True)
            self.assertTrue(repeated["already_complete"])
            self.assertTrue(repeated["output_synced"])
            self.assertEqual(receipt.stat().st_ino, receipt_inode)
            self.assertEqual(s23.verify_s23_stock_recovery(partial_kit, "amlogic-s23")["status"],
                             "stock_recovery_kit_verified")

    def test_resume_refuses_mismatched_prefix_and_receipt_before_writing(self):
        self.output.mkdir(mode=0o700)
        artifact = self.output / self.media_name
        artifact.write_bytes(b"X")
        artifact.chmod(0o600)
        with patch.object(s23, "_qualify_source", return_value=self.proof):
            with self.assertRaisesRegex(s23.ordinary.CopyError, "differs from the authenticated prefix"):
                s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output, resume=True)
            self.assertEqual(artifact.read_bytes(), b"X")
            pending = self.output / s23.PENDING_RECEIPT
            artifact.write_bytes(self.source.read_bytes()[:1])
            pending.write_bytes(b"{")
            pending.chmod(0o600)
            with self.assertRaisesRegex(s23.ordinary.CopyError, "requires the complete exact stock BMU"):
                s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output, resume=True)
            self.assertEqual(artifact.read_bytes(), self.source.read_bytes()[:1])
            self.assertEqual(pending.read_bytes(), b"{")
            artifact.write_bytes(self.source.read_bytes())
            pending.write_bytes(b"X")
            with self.assertRaisesRegex(s23.ordinary.CopyError, "differs from the authenticated prefix"):
                s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output, resume=True)
            self.assertEqual(pending.read_bytes(), b"X")
            self.assertFalse((self.output / s23.RECEIPT).exists())

    def test_resume_recovers_exact_pending_receipt_hardlink(self):
        with patch.object(s23, "_qualify_source", return_value=self.proof):
            s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output)
            published = self.output / s23.RECEIPT
            pending = self.output / s23.PENDING_RECEIPT
            published_inode = published.stat().st_ino
            contents = published.read_bytes()
            # Simulate a stop after publication linked the receipt and before
            # it removed the temporary name.
            os.link(published, pending)
            review = s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output,
                                                    dry_run=True, resume=True)
            self.assertTrue(review["pending_receipt_alias_found"])
            self.assertEqual(published.stat().st_nlink, 2)
            result = s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output, resume=True)
            self.assertTrue(result["pending_receipt_alias_found"])
            self.assertTrue(result["output_synced"])
            self.assertEqual(published.stat().st_ino, published_inode)
            self.assertEqual(published.stat().st_nlink, 1)
            self.assertEqual(published.read_bytes(), contents)
            self.assertFalse(pending.exists())
            self.assertEqual(s23.verify_s23_stock_recovery(self.output, "amlogic-s23")["status"],
                             "stock_recovery_kit_verified")

    def test_resume_preserves_unrelated_pending_receipt(self):
        with patch.object(s23, "_qualify_source", return_value=self.proof):
            s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output)
            published = self.output / s23.RECEIPT
            pending = self.output / s23.PENDING_RECEIPT
            shutil.copy2(published, pending)
            self.assertNotEqual(published.stat().st_ino, pending.stat().st_ino)
            with self.assertRaisesRegex(s23.ordinary.CopyError, "one owned complete inode with exactly two links"):
                s23.prepare_s23_stock_recovery(self.source, "amlogic-s23", self.output, resume=True)
            self.assertEqual(published.read_bytes(), pending.read_bytes())
            self.assertNotEqual(published.stat().st_ino, pending.stat().st_ino)
