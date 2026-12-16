# SPDX-License-Identifier: GPL-3.0-only
"""S21 publication controls using the real anchored ordinary-file backend."""
from __future__ import annotations

import json
from hashlib import sha256
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dcent_toolbox.core import modern_amlogic_management_copy as s21


@unittest.skipUnless(s21.ordinary._backend_available(), "Linux anchored copy backend required")
class ManagementCopyTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.base = self.root / "incoming.img"
        self.base.write_bytes(b"s21 signed image fixture")
        self.signature = self.base.with_suffix(".img.sig")
        self.signature.write_bytes(b"S" * 64)
        self.output = self.root / "published"
        self.key = bytes(range(32))

    def inspect(self, base, signature, key, *, version, channel):
        self.assertEqual(base, self.base.read_bytes())
        self.assertEqual(signature, self.signature.read_bytes())
        self.assertEqual(key, self.key)
        self.assertEqual((version, channel), (None, "beta"))
        return {"version": "test-release", "channel": channel}

    def test_signed_pair_publishes_with_complete_readback_and_receipt(self):
        with patch.object(s21.runtime, "inspect_base", self.inspect):
            result = s21.copy_management_media(self.base, self.key, output=self.output)

        self.assertTrue(result["publication"]["accepted"])
        self.assertTrue(result["publication"]["directory_synced"])
        self.assertTrue(result["publication"]["parent_synced"])
        self.assertTrue(result["full_output_readback"])
        self.assertEqual(Path(result["output_image"]).read_bytes(), self.base.read_bytes())
        self.assertEqual(Path(result["output_signature"]).read_bytes(), self.signature.read_bytes())
        receipt = json.loads(Path(result["readback_receipt"]).read_bytes())
        self.assertEqual(set(receipt["files"]), {s21.IMAGE, s21.SIGNATURE})
        self.assertTrue(receipt["publisher_whole_image_signature_verified"])
        self.assertFalse(receipt["physical_boot_verified"])
        self.assertEqual(s21.select_management_inputs(self.output), (self.output / s21.IMAGE, None))

    def test_configured_output_directory_reselects_configured_image(self):
        configured = self.root / "used.img"
        configured.write_bytes(b"s21 configured fixture")
        report = {"version": "test-release", "channel": "beta"}
        with patch.object(s21.runtime, "inspect_base", self.inspect), patch.object(
                s21.refresh, "_configured_report", return_value=report):
            s21.copy_management_media(configured, self.key, output=self.output, signed_base=self.base)

        self.assertEqual(s21.select_management_inputs(self.output),
                         (self.output / s21.CONFIGURED, self.output / s21.IMAGE))
        (self.output / s21.CONFIGURED).unlink()
        with self.assertRaisesRegex(ValueError, "receipt and primary image differ"):
            s21.select_management_inputs(self.output)

    def test_resume_a_partial_pristine_copy_then_keep_complete_inodes(self):
        self.output.mkdir(mode=0o700)
        base_prefix = self.output / s21.IMAGE
        original = self.base.read_bytes()
        base_prefix.write_bytes(original[:8])
        base_prefix.chmod(0o600)
        initial = base_prefix.stat()
        args = {"output": self.output, "resume": True, "expected_image_sha256": sha256(original).hexdigest()}

        with patch.object(s21.runtime, "inspect_base", self.inspect):
            result = s21.copy_management_media(self.base, self.key, **args)
            completed = {leaf.name: (leaf.stat().st_ino, leaf.read_bytes()) for leaf in self.output.iterdir()}
            repeated = s21.copy_management_media(self.base, self.key, **args)

        self.assertEqual(result["publication"]["retained_prefix_bytes"], {s21.IMAGE: 8})
        self.assertTrue(result["publication"]["existing_output_reused"])
        self.assertFalse(result["publication"]["output_created"])
        self.assertFalse(result["publication"]["already_complete"])
        self.assertEqual(completed[s21.IMAGE], (initial.st_ino, original))
        self.assertTrue(repeated["publication"]["already_complete"])
        self.assertEqual(completed, {leaf.name: (leaf.stat().st_ino, leaf.read_bytes()) for leaf in self.output.iterdir()})

    def test_resume_configured_copy_recovers_exact_partial_receipt(self):
        configured = self.root / "operator.img"
        configured.write_bytes(b"existing configured image fixture")
        report = {"version": "test-release", "channel": "beta"}
        with patch.object(s21.runtime, "inspect_base", self.inspect), patch.object(
                s21.refresh, "_configured_report", return_value=report):
            fresh = s21.copy_management_media(configured, self.key, output=self.output, signed_base=self.base)
            receipt = Path(fresh["readback_receipt"])
            original = receipt.read_bytes()
            inode = receipt.stat().st_ino
            receipt.write_bytes(original[:17])
            resumed = s21.copy_management_media(
                configured, self.key, output=self.output, signed_base=self.base, resume=True,
                expected_image_sha256=sha256(configured.read_bytes()).hexdigest(),
            )
            readback = s21.verify_management_bundle(self.output, self.key, version=None)

        self.assertTrue(resumed["full_output_readback"])
        self.assertEqual(resumed["publication"]["retained_prefix_bytes"][s21.RECEIPT], 17)
        self.assertEqual(receipt.read_bytes(), original)
        self.assertEqual(receipt.stat().st_ino, inode)
        self.assertTrue(readback["configured_data_verified"])

    def test_resume_checks_all_prefixes_before_modifying_any_file(self):
        self.output.mkdir(mode=0o700)
        prefix = self.output / s21.IMAGE
        signature = self.output / s21.SIGNATURE
        original = self.base.read_bytes()
        prefix.write_bytes(original[:8])
        signature.write_bytes(self.signature.read_bytes())
        prefix.chmod(0o600)
        signature.chmod(0o600)
        args = {"output": self.output, "resume": True, "expected_image_sha256": sha256(original).hexdigest()}
        with patch.object(s21.runtime, "inspect_base", self.inspect):
            with self.assertRaisesRegex(s21.ordinary.CopyError, "requires all earlier S21 copy files"):
                s21.copy_management_media(self.base, self.key, **args)
            self.assertEqual(prefix.read_bytes(), original[:8])
            signature.unlink()
            prefix.write_bytes(b"bad copy")
            with self.assertRaisesRegex(s21.ordinary.CopyError, "differs from the authenticated prefix"):
                s21.copy_management_media(self.base, self.key, **args)
            self.assertEqual(prefix.read_bytes(), b"bad copy")
            with self.assertRaisesRegex(s21.ordinary.CopyError, "differs from the supplied pin"):
                s21.copy_management_media(self.base, self.key, **(args | {"expected_image_sha256": "0" * 64}))
        self.assertEqual({leaf.name for leaf in self.output.iterdir()}, {s21.IMAGE})

    def test_resume_retries_after_an_append_leaves_a_longer_exact_prefix(self):
        self.output.mkdir(mode=0o700)
        prefix = self.output / s21.IMAGE
        original = self.base.read_bytes()
        prefix.write_bytes(original[:8])
        prefix.chmod(0o600)
        inode = prefix.stat().st_ino
        args = {"output": self.output, "resume": True, "expected_image_sha256": sha256(original).hexdigest()}

        def fail_append(directory, name, _chunks, _before, *, sparse):
            self.assertTrue(sparse)
            self.assertEqual(directory.path / name, prefix)
            with prefix.open("ab") as file:
                file.write(original[8:12])
            raise OSError("fixture append interrupted")

        with patch.object(s21.runtime, "inspect_base", self.inspect):
            with patch.object(s21.ordinary, "_append_existing_prefix", fail_append):
                with self.assertRaisesRegex(s21.ordinary.CopyError, "fixture append interrupted") as failure:
                    s21.copy_management_media(self.base, self.key, **args)
            self.assertTrue(failure.exception.outcome["partial_output_preserved"])
            self.assertEqual(prefix.read_bytes(), original[:12])
            summary = s21.copy_management_media(self.base, self.key, **args)
        self.assertEqual(summary["publication"]["retained_prefix_bytes"][s21.IMAGE], 12)
        self.assertEqual(prefix.read_bytes(), original)
        self.assertEqual(prefix.stat().st_ino, inode)

    def test_bundle_verification_accepts_renamed_canonical_copy(self):
        renamed = self.root / "renamed"
        with patch.object(s21.runtime, "inspect_base", self.inspect):
            s21.copy_management_media(self.base, self.key, output=self.output)
            self.output.rename(renamed)
            observed = s21.verify_management_bundle(renamed, self.key, version=None)

        self.assertEqual(observed["state"], "s21_management_bundle_verified")
        self.assertFalse(observed["configured_data_verified"])
        self.assertTrue(observed["full_output_readback"])
        self.assertEqual(observed["readback_receipt_sha256"],
                         sha256((renamed / s21.RECEIPT).read_bytes()).hexdigest())

    def test_bundle_verification_refuses_canonical_stale_configured_receipt(self):
        configured = self.root / "used.img"
        configured.write_bytes(b"s21 configured fixture")
        report = {"version": "test-release", "channel": "beta"}
        with patch.object(s21.runtime, "inspect_base", self.inspect), patch.object(
                s21.refresh, "_configured_report", return_value=report):
            s21.copy_management_media(configured, self.key, output=self.output, signed_base=self.base)
            observed = s21.verify_management_bundle(self.output, self.key, version=None)
            self.assertTrue(observed["configured_data_verified"])
            self.assertEqual(s21.select_management_inputs(self.output),
                             (self.output / s21.CONFIGURED, self.output / s21.IMAGE))

            path = self.output / s21.RECEIPT
            changed = json.loads(path.read_bytes())
            changed["files"][s21.CONFIGURED]["sha256"] = "0" * 64
            path.write_bytes(s21.protocol.canonical(changed))
            with self.assertRaisesRegex(ValueError, "receipt differs from authenticated media readback"):
                s21.verify_management_bundle(self.output, self.key, version=None)

    def test_bundle_verification_requires_unaliased_receipt(self):
        with patch.object(s21.runtime, "inspect_base", self.inspect):
            s21.copy_management_media(self.base, self.key, output=self.output)
            receipt = self.output / s21.RECEIPT
            saved = self.root / "saved-receipt"
            receipt.rename(saved)
            with self.assertRaisesRegex(ValueError, "copy receipt is missing"):
                s21.verify_management_bundle(self.output, self.key, version=None)
            receipt.symlink_to(saved)
            with self.assertRaisesRegex(ValueError, "regular|ordinary"):
                s21.verify_management_bundle(self.output, self.key, version=None)

    def test_validation_failure_keeps_output_absent(self):
        with patch.object(s21.runtime, "inspect_base", side_effect=ValueError("fixture signature differs")):
            with self.assertRaisesRegex(s21.ordinary.CopyError, "fixture signature differs") as raised:
                s21.copy_management_media(self.base, self.key, output=self.output)

        self.assertFalse(raised.exception.outcome["source_verified"])
        self.assertFalse(self.output.exists())

    def test_complete_readback_mismatch_preserves_unaccepted_partial_copy(self):
        write = s21.ordinary._write

        def damaged_write(directory, name, chunks):
            if name == s21.IMAGE:
                chunks = (b"X" * self.base.stat().st_size,)
            write(directory, name, chunks)

        verify = patch.object(s21.runtime, "inspect_base", self.inspect)
        with verify, patch.object(s21.ordinary, "_write", damaged_write):
            with self.assertRaisesRegex(s21.ordinary.CopyError, "output readback differs") as raised:
                s21.copy_management_media(self.base, self.key, output=self.output)

        outcome = raised.exception.outcome
        self.assertTrue(outcome["source_verified"])
        self.assertTrue(outcome["partial_output_preserved"])
        self.assertFalse(outcome["accepted"])
        self.assertFalse((self.output / s21.RECEIPT).exists())

    def test_source_change_after_authentication_stops_before_output(self):
        def changed(*args, **kwargs):
            report = self.inspect(*args, **kwargs)
            self.base.write_bytes(b"changed source after inspection")
            return report

        with patch.object(s21.runtime, "inspect_base", changed):
            with self.assertRaisesRegex(s21.ordinary.CopyError, "identity changed"):
                s21.copy_management_media(self.base, self.key, output=self.output)

        self.assertFalse(self.output.exists())

    def test_parent_sync_failure_does_not_claim_success(self):
        fsync = os.fsync
        parent = self.root.stat()

        def fail_parent_sync(fd):
            if os.path.samestat(os.fstat(fd), parent):
                raise OSError("fixture parent sync failed")
            fsync(fd)

        verify = patch.object(s21.runtime, "inspect_base", self.inspect)
        with verify, patch.object(os, "fsync", fail_parent_sync):
            with self.assertRaisesRegex(s21.ordinary.CopyError, "fixture parent sync failed") as raised:
                s21.copy_management_media(self.base, self.key, output=self.output)

        outcome = raised.exception.outcome
        self.assertTrue(outcome["full_output_readback"])
        self.assertTrue(outcome["receipt_synced"])
        self.assertTrue(outcome["directory_synced"])
        self.assertFalse(outcome["parent_synced"])
        self.assertFalse(outcome["accepted"])


class ManagementDirectoryTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.release = Path(scratch.name).resolve() / "release"
        self.release.mkdir()
        self.base = self.release / "s21-beta.img"
        self.base.touch()
        self.base.with_suffix(".img.sig").touch()

    def test_ordinary_release_directory_and_ambiguous_pairs(self):
        (self.release / "README.txt").touch()
        self.assertEqual(s21.select_management_inputs(self.release), (self.base, None))
        (self.release / "other.img").touch()
        (self.release / "other.img.sig").touch()
        with self.assertRaisesRegex(ValueError, "one signed S21"):
            s21.select_management_inputs(self.release)

    def test_refresh_directory_with_explicit_signed_pair_directory(self):
        output = self.release.parent / "refresh"
        output.mkdir()
        configured = output / s21.refresh.IMAGE
        configured.touch()
        (output / s21.refresh.RECEIPT).touch()
        self.assertEqual(s21.select_management_inputs(output, self.release), (configured, self.base))
        (output / "another-used.img").touch()
        with self.assertRaisesRegex(ValueError, "one configured S21"):
            s21.select_management_inputs(output, self.release)

    def test_known_configured_image_can_accompany_signed_pair_without_receipt(self):
        configured = self.release / s21.CONFIGURED
        configured.touch()
        self.assertEqual(s21.select_management_inputs(self.release), (configured, self.base))
        (self.release / s21.refresh.IMAGE).touch()
        with self.assertRaisesRegex(ValueError, "exact configured or refreshed S21 image"):
            s21.select_management_inputs(self.release)
