# SPDX-License-Identifier: GPL-3.0-only
"""Interrupted ordinary-file exports of authenticated Zynq boot inputs."""

import argparse
from contextlib import redirect_stdout
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from dcent_toolbox.cli.commands import sdcard_boot_inputs
from dcent_toolbox.core import zynq_stock_boot_inputs as inputs


@unittest.skipUnless(inputs.ordinary._backend_available(), "requires Linux anchored ordinary files")
class StockBootInputsResumeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "stock.bmu"
        self.output = self.root / "export"
        self.profile = inputs.S21_HYDRO
        self.receipt = self.profile.receipt
        self.pending = inputs._PENDING_RECEIPT
        self.members = {"BOOT.bin": b"authenticated loader", "uImage": b"authenticated kernel"}
        self.document = {
            "board_target": self.profile.target, "stock_release": self.profile.release,
            "stock_subtype": self.profile.subtype, "bundled_root": "s21-hyd",
            "source_bmu": self.profile.source_pin,
            "files": {name: inputs._pin(body) for name, body in self.members.items()},
        }
        self.encoded = inputs.ordinary._encoded(self.document)
        self.marker = sha256(self.encoded).hexdigest().encode("ascii") + b"\n"
        self.source_file = Mock()
        opening = patch.object(inputs, "_open_release", return_value=(self.source_file, self.profile))
        authentication = patch.object(inputs, "_authenticate", return_value=(self.document, self.members))
        self.addCleanup(opening.stop)
        self.addCleanup(authentication.stop)
        opening.start()
        self.authenticate = authentication.start()

    def write_private(self, name, body):
        self.output.mkdir(mode=0o700, exist_ok=True)
        path = self.output / name
        path.write_bytes(body)
        path.chmod(0o600)
        return path

    def run_action(self, action):
        return inputs.process_stock_boot_inputs(self.profile.target, self.source, action, self.output)

    def snapshot(self):
        return {
            path.name: (path.stat().st_ino, path.stat().st_mtime_ns, path.read_bytes())
            for path in self.output.iterdir()
        }

    def test_verification_reuses_exact_pre_topology_receipt_with_fresh_topology(self):
        self.run_action("export")
        before = self.snapshot()
        current = {**self.document, "t21_stock_topology": {"stock_hashboard_selectors": ["BHB68701"]}}
        self.authenticate.return_value = (current, self.members)

        verified = self.run_action("verify")
        self.assertEqual(verified["receipt"], current)
        self.assertTrue(verified["output_readback_matches"])
        self.assertEqual(self.snapshot(), before)

        invalid = {**self.document, "t21_stock_topology": {"stock_hashboard_selectors": ["BHB68709"]}}
        self.write_private(self.receipt, inputs.ordinary._encoded(invalid))
        with self.assertRaisesRegex(ValueError, "Published boot-input bytes differ"):
            self.run_action("verify")

    def test_resume_recovers_historical_hydro_receipt_and_marker(self):
        self.write_private(self.pending, self.marker)
        kernel = self.write_private("uImage", self.members["uImage"][:5])
        receipt = self.write_private(self.receipt, self.encoded[:8])
        original = self.snapshot()
        topology = {"stock_hashboard_selectors": ["HHB68501"], "physical_controller_binding_verified": False}
        current = {**self.document, "stock_hashboard_topology": topology}
        self.authenticate.return_value = (current, self.members)

        resumed = self.run_action("resume")
        self.assertEqual(resumed["receipt"], current)
        self.assertEqual(resumed["retained_prefix_bytes"]["uImage"], 5)
        self.assertEqual(kernel.stat().st_ino, original["uImage"][0])
        self.assertEqual(receipt.stat().st_ino, original[self.receipt][0])
        self.assertEqual(receipt.read_bytes(), self.encoded)
        self.assertFalse((self.output / self.pending).exists())
        before = self.snapshot()
        self.assertEqual(self.run_action("verify")["receipt"], current)
        self.assertTrue(self.run_action("resume")["already_complete"])
        self.assertEqual(self.snapshot(), before)

    def test_resume_rejects_historical_receipt_with_current_marker(self):
        topology = {"stock_hashboard_selectors": ["HHB68501"], "physical_controller_binding_verified": False}
        current = {**self.document, "stock_hashboard_topology": topology}
        self.authenticate.return_value = (current, self.members)
        self.write_private(self.receipt, self.encoded)
        self.write_private(self.pending, inputs._receipt_marker(inputs.ordinary._encoded(current)))
        before = self.snapshot()

        with self.assertRaisesRegex(ValueError, "differs"):
            self.run_action("resume")
        self.assertEqual(self.snapshot(), before)

    def test_resume_recovers_an_interrupted_export_and_preserves_inodes(self):
        write = inputs.ordinary._write

        def stop_during_kernel(directory, name, chunks):
            if name == "uImage":
                write(directory, name, (self.members[name][:5],))
                raise OSError("simulated interrupted kernel write")
            write(directory, name, chunks)

        with patch.object(inputs.ordinary, "_write", side_effect=stop_during_kernel):
            with self.assertRaisesRegex(inputs.BootInputExportError, "interrupted kernel") as raised:
                self.run_action("export")
        self.assertTrue(raised.exception.output_created)
        before = self.snapshot()
        self.assertEqual(set(before), {self.pending, *self.members})
        self.assertEqual(before[self.pending][2], self.marker)
        with self.assertRaisesRegex(ValueError, "namespace"):
            self.run_action("verify")

        resumed = self.run_action("resume")
        self.assertTrue(resumed["original_bmu_reauthenticated"])
        self.assertTrue(resumed["output_readback_matches"])
        self.assertFalse(resumed["already_complete"])
        self.assertEqual(resumed["retained_prefix_bytes"]["uImage"], 5)
        after = self.snapshot()
        self.assertEqual(after["BOOT.bin"], before["BOOT.bin"])
        self.assertEqual(after["uImage"][0], before["uImage"][0])
        self.assertEqual(after["uImage"][2], self.members["uImage"])
        self.assertEqual(after[self.receipt][2], self.encoded)
        self.assertNotIn(self.pending, after)
        self.assertTrue(self.run_action("verify")["output_readback_matches"])
        self.assertTrue(self.run_action("resume")["already_complete"])
        self.assertEqual(self.snapshot(), after)

    def test_resume_accepts_preupgrade_partial_public_receipt_when_all_roles_are_complete(self):
        for name, body in self.members.items():
            self.write_private(name, body)
        receipt = self.write_private(self.receipt, self.encoded[:7])
        inode = receipt.stat().st_ino
        result = self.run_action("resume")
        self.assertFalse(result["already_complete"])
        self.assertEqual(result["retained_prefix_bytes"][self.receipt], 7)
        self.assertEqual(receipt.stat().st_ino, inode)
        self.assertEqual(receipt.read_bytes(), self.encoded)
        self.assertTrue(self.run_action("verify")["output_readback_matches"])

    def test_resume_accepts_an_unmarked_legacy_export_with_exact_prefixes(self):
        kernel = self.write_private("uImage", self.members["uImage"][:12])
        inode = kernel.stat().st_ino
        self.assertEqual(self.run_action("resume")["retained_prefix_bytes"], {"uImage": 12})
        self.assertEqual(kernel.stat().st_ino, inode)
        self.assertEqual(kernel.read_bytes(), self.members["uImage"])
        self.assertEqual(self.authenticate.call_count, 1)

    def test_resume_recovers_interruption_after_public_receipt_write(self):
        unlink = os.unlink

        def stop_before_marker_cleanup(name, *args, **kwargs):
            if name == self.pending:
                raise OSError("simulated failure after receipt publication")
            unlink(name, *args, **kwargs)

        with patch.object(inputs.os, "unlink", side_effect=stop_before_marker_cleanup):
            with self.assertRaisesRegex(ValueError, "after receipt publication"):
                self.run_action("export")
        before = self.snapshot()
        self.assertEqual(before[self.receipt][2], self.encoded)
        self.assertTrue(self.run_action("resume")["output_readback_matches"])
        del before[self.pending]
        self.assertEqual(self.snapshot(), before)

    def test_invalid_role_does_not_partially_modify_an_earlier_valid_file(self):
        self.write_private("BOOT.bin", self.members["BOOT.bin"][:5])
        self.write_private("uImage", b"wrong prefix")
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "uImage differs"):
            self.run_action("resume")
        self.assertEqual(self.snapshot(), before)

    def test_foreign_marker_makes_identical_existing_roles_ineligible_for_resume(self):
        self.write_private("BOOT.bin", self.members["BOOT.bin"])
        foreign_receipt = inputs.ordinary._encoded(
            self.document | {"source_bmu": inputs.S21_HYDRO_20240519.source_pin},
        )
        self.write_private(self.pending, sha256(foreign_receipt).hexdigest().encode("ascii") + b"\n")
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "pending.*differs"):
            self.run_action("resume")
        self.assertEqual(self.snapshot(), before)

    def test_resume_completes_a_transfer_when_the_receipt_was_copied_first(self):
        receipt = self.write_private(self.receipt, self.encoded)
        self.write_private("BOOT.bin", self.members["BOOT.bin"])
        original = self.snapshot()
        with self.assertRaisesRegex(ValueError, "namespace"):
            self.run_action("verify")
        resumed = self.run_action("resume")
        self.assertFalse(resumed["already_complete"])
        self.assertEqual(resumed["retained_prefix_bytes"][self.receipt], len(self.encoded))
        self.assertEqual(self.snapshot()[self.receipt], original[self.receipt])
        self.assertEqual(receipt.read_bytes(), self.encoded)
        self.assertTrue(self.run_action("verify")["output_readback_matches"])

    def test_resume_refuses_a_concurrent_writer_without_changes(self):
        import fcntl

        self.write_private("BOOT.bin", self.members["BOOT.bin"][:4])
        before = self.snapshot()
        fd = os.open(self.output, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError, "already in use"):
                self.run_action("resume")
        finally:
            os.close(fd)
        self.assertEqual(self.snapshot(), before)

    def test_normal_resume_reports_reuse_and_no_new_output(self):
        self.write_private(self.pending, self.marker[:8])
        parser = argparse.ArgumentParser()
        parser.set_defaults(output_format="json")
        sdcard_boot_inputs.register(parser.add_subparsers(required=True))
        args = parser.parse_args([
            "boot-inputs", "resume", "--board-target", self.profile.target,
            "--stock-bmu", str(self.source), "--directory", str(self.output),
        ])
        with redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(args.func(args), 0)
        observed = json.loads(stdout.getvalue())
        self.assertTrue(observed["existing_output_reused"])
        self.assertEqual(observed["retained_prefix_bytes"][self.pending], 8)
        self.assertFalse(observed["output_created"])
        self.assertFalse(observed["boot_or_install_authority"])
        self.assertEqual(observed["device_contact"], "none")


if __name__ == "__main__":
    unittest.main()
