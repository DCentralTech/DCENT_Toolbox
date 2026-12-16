"""Real ordinary-file S21 refresh, using existing signatures and used data."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from dcent_toolbox.core import modern_amlogic_management_refresh as media


class RefreshVersionSelectionTests(unittest.TestCase):
    @staticmethod
    def inspect_base(raw, signature, key, *, version, channel):
        expected_version = {b"old": "0.10.0", b"new": "0.10.1"}[raw]
        if version != expected_version or channel != "beta":
            raise ValueError("expected exact board/version/channel/recipe differs")
        if signature != raw + b"-sig" or key != b"publisher":
            raise ValueError("wrong signature or key")
        return {"version": expected_version, "image": media._pin(raw), "boot_partition": media._pin(raw),
                "runtime": {"profile": {"operator_public_key": "operator", "data": {"uuid": "same"}},
                            "profile_bytes": media._pin(raw), "actual_roles": {"daemon": media._pin(raw)}}}

    def test_version_change_pins_each_signed_input_and_reports_replacement(self):
        data = {"sha256": "used-data"}
        inputs = (b"old-used-data", b"old", b"old-sig", b"new", b"new-sig", b"publisher")
        with patch.object(media.runtime, "inspect_base", side_effect=self.inspect_base), \
             patch.object(media.storage, "DATA_OFFSET", len(b"old")), \
             patch.object(media, "_inspect_bound_data", return_value=data), \
             patch.object(media, "retained_data", return_value=data):
            fresh, report = media.prepare_refresh_bytes(*inputs, version="0.10.1", current_version="0.10.0")
            self.assertEqual(fresh, b"new-used-data")
            self.assertEqual((report["current_version"], report["replacement_version"], report["version"]),
                             ("0.10.0", "0.10.1", "0.10.1"))
            self.assertFalse(report["same_version_channel_component_refresh"])

            for selectors in ({"version": "0.10.1"}, {"version": "0.10.0", "current_version": "0.10.0"}):
                with self.subTest(selectors=selectors):
                    with self.assertRaisesRegex(ValueError, "exact board/version/channel"):
                        media.prepare_refresh_bytes(*inputs, **selectors)


class RefreshTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = os.environ.get("DCENT_S21_SIGNED_FIXTURE")
        used = os.environ.get("DCENT_S21_USED_CARD")
        oracle = os.environ.get("DCENT_S21_EXPECTED_REFRESH")
        public = os.environ.get("DCENT_S21_TRUSTED_PUBLISHER")
        if not all((fixture, used, oracle, public)):
            if os.environ.get("DCENT_REQUIRE_S21_SIGNED_FIXTURE") == "1":
                raise AssertionError("explicit signed originals, used card, trusted key and refresh oracle required")
            raise unittest.SkipTest("actual S21 used-card corpus not supplied")
        fixture = Path(fixture)
        cls.values = {"current_image": Path(used), "current_base": fixture / "old-base.img",
                      "current_signature": fixture / "old-base.img.sig",
                      "replacement_base": fixture / "replacement-base.img",
                      "replacement_signature": fixture / "replacement-base.img.sig",
                      "trusted_publisher_key": Path(public)}
        cls.raw = {name: path.read_bytes() for name, path in cls.values.items()}
        cls.before = {name: hashlib.sha256(body).hexdigest() for name, body in cls.raw.items()}
        cls.oracle = Path(oracle)
        cls.key = media.runtime._publisher_key(cls.raw["trusted_publisher_key"])

    @classmethod
    def tearDownClass(cls):
        for name, path in cls.values.items():
            assert hashlib.sha256(path.read_bytes()).hexdigest() == cls.before[name], name

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.parent = Path(self.temporary.name)
        self.output = self.parent / "fresh-output"

    def tearDown(self):
        self.temporary.cleanup()

    def prepare(self, current=None, signature=None):
        return media.prepare_refresh_bytes(self.raw["current_image"] if current is None else current,
            self.raw["current_base"], self.raw["current_signature"] if signature is None else signature,
            self.raw["replacement_base"], self.raw["replacement_signature"], self.key, version="0.10.0")

    def publish(self, values=None):
        return media.refresh_files(self.values if values is None else values,
                                   output=self.output, version="0.10.0")

    def test_actual_pure_refresh_matches_previously_qualified_output(self):
        image, plan = self.prepare()
        self.assertEqual(image, self.oracle.read_bytes())
        self.assertTrue(plan["both_original_whole_signatures_verified"])
        self.assertTrue(plan["both_original_runtime_profiles_verified"])
        self.assertEqual((plan["current_version"], plan["replacement_version"]), ("0.10.0", "0.10.0"))
        self.assertTrue(plan["same_version_channel_component_refresh"])
        self.assertTrue(plan["operator_data_byte_identical"])
        self.assertFalse(plan["operator_data"]["publisher_authenticated"])
        self.assertFalse(plan["output_whole_publisher_signature_claim"])

    def test_configured_inspection_authenticates_the_base_and_checks_complete_data(self):
        result = media.inspect_configured_files(self.oracle, self.values["replacement_base"],
            self.values["replacement_signature"], self.key)
        self.assertEqual(result["version"], "0.10.0")
        self.assertTrue(result["signed_base_whole_image_signature_verified"])
        self.assertTrue(result["immutable_region_byte_identical_to_signed_base"])
        self.assertTrue(result["operator_data"]["operator_public_key_bound_to_signed_profile"])
        self.assertTrue(result["operator_data"]["namespace_and_allocations_verified"])
        self.assertEqual(result["operator_data"]["sha256"],
            hashlib.sha256(self.raw["current_image"][media.storage.DATA_OFFSET:]).hexdigest())
        self.assertFalse(result["publisher_whole_image_signature_verified"])
        self.assertFalse(result["operator_data"]["publisher_authenticated"])
        self.assertEqual(result["device_contact"], "none")

    def test_configured_inspection_refuses_the_earlier_authentic_base(self):
        with self.assertRaisesRegex(ValueError, "used MBR/gap/BOOT"):
            media.inspect_configured_files(self.oracle, self.values["current_base"],
                self.values["current_signature"], self.key)

    def test_configured_inspection_checks_original_signature_not_candidate_sidecars(self):
        other_signature = self.parent / "invalid.sig"
        other_signature.write_bytes(bytes(64))
        with self.assertRaisesRegex(ValueError, "publisher signature"):
            media.inspect_configured_files(self.oracle, self.values["replacement_base"], other_signature, self.key)

    def test_used_boot_must_match_authenticated_original(self):
        changed = bytearray(self.raw["current_image"])
        changed[media.storage.BOOT_OFFSET] ^= 1
        with self.assertRaisesRegex(ValueError, "used MBR/gap/BOOT"):
            self.prepare(bytes(changed))

    def test_used_allocation_corruption_is_not_preserved_as_valid(self):
        changed = bytearray(self.raw["current_image"])
        changed[media.storage.DATA_OFFSET + 2 * 4096] ^= 1
        with self.assertRaises(ValueError):
            self.prepare(bytes(changed))

    def test_used_uuid_must_bind_both_signed_profiles(self):
        changed = bytearray(self.raw["current_image"])
        changed[media.storage.DATA_OFFSET + 1024 + 104] ^= 1
        with self.assertRaises(ValueError):
            self.prepare(bytes(changed))

    def test_persisted_operator_key_must_bind_signed_root(self):
        changed = bytearray(self.raw["current_image"])
        public = (self.values["current_base"].parent / "operator-public.pub").read_bytes()
        at = changed.find(public, media.storage.DATA_OFFSET)
        self.assertGreaterEqual(at, media.storage.DATA_OFFSET)
        changed[at + len(public) - 2] ^= 1
        with self.assertRaisesRegex(ValueError, "persisted operator public key differs"):
            self.prepare(bytes(changed))

    def test_wrong_original_signature_fails_before_publication(self):
        with self.assertRaisesRegex(ValueError, "publisher signature"):
            self.prepare(signature=bytes(64))
        self.assertFalse(self.output.exists())

    def test_normal_module_refresh_full_readback_and_private_publication(self):
        command = [sys.executable, "-m", media.__name__, "refresh"]
        for name, path in self.values.items():
            command += ["--" + name.replace("_", "-"), str(path)]
        command += ["--release-version", "0.10.0", "--release-channel", "beta", "--output", str(self.output)]
        answer = subprocess.run(command, cwd=self.parent, capture_output=True, timeout=180)
        self.assertEqual(answer.returncode, 0, answer.stderr.decode(errors="replace"))
        result = json.loads(answer.stdout)
        self.assertTrue(result["publication"]["accepted"])
        self.assertTrue(result["complete_image_readback_verified"])
        self.assertTrue(result["output_runtime_signature_roles_and_profile_reverified"])
        self.assertTrue(result["output_full_retained_data_reverified"])
        self.assertEqual((self.output / media.IMAGE).read_bytes(), self.oracle.read_bytes())
        self.assertEqual(set(path.name for path in self.output.iterdir()), {media.IMAGE, media.RECEIPT})
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.output / media.IMAGE).stat().st_mode & 0o777, 0o600)
        receipt = json.loads((self.output / media.RECEIPT).read_bytes())
        self.assertFalse(receipt["output_whole_publisher_signature_claim"])
        self.assertNotIn("inventory", receipt["operator_data"])

    def test_refresh_bundle_reopens_through_the_standard_selector(self):
        from dcent_toolbox.core import modern_amlogic_management_copy as copy

        report = media.refresh_files(self.values, output=self.output, version="0.10.0", publish_bundle=True)
        image, base = copy.select_management_inputs(self.output)
        signature = Path(report["output_signature"])
        self.assertEqual(image, Path(report["output_image"]))
        self.assertEqual(base, Path(report["output_signed_base"]))
        self.assertEqual(image.read_bytes(), self.oracle.read_bytes())
        self.assertEqual(base.read_bytes(), self.raw["replacement_base"])
        self.assertEqual(signature.read_bytes(), self.raw["replacement_signature"])
        self.assertEqual(report["published_bundle"], json.loads(Path(report["bundle_receipt"]).read_text()))
        self.assertTrue(report["published_bundle"]["signed_base_whole_image_signature_verified"])
        self.assertFalse(report["published_bundle"]["publisher_whole_image_signature_verified"])
        self.assertTrue(report["publication"]["accepted"])

        image.unlink()
        with self.assertRaisesRegex(ValueError, "receipt and primary image differ"):
            copy.select_management_inputs(self.output)

    def test_bad_replacement_sidecar_cannot_publish_an_install_bundle(self):
        from dcent_toolbox.core import modern_amlogic_management_copy as copy

        original_write = media.ordinary._write

        def damaged(directory, name, chunks):
            if name == copy.SIGNATURE:
                signature = b"".join(chunks)
                chunks = (bytes((signature[0] ^ 1,)) + signature[1:],)
            original_write(directory, name, chunks)

        with patch.object(media.ordinary, "_write", damaged):
            with self.assertRaisesRegex(media.RefreshError, "signed replacement copy differs") as error:
                media.refresh_files(self.values, output=self.output, version="0.10.0", publish_bundle=True)
        self.assertFalse(error.exception.outcome["accepted"])
        self.assertFalse((self.output / copy.RECEIPT).exists())
        self.assertFalse((self.output / media.RECEIPT).exists())

    def test_existing_output_is_not_replaced(self):
        self.output.mkdir(mode=0o700)
        keep = self.output / "KEEP"
        keep.write_bytes(b"original")
        with self.assertRaises(media.RefreshError) as caught:
            self.publish()
        self.assertFalse(caught.exception.outcome["accepted"])
        self.assertFalse(caught.exception.outcome["output_created"])
        self.assertEqual(keep.read_bytes(), b"original")

    def test_actual_output_corruption_is_failed_readback(self):
        original = media.ordinary._write
        def corrupt(directory, name, chunks):
            original(directory, name, chunks)
            if name == media.IMAGE:
                fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW, dir_fd=directory.fd)
                try:
                    old = os.pread(fd, 1, media.protocol.IMAGE_BYTES - 1)
                    os.pwrite(fd, bytes((old[0] ^ 1,)), media.protocol.IMAGE_BYTES - 1)
                    os.fsync(fd)
                finally:
                    os.close(fd)
        with patch.object(media.ordinary, "_write", corrupt), self.assertRaises(media.RefreshError) as caught:
            self.publish()
        outcome = caught.exception.outcome
        self.assertFalse(outcome["accepted"])
        self.assertTrue(outcome["image_write_and_sync_returned"])
        self.assertFalse(outcome["readback_verified"])
        self.assertTrue(outcome["partial_output_preserved"])
        self.assertFalse((self.output / media.RECEIPT).exists())

    def test_actual_source_change_after_image_write_is_not_success(self):
        clone = self.parent / "used-clone.img"
        clone.write_bytes(self.raw["current_image"])
        clone.chmod(0o600)
        values = {**self.values, "current_image": clone}
        original = media.ordinary._write
        def change(directory, name, chunks):
            original(directory, name, chunks)
            if name == media.IMAGE:
                with clone.open("r+b") as stream:
                    stream.seek(-1, 2)
                    old = stream.read(1)
                    stream.seek(-1, 2)
                    stream.write(bytes((old[0] ^ 1,)))
                    stream.flush()
                    os.fsync(stream.fileno())
        with patch.object(media.ordinary, "_write", change), self.assertRaises(media.RefreshError) as caught:
            self.publish(values)
        self.assertFalse(caught.exception.outcome["accepted"])
        self.assertTrue(caught.exception.outcome["partial_output_preserved"])
        self.assertFalse((self.output / media.RECEIPT).exists())

    def test_replaced_output_directory_is_not_accepted(self):
        original = media.ordinary._write
        detached = self.parent / "detached-owned-output"
        def replace(directory, name, chunks):
            original(directory, name, chunks)
            if name == media.IMAGE:
                self.output.rename(detached)
                self.output.mkdir(mode=0o700)
                (self.output / "KEEP").write_bytes(b"substitute preserved")
        with patch.object(media.ordinary, "_write", replace), self.assertRaises(media.RefreshError) as caught:
            self.publish()
        self.assertFalse(caught.exception.outcome["accepted"])
        self.assertTrue((detached / media.IMAGE).exists())
        self.assertEqual((self.output / "KEEP").read_bytes(), b"substitute preserved")
        self.assertFalse((self.output / media.RECEIPT).exists())

    def test_receipt_failure_keeps_verified_image_but_fails_preparation(self):
        original = media.ordinary._write
        def fail_receipt(directory, name, chunks):
            if name == media.RECEIPT:
                raise OSError("injected receipt allocation failure")
            return original(directory, name, chunks)
        with patch.object(media.ordinary, "_write", fail_receipt), self.assertRaises(media.RefreshError) as caught:
            self.publish()
        outcome = caught.exception.outcome
        self.assertFalse(outcome["accepted"])
        self.assertTrue(outcome["readback_verified"])
        self.assertFalse(outcome["receipt_write_and_sync_returned"])
        self.assertEqual((self.output / media.IMAGE).read_bytes(), self.oracle.read_bytes())

    def test_symlink_input_is_not_a_new_trust_route(self):
        alias = self.parent / "old-alias.img"
        alias.symlink_to(self.values["current_base"])
        with self.assertRaises(media.RefreshError) as caught:
            self.publish({**self.values, "current_base": alias})
        self.assertFalse(caught.exception.outcome["output_created"])
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
