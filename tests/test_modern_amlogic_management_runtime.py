"""Existing-signature tests for the portable S21 software-only base consumer.

The actual corpus is supplied explicitly. No key generation or signing occurs.
Repacked ramdisks below are deliberately invalid negative test inputs.
"""
import gzip
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

from dcent_toolbox.core import modern_amlogic_management_fat as fat
from dcent_toolbox.core import modern_amlogic_management_runtime as media


class BoundaryTests(unittest.TestCase):
    def test_runtime_signature_failure_precedes_json(self):
        with self.assertRaisesRegex(ValueError, "original runtime publisher signature"):
            media._runtime_manifest(b"{", bytes(64), bytes.fromhex(
                "5fc20db57371c462bf14ac143823f0ad3afae39a41de06b945a2399d218113f8"), "0.10.0", "beta")

    def test_key_parser_rejects_nonpublic_material(self):
        with self.assertRaises(ValueError):
            media._publisher_key(b"not a public key")

    def test_plain_reader_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "public-input"
            path.write_bytes(b"public")
            alias = root / "alias"
            try:
                alias.symlink_to(path)
            except OSError as error:
                self.skipTest(str(error))
            with self.assertRaises(ValueError):
                media._read_file(alias, 1024)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "ordinary FIFO nodes are POSIX-only")
    def test_plain_reader_rejects_fifo_before_open(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "not-a-regular-file"
            os.mkfifo(path, 0o600)
            with self.assertRaises(ValueError):
                media._read_file(path, 1024)


class ActualCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = os.environ.get("DCENT_S21_SIGNED_FIXTURE")
        public = os.environ.get("DCENT_S21_TRUSTED_PUBLISHER")
        if not directory or not public:
            if os.environ.get("DCENT_REQUIRE_S21_SIGNED_FIXTURE") == "1":
                raise AssertionError("explicit actual S21 bases and external trusted public key required")
            raise unittest.SkipTest("actual S21 signed fixture not supplied")
        cls.directory, cls.public_path = Path(directory), Path(public)
        cls.key = media._publisher_key(cls.public_path.read_bytes())
        cls.old = (cls.directory / "old-base.img").read_bytes()
        cls.signature = (cls.directory / "old-base.img.sig").read_bytes()
        cls.files, _ = fat.read_signed_base(cls.old, cls.signature, cls.key)
        roots = [body for name, body in cls.files.items() if name.endswith("/ramdisk.uimage")]
        assert len(roots) == 1
        cls.root = roots[0]
        cls.entries = media._entries(cls.root)

    def repack(self, name, transform):
        encoded = bytearray()
        for path, (original_fields, original_body) in self.entries.items():
            fields = list(original_fields)
            body = transform(original_body) if path == name else original_body
            filename = path.encode() + b"\0"
            fields[6], fields[11] = len(body), len(filename)
            header = b"070701" + b"".join(f"{value:08x}".encode() for value in fields) + filename
            encoded += header + bytes(-len(header) % 4) + body + bytes(-len(body) % 4)
        fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 11, 0]
        trailer = b"070701" + b"".join(f"{value:08x}".encode() for value in fields) + b"TRAILER!!!\0"
        encoded += trailer + bytes(-len(trailer) % 4)
        payload = gzip.compress(bytes(encoded), compresslevel=1, mtime=0)
        header = bytearray(self.root[:64])
        struct.pack_into(">I", header, 4, 0)
        struct.pack_into(">I", header, 12, len(payload))
        struct.pack_into(">I", header, 24, zlib.crc32(payload))
        struct.pack_into(">I", header, 4, zlib.crc32(header))
        return bytes(header) + payload

    def test_actual_runtime_profile_and_all_four_roles(self):
        report = media.verify_runtime(self.root, self.key, version="0.10.0", channel="beta")
        self.assertTrue(report["original_runtime_signature_verified"])
        self.assertTrue(report["compiled_key_version_architecture_verified"])
        self.assertTrue(report["immutable_management_entry_declaration_verified"])
        self.assertEqual(set(report["actual_roles"]), {"daemon", "init", "discovery", "dashboard"})
        self.assertFalse(report["operator_private_key_possession_proven"])
        self.assertFalse(report["original_init_or_helper_source_policy_verified"])

    def test_actual_full_base_and_pristine_data(self):
        report = media.inspect_base(self.old, self.signature, self.key, version="0.10.0")
        self.assertTrue(report["publisher_whole_image_signature_verified"])
        self.assertTrue(report["pristine_data"]["complete_image_bytes_verified"])
        self.assertFalse(report["guard_recompiled_or_semantics_verified"])
        self.assertFalse(report["physical_boot_verified"])
        self.assertFalse(report["persistent_install_performed"])

    def test_actual_base_discovers_version_after_authentication(self):
        report = media.inspect_base(self.old, self.signature, self.key, version=None)
        self.assertEqual(report["version"], "0.10.0")
        self.assertEqual(report["version"], report["runtime"]["manifest"]["version"])
        self.assertTrue(report["publisher_whole_image_signature_verified"])
        self.assertTrue(report["runtime"]["original_runtime_signature_verified"])

    def test_wrong_expected_version_and_channel_do_not_borrow_actual_signature(self):
        for version, channel in (("0.10.1", "beta"), ("0.10.0", "stable")):
            with self.subTest(version=version, channel=channel), self.assertRaises(ValueError):
                media.verify_runtime(self.root, self.key, version=version, channel=channel)

    def test_changed_actual_dashboard_fails_profile_role_binding(self):
        altered = self.repack(media.ROLE_PATHS["dashboard"], lambda body: body + b"\n")
        with self.assertRaises(ValueError):
            media.verify_runtime(altered, self.key, version="0.10.0", channel="beta")

    def test_changed_actual_operator_public_line_fails_profile_binding(self):
        altered = self.repack(media.OPERATOR_PATH, lambda body: body[:-1] + b" changed\n")
        with self.assertRaises(ValueError):
            media.verify_runtime(altered, self.key, version="0.10.0", channel="beta")

    def test_changed_actual_profile_fails_signed_digest(self):
        altered = self.repack(media.PROFILE_PATH, lambda body: body + b" ")
        with self.assertRaisesRegex(ValueError, "signed profile digest"):
            media.verify_runtime(altered, self.key, version="0.10.0", channel="beta")

    def test_changed_actual_daemon_fails_original_manifest(self):
        altered = self.repack(media.ROLE_PATHS["daemon"], lambda body: body[:-1] + bytes((body[-1] ^ 1,)))
        with self.assertRaisesRegex(ValueError, "daemon size/digest"):
            media.verify_runtime(altered, self.key, version="0.10.0", channel="beta")

    def test_changed_original_runtime_manifest_fails_signature(self):
        altered = self.repack(media.signed.MANIFEST, lambda body: b"{" + body)
        with self.assertRaisesRegex(ValueError, "original runtime publisher signature"):
            media.verify_runtime(altered, self.key, version="0.10.0", channel="beta")

    def test_normal_module_cli_outside_repository_reads_both_actual_bases(self):
        with tempfile.TemporaryDirectory() as temporary:
            environment = {**os.environ, "DCENT_RELEASE_PUBKEY_HEX": "00" * 32}
            environment.pop("DCENT_RELEASE_PUBKEY_FILE", None)
            for name in ("old-base", "replacement-base"):
                command = [sys.executable, "-m", media.__name__, "inspect", "--image",
                    str(self.directory / (name + ".img")), "--signature", str(self.directory / (name + ".img.sig")),
                    "--trusted-publisher-key", str(self.public_path), "--release-version", "0.10.0", "--release-channel", "beta"]
                answer = subprocess.run(command, cwd=temporary, env=environment, capture_output=True, timeout=120)
                self.assertEqual(answer.returncode, 0, answer.stderr.decode(errors="replace"))
                report = json.loads(answer.stdout)
                self.assertTrue(report["publisher_whole_image_signature_verified"])
                self.assertTrue(report["runtime"]["original_runtime_signature_verified"])
                self.assertTrue(report["pristine_data"]["complete_image_bytes_verified"])
                self.assertEqual(list(Path(temporary).iterdir()), [])

    def test_provisioned_card_cannot_reuse_pristine_base_signature(self):
        with self.assertRaisesRegex(ValueError, "publisher signature"):
            media.inspect_base((self.directory / "provisioned-old.img").read_bytes(), self.signature,
                               self.key, version="0.10.0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
