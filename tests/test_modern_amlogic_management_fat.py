"""Byte-level FAT16 tests; synthetic files are not S21 boot firmware."""
import hashlib
import struct
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import modern_amlogic_management_fat as reader
from dcent_toolbox.core import modern_amlogic_management_profile as profile
from dcent_toolbox.core import modern_amlogic_management_sd as storage


FAT = 4 * 512
FAT_BYTES = 128 * 512
ROOT = FAT + 2 * FAT_BYTES
DATA = ROOT + 512 * 32
CLUSTER_BYTES = 2048


def entry(name, cluster, size=0, attributes=32, case=0):
    row = bytearray(32)
    row[:11] = name
    row[11:13] = bytes((attributes, case))
    struct.pack_into("<H", row, 26, cluster)
    struct.pack_into("<I", row, 28, size)
    return bytes(row)


def long_entries(name, short):
    checksum = 0
    for value in short:
        checksum = ((checksum >> 1) | (checksum << 7)) + value
        checksum &= 255
    encoded = name.encode("utf-16-le") + b"\0\0"
    count = (len(encoded) + 25) // 26
    encoded = encoded.ljust(count * 26, b"\xff")
    rows = []
    for number in range(count, 0, -1):
        part = encoded[(number - 1) * 26:number * 26]
        row = bytearray(32)
        row[0], row[11], row[13] = number | (0x40 if number == count else 0), 15, checksum
        row[1:11], row[14:26], row[28:32] = part[:10], part[10:22], part[22:]
        rows.append(bytes(row))
    return b"".join(rows)


def cluster_offset(number):
    return DATA + (number - 2) * CLUSTER_BYTES


def fat_set(raw, cluster, following):
    for table in (FAT, FAT + FAT_BYTES):
        struct.pack_into("<H", raw, table + cluster * 2, following)


def fixture():
    raw = bytearray(storage.BOOT_BYTES)
    for offset, value in ((11, 512), (14, 4), (17, 512), (22, 128)):
        struct.pack_into("<H", raw, offset, value)
    raw[13], raw[16], raw[21] = 4, 2, 0xf8
    struct.pack_into("<I", raw, 28, 2048)
    struct.pack_into("<I", raw, 32, 129024)
    raw[43:54], raw[54:62], raw[510:512] = b"DCENTCLASS ", b"FAT16   ", b"\x55\xaa"
    fat_set(raw, 0, 0xfff8)
    fat_set(raw, 1, 0xffff)
    for number in (2, 3, 5, 6, 7):
        fat_set(raw, number, 0xffff)
    fat_set(raw, 4, 7)  # A genuinely fragmented two-cluster file.
    root = (entry(b"DCENTCLASS ", 0, attributes=8)
            + entry(b"DCENTOS    ", 2, attributes=16, case=8)
            + entry(b"README  TXT", 3, 3))
    raw[ROOT:ROOT + len(root)] = root
    settings = b"private fixture data\n" * 150
    short = b"SETTIN~1JSO"
    directory = (entry(b".          ", 2, attributes=16)
                 + entry(b"..         ", 0, attributes=16)
                 + entry(b"STATE      ", 5, attributes=16, case=8)
                 + long_entries("first-boot-settings.json", short)
                 + entry(short, 4, len(settings)))
    raw[cluster_offset(2):cluster_offset(2) + len(directory)] = directory
    child = (entry(b".          ", 5, attributes=16)
             + entry(b"..         ", 2, attributes=16)
             + entry(b"CONFIG  TXT", 6, 5, case=24))
    raw[cluster_offset(5):cluster_offset(5) + len(child)] = child
    for cluster, body in ((3, b"top"), (4, settings[:2048]), (7, settings[2048:]), (6, b"hello")):
        at = cluster_offset(cluster)
        raw[at:at + len(body)] = body
    return bytes(raw), {"README.TXT": b"top", "dcentos/first-boot-settings.json": settings,
                        "dcentos/state/config.txt": b"hello"}


class FatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.expected = fixture()

    def changed(self, edit):
        altered = bytearray(self.raw)
        edit(altered)
        with self.assertRaises(ValueError):
            reader.read_boot_partition(bytes(altered))

    def test_nested_long_names_lowercase_flags_and_fragmented_file(self):
        self.assertEqual(reader.read_boot_partition(self.raw), self.expected)

    def test_full_base_external_signature_then_exact_tree(self):
        base = profile.mbr() + bytes(storage.BOOT_OFFSET - 512) + self.raw + bytes(profile.DATA_BYTES)
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        files, evidence = reader.read_signed_base(base, key.sign(base), public)
        self.assertEqual(files, self.expected)
        self.assertTrue(evidence["publisher_whole_image_signature_verified"])
        self.assertFalse(evidence["data_filesystem_verified"])
        self.assertFalse(evidence["runtime_profile_verified"])
        self.assertFalse(evidence["guard_semantics_recompiled"])
        self.assertEqual(evidence["files"]["README.TXT"]["sha256"], hashlib.sha256(b"top").hexdigest())

    def test_signature_failure_precedes_malformed_partition_parser(self):
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        with self.assertRaisesRegex(ValueError, "publisher signature"):
            reader.read_signed_base(bytes(profile.IMAGE_BYTES), bytes(64), public)

    def test_valid_signature_does_not_admit_wrong_mbr(self):
        base = bytes(profile.IMAGE_BYTES)
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        with self.assertRaisesRegex(ValueError, "MBR"):
            reader.read_signed_base(base, key.sign(base), public)

    def test_different_fat_copies(self):
        self.changed(lambda raw: raw.__setitem__(FAT + 6, raw[FAT + 6] ^ 1))

    def test_file_cluster_cycle(self):
        self.changed(lambda raw: fat_set(raw, 7, 4))

    def test_file_chain_truncated(self):
        self.changed(lambda raw: fat_set(raw, 4, 0xffff))

    def test_file_chain_free_terminator(self):
        self.changed(lambda raw: fat_set(raw, 4, 0))

    def test_file_chain_leaves_partition(self):
        self.changed(lambda raw: fat_set(raw, 4, 60000))

    def test_orphan_allocated_cluster(self):
        self.changed(lambda raw: fat_set(raw, 8, 0xffff))

    def test_shared_directory_or_file_cluster(self):
        self.changed(lambda raw: struct.pack_into("<H", raw, ROOT + 64 + 26, 4))

    def test_wrong_dot_parent_link(self):
        self.changed(lambda raw: struct.pack_into("<H", raw, cluster_offset(5) + 32 + 26, 0))

    def test_missing_long_name_last_marker(self):
        at = cluster_offset(2) + 3 * 32
        self.changed(lambda raw: raw.__setitem__(at, raw[at] & ~0x40))

    def test_long_name_checksum_mismatch(self):
        self.changed(lambda raw: raw.__setitem__(cluster_offset(2) + 3 * 32 + 13, 0))

    def test_short_alias_collides_with_an_existing_long_name(self):
        def edit(raw):
            at = cluster_offset(2) + 3 * 32
            short = b"FIRSTB~1JSO"
            rows = long_entries("state", short) + entry(short, 4, 3000)
            raw[at:at + 3 * 32] = rows.ljust(3 * 32, b"\0")
        self.changed(edit)

    def test_high_cluster_word_is_not_fat16(self):
        self.changed(lambda raw: struct.pack_into("<H", raw, ROOT + 64 + 20, 1))

    def test_deleted_directory_entry(self):
        self.changed(lambda raw: raw.__setitem__(ROOT + 64, 0xe5))

    def test_hidden_entry_after_directory_end(self):
        self.changed(lambda raw: raw.__setitem__(ROOT + 6 * 32, 1))


if __name__ == "__main__":
    unittest.main(verbosity=2)
