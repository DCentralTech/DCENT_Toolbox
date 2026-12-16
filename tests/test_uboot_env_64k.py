# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Synthetic-only format qualification; no vendor/candidate environments."""

import ast
import hashlib
import struct
import unittest
import zlib
from pathlib import Path

from dcent_toolbox.core import uboot_env_64k as codec


def signed_data(data):
    """Build deliberately malformed synthetic test records with valid CRCs."""
    if len(data) != codec.DATA_SIZE:
        raise AssertionError("test helper extent")
    return struct.pack("<I", zlib.crc32(data)) + data


def padded(raw):
    return signed_data(raw + bytes(codec.DATA_SIZE - len(raw)))


def crc_bitwise(data, polynomial):
    value = 0xffffffff
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (polynomial if value & 1 else 0)
    return value ^ 0xffffffff


class CodecTests(unittest.TestCase):
    def rejects(self, reason, function, value):
        with self.assertRaises(codec.EnvFormatError) as caught:
            function(value)
        self.assertEqual(caught.exception.reason, reason)

    def golden(self, assignments, expected_sha256):
        # Accepted complete-record mkenvimage2025.10 -p0 vectors, independently
        # rejoined with bitwise IEEE math. No external tool/files are required.
        record = codec.encode(assignments)
        self.assertEqual(len(record), 65536)
        self.assertEqual(hashlib.sha256(record).hexdigest(), expected_sha256)
        self.assertEqual(codec.decode(record), tuple(assignments))

    def test_golden_single(self):
        self.golden([("Test_Single", "abc")],
                    "11162b6bb2390a3857cc0e72c6af65aed64ec5aca6b69a428d41f3069f757fb4")

    def test_golden_ordered_empty_equals_spaces(self):
        self.golden([("Test_Z", "left=right"), ("Test_A", ""),
                     ("test_a", " leading and trailing ")],
                    "d671003f873569985e8ca36772c73bcbc74759aa32479d7552814710059e759c")

    def test_golden_printable_ascii(self):
        self.golden([("Test_Printable", "".join(chr(i) for i in range(32, 127)))],
                    "59eaf1e23575e10a74ba50a00562edaafc00179c7afbfb319de08e36e26cb028")

    def test_golden_exact_capacity(self):
        self.golden([("A", "x" * (codec.DATA_SIZE - 4))],
                    "ca175ea6d2763d6f7617c85354e9ab55af9cdb39452a4d5d0e0d9f509fe421f2")

    def test_golden_literal_final_backslash(self):
        self.golden([("Test_Slash", "literal\\")],
                    "867c9b5b8e9bce345ab07e7786f24ee07cecaa5bb8f7d1861412dde477ba2a65")

    def test_golden_many(self):
        self.golden([("Test_" + str(i), str(i)) for i in range(1000)],
                    "71ed6a4d287d5d4dffd56a5fe983a8392db31736a8410fded71f966626b8fad6")

    def test_empty_canonical_record(self):
        encoded = codec.encode([])
        self.assertEqual(len(encoded), 65536)
        self.assertEqual(encoded[4:], bytes(65532))
        self.assertEqual(codec.decode(encoded), ())

    def test_roundtrip_order_case_empty_and_value_equals(self):
        pairs = [("Test_Z", "left=right"), ("Test_A", ""),
                 ("test_a", " printable !~ "), ("_test.key-1", "0")]
        encoded = codec.encode(pairs)
        self.assertEqual(codec.decode(encoded), tuple(pairs))
        self.assertEqual(codec.encode(codec.decode(encoded)), encoded)
        self.assertTrue(encoded[4:].startswith(
            b"Test_Z=left=right\0Test_A=\0test_a= printable !~ \0_test.key-1=0\0\0"))

    def test_exact_capacity_and_one_byte_overflow(self):
        pairs = [("A", "x" * (codec.DATA_SIZE - 4))]
        encoded = codec.encode(pairs)
        self.assertEqual(encoded[-2:], b"\0\0")
        self.assertEqual(codec.decode(encoded), tuple(pairs))
        self.rejects("capacity", codec.encode, [("A", "x" * (codec.DATA_SIZE - 3))])

    def test_many_entries_and_count_bound(self):
        pairs = [("T" + str(i), str(i)) for i in range(1000)]
        self.assertEqual(codec.decode(codec.encode(pairs)), tuple(pairs))
        self.rejects("capacity", codec.encode, [("A", "")] * 21844)

    def test_extent_rejects_truncation_and_extension_examples(self):
        encoded = codec.encode([("Test_A", "value")])
        for size in (0, 1, 3, 4, 5, 65531, 65535):
            with self.subTest(size=size):
                self.rejects("size", codec.decode, encoded[:size])
        self.rejects("size", codec.decode, encoded + b"\0")
        self.rejects("size", codec.decode, encoded + encoded)

    def test_crc_covers_whole_region_not_logical_strings(self):
        encoded = codec.encode([("Test_A", "value")])
        data = encoded[4:]
        logical = b"Test_A=value\0\0"
        correct = zlib.crc32(data)
        wrong = zlib.crc32(logical)
        self.assertNotEqual(correct, wrong)
        self.rejects("crc", codec.decode, struct.pack("<I", wrong) + data)
        self.assertEqual(correct, crc_bitwise(data, 0xedb88320))

    def test_crc32c_is_not_IEEE(self):
        self.assertEqual(crc_bitwise(b"123456789", 0xedb88320), 0xcbf43926)
        self.assertEqual(crc_bitwise(b"123456789", 0x82f63b78), 0xe3069283)
        encoded = codec.encode([("Test_C", "castagnoli-negative")])
        castagnoli = crc_bitwise(encoded[4:], 0x82f63b78)
        self.assertNotEqual(castagnoli, struct.unpack_from("<I", encoded)[0])
        self.rejects("crc", codec.decode, struct.pack("<I", castagnoli) + encoded[4:])

    def test_little_endian_prefix_not_big_endian(self):
        encoded = codec.encode([("Test_Endian", "little")])
        crc = zlib.crc32(encoded[4:])
        self.assertEqual(encoded[:4], struct.pack("<I", crc))
        self.assertNotEqual(encoded[:4], encoded[:4][::-1])
        self.rejects("crc", codec.decode, struct.pack(">I", crc) + encoded[4:])

    def test_mutations_in_header_assignment_terminator_and_last_padding_byte(self):
        encoded = codec.encode([("Test_A", "value")])
        for index in (0, 3, 4, 10, 16, 1024, 65535):
            with self.subTest(index=index):
                broken = bytearray(encoded)
                broken[index] ^= 1
                self.rejects("crc", codec.decode, bytes(broken))

    def test_valid_crc_does_not_excuse_nonzero_padding_or_hidden_entry(self):
        self.rejects("padding", codec.decode, padded(b"Test_A=value\0\0hidden=1\0"))
        data = bytearray(codec.encode([])[4:])
        data[-1] = 1
        self.rejects("padding", codec.decode, signed_data(bytes(data)))

    def test_valid_crc_without_double_terminator(self):
        self.rejects("termination", codec.decode, signed_data(b"x" * codec.DATA_SIZE))
        self.rejects("termination", codec.decode,
                     signed_data(b"A=" + b"x" * (codec.DATA_SIZE - 3) + b"\0"))

    def test_missing_assignment_and_empty_internal_entry(self):
        self.rejects("assignment", codec.decode, padded(b"Test_A\0\0"))
        self.rejects("assignment", codec.decode, padded(b"\0Test_A=value\0\0"))
        self.rejects("padding", codec.decode, padded(b"Test_A=value\0\0Test_B=value\0\0"))

    def test_duplicate_names_rejected_by_both_sides(self):
        self.rejects("duplicate", codec.encode, [("Test_A", "1"), ("Test_A", "2")])
        self.rejects("duplicate", codec.decode, padded(b"Test_A=1\0Test_A=2\0\0"))

    def test_names_reject_empty_ambiguous_and_non_ascii(self):
        for name in ("", "1test", "test=bad", "test space", "test/part", "test\n",
                     "é", "test\0key", "-test", ".test"):
            with self.subTest(name=name):
                self.rejects("name", codec.encode, [(name, "ok")])
                raw = name.encode("utf-8") + b"=ok\0\0"
                reason = "text" if name == "é" else (
                    "assignment" if name == "test\0key" else "name")
                if name == "test=bad":
                    # '=' belongs to the value after parsing the first separator;
                    # the codec does not promise to infer an intended invalid name.
                    self.assertEqual(codec.decode(padded(raw)), (("test", "bad=ok"),))
                else:
                    self.rejects(reason, codec.decode, padded(raw))

    def test_every_control_and_non_ascii_value_is_rejected(self):
        for char in list(range(32)) + [127, 128, 255, 0x2603]:
            with self.subTest(char=char):
                self.rejects("text", codec.encode, [("Test_A", "a" + chr(char) + "b")])
                if char != 0:
                    self.rejects("text", codec.decode,
                                 padded(b"Test_A=a" + chr(char).encode("utf-8") + b"b\0\0"))
        # NUL is the format delimiter, so this byte stream becomes another
        # malformed entry, rather than preserving an intended value with NUL.
        self.rejects("assignment", codec.decode, padded(b"Test_A=a\0b\0\0"))

    def test_all_supported_printable_value_bytes(self):
        value = "".join(chr(i) for i in range(32, 127))
        self.assertEqual(codec.decode(codec.encode([("Test_All", value)])), (("Test_All", value),))

    def test_capacity_precedes_scanning_oversized_text(self):
        self.rejects("capacity", codec.encode, [("A", "\n" * 100_000)])
        self.rejects("capacity", codec.encode, [("x" * 100_000, "")])

    def test_strict_input_types_and_immutable_results(self):
        for value in (None, "A=x", b"A=x", bytearray(), iter([]), ["Ax"], [("A",)],
                      [("A", 1)], [(1, "x")]):
            with self.subTest(type=type(value).__name__):
                self.rejects("type", codec.encode, value)
        for value in (None, "x", bytearray(codec.encode([])), memoryview(codec.encode([]))):
            self.rejects("type", codec.decode, value)
        decoded = codec.decode(codec.encode([("Test_A", "v")]))
        self.assertIsInstance(decoded, tuple)
        self.assertIsInstance(decoded[0], tuple)

    def test_deterministic_varied_roundtrips(self):
        # Inert generated values, no command or board vocabulary.
        for count in (0, 1, 2, 15, 16, 63, 64, 127):
            pairs = [("Test_" + str(i), hashlib.sha256(str(i).encode()).hexdigest()[:i % 64])
                     for i in range(count)]
            encoded = codec.encode(pairs)
            self.assertEqual(codec.decode(encoded), tuple(pairs))
            self.assertEqual(codec.encode(codec.decode(encoded)), encoded)

    def test_python39_syntax_and_no_io_imports(self):
        # This is a grammar and import-scope check, not an execution claim on3.9.
        source = Path(codec.__file__).read_text()
        tree = ast.parse(source, feature_version=(3, 9))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
        self.assertEqual(imported, {"re", "struct", "zlib", "collections.abc", "typing"})


if __name__ == "__main__":
    unittest.main()
