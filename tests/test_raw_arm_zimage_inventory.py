# SPDX-License-Identifier: GPL-3.0-only
"""Independent literal controls; run only in a Root-admitted genuine package."""
import unittest

from dcent_toolbox.core.raw_arm_zimage_inventory import (
    RawArmZimageError, RawArmZimageLimits, inventory_raw_arm_zimage,
)

# Handwritten LE ARM header: start0,end104,table-offset60. Initial words are
# merely opaque fixture bytes; the candidate never decodes instructions.
HEADER = bytes.fromhex(
    "0000a0e10000a0e10000a0e10000a0e1"
    "0000a0e10000a0e10000a0e10000a0e1"
    "050000ea18286f010000000068000000"
    "01020304454545453c00000044332211"
)
# Literal gzip with one final stored-DEFLATE block, LEN9, NLEN0xfff6,
# independent plaintext123456789, CRC32cbf43926 and ISIZE9.
MEMBER = bytes.fromhex(
    "1f8b0800000000000003"
    "010900f6ff3132333435363738392639f4cb09000000"
)
# Handwritten v17 FDT: total95,structure56/32,strings89/6,reserve40.
# One root property model=b'demo'. The one byte block gap is deliberately
# nonzero, and strings start is deliberately unaligned (current c826 API).
FDT = bytes.fromhex(
    "d00dfeed0000005f000000380000005900000028"
    "0000001100000010000000000000000600000020"
    "00000000000000000000000000000000"
    "000000010000000000000003000000040000000064656d6f"
    "0000000200000009aa6d6f64656c00"
)
# A separate literal malformed FDT with duplicate root model properties.
FDT_DUPLICATE = bytes.fromhex(
    "d00dfeed0000006f000000380000006900000028"
    "0000001100000010000000000000000600000030"
    "00000000000000000000000000000000"
    "0000000100000000"
    "00000003000000040000000064656d6f"
    "00000003000000040000000064656d6f"
    "0000000200000009aa6d6f64656c00"
)
GAP = b"opaque!!"
TAIL = b"tail\x00"
IMAGE = HEADER + MEMBER + GAP + FDT + TAIL


def changed(snapshot, offset, value):
    return snapshot[:offset] + value + snapshot[offset + len(value):]


class RawArmZimageControls(unittest.TestCase):
    def inspect(self, snapshot=IMAGE, **options):
        arguments = {"gzip_offset": 64, "gzip_candidate_bytes": 32}
        arguments.update(options)
        return inventory_raw_arm_zimage(snapshot, **arguments)

    def rejects(self, text, snapshot=IMAGE, **options):
        with self.assertRaisesRegex(RawArmZimageError, text):
            self.inspect(snapshot, **options)

    def test_literal_complete_inventory(self):
        result = self.inspect()
        self.assertEqual(result.image_bytes, 204)
        self.assertEqual((result.start_word, result.end_word, result.declared_zimage_bytes), (0, 104, 104))
        self.assertEqual(result.header_prefix64, HEADER)
        self.assertEqual(result.additional_table_offset, 60)
        self.assertEqual((result.gzip.window_offset, result.gzip.window_bytes, result.gzip.member_bytes), (64, 32, 32))
        self.assertEqual(result.gzip.header, MEMBER[:10])
        self.assertEqual(result.gzip.trailer, bytes.fromhex("2639f4cb09000000"))
        self.assertEqual((result.gzip.expanded_bytes, result.gzip.expanded_crc32), (9, 0xCBF43926))
        self.assertEqual(result.gzip.unused_window_bytes, 0)
        self.assertEqual((result.fdt_offset, result.fdt_snapshot), (104, FDT))
        self.assertEqual(tuple(node.path for node in result.fdt.nodes), ("/",))
        self.assertEqual(result.fdt.property_count, 1)
        self.assertEqual(result.fdt.require_property("/", "model"), b"demo")
        self.assertEqual(result.fdt.header.strings_offset, 89)
        self.assertEqual((result.gap.offset, result.gap.data), (96, GAP))
        self.assertEqual((result.tail.offset, result.tail.data), (199, TAIL))
        self.assertEqual(result.prefix_bytes, 64)
        self.assertTrue(result.first_member_only)
        for value in (result.other_gzip_candidates_searched, result.additional_table_data_parsed,
                      result.expanded_body_stored, result.physical_load_address_qualified,
                      result.hardware_or_installation_qualified):
            self.assertIs(value, False)

    def test_nonzero_start_uses_relative_span(self):
        image = changed(IMAGE, 0x28, bytes.fromhex("0010000068100000"))
        result = self.inspect(image)
        self.assertEqual((result.start_word, result.end_word, result.fdt_offset), (4096, 4200, 104))
        self.assertFalse(result.physical_load_address_qualified)

    def test_window_unused_tail_joins_same_opaque_gap(self):
        result = self.inspect(gzip_candidate_bytes=40)
        self.assertEqual((result.gzip.member_bytes, result.gzip.unused_window_bytes), (32, 8))
        self.assertEqual((result.gap.offset, result.gap.data), (96, GAP))

    def test_gzip_magic_in_post_fdt_tail_stays_opaque(self):
        tail = b"\x1f\x8bnot-another-member"
        result = self.inspect(HEADER + MEMBER + GAP + FDT + tail)
        self.assertEqual(result.tail.data, tail)
        self.assertFalse(result.other_gzip_candidates_searched)

    def test_exact_small_policies_pass(self):
        result = self.inspect(limits=RawArmZimageLimits(
            max_image_bytes=204, max_fdt_bytes=95, max_opaque_bytes=13, max_output_bytes=9))
        self.assertEqual(result.image_bytes, 204)

    def test_mutable_input_rejects(self):
        self.rejects("immutable bytes", bytearray(IMAGE))

    def test_short_header_rejects(self):
        self.rejects("truncated", IMAGE[:63])

    def test_bad_zimage_magic_rejects(self):
        self.rejects("header/extension", changed(IMAGE, 0x24, b"bad!"))

    def test_end_not_after_start_rejects(self):
        self.rejects("end must exceed start", changed(IMAGE, 0x28, bytes.fromhex("6800000068000000")))

    def test_relative_span_beyond_image_rejects(self):
        self.rejects("relative zImage span", changed(IMAGE, 0x2C, bytes.fromhex("00010000")))

    def test_relative_span_unaligned_rejects(self):
        self.rejects("relative zImage span", changed(IMAGE, 0x2C, bytes.fromhex("67000000")))

    def test_wrong_endianness_marker_rejects(self):
        self.rejects("header/extension", changed(IMAGE, 0x30, bytes.fromhex("04030201")))

    def test_wrong_extension_marker_rejects(self):
        self.rejects("header/extension", changed(IMAGE, 0x34, b"FAIL"))

    def test_unaligned_table_offset_rejects(self):
        self.rejects("additional-table offset", changed(IMAGE, 0x38, bytes.fromhex("3d000000")))

    def test_table_offset_after_zimage_rejects(self):
        self.rejects("additional-table offset", changed(IMAGE, 0x38, bytes.fromhex("68000000")))

    def test_boolean_gzip_offset_rejects(self):
        self.rejects("explicit integer", gzip_offset=True)

    def test_boolean_gzip_length_rejects(self):
        self.rejects("explicit integer", gzip_candidate_bytes=True)

    def test_gzip_window_before_header_rejects(self):
        self.rejects("outside the relative zImage span", gzip_offset=63)

    def test_gzip_window_crosses_fdt_rejects(self):
        self.rejects("outside the relative zImage span", gzip_candidate_bytes=41)

    def test_corrupt_gzip_crc_rejects(self):
        self.rejects("explicit gzip member rejected", changed(IMAGE, 88, b"\x27"))

    def test_corrupt_gzip_isize_rejects(self):
        self.rejects("explicit gzip member rejected", changed(IMAGE, 92, b"\x08"))

    def test_truncated_gzip_window_rejects(self):
        self.rejects("explicit gzip member rejected", gzip_candidate_bytes=31)

    def test_expanded_output_policy_excess_rejects(self):
        self.rejects("decompressed output exceeds", limits=RawArmZimageLimits(max_output_bytes=8))

    def test_opaque_sum_policy_excess_rejects(self):
        self.rejects("opaque gap plus tail", limits=RawArmZimageLimits(max_opaque_bytes=12))

    def test_fdt_magic_at_header_join_rejects(self):
        self.rejects("appended FDT magic/size", changed(IMAGE, 104, b"bad!"))

    def test_fdt_declared_total_beyond_snapshot_rejects(self):
        self.rejects("appended FDT magic/size", changed(IMAGE, 108, bytes.fromhex("00001000")))

    def test_fdt_structure_alignment_rejects(self):
        self.rejects("appended FDT structure rejected: DTB block alignment", changed(IMAGE, 112, bytes.fromhex("00000039")))

    def test_fdt_block_overlap_rejects(self):
        self.rejects("appended FDT structure rejected: DTB structure and strings blocks overlap", changed(IMAGE, 116, bytes.fromhex("00000038")))

    def test_duplicate_fdt_property_rejects(self):
        self.rejects("duplicate DTB property", HEADER + MEMBER + GAP + FDT_DUPLICATE + TAIL)

    def test_fdt_byte_policy_excess_rejects(self):
        self.rejects("appended FDT magic/size", limits=RawArmZimageLimits(max_fdt_bytes=94))

    def test_image_byte_policy_excess_rejects(self):
        self.rejects("exceeds byte policy", limits=RawArmZimageLimits(max_image_bytes=203))

    def test_boolean_limit_rejects(self):
        self.rejects("positive integers", limits=RawArmZimageLimits(max_output_bytes=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
