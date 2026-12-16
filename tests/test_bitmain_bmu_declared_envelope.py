"""Original direct public-API framing tests; no actual firmware or fake package."""
import hashlib
import unittest

from dcent_toolbox.core.bitmain_bmu_declared_envelope import (
    ANDROID_PROFILE, BMU_PROFILE, MAX_BYTES, AmlFramingError,
    DeclaredEnvelopeError, inspect_amlsecu_prefix,
    inspect_android_legacy_framing, inspect_bmu_declared_envelope,
)


def bmu_fixture(parts=(), *, mask=None, declared_size=0, key=b"inert-not-a-key"):
    header = bytearray(b"\xc7" * 2048)
    header[:2] = b"\x26\xa5"
    header[2:10] = bytes.fromhex("0102030405060708")
    header[10] = 0xaa
    header[11:13] = ((1 << len(parts)) - 1 if mask is None else mask).to_bytes(2, "big")
    header[13:21] = b"20000101"
    header[21] = 0xbb
    header[22:24] = len(key).to_bytes(2, "big")
    header[24:24 + len(key)] = key
    header[1048:1304] = b"\x5a" * 256
    header[1304] = len(parts)
    header[1305:1309] = declared_size.to_bytes(4, "big")
    for ordinal, (code, payload) in enumerate(parts):
        start = 1309 + 5 * ordinal
        header[start] = code
        header[start + 1:start + 5] = len(payload).to_bytes(4, "big")
    return (bytes(header) + b"".join(payload for _code, payload in parts)
            + b"".join(bytes((0xa0 + i,)) * 256 for i in range(len(parts)))
            + b"\xfa" * 256)


def android_fixture(page=2048, sizes=(3, 5, 0), *, tail=b"", raw40=0, raw44=0):
    # Fixture allocation follows declared pages; test oracles below are literals.
    total = page + sum(((size + page - 1) // page) * page for size in sizes)
    data = bytearray(total)
    data[:8] = b"ANDROID!"
    for offset, value in ((8, sizes[0]), (12, 0x12345678), (16, sizes[1]),
                          (20, 0x90abcdef), (24, sizes[2]), (28, 0x87654321),
                          (32, 0xabcdef01), (36, page), (40, raw40), (44, raw44)):
        data[offset:offset + 4] = value.to_bytes(4, "little")
    data[48:64] = b"\xff" * 16
    data[64:576] = b"\x80" * 512
    data[576:608] = b"\xe1" * 32
    cursor = page
    for ordinal, size in enumerate(sizes):
        data[cursor:cursor + size] = bytes((0x41 + ordinal,)) * size
        cursor += ((size + page - 1) // page) * page
    return bytes(data) + tail


class BmuDeclaredEnvelopeTests(unittest.TestCase):
    def inspect(self, data):
        return inspect_bmu_declared_envelope(data, profile=BMU_PROFILE)

    def rejects(self, data, code):
        with self.assertRaises(DeclaredEnvelopeError) as caught:
            self.inspect(data)
        self.assertEqual(str(caught.exception), code)

    def test_empty_container_has_only_header_and_footer(self):
        data = bmu_fixture()
        report = self.inspect(data)
        self.assertEqual(len(data), 2304)
        self.assertEqual(report["parts"], [])
        self.assertEqual(report["descriptor_table_span"], (1309, 1309))
        self.assertEqual(report["footer_signature"]["span"], (2048, 2304))
        self.assertEqual(set(report["authority"].values()), {False})

    def test_payloads_precede_all_detached_signatures_and_footer(self):
        data = bmu_fixture(((255, b"abc"), (9, b"de")), mask=3)
        report = self.inspect(data)
        self.assertEqual(len(data), 2821)
        self.assertEqual([p["payload"]["span"] for p in report["parts"]], [(2048, 2051), (2051, 2053)])
        self.assertEqual([p["signature"]["span"] for p in report["parts"]], [(2053, 2309), (2309, 2565)])
        self.assertEqual(report["footer_signature"]["span"], (2565, 2821))
        self.assertEqual([p["raw_type_code"] for p in report["parts"]], [255, 9])
        self.assertEqual(report["parts"][0]["payload"]["sha256"],
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(report["parts"][1]["payload_prefix_hex"], "6465")
        self.assertEqual(report["parts"][0]["signature"]["raw_hex"], "a0" * 256)
        self.assertEqual(report["footer_signature"]["raw_hex"], "fa" * 256)

    def test_declared_zero_unknown_header_and_inert_key_are_preserved(self):
        data = bmu_fixture(((9, b"abc"),), mask=0x0200)
        report = self.inspect(data)
        self.assertEqual(report["first2_raw_hex"], "26a5")
        self.assertEqual(report["type_hash_raw_hex"], "0102030405060708")
        self.assertEqual(report["unknown_bytes_1_10_21_hex"], "a5aabb")
        self.assertEqual(report["content_mask_raw_hex"], "0200")
        self.assertEqual(report["declared_size_field_raw"], 0)
        self.assertEqual(report["date_like_raw_hex"], "3230303030313031")
        self.assertEqual(report["header"]["raw_hex"], data[:2048].hex())
        self.assertEqual(report["embedded_key"]["raw_hex"], b"inert-not-a-key".hex())
        self.assertEqual(report["embedded_key_signature"]["span"], (1048, 1304))
        self.assertFalse(report["authority"]["external_trust_established"])
        self.assertFalse(report["authority"]["signature_verified"])

    def test_nonzero_mismatched_declared_size_is_not_extent_oracle(self):
        report = self.inspect(bmu_fixture(declared_size=0xffffffff))
        self.assertEqual(report["declared_size_field_raw"], 0xffffffff)
        self.assertEqual(report["input_bytes"], 2304)

    def test_unknown_and_duplicate_codes_do_not_map_mask_or_filenames(self):
        report = self.inspect(bmu_fixture(((9, b""), (9, b"")), mask=0x8001))
        self.assertEqual([p["raw_type_code"] for p in report["parts"]], [9, 9])
        self.assertEqual(report["content_mask_u16_BE"], 0x8001)
        self.assertTrue(all("filename" not in p for p in report["parts"]))

    def test_sixteen_descriptors_do_not_gain_a_speculative1360_field(self):
        data = bmu_fixture(tuple((255, b"") for _i in range(16)), mask=0xffff)
        report = self.inspect(data)
        self.assertEqual(len(data), 6400)
        self.assertEqual(report["descriptor_table_span"], (1309, 1389))
        self.assertEqual(len(report["parts"]), 16)
        self.assertEqual(report["header"]["raw_hex"], data[:2048].hex())
        self.assertNotIn("field1360", report)

    def test_key_container_boundary_is_structural_without_PEM_import(self):
        report = self.inspect(bmu_fixture(key=b"x" * 1024))
        self.assertEqual(report["embedded_key"]["span"], (24, 1048))
        self.assertEqual(report["key_container_padding"]["bytes"], 0)
        data = bytearray(bmu_fixture()); data[22:24] = (1025).to_bytes(2, "big")
        self.rejects(bytes(data), "bmu-key-bound")

    def test_header_magic_count_and_mask_failures_are_bounded(self):
        for length in (0, 1, 1304, 1309, 2047):
            with self.subTest(length=length): self.rejects(bmu_fixture()[:length], "bmu-header-truncated")
        data = bytearray(bmu_fixture()); data[0] = 0
        self.rejects(bytes(data), "bmu-magic")
        data = bytearray(bmu_fixture()); data[1304] = 17
        self.rejects(bytes(data), "bmu-count-bound")
        data = bytearray(bmu_fixture()); data[11:13] = b"\x00\x01"
        self.rejects(bytes(data), "bmu-count-mask")

    def test_large_declared_lengths_and_each_extent_truncation_reject(self):
        data = bmu_fixture(((9, b"abc"),), mask=0x0200)
        malformed = bytearray(data); malformed[1310:1314] = b"\xff" * 4
        self.rejects(bytes(malformed), "bmu-extent")
        for length in (2048, 2050, 2051, 2306, len(data) - 1):
            with self.subTest(length=length): self.rejects(data[:length], "bmu-extent")
        self.rejects(data + b"x", "bmu-extent")

    def test_exact_bytes_and_explicit_profile_are_required(self):
        class Derived(bytes): pass
        for data in (bytearray(bmu_fixture()), memoryview(bmu_fixture()), Derived(bmu_fixture()), None, "data"):
            with self.subTest(kind=type(data).__name__): self.rejects(data, "input-type")
        for profile in (None, "auto", 1, ""):
            with self.subTest(profile=profile), self.assertRaises(DeclaredEnvelopeError):
                inspect_bmu_declared_envelope(bmu_fixture(), profile=profile)

    def test_complete32MiB_input_boundary(self):
        self.assertEqual(MAX_BYTES, 33554432)
        self.assertEqual(BMU_PROFILE, "public-single-bmu-2048-rsa256")
        payload = b"x" * (33554432 - 2048 - 512)
        data = bmu_fixture(((9, payload),), mask=0x0200)
        self.assertEqual(len(data), 33554432)
        self.assertEqual(self.inspect(data)["input_bytes"], 33554432)
        self.rejects(data + b"x", "input-bound")

    def test_composed_type9_geometry_is_separate_from_AML_raw_lengths(self):
        payload = bytearray(android_fixture(tail=b"T" * 512, raw40=1, raw44=0xffffffff))
        extension = _aml_fixture()  # Original small header recipe, no actual data.
        payload[1024:1344] = extension[1024:1344]
        payload[1064:1068] = (3).to_bytes(4, "little")
        payload[1160:1164] = (5).to_bytes(4, "little")
        data = bmu_fixture(((9, bytes(payload)),), mask=0x0200)
        outer = self.inspect(data)
        self.assertEqual(len(data), 9216)
        self.assertEqual(outer["parts"][0]["payload"]["span"], (2048, 8704))
        self.assertEqual(outer["parts"][0]["signature"]["span"], (8704, 8960))
        self.assertEqual(outer["footer_signature"]["span"], (8960, 9216))
        inner = inspect_android_legacy_framing(bytes(payload), profile=ANDROID_PROFILE)
        self.assertEqual(inner["unassigned_tail"]["span"], (6144, 6656))
        aml = inspect_amlsecu_prefix(bytes(payload[:4096]), payload_size=len(payload), profile=LEGACY)
        self.assertEqual([s["signature_length_u32_LE"] for s in aml["slots"]][:2], [3, 5])
        self.assertTrue(all("signature_span" not in slot and "component_span" not in slot for slot in aml["slots"]))


class AndroidLegacyFramingTests(unittest.TestCase):
    def inspect(self, data):
        return inspect_android_legacy_framing(data, profile=ANDROID_PROFILE)

    def rejects(self, data, code):
        with self.assertRaises(DeclaredEnvelopeError) as caught: self.inspect(data)
        self.assertEqual(str(caught.exception), code)

    def test_literal2048_component_padding_and_nonzero512_tail(self):
        data = android_fixture(tail=b"T" * 512)
        report = self.inspect(data)
        self.assertEqual([c["data"]["span"] for c in report["components"]], [(2048, 2051), (4096, 4101), (6144, 6144)])
        self.assertEqual([p["data"]["span"] for p in report["page_padding"]], [(2051, 4096), (4101, 6144), (6144, 6144)])
        self.assertEqual(report["aligned_end"], 6144)
        self.assertEqual(report["unassigned_tail"]["span"], (6144, 6656))
        self.assertEqual(report["unassigned_tail"]["sha256"], hashlib.sha256(b"T" * 512).hexdigest())
        self.assertTrue(report["unassigned_tail_is_not_assumed_signature_or_padding"])
        self.assertEqual(set(report["authority"].values()), {False})

    def test_minimum_nonpower608_page_has_independent_literal_rounding(self):
        report = self.inspect(android_fixture(page=608, sizes=(1, 609, 0)))
        self.assertEqual(report["page_size"], 608)
        self.assertEqual([c["data"]["span"] for c in report["components"]], [(608, 609), (1216, 1825), (2432, 2432)])
        self.assertEqual([p["data"]["span"] for p in report["page_padding"]], [(609, 1216), (1825, 2432), (2432, 2432)])
        self.assertEqual(report["aligned_end"], 2432)
        self.assertEqual(report["header_page_padding"]["span"], (608, 608))

    def test_explicit8192_geometry_keeps_second_separate(self):
        report = self.inspect(android_fixture(page=8192, sizes=(1, 2, 3)))
        self.assertEqual([c["data"]["span"] for c in report["components"]], [(8192, 8193), (16384, 16386), (24576, 24579)])
        self.assertEqual(report["aligned_end"], 32768)

    def test_zero_required_sizes_are_reported_without_acceptance(self):
        report = self.inspect(android_fixture(sizes=(0, 0, 0)))
        self.assertFalse(report["legacy_required_component_sizes_present"])
        self.assertEqual(report["aligned_end"], 2048)
        self.assertTrue(all(not c["present"] for c in report["components"]))
        self.assertEqual(set(report["authority"].values()), {False})

    def test_page_rounding_below_on_above_boundary(self):
        report = self.inspect(android_fixture(sizes=(2047, 2048, 2049)))
        self.assertEqual([c["data"]["span"] for c in report["components"]], [(2048, 4095), (4096, 6144), (6144, 8193)])
        self.assertEqual(report["aligned_end"], 10240)

    def test_raw40_44_text_id_and_addresses_stay_opaque(self):
        report = self.inspect(android_fixture(raw40=0xffffffff, raw44=1))
        self.assertEqual(report["raw_offset40_44_hex"], "ffffffff01000000")
        self.assertEqual(report["name_raw_hex"], "ff" * 16)
        self.assertEqual(report["cmdline_raw_hex"], "80" * 512)
        self.assertEqual(report["id_raw_hex"], "e1" * 32)
        self.assertEqual(report["kernel_addr_raw"], 0x12345678)
        self.assertEqual(report["tags_addr_raw"], 0xabcdef01)
        self.assertNotIn("header_version", report)

    def test_header_magic_page_and_component_bounds(self):
        for length in (0, 7, 607):
            with self.subTest(length=length): self.rejects(android_fixture()[:length], "android-header-truncated")
        data = bytearray(android_fixture()); data[0] = 0
        self.rejects(bytes(data), "android-magic")
        for page in (0, 1, 607, 8192, 33554433):
            data = bytearray(android_fixture()); data[36:40] = page.to_bytes(4, "little")
            with self.subTest(page=page): self.rejects(bytes(data), "android-page-bound")
        data = bytearray(android_fixture()); data[8:12] = b"\xff" * 4
        self.rejects(bytes(data), "android-component-bound")
        self.rejects(android_fixture()[:-1], "android-component-bound")

    def test_exact_bytes_profile_and_input_bound(self):
        for value in (bytearray(android_fixture()), memoryview(android_fixture()), None):
            with self.subTest(kind=type(value).__name__): self.rejects(value, "input-type")
        with self.assertRaises(DeclaredEnvelopeError):
            inspect_android_legacy_framing(android_fixture(), profile="auto")
        self.assertEqual(ANDROID_PROFILE, "android-4.4-legacy608-le")
        self.rejects(b"x" * 33554433, "input-bound")

    def test_report_mutation_never_changes_later_authority(self):
        first = self.inspect(android_fixture()); first["authority"]["signature_verified"] = True
        self.assertFalse(self.inspect(android_fixture())["authority"]["signature_verified"])


LEGACY = "legacy-amlsecu-0905-at1024"
ALTERNATE = "alternate-amlsecu-0905-at2048"


def _aml_fixture(offset=1024, count=3):
    data = bytearray(4096)
    data[:8] = b"ANDROID!"
    data[36:40] = (2048).to_bytes(4, "little")
    data[offset:offset + 8] = b"AMLSECU!"
    data[offset + 8:offset + 12] = bytes.fromhex("05090000")
    data[offset + 12:offset + 16] = count.to_bytes(4, "little")
    data[offset + 16:offset + 32] = b"2000010100000000"
    words = ((2048, 513, 256, 2048, 2048),
             (4096, 1025, 128, 4096, 4096),
             (8192, 0, 0, 0, 0))
    for i in range(3):
        start = offset + 32 + 96 * i
        for j in range(5):
            data[start + j * 4:start + j * 4 + 4] = words[i][j].to_bytes(4, "little")
        data[start + 20:start + 32] = bytes([0xe0 + i]) * 12
        data[start + 32:start + 64] = bytes([0x11 + 0x22 * i]) * 32
        data[start + 64:start + 96] = bytes([0x22 + 0x22 * i]) * 32
    return bytes(data)


class AmlsecuFramingTests(unittest.TestCase):
    def inspect(self, data, size=16384, profile=LEGACY):
        return inspect_amlsecu_prefix(data, payload_size=size, profile=profile)

    def rejects(self, data, code, size=16384, profile=LEGACY):
        with self.assertRaises(AmlFramingError) as caught:
            self.inspect(data, size, profile)
        self.assertEqual(str(caught.exception), code)

    def test_literal_wire_fields_and_all_three_slots(self):
        report = self.inspect(_aml_fixture())
        self.assertEqual(report["extension_span"], (1024, 1344))
        self.assertEqual(report["version_u32_LE"], 2309)
        self.assertEqual(report["block_count_u32_LE"], 3)
        self.assertEqual(report["timestamp_raw_hex"], "32303030303130313030303030303030")
        self.assertEqual(len(report["extension_raw_hex"]), 640)
        a, b, c = report["slots"]
        self.assertEqual(a["Android_relative_slot_span"], (1056, 1152))
        self.assertEqual(b["Android_relative_slot_span"], (1152, 1248))
        self.assertEqual(c["Android_relative_slot_span"], (1248, 1344))
        self.assertEqual([a["offset_u32_LE"], a["raw_length_u32_LE"],
                          a["signature_length_u32_LE"], a["alignment_u32_LE"],
                          a["total_length_u32_LE"]], [2048, 513, 256, 2048, 2048])
        self.assertEqual([b["offset_u32_LE"], b["raw_length_u32_LE"]], [4096, 1025])
        self.assertEqual([c["offset_u32_LE"], c["total_length_u32_LE"]], [8192, 0])
        self.assertEqual(a["pad_raw_hex"], "e0" * 12)
        self.assertEqual(b["image_hash_named_raw_hex"], "33" * 32)
        self.assertEqual(c["key_id_hash_named_raw_hex"], "66" * 32)
        self.assertEqual(set(report["authority"].values()), {False})

    def test_opaque_timestamp_bytes_are_not_decoded_as_text(self):
        data = bytearray(_aml_fixture()); data[1040:1056] = b"\xff" * 16
        self.assertEqual(self.inspect(bytes(data))["timestamp_raw_hex"], "ff" * 16)

    def test_zero_count_preserves_slots_without_acceptance(self):
        report = self.inspect(_aml_fixture(count=0))
        self.assertTrue(report["empty_count_is_not_firmware_acceptance"])
        self.assertEqual([x["active_by_raw_count"] for x in report["slots"]], [False] * 3)
        self.assertEqual(set(report["authority"].values()), {False})

    def test_count_one_keeps_inactive_raw_slots(self):
        report = self.inspect(_aml_fixture(count=1))
        self.assertEqual([x["active_by_raw_count"] for x in report["slots"]], [True, False, False])
        self.assertEqual(report["slots"][2]["key_id_hash_named_raw_hex"], "66" * 32)

    def test_maximum_raw_record_words_do_not_authorize_spans(self):
        data = bytearray(_aml_fixture()); data[1056:1076] = b"\xff" * 20
        report = self.inspect(bytes(data))
        self.assertEqual(report["slots"][0]["offset_u32_LE"], 4294967295)
        self.assertEqual(report["slots"][0]["total_length_u32_LE"], 4294967295)
        self.assertNotIn("component_span", report["slots"][0])
        self.assertFalse(report["authority"]["SHA_coverage_established"])

    def test_explicit_profile_ignores_historical_field40_semantics(self):
        data = bytearray(_aml_fixture()); data[40:48] = b"\xff" * 8
        self.assertEqual(self.inspect(bytes(data))["Android_raw_40_44_hex"], "ff" * 8)
        self.assertEqual(self.inspect(_aml_fixture(2048), profile=ALTERNATE)["extension_span"], (2048, 2368))

    def test_mismatched_profile_does_not_scan_for_other_magic(self):
        self.rejects(_aml_fixture(), "aml-magic", profile=ALTERNATE)
        self.rejects(_aml_fixture(2048), "aml-magic", profile=LEGACY)

    def test_prefix_must_be_exact_immutable_bytes(self):
        class Derived(bytes): pass
        for value in (bytearray(_aml_fixture()), memoryview(_aml_fixture()), "ANDROID!", None, Derived(_aml_fixture())):
            with self.subTest(kind=type(value).__name__):
                self.rejects(value, "prefix-type")

    def test_payload_size_type_and_finite_bound(self):
        for value in (True, 1.0, None, "16384"):
            with self.subTest(value=repr(value)): self.rejects(_aml_fixture(), "payload-type", size=value)
        for value in (-1, 0, 33554433):
            with self.subTest(value=value): self.rejects(_aml_fixture(), "payload-bound", size=value)
        self.assertEqual(self.inspect(_aml_fixture(), size=33554432)["payload_bytes_caller_bound"], 33554432)

    def test_prefix_limit_and_declared_payload_prefix_relationship(self):
        self.rejects(_aml_fixture() + b"x", "prefix-bound")
        self.rejects(_aml_fixture(), "prefix-exceeds-payload", size=2048)

    def test_truncation_at_header_and_each_record_boundary(self):
        for length in (0, 7, 1023, 1024, 1031, 1055, 1056, 1151, 1247, 1343):
            with self.subTest(length=length): self.rejects(_aml_fixture()[:length], "extension-truncated")
        self.assertEqual(self.inspect(_aml_fixture()[:1344])["extension_span"], (1024, 1344))

    def test_full_fixed_header_required_even_for_count_one(self):
        self.rejects(_aml_fixture(count=1)[:1152], "extension-truncated")

    def test_unknown_block_counts_are_outside_profile(self):
        for count in (4, 17, 4294967295):
            with self.subTest(count=count): self.rejects(_aml_fixture(count=count), "block-count")

    def test_other_versions_are_not_silently_reinterpreted(self):
        for version in (0, 0x0509, 0x0904, 0x0906):
            data = bytearray(_aml_fixture()); data[1032:1036] = version.to_bytes(4, "little")
            with self.subTest(version=version): self.rejects(bytes(data), "profile-version")

    def test_both_magics_must_match_at_exact_positions(self):
        data = bytearray(_aml_fixture()); data[0] = ord("a")
        self.rejects(bytes(data), "android-magic")
        data = bytearray(_aml_fixture()); data[1031] = ord("?")
        self.rejects(bytes(data), "aml-magic")

    def test_profile_name_and_type_are_mandatory(self):
        for profile in (None, 1024, "auto", ""):
            with self.subTest(profile=profile): self.rejects(_aml_fixture(), "profile", profile=profile)

