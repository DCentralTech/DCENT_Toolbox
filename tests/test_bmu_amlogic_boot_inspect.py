# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Independent synthetic format, span, hash and authority-boundary controls."""
import hashlib
import struct
import unittest

from dcent_toolbox.bmu import amlogic_boot_inspect as api

UUIDS = tuple(bytes.fromhex(x) for x in (
    '9766fd3d89bee849ae5d78a140608213', '47d4086d4cfe98469b952950cbbd5a00',
    '05d0e18953dc13478d2b500a4b7a3e38', 'd6d0eea7fcead54b97829934f234b6e4',
    'f41d1486cb95e6118488842b2b01ca38', '4856ccc2cc85e611a5363c970e97a0ee'))


def block(payload):
    header = bytearray(608)
    struct.pack_into('<4IQQ', header, 0, 0x4c4d4140, 1, 0, 0, len(payload), 656)
    header[32:64] = hashlib.sha256(payload).digest()
    return bytes(16) + header + hashlib.sha256(header).digest() + payload


def fip():
    bodies = [block(b'one'), block(b'two'), block(b'three')]
    starts = [16384, 16384 + len(bodies[0]), 16384 + len(bodies[0]) + len(bodies[1])]
    raw = bytearray(starts[-1] + len(bodies[-1]))
    struct.pack_into('<IIQ', raw, 16, 0xaa640001, 0x12345678, 0)
    rows = [(starts[0], len(bodies[0])), (starts[1], len(bodies[1])),
            (starts[2], 0), (starts[2], len(bodies[2])), (392, 1128), (1520, 1128)]
    for i, (start, count) in enumerate(rows):
        struct.pack_into('<16sQQQ', raw, 32 + 40*i, UUIDS[i], start, count, 0)
    for start, body in zip(starts, bodies):
        raw[start:start + len(body)] = body
    return raw


def bl2():
    raw = bytearray(4103)
    header = struct.pack('<16I', 0x4c4d4140, len(raw)-16, 0x01010040,
                         0, 0, 64, 512, 96, 0, 576, 3504, len(raw)-112,
                         0, 4080, len(raw)-4096, 0)
    raw[16:80] = header
    raw[4096:] = b'fixture'
    raw[80:112] = hashlib.sha256(header + raw[112:]).digest()
    return raw


class Inspection(unittest.TestCase):

    def reject(self, function, raw, message):
        with self.assertRaisesRegex(api.FormatError, message):
            function(bytes(raw), profile=api.PROFILE)



    def test_synthetic_full_fip_empty_row_and_exact_end(self):
        value = api.inspect_fip(bytes(fip()), profile=api.PROFILE)
        self.assertEqual(value['TOC'][2]['bytes'], 0)
        self.assertEqual(value['TOC'][3]['end'], value['bytes'])
        self.assertEqual(value['terminator'], {'offset': 272, 'bytes': 40})

    def test_explicit_profile_immutable_type_and_cap(self):
        for raw, profile in ((bytes(fip()), 'generic'), (fip(), api.PROFILE),
                             (b'x'*(api.MAX_BYTES+1), api.PROFILE)):
            with self.subTest(profile=profile, kind=type(raw).__name__), self.assertRaises(api.FormatError):
                api.inspect_fip(raw, profile=profile)

    def test_truncated_table_and_body(self):
        raw = fip()
        for size in (0, 16, 271, 311, 16384, len(raw)-1):
            self.reject(api.inspect_fip, raw[:size], 'extent|outside|ends|extents')

    def test_header_prefix_serial_and_flags(self):
        for at in (0, 16, 20, 24):
            raw = fip()
            raw[at] ^= 1
            self.reject(api.inspect_fip, raw, 'prefix|header dialect')

    def test_duplicate_or_unknown_uuid(self):
        for uuid in (UUIDS[0], bytes.fromhex('fe'*16)):
            raw = fip()
            raw[72:88] = uuid
            self.reject(api.inspect_fip, raw, 'UUID')

    def test_entry_overflow_and_toc_overlap(self):
        for offset, count in ((2**64-1, 9), (400, 2**64-1), (32, 4)):
            raw = fip()
            struct.pack_into('<QQ', raw, 48, offset, count)
            self.reject(api.inspect_fip, raw, 'outside|overlaps TOC')

    def test_entry_flags_and_nonzero_terminator(self):
        for at in (64, 272, 288, 296, 304):
            raw = fip()
            raw[at] = 1
            self.reject(api.inspect_fip, raw, 'flags|terminator')

    def test_nonempty_bl32_and_metadata_overlap(self):
        raw = fip()
        struct.pack_into('<Q', raw, 32 + 80 + 24, 1)
        self.reject(api.inspect_fip, raw, 'empty BL32')
        raw = fip()
        struct.pack_into('<Q', raw, 32 + 160 + 16, 16384)
        self.reject(api.inspect_fip, raw, 'metadata')

    def test_stage_overlap_gap_and_undeclared_suffix(self):
        raw = fip()
        struct.pack_into('<Q', raw, 32 + 40 + 16, 16384)
        self.reject(api.inspect_fip, raw, 'overlap')
        raw = fip()
        struct.pack_into('<Q', raw, 32 + 40 + 16, 17044)
        struct.pack_into('<Q', raw, 32 + 40 + 24, 658)
        self.reject(api.inspect_fip, raw, 'extents')
        self.reject(api.inspect_fip, fip()+b'X', 'extents')

    def test_header_and_payload_hash_mutations(self):
        raw = bytearray(block(b'payload'))
        raw[624] ^= 1
        self.reject(api.inspect_bl3, raw, 'header SHA256')
        raw = bytearray(block(b'payload'))
        raw[-1] ^= 1
        self.reject(api.inspect_bl3, raw, 'payload SHA256')

    def test_bl3_version_reserved_length_and_suffix(self):
        for at, value in ((20, 2), (24, 1), (80, 1), (32, 0xff)):
            raw = bytearray(block(b'payload'))
            raw[at] = value
            self.reject(api.inspect_bl3, raw, 'version|fields|outside')
        self.reject(api.inspect_bl3, block(b'payload')+b'x', 'suffix')

    def test_interior_magic_not_scanned_and_metadata_untrusted(self):
        raw = fip()
        raw[3000:3004] = b'@AML'
        raw[392] = 77
        value = api.inspect_fip(bytes(raw), profile=api.PROFILE)
        self.assertEqual(len(value['envelopes']), 3)
        self.assertFalse(value['opaque_metadata'][0]['authentication_verified'])
        self.assertNotEqual(value['opaque_metadata'][0]['sha256'], hashlib.sha256(bytes(1128)).hexdigest())

    def test_bl2_synthetic_iv_outside_hash_and_grammar_separation(self):
        raw = bl2()
        raw[:16] = b'public-fixture!!'
        self.assertTrue(api.inspect_bl2(bytes(raw), profile=api.PROFILE)['declared_hash_matches'])
        self.reject(api.inspect_bl3, raw, 'BL3 zero IV')
        self.reject(api.inspect_bl2, block(b'x'*4000), 'total extent')

    def test_bl2_fields_extents_and_hash_mutation(self):
        for at in (20, 24, 32, 48, 68, 72):
            raw = bl2()
            raw[at] ^= 1
            self.reject(api.inspect_bl2, raw, 'extent|fields|offset|ends|outside')
        raw = bl2()
        raw[112] ^= 1
        self.reject(api.inspect_bl2, raw, 'SHA256')

    def test_bl2_no_rsa_or_automatic_container_detection(self):
        raw = bl2()
        struct.pack_into('<I', raw, 32, 1)
        self.reject(api.inspect_bl2, raw, 'signature/key fields')
        self.reject(api.inspect_fip, bytes(512)+bytes(bl2())+bytes(fip()), 'header dialect')


def digest(raw):
    return hashlib.sha256(raw[16:80] + raw[112:]).digest()


def fixture():
    raw = bytearray(4103)
    raw[16:80] = struct.pack('<16I', 0x4c4d4140, 4087, 0x01010040,
                            0, 0, 64, 512, 96, 0, 576, 3504, 3991,
                            0, 4080, 7, 0)
    raw[4096:] = b'fixture'
    raw[80:112] = digest(raw)
    return raw


class DomainBoundaries(unittest.TestCase):
    def test_remaining_signature_capacity_inside_domain(self):
        for at in (112, 591):
            with self.subTest(offset=at):
                raw = fixture()
                original = digest(raw)
                raw[at] ^= 1
                self.assertNotEqual(digest(raw), original)
                with self.assertRaisesRegex(api.FormatError, 'SHA256 mismatch'):
                    api.inspect_bl2(bytes(raw), profile=api.PROFILE)
                raw[80:112] = digest(raw)
                self.assertTrue(api.inspect_bl2(bytes(raw), profile=api.PROFILE)['declared_hash_matches'])

    def test_stored_digest_excluded_but_must_match(self):
        for at in (80, 111):
            with self.subTest(offset=at):
                raw = fixture()
                original = digest(raw)
                raw[at] ^= 1
                self.assertEqual(digest(raw), original)
                with self.assertRaisesRegex(api.FormatError, 'SHA256 mismatch'):
                    api.inspect_bl2(bytes(raw), profile=api.PROFILE)

    def test_IV_excluded_and_never_authenticated(self):
        raw = fixture()
        original = digest(raw)
        raw[:16] = b'nonsecretfixture'
        self.assertEqual(digest(raw), original)
        value = api.inspect_bl2(bytes(raw), profile=api.PROFILE)
        self.assertTrue(value['declared_hash_matches'])
        self.assertFalse(value['RSA_authentication_verified'])

    def test_key_capacity_and_payload_remain_covered(self):
        for at in (592, 4095, 4096, 4102):
            with self.subTest(offset=at):
                raw = fixture()
                raw[at] ^= 1
                with self.assertRaisesRegex(api.FormatError, 'SHA256 mismatch'):
                    api.inspect_bl2(bytes(raw), profile=api.PROFILE)
