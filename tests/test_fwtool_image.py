"""Independent fwimage/usign fixtures; synthetic keys are never vendor roots."""
from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core.fwtool_image import (
    FwtoolFormatError,
    FwtoolLimits,
    FwtoolSignatureError,
    parse_fwtool_image,
    verify_fwtool_image,
)

# Non-production, reproducible synthetic fixture seed; never an installation key.
PRIVATE = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
PUBLIC = PRIVATE.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
KEY_ID = bytes.fromhex("0123456789abcdef")  # usign stores an independent tag, not a key digest.
METADATA = b'{"format_version":"1","supported_devices":["fixture-board"],"version":{"version":"test"}}'


def crc_reference(raw):
    """Bit-by-bit upstream polynomial, independent of the implementation's CRC API."""
    crc = 0xffffffff
    for octet in raw:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (0xedb88320 if crc & 1 else 0)
    return crc


def chunk(prefix, body, kind):
    before_trailer = prefix + body
    return before_trailer + struct.pack('>4sIB3sI', b'FWx0', crc_reference(before_trailer),
                                        kind, bytes(3), len(body) + 16)


def key_text(public=PUBLIC, tag=KEY_ID):
    return b'untrusted comment: synthetic fixture key\n' + base64.b64encode(b'Ed' + tag + public) + b'\n'


def fixture(metadata=METADATA, header=bytes(8), message_mode='hex', tag=KEY_ID):
    prefix = chunk(b'OWNED-PAYLOAD\0\xff' * 3, header + metadata, 1)
    message = hashlib.sha256(prefix).hexdigest().encode('ascii')
    if message_mode == 'newline':
        message += b'\n'
    elif message_mode == 'binary':
        message = hashlib.sha256(prefix).digest()
    signature = b'Ed' + tag + PRIVATE.sign(message)
    text = b'untrusted comment: synthetic signature\n' + base64.b64encode(signature) + b'\n'
    return chunk(prefix, text, 0)


def repair_crcs(data):
    raw = bytearray(data)
    info_end = len(raw) - int.from_bytes(raw[-4:], 'big')
    raw[info_end - 12:info_end - 8] = crc_reference(raw[:info_end - 16]).to_bytes(4, 'big')
    raw[-12:-8] = crc_reference(raw[:-16]).to_bytes(4, 'big')
    return bytes(raw)


def test_independent_signed_fixture_checks_both_prefix_crcs_and_exact_message():
    image = fixture()
    seen = verify_fwtool_image(image, candidate_public_key=key_text())
    assert seen.signature_valid_against_candidate_key is True
    assert seen.image.payload == b'OWNED-PAYLOAD\0\xff' * 3
    assert seen.image.key_id_hex == '0123456789abcdef'
    assert seen.image.image_sha256 == hashlib.sha256(image).hexdigest()
    assert seen.image.signed_prefix_sha256 == hashlib.sha256(image[:seen.image.signed_prefix_bytes]).hexdigest()
    assert seen.candidate_public_key_sha256 == hashlib.sha256(PUBLIC).hexdigest()


def test_every_truncation_and_appended_byte_is_rejected():
    image = fixture()
    for length in range(len(image)):
        with pytest.raises(FwtoolFormatError):
            parse_fwtool_image(image[:length])
    with pytest.raises(FwtoolFormatError):
        parse_fwtool_image(image + b'\0')


def test_crc_error_and_inner_crc_error_cannot_be_hidden_by_outer_repair():
    raw = bytearray(fixture())
    raw[0] ^= 1
    with pytest.raises(FwtoolFormatError, match='CRC'):
        parse_fwtool_image(bytes(raw))
    raw[-12:-8] = crc_reference(raw[:-16]).to_bytes(4, 'big')
    with pytest.raises(FwtoolFormatError, match='CRC'):
        parse_fwtool_image(bytes(raw))


def test_repaired_crc_is_not_signature_authentication():
    raw = bytearray(fixture())
    raw[0] ^= 1
    repaired = repair_crcs(raw)
    assert parse_fwtool_image(repaired).payload != parse_fwtool_image(fixture()).payload
    with pytest.raises(FwtoolSignatureError):
        verify_fwtool_image(repaired, candidate_public_key=key_text())


def test_metadata_is_covered_even_when_all_crcs_are_repaired():
    raw = fixture().replace(b'fixture-board', b'fixture-other')
    repaired = repair_crcs(raw)
    assert parse_fwtool_image(repaired).metadata['supported_devices'] == ['fixture-other']
    with pytest.raises(FwtoolSignatureError):
        verify_fwtool_image(repaired, candidate_public_key=key_text())


def test_hex_message_has_no_newline_and_is_not_raw_digest():
    for mode in ['newline', 'binary']:
        with pytest.raises(FwtoolSignatureError):
            verify_fwtool_image(fixture(message_mode=mode), candidate_public_key=key_text())


def test_candidate_key_is_explicit_and_both_tag_and_key_material_must_match():
    with pytest.raises(TypeError):
        verify_fwtool_image(fixture())
    with pytest.raises(FwtoolSignatureError, match='key ID'):
        verify_fwtool_image(fixture(), candidate_public_key=key_text(tag=bytes(8)))
    other = Ed25519PrivateKey.from_private_bytes(b'\xff' * 32).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    with pytest.raises(FwtoolSignatureError, match='signature invalid'):
        verify_fwtool_image(fixture(), candidate_public_key=key_text(public=other))


def test_untrusted_comments_do_not_assign_publisher_identity():
    image = fixture()
    parsed = parse_fwtool_image(image)
    prefix = image[:parsed.signed_prefix_bytes]
    comment = b'untrusted comment: somebody claims to be the publisher\n'
    text = comment + parsed.signature_text.splitlines()[1] + b'\n'
    changed = chunk(prefix, text, 0)
    candidate = key_text().replace(b'synthetic fixture key', b'claimed company root')
    result = verify_fwtool_image(changed, candidate_public_key=candidate)
    assert result.image.signed_prefix_sha256 == parsed.signed_prefix_sha256
    assert result.image.image_sha256 != parsed.image_sha256
    assert result.candidate_public_key_sha256 == hashlib.sha256(PUBLIC).hexdigest()


def test_metadata_property_is_a_copy_not_mutable_signed_identity():
    image = parse_fwtool_image(fixture())
    mutable = image.metadata
    mutable['supported_devices'][0] = 'changed'
    mutable['version']['version'] = 'changed'
    assert image.metadata['supported_devices'] == ['fixture-board']
    assert image.metadata['version']['version'] == 'test'


def test_chunk_magic_type_order_padding_and_extent_are_checked():
    image = fixture()
    for offset, value in [(-16, b'BAD!'), (-8, b'\1'), (-7, b'\1'),
                          (-4, bytes(4)), (-4, b'\xff' * 4)]:
        raw = bytearray(image)
        raw[offset:offset + len(value) if offset + len(value) else None] = value
        with pytest.raises(FwtoolFormatError):
            parse_fwtool_image(bytes(raw))
    for header in [b'\0\0\0\1' + bytes(4), bytes(4) + b'\0\0\0\1']:
        with pytest.raises(FwtoolFormatError, match='INFO'):
            parse_fwtool_image(fixture(header=header))


def test_metadata_json_rejects_duplicates_nonobjects_nonfinite_and_invalid_unicode():
    for metadata in [b'{"a":1,"a":2}', b'[]', b'{"a":NaN}', b'{"a":Infinity}',
                     b'{"a":1e9999}', b'{"a":' + b'9' * 65 + b'}', b'{"a":"\xff"}',
                     b'{"a":"\\ud800"}', b'{']:
        with pytest.raises(FwtoolFormatError):
            parse_fwtool_image(fixture(metadata=metadata))


def test_each_resource_budget_is_bounded_before_untrusted_work():
    cases = [('max_image_bytes', 8), ('max_metadata_bytes', 8), ('max_signature_bytes', 8),
             ('max_json_nodes', 2), ('max_json_depth', 1)]
    for field, value in cases:
        with pytest.raises(FwtoolFormatError):
            parse_fwtool_image(fixture(), limits=replace(FwtoolLimits(), **{field: value}))
    for value in [0, -1, True]:
        with pytest.raises(FwtoolFormatError):
            parse_fwtool_image(fixture(), limits=replace(FwtoolLimits(), max_json_nodes=value))


def test_input_snapshot_and_usign_encodings_have_exact_types_and_lengths():
    for raw in [bytearray(fixture()), memoryview(fixture()), '', None]:
        with pytest.raises(FwtoolFormatError):
            parse_fwtool_image(raw)
    for key in [key_text() + b'extra\n', b'no-comment\n' + key_text().splitlines()[1],
                b'untrusted comment: x\n!!!!\n',
                b'untrusted comment: x\n' + base64.b64encode(b'XX' + KEY_ID + PUBLIC) + b'\n',
                b'untrusted comment: x\n' + base64.b64encode(b'Ed' + bytes(39)) + b'\n']:
        with pytest.raises(FwtoolFormatError):
            verify_fwtool_image(fixture(), candidate_public_key=key)


def test_metadata_does_not_infer_an_install_route_from_an_unknown_device():
    result = verify_fwtool_image(fixture(metadata=b'{"supported_devices":["unseen-board"]}'),
                                 candidate_public_key=key_text())
    assert result.image.metadata == {'supported_devices': ['unseen-board']}
    assert result.signature_valid_against_candidate_key is True
