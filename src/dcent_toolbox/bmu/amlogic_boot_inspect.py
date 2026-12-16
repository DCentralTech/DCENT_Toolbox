# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Pure read-only inspection of the witnessed public Bitmain AXG hash dialect.

Explicit FIP/BL2 inputs only: no search, extraction, I/O, decryption or writer.
The profile is deliberately narrower than all public gxlimg variants. SHA256
consistency is not RSA authentication, installation admission or board identity.
"""
import hashlib
import struct

PROFILE = 'bitmain-axg-recovery-1f15-hash-v1'
MAX_BYTES = 16 * 1024 * 1024
_ROLES = (
    ('BL30', '9766fd3d89bee849ae5d78a140608213'),
    ('BL31', '47d4086d4cfe98469b952950cbbd5a00'),
    ('BL32', '05d0e18953dc13478d2b500a4b7a3e38'),
    ('BL33', 'd6d0eea7fcead54b97829934f234b6e4'),
    ('BL2_metadata', 'f41d1486cb95e6118488842b2b01ca38'),
    ('BL30_metadata', '4856ccc2cc85e611a5363c970e97a0ee'),
)


class FormatError(ValueError):
    """Malformed or outside the explicitly supported integrity-only profile."""


def _require(condition, message):
    if not condition:
        raise FormatError(message)


def _input(data, profile):
    _require(type(data) is bytes, 'immutable bytes required')
    _require(profile == PROFILE, 'explicit known profile required')
    _require(0 < len(data) <= MAX_BYTES, 'input extent')


def _span(data, offset, count, label):
    _require(0 <= offset <= len(data) and 0 <= count <= len(data) - offset,
             label + ' outside input')
    return {'offset': offset, 'bytes': count, 'end': offset + count}


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _authority():
    return {'RSA_authentication_verified': False,
            'public_parameter_structure_admitted': False,
            'S23_selector_matched': False,
            'decryption_performed': False,
            'hardware_or_installer_admission': False}


def inspect_bl3(data, *, profile):
    """Inspect one explicitly selected BL3 envelope, never BL2 or inner magic.

    Header[16:624] SHA256 is stored[624:656]. Header[48:80] stores the
    SHA256 of the declared payload[656:end]. Other profiles are unsupported.
    """
    _input(data, profile)
    _require(len(data) > 0x290, 'BL3 minimum extent')
    _require(data[:16] == bytes(16), 'BL3 zero IV dialect')
    header = data[0x10:0x270]
    _require(struct.unpack_from('<4I', header) == (0x4c4d4140, 1, 0, 0),
             'BL3 magic/version/reserved words')
    size, offset = struct.unpack_from('<QQ', header, 0x10)
    _require(offset == 0x290 and size > 0, 'BL3 payload declaration')
    payload = _span(data, offset, size, 'BL3 payload')
    _require(payload['end'] == len(data), 'BL3 undeclared suffix')
    _require(header[0x40:] == bytes(544), 'BL3 unsupported header fields')
    _require(hashlib.sha256(header).digest() == data[0x270:0x290],
             'BL3 header SHA256 mismatch')
    _require(hashlib.sha256(data[offset:]).digest() == header[32:64],
             'BL3 payload SHA256 mismatch')
    return {'profile': profile, 'grammar': 'AMLSBLK-BL3-version1',
            'bytes': len(data), 'sha256': _sha(data),
            'header': _span(data, 16, 608, 'header'),
            'header_digest': _span(data, 624, 32, 'header digest'),
            'header_sha256': data[624:656].hex(), 'payload': payload,
            'payload_sha256': header[32:64].hex(),
            'header_and_payload_hashes_match': True, **_authority()}


def inspect_fip(data, *, profile):
    """Inspect the shifted six-row FIP dialect, preserving source offsets.

    The observed empty BL32 and zero terminator are intentional. Metadata is
    bounded and reported as opaque hashed bytes; its authenticity is unknown.
    No generic UUID lookup, offset guessing or padding/magic search occurs.
    """
    _input(data, profile)
    _require(len(data) > 0x4000, 'FIP minimum extent')
    _require(data[:16] == bytes(16), 'FIP shifted zero prefix')
    _require(struct.unpack_from('<IIQ', data, 16) ==
             (0xaa640001, 0x12345678, 0), 'FIP header dialect')
    rows = []
    for index, (role, expected_uuid) in enumerate(_ROLES):
        at = 32 + index * 40
        uuid, offset, count, flags = struct.unpack_from('<16sQQQ', data, at)
        _require(uuid.hex() == expected_uuid, 'FIP UUID/order/duplicate')
        _require(flags == 0, 'FIP unsupported entry flags')
        span = _span(data, offset, count, 'FIP ' + role)
        _require(offset >= 312, 'FIP entry overlaps TOC')
        rows.append({'index': index, 'role': role, 'uuid': uuid.hex(),
                     'flags': flags, **span})
    _require(data[272:312] == bytes(40), 'FIP all-zero terminator required')
    _require(rows[0]['offset'] == 0x4000, 'FIP first stage offset')
    _require(rows[2]['bytes'] == 0 and rows[2]['offset'] == rows[3]['offset'],
             'FIP observed empty BL32 dialect')
    for index, offset in ((4, 0x188), (5, 0x5f0)):
        _require((rows[index]['offset'], rows[index]['bytes']) == (offset, 0x468),
                 'FIP fixed metadata spans')
    nonempty = sorted((r for r in rows if r['bytes']), key=lambda r: r['offset'])
    for index in range(1, len(nonempty)):
        left, right = nonempty[index - 1], nonempty[index]
        _require(left['end'] <= right['offset'], 'FIP overlapping entries')
    _require(rows[0]['end'] == rows[1]['offset'] and
             rows[1]['end'] == rows[3]['offset'] and
             rows[3]['end'] == len(data), 'FIP exact stage extents')
    envelopes = []
    for index in (0, 1, 3):
        row = rows[index]
        envelope = inspect_bl3(data[row['offset']:row['end']], profile=profile)
        envelopes.append({'toc_index': index, 'FIP_offset': row['offset'],
                          'envelope': envelope})
    metadata = [{'toc_index': index, 'offset': rows[index]['offset'],
                 'bytes': rows[index]['bytes'],
                 'sha256': _sha(data[rows[index]['offset']:rows[index]['end']]),
                 'authentication_verified': False} for index in (4, 5)]
    return {'profile': profile, 'grammar': 'shifted-FIP-six-row-empty-BL32',
            'bytes': len(data), 'sha256': _sha(data), 'TOC': rows,
            'terminator': {'offset': 272, 'bytes': 40},
            'envelopes': envelopes, 'opaque_metadata': metadata,
            'all_three_stage_hashes_match': True, **_authority()}


def inspect_bl2(data, *, profile):
    """Inspect distinct BL2 SHA256/null-RSA-key grammar; not BL3 version1.

    Hash covers the full64B header plus its declared post-digest range. The
    IV[0:16] and stored digest[80:112] are outside that hash domain.
    The remaining signature capacity[112:592] IS inside the hashed body.
    Hash consistency does not authenticate a signer. No RSA path is admitted.
    """
    _input(data, profile)
    _require(len(data) > 4096, 'BL2 minimum extent')
    header = data[16:80]
    words = struct.unpack('<16I', header)
    _require(words[0] == 0x4c4d4140 and words[1] + 16 == len(data),
             'BL2 magic/declared total extent')
    _require(words[2:11] == (0x01010040, 0, 0, 0x40, 0x200, 0x60,
                             0, 0x240, 0xdb0), 'BL2 unsupported header/signature/key fields')
    _require(words[12] == words[15] == 0 and words[13] == 0xff0,
             'BL2 reserved/payload offset')
    hashed = _span(data, 16 + words[7], words[11], 'BL2 hashed body')
    payload = _span(data, 16 + words[13], words[14], 'BL2 payload')
    _require(hashed['end'] == payload['end'] == len(data), 'BL2 declared ends')
    _require(payload['bytes'] > 0, 'BL2 empty payload')
    stored = data[80:112]
    _require(hashlib.sha256(header + data[hashed['offset']:hashed['end']]).digest()
             == stored, 'BL2 SHA256 mismatch')
    return {'profile': profile, 'grammar': 'BL2-SHA256-null-RSA-key',
            'bytes': len(data), 'sha256': _sha(data),
            'header': _span(data, 16, 64, 'header'), 'hashed_body': hashed,
            'stored_digest': _span(data, 80, 32, 'digest'), 'digest_sha256': stored.hex(),
            'payload': payload, 'signature_type': 0, 'key_type': 0,
            'declared_hash_matches': True, **_authority()}
