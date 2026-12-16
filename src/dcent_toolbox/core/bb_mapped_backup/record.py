# SPDX-License-Identifier: GPL-3.0-only
"""Encode complete mapped capture bytes; no device reads or restore authority."""
import struct
from .contract import (SCHEMA, MAGIC, DOMAIN, GEOMETRY, MAX_JSON, BODY_BYTES, PAGES,
                      binding, canonical, digest, require, selected_blocks)


def encode(body, bad_before, bad_after, expected_binding, *, capture_result, captured_pages):
    external = binding(expected_binding)
    physical = selected_blocks(bad_before)
    require(type(capture_result) is int and capture_result == 0 and
            type(captured_pages) is int and captured_pages == PAGES, 'complete successful capture premise required')
    require(type(bad_after) is bytes and bad_before == bad_after, 'capture map changed or incomplete; discard entire body')
    require(type(body) is bytes and len(body) == BODY_BYTES and digest(body) == external['capture_body_sha256'], 'exact compact captured body required')
    require(digest(bad_before) == external['map_sha256'], 'external map binding differs')
    meta = {'schema': SCHEMA, 'binding': external, 'geometry': GEOMETRY,
            'map_hex': bad_before.hex(), 'selected_blocks': physical,
            'capture': {'result': 0, 'captured_pages': PAGES, 'map_observed_before_and_after': True}}
    raw = canonical(meta)
    require(len(raw) <= MAX_JSON, 'record metadata exceeds bound')
    prefix = struct.pack('>8sIQ32s', MAGIC, len(raw), BODY_BYTES, bytes.fromhex(digest(raw)))
    record = prefix + raw + body
    return record + bytes.fromhex(digest(DOMAIN + record))
