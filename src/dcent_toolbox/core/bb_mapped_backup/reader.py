# SPDX-License-Identifier: GPL-3.0-only
"""Independent bounded record reader. Does not import producer or encoder."""
import hashlib
import json
import os
import stat
import struct
from .contract import (SCHEMA, MAGIC, DOMAIN, GEOMETRY, MAX_JSON, BODY_BYTES, PAGES,
                      binding, require)
from .ordinary import CHUNK_BYTES, Held, metadata as ordinary_metadata

HEADER = 52
MAX_RECORD = HEADER + MAX_JSON + BODY_BYTES + 32


def _metadata_fields(meta_raw, external, expected_map):
    """One exact vocabulary validator shared by byte and borrowed-FD readers."""
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, 'duplicate record JSON key')
            value[key] = item
        return value
    metadata = json.loads(meta_raw, object_pairs_hook=unique)
    canonical = (json.dumps(metadata, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')
    require(meta_raw == canonical and type(metadata) is dict and set(metadata) ==
            {'schema', 'binding', 'geometry', 'map_hex', 'selected_blocks', 'capture'}, 'exact canonical metadata vocabulary required')
    require(metadata['schema'] == SCHEMA and metadata['binding'] == external and
            type(metadata['geometry']) is dict and metadata['geometry'] == GEOMETRY and
            all(type(metadata['geometry'].get(k)) is type(v) for k, v in GEOMETRY.items()),
            'external unit/source/transaction/geometry binding differs')
    require(type(metadata['map_hex']) is str and metadata['map_hex'] == expected_map.hex() and
            hashlib.sha256(expected_map).hexdigest() == external['map_sha256'], 'exact externally expected map differs')
    physical = [index for index in range(768) if expected_map[index] == 0][:256]
    require(len(physical) == 256 and type(metadata['selected_blocks']) is list and
            all(type(index) is int for index in metadata['selected_blocks']) and
            metadata['selected_blocks'] == physical, 'resident first-good-block order differs')
    capture = metadata['capture']
    require(type(capture) is dict and set(capture) == {'result', 'captured_pages', 'map_observed_before_and_after'} and
            type(capture['result']) is int and capture['result'] == 0 and
            type(capture['captured_pages']) is int and capture['captured_pages'] == PAGES and
            capture['map_observed_before_and_after'] is True, 'complete capture premise differs')
    return physical


def inspect_bytes(raw, expected_binding, expected_map):
    external = binding(expected_binding)
    require(type(expected_map) is bytes and len(expected_map) == 768 and
            all(value in (0, 1) for value in expected_map), 'explicit complete expected map required')
    require(type(raw) is bytes and HEADER + BODY_BYTES + 32 < len(raw) <= MAX_RECORD, 'bounded complete record required')
    magic, length, size, metadata_hash = struct.unpack('>8sIQ32s', raw[:HEADER])
    require(magic == MAGIC and 0 < length <= MAX_JSON and size == BODY_BYTES and
            len(raw) == HEADER + length + size + 32, 'exact header and complete record length required')
    meta_raw = raw[HEADER:HEADER + length]
    require(hashlib.sha256(meta_raw).digest() == metadata_hash and
            hashlib.sha256(DOMAIN + raw[:-32]).digest() == raw[-32:], 'complete record integrity differs')
    physical = _metadata_fields(meta_raw, external, expected_map)
    body = raw[HEADER + length:-32]
    require(hashlib.sha256(body).hexdigest() == external['capture_body_sha256'], 'externally expected capture body differs')
    return {'state': 'compact_backup_integrity_bound_no_restore_authority', 'binding': external,
            'physical_blocks': tuple(physical), 'bad_map': expected_map, 'body': body,
            'record_sha256': hashlib.sha256(raw).hexdigest(),
            'publication_durability_proven_by_file': False, 'authorizes_restore': False}


def read(path, expected_binding, expected_map):
    held = Held(path, MAX_RECORD)
    try:
        value = inspect_bytes(held.data, expected_binding, expected_map)
        held.check()
        value['file_metadata'] = held.meta
        return value
    finally:
        held.close()


def _inspect_fd_summary(fd, expected_binding, expected_map):
    """Validate borrowed ordinary FD incrementally; never reopen/close it."""
    external = binding(expected_binding)
    require(type(expected_map) is bytes and len(expected_map) == 768 and
            all(value in (0, 1) for value in expected_map), 'explicit complete expected map required')
    require(type(fd) is int and fd >= 0, 'borrowed ordinary FD required')
    before = os.fstat(fd)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            HEADER + BODY_BYTES + 32 < before.st_size <= MAX_RECORD, 'bounded complete ordinary record required')
    def exact(count, offset):
        raw = os.pread(fd, count, offset)
        require(type(raw) is bytes and len(raw) == count, 'short ordinary record')
        return raw
    header = exact(HEADER, 0)
    magic, length, size, metadata_hash = struct.unpack('>8sIQ32s', header)
    require(magic == MAGIC and 0 < length <= MAX_JSON and size == BODY_BYTES and
            before.st_size == HEADER + length + size + 32, 'exact header and complete record length required')
    meta_raw = exact(length, HEADER)
    domain = hashlib.sha256(DOMAIN)
    complete = hashlib.sha256()
    for part in (header, meta_raw):
        domain.update(part)
        complete.update(part)
    body = hashlib.sha256()
    for offset in range(0, size, CHUNK_BYTES):
        chunk = exact(min(CHUNK_BYTES, size - offset), HEADER + length + offset)
        domain.update(chunk)
        complete.update(chunk)
        body.update(chunk)
    trailer = exact(32, HEADER + length + size)
    require(os.pread(fd, 1, before.st_size) == b'', 'ordinary record grew')
    complete.update(trailer)
    require(hashlib.sha256(meta_raw).digest() == metadata_hash and
            domain.digest() == trailer, 'complete record integrity differs')
    physical = _metadata_fields(meta_raw, external, expected_map)
    require(body.hexdigest() == external['capture_body_sha256'], 'externally expected capture body differs')
    require(ordinary_metadata(os.fstat(fd)) == ordinary_metadata(before), 'record changed during inspection')
    return {'state': 'compact_backup_integrity_bound_no_restore_authority', 'binding': external,
            'physical_blocks': tuple(physical), 'bad_map': expected_map,
            'record_sha256': complete.hexdigest(), 'record_bytes': before.st_size,
            'publication_durability_proven_by_file': False, 'authorizes_restore': False}
