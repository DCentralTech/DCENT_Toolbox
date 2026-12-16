# SPDX-License-Identifier: GPL-3.0-only
"""Compact BBB capture record vocabulary. No capture, unit discovery or authority."""
import hashlib
import json
import re
import uuid

SCHEMA = 'dcentos.bb-mapped-backup/v1'
MAGIC = b'DCBBMAP1'
DOMAIN = b'dcentos.bb-mapped-backup-integrity/v1\0'
BLOCK_BYTES = 131072
PAGE_BYTES = 2048
PART_BLOCKS = 768
PAYLOAD_BLOCKS = 256
BODY_BYTES = BLOCK_BYTES * PAYLOAD_BLOCKS
PAGES = BODY_BYTES // PAGE_BYTES
MAX_JSON = 65536
GEOMETRY = {'partition_number': 11, 'partition_name': 'nvdata', 'chip_offset': 0x02000000,
            'partition_bytes': 0x06000000, 'erase_bytes': BLOCK_BYTES, 'page_bytes': PAGE_BYTES,
            'payload_bytes': BODY_BYTES, 'scope': 'data-only-no-oob-selected-good-blocks'}
HASH = re.compile(r'[0-9a-f]{64}\Z')
BINDING_KEYS = {'identity', 'transaction_id', 'source_contract_sha256',
                'capture_observation_sha256', 'capture_body_sha256', 'map_sha256'}
IDENTITY_KEYS = {'board_target', 'mac', 'boot_id', 'model', 'compatible', 'helper_sha256'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')


def binding(value):
    require(type(value) is dict and set(value) == BINDING_KEYS, 'exact external binding required')
    identity = value['identity']
    require(type(identity) is dict and set(identity) == IDENTITY_KEYS, 'exact unit identity required')
    require(identity['board_target'] == 'am3-bb-s19jpro', 'exact BBB board target required')
    require(type(identity['mac']) is str and re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', identity['mac']), 'canonical MAC required')
    require(identity['mac'] not in ('00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff') and not (int(identity['mac'][:2], 16) & 1), 'unicast unit MAC required')
    for text in (identity['boot_id'], value['transaction_id']):
        require(type(text) is str and str(uuid.UUID(text)) == text and uuid.UUID(text).int != 0, 'explicit nonzero canonical UUID required')
    for text in (identity['model'], *(identity['compatible'] if type(identity['compatible']) is list else ())):
        require(type(text) is str and 0 < len(text) <= 256 and all(32 <= ord(c) <= 126 for c in text), 'bounded exact identity text required')
    require(type(identity['compatible']) is list and 0 < len(identity['compatible']) <= 16 and len(set(identity['compatible'])) == len(identity['compatible']), 'explicit compatibility list required')
    for text in (identity['helper_sha256'], *(value[k] for k in BINDING_KEYS - {'identity', 'transaction_id'})):
        require(type(text) is str and HASH.fullmatch(text), 'exact externally supplied SHA256 required')
    # A canonical deep copy prevents caller mutation of the encoded record.
    return json.loads(canonical(value))


def selected_blocks(bad):
    require(type(bad) is bytes and len(bad) == PART_BLOCKS and set(bad) <= {0, 1}, 'all 768 block states must be known binary bytes')
    result = [index for index, state in enumerate(bad) if state == 0][:PAYLOAD_BLOCKS]
    require(len(result) == PAYLOAD_BLOCKS, 'insufficient mapped good capacity')
    return result
