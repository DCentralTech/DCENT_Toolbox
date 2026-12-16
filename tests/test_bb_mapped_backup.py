"""Authored ordinary-file capture fixtures; no device/transport/target execution."""
import ast
import copy
import hashlib
import json
import os
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dcent_toolbox.core.bb_mapped_backup import contract as c, producer, reader, record
from dcent_toolbox.core.bb_mapped_backup.ordinary import Held

PACKAGE = Path(reader.__file__).absolute().parent
_ANCESTORS = Path(__file__).absolute().parents
MONOREPO_HEADER = (_ANCESTORS[3] / 'projects/dcentos/scripts/first_install/am3_bb_mapped/mapped_writer.h'
                   if len(_ANCESTORS) > 3 else None)
BODY = bytes(range(256)) * (c.BODY_BYTES // 256)
BAD = bytes(1 if n in (0, 2, 255, 767) else 0 for n in range(768))
BINDING = {'identity': {'board_target': 'am3-bb-s19jpro', 'mac': '02:00:00:00:00:79',
    'boot_id': '53a3650c-1d40-4773-a3eb-718d04b31cd9', 'model': 'AUTHORED BBB TEST UNIT',
    'compatible': ['ti,am335x-bone-black', 'ti,am33xx'], 'helper_sha256': c.digest(b'AUTHORED helper')},
    'transaction_id': 'a28d409b-a08a-4086-9293-409bc8b94504',
    'source_contract_sha256': c.digest(b'AUTHORED source contract; not device authority'),
    'capture_observation_sha256': c.digest(b'AUTHORED capture observation; not live capture'),
    'capture_body_sha256': c.digest(BODY), 'map_sha256': c.digest(BAD)}
RAW = record.encode(BODY, BAD, BAD, BINDING, capture_result=0, captured_pages=c.PAGES)


def reframe(meta_raw, body=BODY):
    prefix = struct.pack('>8sIQ32s', c.MAGIC, len(meta_raw), len(body), hashlib.sha256(meta_raw).digest())
    raw = prefix + meta_raw + body
    return raw + hashlib.sha256(c.DOMAIN + raw).digest()


def meta_of(raw):
    length = struct.unpack('>I', raw[8:12])[0]
    return json.loads(raw[52:52 + length])


class CodecControls(unittest.TestCase):
    def test_exact_source_geometry_and_resident_first_good_order(self):
        # Pure semantics remain mandatory in standalone checkouts/wheels.
        self.assertEqual((c.BLOCK_BYTES, c.PAGE_BYTES, c.PART_BLOCKS, c.PAYLOAD_BLOCKS,
                          c.BODY_BYTES, c.PAGES), (131072, 2048, 768, 256, 33554432, 16384))
        # Optional source convergence only; it never replaces the pure checks.
        if MONOREPO_HEADER is not None and MONOREPO_HEADER.is_file():
            header = MONOREPO_HEADER.read_text()
            for symbol, number in [('BBB_BLOCK_BYTES', c.BLOCK_BYTES), ('BBB_PAGE_BYTES', c.PAGE_BYTES),
                                   ('BBB_PART_BLOCKS', 768), ('BBB_PAYLOAD_BLOCKS', 256)]:
                self.assertIn(f'#define {symbol} {number}u', header)
        value = reader.inspect_bytes(RAW, BINDING, BAD)
        self.assertEqual(value['physical_blocks'], tuple(n for n in range(768) if BAD[n] == 0)[:256])
        self.assertEqual(value['body'], BODY)
        self.assertFalse(value['publication_durability_proven_by_file'])
        self.assertFalse(value['authorizes_restore'])

    def test_external_unit_boot_transaction_source_and_body_are_mandatory(self):
        for key in ['transaction_id', 'source_contract_sha256', 'capture_observation_sha256', 'capture_body_sha256']:
            expected = copy.deepcopy(BINDING)
            expected[key] = ('c7a8911c-a1ea-4fdd-a7b4-d58ed76852e0' if key == 'transaction_id' else c.digest(b'OTHER'))
            with self.subTest(key=key), self.assertRaises(ValueError):
                reader.inspect_bytes(RAW, expected, BAD)
        for key in ['mac', 'boot_id', 'model', 'helper_sha256']:
            expected = copy.deepcopy(BINDING)
            expected['identity'][key] = {'mac': '02:00:00:00:00:80', 'boot_id': 'c7a8911c-a1ea-4fdd-a7b4-d58ed76852e0',
                                        'model': 'OTHER EXACT UNIT', 'helper_sha256': c.digest(b'OTHER')}[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                reader.inspect_bytes(RAW, expected, BAD)
        with self.assertRaises(ValueError):
            reader.inspect_bytes(RAW, BINDING, BAD[:-1] + b'\0')

    def test_failed_partial_capture_and_postread_map_change_cannot_encode(self):
        for result, pages, after in [(1, c.PAGES, BAD), (0, c.PAGES - 1, BAD),
                                      (False, c.PAGES, BAD), (0, c.PAGES, BAD[:-1] + b'\0')]:
            with self.subTest(result=result, pages=pages), self.assertRaises(ValueError):
                record.encode(BODY, BAD, after, BINDING, capture_result=result, captured_pages=pages)
        for bad in [bytes([2]) + BAD[1:], bytes([1]) * 768, BAD[:-1]]:
            with self.assertRaises(ValueError):
                record.encode(BODY, bad, bad, BINDING, capture_result=0, captured_pages=c.PAGES)

    def test_truncated_appended_changed_and_false_length_records_refused(self):
        for raw in [RAW[:8], RAW[:52], RAW[:4096], RAW[:-1], RAW[:-32], RAW + b'X',
                    RAW[:60] + bytes([RAW[60] ^ 1]) + RAW[61:]]:
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                reader.inspect_bytes(raw, BINDING, BAD)
        changed_body = BODY[:-1] + bytes([BODY[-1] ^ 1])
        raw = reframe(c.canonical(meta_of(RAW)), changed_body)
        with self.assertRaisesRegex(ValueError, 'capture body'):
            reader.inspect_bytes(raw, BINDING, BAD)

    def test_rehashed_forged_geometry_order_capture_and_noncanonical_json_refused(self):
        changes = [('geometry', lambda m: m['geometry'].__setitem__('chip_offset', 0)),
                   ('geometry_float', lambda m: m['geometry'].__setitem__('page_bytes', 2048.0)),
                   ('order', lambda m: m['selected_blocks'].reverse()),
                   ('capture_bool', lambda m: m['capture'].__setitem__('result', False)),
                   ('unknown', lambda m: m.__setitem__('durable', True))]
        for name, change in changes:
            meta = meta_of(RAW)
            change(meta)
            with self.subTest(name=name), self.assertRaises(ValueError):
                reader.inspect_bytes(reframe(c.canonical(meta)), BINDING, BAD)
        meta = c.canonical(meta_of(RAW))
        for malformed in [b'{"schema":"duplicate",' + meta[1:], json.dumps(meta_of(RAW), indent=2).encode()]:
            with self.assertRaises(ValueError):
                reader.inspect_bytes(reframe(malformed), BINDING, BAD)

    def test_reader_has_no_encoder_producer_live_or_authority_dependency(self):
        imports = [n for n in ast.walk(ast.parse((PACKAGE / 'reader.py').read_bytes())) if isinstance(n, (ast.Import, ast.ImportFrom))]
        text = '\n'.join(ast.unparse(n) for n in imports)
        for name in ['producer', 'record', 'subprocess', 'socket', 'paramiko']:
            self.assertNotIn(name, text)
        self.assertNotIn('directory_fsync_completed', meta_of(RAW))


class FileControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='dcent-bb-map-tests-')
        self.root = Path(self.temp.name)
        self.body = self.root / 'captured-body'
        self.body.write_bytes(BODY)
        self.output = self.root / 'backup.dcbbmap'

    def tearDown(self):
        self.temp.cleanup()

    def publish(self):
        return producer.publish(self.body, self.output, BINDING, BAD, BAD, capture_result=0, captured_pages=c.PAGES)

    def test_type_qualification_precedes_any_readable_leaf_open(self):
        real_open = os.open
        events = []
        def opened(name, flags, *args, **kwargs):
            if str(name) == self.body.name or str(name).startswith('/proc/self/fd/'):
                events.append((str(name), flags))
            return real_open(name, flags, *args, **kwargs)
        with patch.object(producer.os, 'open', side_effect=opened):
            held = Held(self.body, c.BODY_BYTES)
            held.close()
        self.assertTrue(events)
        self.assertEqual(events[0][0], self.body.name)
        self.assertTrue(events[0][1] & os.O_PATH)
        self.assertTrue(events[1][0].startswith('/proc/self/fd/'))
        alias = self.root / 'symlink-leaf'
        alias.symlink_to(self.body.name)
        events.clear()
        with patch.object(producer.os, 'open', side_effect=opened), self.assertRaises(ValueError):
            Held(alias, c.BODY_BYTES)
        self.assertFalse(any(name.startswith('/proc/self/fd/') for name, _ in events))

    def test_named_output_type_qualification_never_opens_a_readable_leaf(self):
        leaf = self.root / 'owned-output'
        data = b'AUTHORED HELD OUTPUT'
        fd = os.open(leaf, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        parent = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        os.write(fd, data)
        opened = []
        real = os.open
        def track(name, flags, *args, **kwargs):
            opened.append((str(name), flags))
            return real(name, flags, *args, **kwargs)
        try:
            with patch.object(producer.os, 'open', side_effect=track):
                producer.check_leaf(parent, leaf.name, fd, data, 1)
            self.assertEqual(len(opened), 1)
            self.assertTrue(opened[0][1] & os.O_PATH)
            self.assertTrue(opened[0][1] & os.O_NOFOLLOW)
            leaf.rename(self.root / 'held-saved')
            leaf.symlink_to(self.body.name)
            opened.clear()
            with patch.object(producer.os, 'open', side_effect=track), self.assertRaises(ValueError):
                producer.check_leaf(parent, leaf.name, fd, data, 1)
            self.assertEqual(len(opened), 1)
            self.assertTrue(opened[0][1] & os.O_PATH)
            self.assertEqual(self.body.read_bytes(), BODY)
        finally:
            os.close(fd)
            os.close(parent)

    def test_normal_publication_readback_final_single_link_and_0600(self):
        outcome = self.publish()
        self.assertEqual(outcome['state'], 'durable_publication_observed')
        self.assertTrue(outcome['directory_fsync_completed'] and outcome['final_named_custody_held'])
        self.assertEqual(self.output.stat().st_nlink, 1)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        self.assertEqual(reader.read(self.output, BINDING, BAD)['body'], BODY)
        self.assertFalse(list(self.root.glob('.pending-*')))

    def test_short_writes_loop_and_zero_write_never_publishes(self):
        real = os.write
        with patch.object(producer.os, 'write', side_effect=lambda fd, data: real(fd, data[:4096])):
            self.assertEqual(self.publish()['state'], 'durable_publication_observed')
        self.output.unlink()
        with patch.object(producer.os, 'write', return_value=0):
            result = self.publish()
        self.assertEqual(result['state'], 'not_published')
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob('.pending-*')))

    def test_file_fsync_failure_leaves_no_pass_shaped_final(self):
        real = os.fsync
        def sync(fd):
            if stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError('AUTHORED file fsync failure')
            real(fd)
        with patch.object(producer.os, 'fsync', side_effect=sync):
            result = self.publish()
        self.assertFalse(result['published'])
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob('.pending-*')))

    def test_directory_fsync_failure_file_integrity_does_not_prove_durability(self):
        real = os.fsync
        def sync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError('AUTHORED directory fsync failure')
            real(fd)
        with patch.object(producer.os, 'fsync', side_effect=sync):
            result = self.publish()
        self.assertEqual(result['state'], 'published_durability_unconfirmed')
        self.assertTrue(result['published'])
        self.assertFalse(result['directory_fsync_completed'])
        self.assertEqual(self.output.stat().st_nlink, 1)
        parsed = reader.read(self.output, BINDING, BAD)
        self.assertFalse(parsed['publication_durability_proven_by_file'])
        self.assertFalse(parsed['authorizes_restore'])

    def test_existing_final_and_symlink_never_overwritten(self):
        self.output.write_bytes(b'EXISTING SENTINEL')
        self.assertEqual(self.publish()['state'], 'not_published')
        self.assertEqual(self.output.read_bytes(), b'EXISTING SENTINEL')
        self.output.unlink()
        self.output.symlink_to(self.body.name)
        self.assertEqual(self.publish()['state'], 'not_published')
        self.assertEqual(self.body.read_bytes(), BODY)

    def test_input_alias_hardlink_and_changed_bytes_refused(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.body.name)
        with self.assertRaises((OSError, ValueError)):
            producer.publish(alias, self.output, BINDING, BAD, BAD, capture_result=0, captured_pages=c.PAGES)
        alias.unlink()
        os.link(self.body, alias)
        with self.assertRaises(ValueError):
            self.publish()
        alias.unlink()
        self.body.write_bytes(BODY[:-1] + b'X')
        with self.assertRaises(ValueError):
            self.publish()

    def test_input_drift_after_write_refused_before_publication(self):
        real = os.fsync
        changed = False
        def sync(fd):
            nonlocal changed
            real(fd)
            if stat.S_ISREG(os.fstat(fd).st_mode) and not changed:
                self.body.write_bytes(BODY[:-1] + b'X')
                changed = True
        with patch.object(producer.os, 'fsync', side_effect=sync):
            result = self.publish()
        self.assertTrue(changed)
        self.assertFalse(result['published'])
        self.assertFalse(self.output.exists())

    def test_ancestor_swap_never_claims_named_output_or_touches_replacement(self):
        child = self.root / 'parent'
        child.mkdir(mode=0o700)
        self.output = child / 'backup.dcbbmap'
        saved = self.root / 'saved'
        real = os.link
        def link(*args, **kwargs):
            child.rename(saved)
            child.mkdir(mode=0o700)
            (child / 'sentinel').write_bytes(b'UNCHANGED')
            return real(*args, **kwargs)
        with patch.object(producer.os, 'link', side_effect=link):
            result = self.publish()
        self.assertNotEqual(result['state'], 'durable_publication_observed')
        self.assertTrue(result['published'])
        self.assertFalse(self.output.exists())
        self.assertEqual((child / 'sentinel').read_bytes(), b'UNCHANGED')
        self.assertEqual((saved / 'backup.dcbbmap').stat().st_nlink, 1)

    def test_named_output_swap_after_sync_keeps_replacement_and_false_postcheck(self):
        real = os.fsync
        saved = self.root / 'saved-record'
        changed = False
        def sync(fd):
            nonlocal changed
            real(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode) and not changed:
                self.output.rename(saved)
                self.output.write_bytes(b'REPLACEMENT SENTINEL')
                changed = True
        with patch.object(producer.os, 'fsync', side_effect=sync):
            result = self.publish()
        self.assertEqual(result['state'], 'published_sync_observed_postcheck_failed')
        self.assertFalse(result['final_named_custody_held'])
        self.assertEqual(self.output.read_bytes(), b'REPLACEMENT SENTINEL')
        self.assertEqual(reader.read(saved, BINDING, BAD)['body'], BODY)

    def test_hardlinked_output_and_symlink_parent_refused(self):
        self.assertEqual(self.publish()['state'], 'durable_publication_observed')
        os.link(self.output, self.root / 'hardlink')
        with self.assertRaises(ValueError):
            reader.read(self.output, BINDING, BAD)
        alias = self.root / 'parent-alias'
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            Held(alias / 'captured-body', c.BODY_BYTES)


if __name__ == '__main__':
    unittest.main()
