"""Streaming ordinary-file publication regressions; authored fixtures only."""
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

from dcent_toolbox.core.bb_mapped_backup import contract as c, ordinary, producer, reader, record

BAD = bytes(1 if n in (0, 64) else 0 for n in range(768))


class StreamingControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Deliberately allocated for correctness only, outside any RSS comparison.
        cls.body_bytes = bytes(range(256)) * (c.BODY_BYTES // 256)
        cls.expected = {'identity': {'board_target': 'am3-bb-s19jpro', 'mac': '02:00:00:00:00:31',
            'boot_id': 'a340b673-243a-5d94-b118-8acf0f4cfaba', 'model': 'AUTHORED STREAM TEST - NOT A CONTROLLER',
            'compatible': ['dcent,AUTHORED-ordinary-file-fixture'], 'helper_sha256': c.digest(b'AUTHORED helper')},
            'transaction_id': '35521e72-918d-5c2d-a503-4f253dd2c3ec',
            'source_contract_sha256': c.digest(b'AUTHORED source'),
            'capture_observation_sha256': c.digest(b'AUTHORED complete capture'),
            'capture_body_sha256': c.digest(cls.body_bytes), 'map_sha256': c.digest(BAD)}
        # Pure encoder remains exact baseline source and supplies the wire oracle.
        cls.golden = record.encode(cls.body_bytes, BAD, BAD, cls.expected,
                                   capture_result=0, captured_pages=c.PAGES)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='dcent-stream-authored-')
        self.root = Path(self.temp.name)
        self.body = self.root / 'AUTHORED-body'
        self.body.write_bytes(self.body_bytes)
        self.destination = self.root / 'AUTHORED.dcbbmap'
        for path in (self.root, self.root.parent):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

    def tearDown(self):
        self.temp.cleanup()

    def publish(self, **kwargs):
        values = dict(capture_result=0, captured_pages=c.PAGES)
        values.update(kwargs)
        return producer.publish(self.body, self.destination, self.expected, BAD, BAD, **values)

    def write_record(self, raw):
        self.destination.write_bytes(raw)
        self.destination.chmod(0o600)
        return os.open(self.destination, os.O_RDONLY | os.O_NOFOLLOW)

    def reframe(self, meta_raw, body=None):
        body = self.body_bytes if body is None else body
        raw = struct.pack('>8sIQ32s', c.MAGIC, len(meta_raw), len(body), hashlib.sha256(meta_raw).digest()) + meta_raw + body
        return raw + hashlib.sha256(c.DOMAIN + raw).digest()

    def test_golden_wire_all_bytes_old_public_read_and_encode_compatible(self):
        outcome = self.publish()
        self.assertEqual(outcome['state'], 'durable_publication_observed')
        self.assertEqual(self.destination.read_bytes(), self.golden)
        self.assertEqual(outcome['record_sha256'], c.digest(self.golden))
        self.assertEqual(outcome['record_bytes'], len(self.golden))
        self.assertEqual(self.destination.stat().st_nlink, 1)
        self.assertEqual(stat.S_IMODE(self.destination.stat().st_mode), 0o600)
        self.assertEqual(reader.read(self.destination, self.expected, BAD)['body'], self.body_bytes)
        self.assertEqual(reader.inspect_bytes(self.golden, self.expected, BAD)['body'], self.body_bytes)
        self.assertFalse(list(self.root.glob('.pending-*')))

    def test_every_publish_pread_bounded_without_using_Held_or_byte_inspector(self):
        calls = []
        real = os.pread
        def tracked(fd, size, offset):
            calls.append(size)
            return real(fd, size, offset)
        with patch.object(ordinary.os, 'pread', side_effect=tracked), \
             patch.object(ordinary.Held, '__init__', side_effect=AssertionError('whole source forbidden')), \
             patch.object(reader, 'inspect_bytes', side_effect=AssertionError('whole record forbidden')):
            self.assertEqual(self.publish()['state'], 'durable_publication_observed')
        self.assertTrue(calls)
        self.assertLessEqual(max(calls), 131072)
        self.assertIn(131072, calls)
        self.assertEqual(self.destination.read_bytes(), self.golden)

    def test_borrowed_inspection_after_file_fsync_before_first_final_link(self):
        phases = []
        real_sync, real_link, real_inspect = os.fsync, os.link, producer._inspect_fd_summary
        def sync(fd):
            phases.append('file-fsync' if stat.S_ISREG(os.fstat(fd).st_mode) else 'directory-fsync')
            return real_sync(fd)
        def inspect(fd, expected, bad):
            self.assertIn('file-fsync', phases)
            self.assertNotIn('link', phases)
            self.assertFalse(self.destination.exists())
            self.assertEqual(os.fstat(fd).st_nlink, 1)
            phases.append('inspect')
            return real_inspect(fd, expected, bad)
        def link(*args, **kwargs):
            self.assertIn('inspect', phases)
            phases.append('link')
            return real_link(*args, **kwargs)
        with patch.object(producer.os, 'fsync', side_effect=sync), \
             patch.object(producer, '_inspect_fd_summary', side_effect=inspect), \
             patch.object(producer.os, 'link', side_effect=link):
            self.assertEqual(self.publish()['state'], 'durable_publication_observed')
        self.assertLess(phases.index('file-fsync'), phases.index('inspect'))
        self.assertLess(phases.index('inspect'), phases.index('link'))
        self.assertLess(phases.index('link'), phases.index('directory-fsync'))

    def test_rehashed_wrong_framing_rejected_independently_before_link(self):
        real_frame = producer._frame
        def forged(*args):
            _, raw = real_frame(*args)
            value = json.loads(raw)
            value['schema'] = 'AUTHORED wrong schema'
            raw = c.canonical(value)
            return struct.pack('>8sIQ32s', c.MAGIC, len(raw), c.BODY_BYTES, hashlib.sha256(raw).digest()), raw
        with patch.object(producer, '_frame', side_effect=forged), \
             patch.object(producer.os, 'link', side_effect=AssertionError('must not publish')):
            result = self.publish()
        self.assertEqual(result['state'], 'not_published')
        self.assertIn('binding', result['error']['message'])
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob('.pending-*')))

    def test_invalid_capture_map_body_and_external_premises_before_pending_open(self):
        real_open = os.open
        staged = []
        def opened(name, flags, *args, **kwargs):
            if flags & os.O_CREAT and str(name).startswith('.pending-'):
                staged.append(str(name))
            return real_open(name, flags, *args, **kwargs)
        with patch.object(producer.os, 'open', side_effect=opened):
            for result, pages in [(False, c.PAGES), (1, c.PAGES), (0, c.PAGES - 1)]:
                value = self.publish(capture_result=result, captured_pages=pages)
                self.assertEqual(value['state'], 'not_published')
            for before, after in [(BAD[:-1], BAD), (BAD, BAD[:-1]), (bytes([1]) * 768, bytes([1]) * 768)]:
                value = producer.publish(self.body, self.destination, self.expected, before, after,
                                         capture_result=0, captured_pages=c.PAGES)
                self.assertEqual(value['state'], 'not_published')
            wrong = copy.deepcopy(self.expected)
            wrong['identity']['mac'] = 'not-a-mac'
            with self.assertRaises(ValueError):
                producer.publish(self.body, self.destination, wrong, BAD, BAD,
                                 capture_result=0, captured_pages=c.PAGES)
            self.body.write_bytes(self.body_bytes[:-1] + b'X')
            with self.assertRaisesRegex(ValueError, 'SHA256'):
                self.publish()
        self.assertEqual(staged, [])

    def test_heldchunks_preserves_Held_data_and_detects_full_body_named_drift(self):
        held = ordinary.Held(self.body, c.BODY_BYTES)
        self.assertIs(type(held.data), bytes)
        self.assertEqual(held.data, self.body_bytes)
        held.close()
        streaming = ordinary.HeldChunks(self.body, c.BODY_BYTES)
        try:
            self.assertFalse(hasattr(streaming, 'data'))
            self.assertEqual(c.digest(b''.join(streaming.chunks())), self.expected['capture_body_sha256'])
            self.body.write_bytes(self.body_bytes[:-1] + b'X')
            with self.assertRaises(ValueError):
                streaming.check()
        finally:
            streaming.close()

    def test_source_change_after_write_and_short_chunk_never_links(self):
        real_sync = os.fsync
        def sync(fd):
            real_sync(fd)
            if stat.S_ISREG(os.fstat(fd).st_mode):
                self.body.write_bytes(self.body_bytes[:-1] + b'X')
        with patch.object(producer.os, 'fsync', side_effect=sync):
            self.assertEqual(self.publish()['state'], 'not_published')
        self.assertFalse(self.destination.exists())
        self.body.write_bytes(self.body_bytes)
        real_chunks = ordinary.HeldChunks.chunks
        def short(holder):
            for index, chunk in enumerate(real_chunks(holder)):
                yield chunk[:-1] if index == 0 else chunk
        with patch.object(ordinary.HeldChunks, 'chunks', short):
            self.assertEqual(self.publish()['state'], 'not_published')
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob('.pending-*')))

    def test_short_writes_complete_and_zero_write_never_publishes(self):
        real = os.write
        with patch.object(producer.os, 'write', side_effect=lambda fd, raw: real(fd, raw[:4096])):
            self.assertEqual(self.publish()['state'], 'durable_publication_observed')
        self.assertEqual(self.destination.read_bytes(), self.golden)
        self.destination.unlink()
        with patch.object(producer.os, 'write', return_value=0):
            self.assertEqual(self.publish()['state'], 'not_published')
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob('.pending-*')))

    def test_file_directory_and_postsync_failure_states_and_file_non_authority(self):
        real = os.fsync
        def fail_file(fd):
            if stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError('AUTHORED file sync')
            real(fd)
        with patch.object(producer.os, 'fsync', side_effect=fail_file):
            self.assertEqual(self.publish()['state'], 'not_published')
        self.assertFalse(self.destination.exists())
        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError('AUTHORED directory sync')
            real(fd)
        with patch.object(producer.os, 'fsync', side_effect=fail_directory):
            result = self.publish()
        self.assertEqual(result['state'], 'published_durability_unconfirmed')
        self.assertTrue(result['published'])
        value = reader.read(self.destination, self.expected, BAD)
        self.assertFalse(value['authorizes_restore'] or value['publication_durability_proven_by_file'])
        self.assertEqual(self.destination.read_bytes(), self.golden)
        self.destination.unlink()
        saved = self.root / 'saved'
        def swap_after_sync(fd):
            real(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode) and not saved.exists():
                self.destination.rename(saved)
                self.destination.write_bytes(b'AUTHORED replacement')
        with patch.object(producer.os, 'fsync', side_effect=swap_after_sync):
            result = self.publish()
        self.assertEqual(result['state'], 'published_sync_observed_postcheck_failed')
        self.assertEqual(self.destination.read_bytes(), b'AUTHORED replacement')
        self.assertEqual(saved.read_bytes(), self.golden)

    def test_no_replace_and_five_exact_linkcount_checks(self):
        self.destination.write_bytes(b'AUTHORED sentinel')
        self.assertEqual(self.publish()['state'], 'not_published')
        self.assertEqual(self.destination.read_bytes(), b'AUTHORED sentinel')
        self.destination.unlink()
        calls = []
        real = producer._check_leaf_hash
        def check(parent, name, fd, size, sha, links):
            calls.append((name.startswith('.pending-'), links))
            return real(parent, name, fd, size, sha, links)
        with patch.object(producer, '_check_leaf_hash', side_effect=check):
            self.assertEqual(self.publish()['state'], 'durable_publication_observed')
        self.assertEqual(calls, [(True, 1), (True, 2), (False, 2), (False, 1), (False, 1)])

    def test_real_pending_mutation_at_file_fsync_refuses_link_and_cleans_owned_leaf(self):
        real_sync = os.fsync
        def corrupt(fd):
            if stat.S_ISREG(os.fstat(fd).st_mode):
                os.pwrite(fd, b'X', 60)
            real_sync(fd)
        with patch.object(producer.os, 'fsync', side_effect=corrupt), \
             patch.object(producer.os, 'link', side_effect=AssertionError('corrupt pending must not link')):
            result = self.publish()
        self.assertEqual(result['state'], 'not_published')
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob('.pending-*')))

    def test_borrowed_fd_never_closed_offset_unchanged_and_special_type_first(self):
        fd = self.write_record(self.golden)
        try:
            os.lseek(fd, 123, os.SEEK_SET)
            value = reader._inspect_fd_summary(fd, self.expected, BAD)
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 123)
            self.assertEqual(value['record_sha256'], c.digest(self.golden))
            self.assertNotIn('body', value)
            wrong = copy.deepcopy(self.expected)
            wrong['identity']['model'] = 'AUTHORED wrong unit'
            with self.assertRaises(ValueError):
                reader._inspect_fd_summary(fd, wrong, BAD)
            self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 123)
            os.fstat(fd)
        finally:
            os.close(fd)
        left, right = os.pipe()
        try:
            with patch.object(reader.os, 'pread', side_effect=AssertionError('type first')):
                with self.assertRaises(ValueError):
                    reader._inspect_fd_summary(left, self.expected, BAD)
        finally:
            os.close(left)
            os.close(right)

    def test_shared_metadata_policy_and_stream_integrity_refuse_reframed_forgeries(self):
        length = struct.unpack('>I', self.golden[8:12])[0]
        good_meta = json.loads(self.golden[52:52 + length])
        def variants():
            # Yield individually: do not retain ten whole-record copies.
            for key in ('geometry_float', 'selected_bool', 'capture_bool', 'extra', 'wrong_binding'):
                value = copy.deepcopy(good_meta)
                if key == 'geometry_float':
                    value['geometry']['page_bytes'] = 2048.0
                elif key == 'selected_bool':
                    value['selected_blocks'][0] = True
                elif key == 'capture_bool':
                    value['capture']['result'] = False
                elif key == 'extra':
                    value['durable'] = True
                else:
                    value['binding']['identity']['model'] = 'AUTHORED wrong unit'
                yield self.reframe(c.canonical(value))
            raw_meta = c.canonical(good_meta)
            yield self.reframe(b'{"schema":"duplicate",' + raw_meta[1:])
            yield self.reframe(json.dumps(good_meta, indent=2).encode())
            yield b'WRONG!!!' + self.golden[8:]
            yield self.golden[:20] + bytes([self.golden[20] ^ 1]) + self.golden[21:]
            yield self.golden[:-1] + bytes([self.golden[-1] ^ 1])
            yield self.golden[:-1]
            yield self.golden + b'X'
            yield self.reframe(raw_meta, self.body_bytes[:-1] + b'X')
        for raw in variants():
            with self.subTest(length=len(raw)):
                with self.assertRaises(ValueError):
                    reader.inspect_bytes(raw, self.expected, BAD)
                fd = self.write_record(raw)
                try:
                    with self.assertRaises(ValueError):
                        reader._inspect_fd_summary(fd, self.expected, BAD)
                finally:
                    os.close(fd)

    def test_fd_reader_short_body_and_leaf_changed_hash_are_refused(self):
        fd = self.write_record(self.golden)
        real = os.pread
        length = struct.unpack('>I', self.golden[8:12])[0]
        def short(fd_arg, count, offset):
            raw = real(fd_arg, count, offset)
            return raw[:-1] if offset == 52 + length else raw
        try:
            with patch.object(reader.os, 'pread', side_effect=short):
                with self.assertRaisesRegex(ValueError, 'short'):
                    reader._inspect_fd_summary(fd, self.expected, BAD)
        finally:
            os.close(fd)
        fd = os.open(self.destination, os.O_RDWR)
        parent = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.pwrite(fd, b'X', 52 + length)
            with self.assertRaisesRegex(ValueError, 'bytes differ'):
                producer._check_leaf_hash(parent, self.destination.name, fd,
                                          len(self.golden), c.digest(self.golden), 1)
        finally:
            os.close(parent)
            os.close(fd)



if __name__ == '__main__':
    unittest.main()
