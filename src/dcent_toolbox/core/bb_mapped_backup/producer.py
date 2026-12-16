# SPDX-License-Identifier: GPL-3.0-only
"""Durable ordinary-file publication only. No device adapter or writer CLI."""
import hashlib
import os
import struct
import secrets
import stat
from pathlib import Path
from .contract import (BODY_BYTES, DOMAIN, GEOMETRY, MAGIC, MAX_JSON, PAGES, SCHEMA,
                       binding, canonical, digest, require, selected_blocks)
from .ordinary import HeldChunks, Parent, _digest_fd, metadata
from .reader import _inspect_fd_summary


def write_all(fd, data):
    remaining = memoryview(data)
    while remaining:
        count = os.write(fd, remaining)
        require(type(count) is int and 0 < count <= len(remaining), 'short/invalid staged record write')
        remaining = remaining[count:]


def _check_leaf_hash(parent_fd, name, fd, size, expected_sha, links):
    reference = os.fstat(fd)
    require(stat.S_ISREG(reference.st_mode) and stat.S_IMODE(reference.st_mode) == 0o600 and
            reference.st_nlink == links and reference.st_size == size, 'staged/published ordinary metadata differs')
    require(_digest_fd(fd, size) == expected_sha, 'held staged/published bytes differ')
    named = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        require(metadata(os.fstat(named)) == metadata(reference),
                'named staged/published identity or metadata differs')
    finally:
        os.close(named)
    require(metadata(os.fstat(fd)) == metadata(reference), 'output changed during rejoin')


def check_leaf(parent_fd, name, fd, raw, links):
    """Retain the old internal bytes convenience call; publish does not use it."""
    _check_leaf_hash(parent_fd, name, fd, len(raw), digest(raw), links)


def _frame(source, bad_before, bad_after, expected_binding, capture_result, captured_pages):
    # Small framing duplicate is checked independently on actual pending bytes.
    # Pure record.encode remains unchanged as the golden byte-format oracle.
    external = binding(expected_binding)
    physical = selected_blocks(bad_before)
    require(type(capture_result) is int and capture_result == 0 and
            type(captured_pages) is int and captured_pages == PAGES, 'complete successful capture premise required')
    require(type(bad_after) is bytes and bad_before == bad_after, 'capture map changed or incomplete; discard entire body')
    require(source.meta[6] == BODY_BYTES and source.sha == external['capture_body_sha256'], 'exact compact captured body required')
    require(digest(bad_before) == external['map_sha256'], 'external map binding differs')
    value = {'schema': SCHEMA, 'binding': external, 'geometry': GEOMETRY,
             'map_hex': bad_before.hex(), 'selected_blocks': physical,
             'capture': {'result': 0, 'captured_pages': PAGES, 'map_observed_before_and_after': True}}
    raw = canonical(value)
    require(len(raw) <= MAX_JSON, 'record metadata exceeds bound')
    header = struct.pack('>8sIQ32s', MAGIC, len(raw), BODY_BYTES, bytes.fromhex(digest(raw)))
    return header, raw


def _write_stream(fd, source, header, meta_raw):
    domain = hashlib.sha256(DOMAIN)
    complete = hashlib.sha256()
    body = hashlib.sha256()
    size = 0
    def part(raw):
        nonlocal size
        write_all(fd, raw)
        domain.update(raw)
        complete.update(raw)
        size += len(raw)
    part(header)
    part(meta_raw)
    for chunk in source.chunks():
        body.update(chunk)
        part(chunk)
    require(body.hexdigest() == source.sha, 'exact compact captured body required')
    trailer = domain.digest()
    write_all(fd, trailer)
    complete.update(trailer)
    return size + len(trailer), complete.hexdigest()


def publish(body_path, destination, expected_binding, expected_map, map_after, *, capture_result, captured_pages):
    """Return producer observations; only state durable_publication_observed is success.

    Invalid external binding/input opening raises before staging. Capture
    admission and subsequent publication failures are returned with explicit publication/directory-sync facts. A complete file
    can exist after failure and independently pass structural reading: that is
    never proof that its publication was durable. No on-disk fsync claim exists.
    Caller must retain this outcome with its own trusted transaction journal.
    """
    external = binding(expected_binding)
    destination = Path(destination)
    require(destination.is_absolute() and destination.name not in ('', '.', '..') and
            '..' not in destination.parts, 'absolute exact output required')
    pending = '.pending-' + secrets.token_hex(16)
    source = HeldChunks(body_path, BODY_BYTES, external['capture_body_sha256'], BODY_BYTES)
    parent = None
    descriptor = None
    pending_exists = False
    outcome = {'state': 'not_published', 'published': False, 'directory_fsync_completed': False,
               'final_named_custody_held': False, 'input_custody_held': False,
               'authorizes_restore': False, 'error': None, 'cleanup_errors': []}
    try:
        header, meta_raw = _frame(source, expected_map, map_after, external,
                                  capture_result, captured_pages)
        parent = Parent(destination.parent)
        source.check()
        parent.check()
        descriptor = os.open(pending, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=parent.fd)
        pending_exists = True
        os.fchmod(descriptor, 0o600)
        size, record_sha = _write_stream(descriptor, source, header, meta_raw)
        os.fsync(descriptor)
        _check_leaf_hash(parent.fd, pending, descriptor, size, record_sha, 1)
        # Deliberate phase change: actual synced unpublished inode is inspected
        # independently before any no-replace final link; no full raw buffer.
        inspected = _inspect_fd_summary(descriptor, external, expected_map)
        require(inspected['record_sha256'] == record_sha and inspected['record_bytes'] == size,
                'independent staged record differs')
        source.check()
        parent.check()
        os.link(pending, destination.name, src_dir_fd=parent.fd, dst_dir_fd=parent.fd, follow_symlinks=False)
        outcome['published'] = True
        # Publication creates exactly two names. Check both before unlinking
        # only our pending name; final ordinary admission requires nlink==1.
        _check_leaf_hash(parent.fd, pending, descriptor, size, record_sha, 2)
        _check_leaf_hash(parent.fd, destination.name, descriptor, size, record_sha, 2)
        parent.check()
        os.unlink(pending, dir_fd=parent.fd)
        pending_exists = False
        _check_leaf_hash(parent.fd, destination.name, descriptor, size, record_sha, 1)
        os.fsync(parent.fd)
        outcome['directory_fsync_completed'] = True
        parent.check()
        _check_leaf_hash(parent.fd, destination.name, descriptor, size, record_sha, 1)
        source.check()
        outcome.update({'state': 'durable_publication_observed', 'final_named_custody_held': True,
                        'input_custody_held': True, 'record_sha256': record_sha,
                        'record_bytes': size, 'file_metadata': metadata(os.fstat(descriptor))})
    except (OSError, ValueError) as exc:
        outcome['error'] = {'type': type(exc).__name__, 'message': str(exc)}
        if outcome['published']:
            outcome['state'] = ('published_sync_observed_postcheck_failed' if outcome['directory_fsync_completed']
                                else 'published_durability_unconfirmed')
        else:
            outcome['state'] = 'not_published'
    finally:
        interrupted = None
        if parent is not None and pending_exists and descriptor is not None:
            try:
                # Never remove a substituted pending name, even on failure.
                named = os.stat(pending, dir_fd=parent.fd, follow_symlinks=False)
                actual = os.fstat(descriptor)
                require(stat.S_ISREG(named.st_mode) and (named.st_dev, named.st_ino) ==
                        (actual.st_dev, actual.st_ino), 'pending name replaced; unsafe cleanup refused')
                os.unlink(pending, dir_fd=parent.fd)
                os.fsync(parent.fd)
            except BaseException as exc:
                outcome['cleanup_errors'].append({'resource': 'pending_name', 'type': type(exc).__name__, 'message': str(exc)})
                if not isinstance(exc, (OSError, ValueError)):
                    interrupted = exc
        # Each owned reference gets one close attempt. A Linux close error
        # leaves the descriptor number uncertain: never retry it.
        for resource, closer in (
                ('staged_record_fd', None if descriptor is None else lambda: os.close(descriptor)),
                ('output_parent', None if parent is None else parent.close),
                ('capture_source', source.close)):
            if closer is None:
                continue
            try:
                closer()
            except BaseException as exc:
                outcome['cleanup_errors'].append({'resource': resource, 'type': type(exc).__name__, 'message': str(exc)})
                # Preserve cancellation/unexpected exception propagation, but
                # only after the other owned references have been retired.
                if not isinstance(exc, OSError) and interrupted is None:
                    interrupted = exc
        if outcome['cleanup_errors'] and outcome['state'] == 'durable_publication_observed':
            outcome['state'] = 'published_sync_observed_postcheck_failed'
        if interrupted is not None:
            raise interrupted
    return outcome
