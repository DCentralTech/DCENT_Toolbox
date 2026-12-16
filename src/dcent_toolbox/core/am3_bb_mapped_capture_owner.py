# SPDX-License-Identifier: GPL-3.0-only
"""Callable read-only mapped capture in the pinned target recovery runtime.

No CLI/service dispatch, capsule, erase/program/environment or durable-publication
path is supplied. Identity is the observed complete current-boot tuple, not an
authenticated expected model or signed recovery plan. A returned RAM candidate
is neither a durable backup nor permission to install or restore.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

from dcent_toolbox.core.am3_bb_recovery_service import validate_runtime
from dcent_toolbox.core.am3_bb_nand_transaction import (
    BbTransactionError, LocalNandWindowAdapter, _file_sha, _identity,
    _reserve_file, _same_unit,
)

MAPPED_HELPER = Path("/usr/sbin/am3-bb-mapped-capture")
DEVICE = Path("/dev/mtd11")
RAM_PARENT = Path("/run/dcentos")
COORDINATOR = Path("/run/dcentos/bb-nand-transaction.lock")
PARTITION_BYTES = 96 * 1024 * 1024
BLOCK_BYTES = 131072
PAGE_BYTES = 2048
PART_BLOCKS = 768
PAYLOAD_BLOCKS = 256
PAYLOAD_BYTES = 32 * 1024 * 1024
PHYSICAL_OFFSET = 0x02000000
OUTPUT = "capture.bin"
LOGS = ("helper.stdout", "helper.stderr")
HELPER_TIMEOUT_SECONDS = 600
HELPER_REAP_SECONDS = 600
STAT_FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
               "st_size", "st_mtime_ns", "st_ctime_ns", "st_blocks")
DEVICE_FIELDS = ("st_dev", "st_ino", "st_rdev", "st_mode", "st_uid", "st_gid", "st_nlink")
REPORT_KEYS = {"schema", "capture_returncode", "complete_candidate", "core_result",
               "captured_pages", "corrected_bits_before", "corrected_bits_after",
               "bad_map", "final_map", "physical_blocks", "nand_write_authorized",
               "durable_backup", "reboot_performed"}


def _need(value: bool, message: str) -> None:
    if not value:
        raise BbTransactionError(message)


def _status(value, fields=STAT_FIELDS) -> dict:
    return {key: getattr(value, key) for key in fields}


def _same_status(a, b, fields=STAT_FIELDS) -> bool:
    return all(getattr(a, key) == getattr(b, key) for key in fields)


def _runtime_member(path: Path, receipt: dict) -> str:
    # validate_runtime already verifies every packaged file. Requiring membership
    # here forbids a loose helper argument or an unpinned imported owner leaf.
    _need(path.is_absolute() and not path.is_symlink(), "direct packaged capture file required")
    digest = receipt["files"].get(str(path))
    _need(isinstance(digest, str) and len(digest) == 64 and
          all(c in "0123456789abcdef" for c in digest), "packaged capture file pin absent")
    info = path.stat()
    _need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
          not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and
          _file_sha(path) == digest, "packaged capture file custody differs")
    return digest


def _high_fd(fd: int) -> int:
    if fd >= 3:
        return fd
    duplicated = None
    try:
        duplicated = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)
    except BaseException:
        os.close(fd)
        raise
    try:
        os.close(fd)
    except BaseException:
        # The original may already be retired; never retry its number. The
        # new owned reference must not disappear from caller bookkeeping.
        os.close(duplicated)
        raise
    return duplicated


@contextlib.contextmanager
def _coordinator_lease():
    # Same path/open/stat/flock predicates as LocalNandWindowAdapter.lock. This
    # capture-only context yields its owned FD so the helper can retain the
    # existing lease if the parent disappears. Never unlock or replace it.
    descriptor = _high_fd(os.open(COORDINATOR, os.O_RDWR | os.O_CREAT |
                                  os.O_NOFOLLOW | os.O_CLOEXEC, 0o600))
    try:
        info = os.fstat(descriptor)
        _need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1,
              "transaction lock identity differs")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield descriptor
    finally:
        os.close(descriptor)


def _directory(path: Path, private: bool = False):
    _need(path.is_absolute() and path.absolute() == path.resolve(), "direct capture directory required")
    info = path.lstat()
    _need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
          (info.st_mode & 0o7777 == 0o700 if private else not info.st_mode & 0o022),
          "capture directory custody differs")
    return info


def _output(fd: int, directory_fd: int):
    info = os.fstat(fd)
    named = os.stat(OUTPUT, dir_fd=directory_fd, follow_symlinks=False)
    _need(stat.S_ISREG(info.st_mode) and info.st_mode & 0o7777 == 0o600 and
          info.st_uid == info.st_gid == 0 and info.st_nlink == 1 and
          info.st_size == PAYLOAD_BYTES and info.st_blocks == PAYLOAD_BYTES // 512 and
          _same_status(info, named), "exact allocated named RAM capture differs")
    return info


def _decode_report(raw: bytes) -> dict:
    def unique(pairs):
        value = {}
        for key, item in pairs:
            _need(key not in value, "duplicate capture result field")
            value[key] = item
        return value
    def nonfinite(_value):
        raise BbTransactionError("nonfinite capture result")
    _need(0 < len(raw) <= 16384, "bounded capture result required")
    result = json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)
    _need(type(result) is dict and set(result) == REPORT_KEYS and
          result["schema"] == "dcentos.bbctrl-mapped-capture-helper/v1", "capture result schema differs")
    for key, expected in (("capture_returncode", 0), ("complete_candidate", 1),
                          ("core_result", 0), ("captured_pages", PAYLOAD_BYTES // PAGE_BYTES)):
        _need(type(result[key]) is int and result[key] == expected, "capture result is not complete: " + key)
    for key in ("corrected_bits_before", "corrected_bits_after"):
        _need(type(result[key]) is int and 0 <= result[key] <= 0xffffffffffffffff,
              "capture ECC observation type differs")
    _need(result["corrected_bits_after"] >= result["corrected_bits_before"],
          "capture ECC accumulator moved backwards")
    for key in ("nand_write_authorized", "durable_backup", "reboot_performed"):
        _need(type(result[key]) is bool and result[key] is False, "read-only capture scope differs")
    for key in ("bad_map", "final_map"):
        values = result[key]
        _need(type(values) is list and len(values) == PART_BLOCKS and
              all(type(value) is int and value in (0, 1) for value in values), "complete known block map required")
    selected = [index for index, bad in enumerate(result["bad_map"]) if bad == 0][:PAYLOAD_BLOCKS]
    physical = result["physical_blocks"]
    _need(type(physical) is list and len(physical) == PAYLOAD_BLOCKS and
          all(type(value) is int for value in physical) and physical == selected and
          result["final_map"] == result["bad_map"], "capture map or first-good-block order differs")
    return result


def _hash_named(fd: int, directory_fd: int) -> tuple[str, dict]:
    initial = _output(fd, directory_fd)
    reader = os.open(OUTPUT, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory_fd)
    digest = hashlib.sha256()
    try:
        _need(_same_status(initial, os.fstat(reader)), "independent capture open differs")
        remaining = PAYLOAD_BYTES
        while remaining:
            chunk = os.read(reader, min(65536, remaining))
            _need(bool(chunk), "capture hash read was short")
            digest.update(chunk)
            remaining -= len(chunk)
        _need(not os.read(reader, 1) and _same_status(initial, os.fstat(reader)) and
              _same_status(initial, _output(fd, directory_fd)), "capture changed during named hash")
    finally:
        os.close(reader)
    return digest.hexdigest(), _status(initial)


def _reap(process, seconds: float) -> int:
    deadline = time.monotonic() + seconds
    while True:
        try:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(process.args, seconds)
            return process.wait(timeout=remaining)
        except InterruptedError:
            continue


def _discard_owned_name(work: Path, expected) -> list:
    """Best-effort discard after a context/close error; never follow substitution."""
    errors = []
    descriptor = None
    try:
        _need(expected is not None and _same_status(expected, _directory(work, private=True),
              ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")), "cleanup directory identity differs")
        descriptor = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        _need(_same_status(expected, os.fstat(descriptor), ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")),
              "cleanup directory open differs")
        for name in (OUTPUT, *LOGS):
            try:
                os.unlink(name, dir_fd=descriptor)
            except FileNotFoundError:
                pass
            except OSError as error:
                errors.append("named discard: " + str(error))
    except (OSError, BbTransactionError) as error:
        errors.append("named discard open: " + str(error))
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError as error:
                errors.append("named discard close: " + str(error))
    try:
        if expected is not None and _same_status(expected, _directory(work, private=True), ("st_dev", "st_ino")):
            os.rmdir(work)
    except FileNotFoundError:
        pass
    except (OSError, BbTransactionError) as error:
        errors.append("named discard directory: " + str(error))
    return errors


def _cleanup_note(error, detail):
    # Keep the same interruption object on Python3.9+; native notes are
    # available on3.11+, while earlier interpreters retain this metadata.
    add_note = getattr(BaseException, "add_note", None)
    if add_note is not None:
        add_note(error, detail)
    else:
        error.__dict__.setdefault("__notes__", []).append(detail)


class _LiveCapture:
    """Private, revocable borrowed view; never a source/storage authority token."""
    def __init__(self, observation, recheck):
        # Only _capture_completion_scope constructs this object. No public API
        # accepts a callback, arbitrary descriptor, or serialized capability.
        self._observation = json.loads(json.dumps(observation))
        self._recheck_owned = recheck
        self._pid = os.getpid()
        self._active = True
        self._retain_ram = False

    def _require_live(self):
        _need(self._active and self._pid == os.getpid(), "capture completion scope has ended or changed owner")

    def recheck(self):
        self._require_live()  # Never touch a retired/reused numeric descriptor.
        self._recheck_owned()

    def snapshot(self):
        self.recheck()
        return json.loads(json.dumps(self._observation))

    def _keep_ram_for_public_return(self):
        self._require_live()
        self._retain_ram = True

    def _revoke(self):
        self._active = False


@contextlib.contextmanager
def _capture_completion_scope():
    """Produce one unit/current-boot-bound RAM candidate; never authorize a write.

    Not wired into service dispatch or an installer. The full exact BB12/GPMC,
    independent RAM-root, detached-NAND and tmpfs checks execute in the pinned
    inherited-FD helper. No source-layout label substitutes for those checks.
    """
    receipt, _fixed_adapter = validate_runtime()
    _need(os.getegid() == 0, "capture output requires root group custody")
    _runtime_member(Path(__file__).absolute(), receipt)
    helper_digest = _runtime_member(MAPPED_HELPER, receipt)
    adapter = LocalNandWindowAdapter(MAPPED_HELPER, helper_digest)
    work = None
    private = None
    directory_fd = source_fd = output_fd = None
    process = None
    reaped = False
    accepted = False
    live = None
    continuation_error = None
    deferred_cleanup_error = None
    try:
        with _coordinator_lease() as coordinator_fd:
            coordinator_identity = os.fstat(coordinator_fd)
            observed = adapter.identity()
            _identity(observed)
            try:
                parent = _directory(RAM_PARENT)
                work = Path(tempfile.mkdtemp(prefix="bb-mapped-capture-", dir=RAM_PARENT))
                private = _directory(work, private=True)
                directory_fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                _need(_same_status(private, os.fstat(directory_fd), ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")),
                      "private capture directory changed")
                budget = os.statvfs(work)
                _need(budget.f_bavail * budget.f_frsize >= PAYLOAD_BYTES and budget.f_favail >= 1,
                      "insufficient RAM-filesystem blocks or inode for capture")
                _reserve_file(work / OUTPUT, PAYLOAD_BYTES)
                output_fd = _high_fd(os.open(OUTPUT, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory_fd))
                _output(output_fd, directory_fd)
                source_fd = _high_fd(os.open(DEVICE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC))
                source_identity = os.fstat(source_fd)
                _need(stat.S_ISCHR(source_identity.st_mode) and source_identity.st_uid == 0 and
                      source_identity.st_nlink == 1, "root single-link NAND character descriptor required")
                fcntl.flock(source_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                _same_unit(observed, adapter.identity(), same_boot=True)
                command = [str(MAPPED_HELPER), "--source-fd", str(source_fd), "--output-fd", str(output_fd)]
                with (work / LOGS[0]).open("xb") as stdout, (work / LOGS[1]).open("xb") as stderr:
                    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                        close_fds=True, pass_fds=(source_fd, output_fd, coordinator_fd),
                        env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
                    # Same bounded600s work policy as the existing fixed helper.
                    code = _reap(process, HELPER_TIMEOUT_SECONDS)
                    reaped = True
                    for handle in (stdout, stderr):
                        handle.flush()
                        os.fsync(handle.fileno())
                # Natural exit is mandatory BEFORE even parsing success-shaped JSON.
                _need(type(code) is int and code == 0, "capture helper failed; discard entire RAM capture")
                _need((work / LOGS[0]).stat().st_size <= 16384 and (work / LOGS[1]).stat().st_size <= 16384,
                      "capture helper output exceeded bound")
                _need((work / LOGS[1]).read_bytes() == b"", "capture helper reported an error")
                raw_observation = (work / LOGS[0]).read_bytes()
                result = _decode_report(raw_observation)
                _need(_same_status(source_identity, os.fstat(source_fd), DEVICE_FIELDS), "NAND descriptor custody changed")
                _same_unit(observed, adapter.identity(), same_boot=True)
                _need(_same_status(private, _directory(work, private=True), ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")) and
                      _same_status(parent, _directory(RAM_PARENT), ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")) and
                      set(os.listdir(directory_fd)) == {OUTPUT, *LOGS}, "capture directory or named inventory differs")
                digest, output_status = _hash_named(output_fd, directory_fd)
                _same_unit(observed, adapter.identity(), same_boot=True)
                _need(_same_status(source_identity, os.fstat(source_fd), DEVICE_FIELDS), "NAND descriptor changed after hash")
                _need(_same_status(private, _directory(work, private=True), ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")) and
                      _same_status(parent, _directory(RAM_PARENT), ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")),
                      "named capture directory changed during hash")
                observation = {"schema": "dcentos.bbctrl-mapped-ram-capture/v1", "state": "ram_capture_candidate",
                        "identity": observed, "helper_sha256": helper_digest,
                        "partition": "mtd11", "physical_offset": PHYSICAL_OFFSET,
                        "partition_bytes": PARTITION_BYTES, "block_bytes": BLOCK_BYTES, "page_bytes": PAGE_BYTES,
                        "bytes": PAYLOAD_BYTES, "sha256": digest, "path": str(work / OUTPUT),
                        "output_status": output_status, "capture": result,
                        "capture_observation_sha256": hashlib.sha256(raw_observation).hexdigest(),
                        "helper_returncode": code, "helper_reaped": True,
                        "coordinator_and_device_leases_held_through_hash": True,
                        "durable_backup": False, "persistent_write_authorized": False,
                        "signed_recovery_plan_authenticated": False, "reboot_performed": False}

                def recheck_owned():
                    _need(reaped and process is not None and code == 0,
                          "capture helper is not naturally retired")
                    lease_fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink")
                    _need(_same_status(coordinator_identity, os.fstat(coordinator_fd), lease_fields) and
                          _same_status(coordinator_identity, os.stat(COORDINATOR, follow_symlinks=False), lease_fields),
                          "original named coordinator lease differs")
                    _need(fcntl.fcntl(source_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY and
                          _same_status(source_identity, os.fstat(source_fd), DEVICE_FIELDS) and
                          _same_status(source_identity, os.stat(DEVICE, follow_symlinks=False), DEVICE_FIELDS),
                          "original readonly named source lease differs")
                    _same_unit(observed, adapter.identity(), same_boot=True)
                    _need(_runtime_member(Path(__file__).absolute(), receipt) == receipt["files"][str(Path(__file__).absolute())] and
                          _runtime_member(MAPPED_HELPER, receipt) == helper_digest, "runtime capture pins changed")
                    _need(_same_status(private, _directory(work, private=True), ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")) and
                          _same_status(parent, _directory(RAM_PARENT), ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")) and
                          set(os.listdir(directory_fd)) == {OUTPUT, *LOGS}, "live capture directory differs")
                    current_digest, current_status = _hash_named(output_fd, directory_fd)
                    _need(current_digest == digest and current_status == output_status,
                          "original captured body changed during completion")

                live = _LiveCapture(observation, recheck_owned)
                try:
                    yield live
                except BaseException as error:
                    continuation_error = error
                    raise
                live.recheck()
                # RAM retention is the old public wrapper's explicit outcome,
                # not capture validation or a durable transaction success flag.
                accepted = live._retain_ram
            finally:
                if live is not None:
                    live._revoke()
                # The helper retains source/output/coordinator references on parent
                # loss. On ordinary failure, retire it BEFORE releasing either lease
                # or truncating/removing this newly created candidate.
                primary_error = sys.exc_info()[1]
                cleanup_errors = []
                interrupted = None
                def _record_cleanup(text, error):
                    nonlocal interrupted
                    cleanup_errors.append(text)
                    if not isinstance(error, (OSError, BbTransactionError, subprocess.SubprocessError)) and interrupted is None:
                        interrupted = error
                if process is not None and not reaped:
                    try:
                        if process.poll() is None:
                            process.kill()
                    except BaseException as error:
                        _record_cleanup("helper stop: " + str(error), error)
                    try:
                        _reap(process, HELPER_REAP_SECONDS)
                        reaped = True
                    except BaseException as error:
                        _record_cleanup("helper reap: " + str(error), error)
                if not accepted and output_fd is not None and (process is None or reaped):
                    try:
                        os.ftruncate(output_fd, 0)
                    except BaseException as error:
                        _record_cleanup("capture discard: " + str(error), error)
                for fd in (source_fd, output_fd):
                    if fd is not None:
                        try:
                            os.close(fd)
                        except BaseException as error:
                            _record_cleanup("descriptor close: " + str(error), error)
                if cleanup_errors:
                    accepted = False
                if not accepted and directory_fd is not None:
                    for name in (OUTPUT, *LOGS):
                        try:
                            os.unlink(name, dir_fd=directory_fd)
                        except FileNotFoundError:
                            pass
                        except BaseException as error:
                            _record_cleanup("private unlink: " + str(error), error)
                if directory_fd is not None:
                    try:
                        os.close(directory_fd)
                    except BaseException as error:
                        _record_cleanup("directory close: " + str(error), error)
                        accepted = False
                        # A close error may mean the FD was already retired. Do
                        # not retry that number; independently reopen only the
                        # same still-owned named directory for discard attempts.
                        reopened = None
                        try:
                            _need(private is not None and _same_status(private, _directory(work, private=True),
                                  ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")), "cleanup directory identity differs")
                            reopened = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                            for name in (OUTPUT, *LOGS):
                                try:
                                    os.unlink(name, dir_fd=reopened)
                                except FileNotFoundError:
                                    pass
                                except BaseException as later:
                                    _record_cleanup("reopened private unlink: " + str(later), later)
                        except BaseException as later:
                            _record_cleanup("independent cleanup open: " + str(later), later)
                        finally:
                            if reopened is not None:
                                try:
                                    os.close(reopened)
                                except BaseException as later:
                                    _record_cleanup("reopened directory close: " + str(later), later)
                if not accepted and work is not None:
                    # Never follow a substituted directory name during cleanup.
                    try:
                        if private is not None and _same_status(private, _directory(work, private=True), ("st_dev", "st_ino")):
                            os.rmdir(work)
                    except FileNotFoundError:
                        pass
                    except BaseException as error:
                        _record_cleanup("private directory retirement: " + str(error), error)
                if cleanup_errors:
                    detail = "capture cleanup: " + "; ".join(cleanup_errors)
                    # A caller may already have latched link/fsync/publication
                    # facts. Preserve its original interruption object; cleanup
                    # notes never rewrite those facts or delete its final name.
                    if continuation_error is not None:
                        _cleanup_note(continuation_error, detail)
                    elif primary_error is not None and not isinstance(primary_error, (OSError, BbTransactionError, subprocess.SubprocessError)):
                        _cleanup_note(primary_error, detail)
                    elif interrupted is not None:
                        _cleanup_note(interrupted, detail)
                        # The coordinator context still has its own once-only
                        # close. Preserve this first interruption across it too.
                        deferred_cleanup_error = interrupted
                        raise interrupted
                    else:
                        prefix = str(primary_error) + "; " if primary_error is not None else ""
                        raise BbTransactionError(prefix + detail)
    except BaseException as error:
        preserved_error = continuation_error if continuation_error is not None else deferred_cleanup_error
        if preserved_error is not None and error is not preserved_error:
            # Coordinator retirement must preserve the caller interruption or
            # the first deferred inner cleanup interruption, in that order.
            _cleanup_note(preserved_error, "coordinator cleanup: " + str(error))
            raise preserved_error from error
        if accepted and work is not None:
            # A coordinator close error can cancel an already prepared return.
            # It is still a failed capture; retire the fresh named candidate.
            accepted = False
            failures = _discard_owned_name(work, private)
            if failures:
                raise BbTransactionError(str(error) + "; capture cleanup: " + "; ".join(failures)) from error
        raise


def capture_runtime_mapped_nvdata() -> dict:
    """Produce one unit/current-boot-bound RAM candidate; never authorize a write.

    Not wired into service dispatch or an installer. The full exact BB12/GPMC,
    independent RAM-root, detached-NAND and tmpfs checks execute in the pinned
    inherited-FD helper. No source-layout label substitutes for those checks.
    """
    with _capture_completion_scope() as live:
        result = live.snapshot()
        live._keep_ram_for_public_return()
        return result
