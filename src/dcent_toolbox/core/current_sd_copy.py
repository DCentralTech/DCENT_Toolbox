# SPDX-License-Identifier: GPL-3.0-only
"""Copy authenticated current media unchanged; Linux anchored-file backend.

A copy receipt is local byte-verification evidence, never release authority or
historical durability proof. Existing configured-authority readers own trust.
"""
from __future__ import annotations

from contextlib import contextmanager
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import stat

from .native_sd_image import _regular
from .native_sd_zip import MAX_NATIVE_ZIP_BYTES, decode_native_pair_zip, is_native_pair_zip
from .sparse_output import write_sparse_chunks

COPY_PROFILE = "dcentos.toolbox.current-signed-sd-copy/v1"
PUBLISHED_PAIR = "published_image_and_signature"
PUBLISHED_ARCHIVE = "published_image_and_signature_zip"
CHUNK = 1024**2
SUFFIXES = (("", 512 * CHUNK), (".manifest.json", CHUNK), (".sig", 64),
            (".runtime-image.json", 4096), (".runtime-image.sig", 64))
PAIR_SUFFIXES = tuple(row for row in SUFFIXES if row[0] in ("", ".sig"))
META = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
        "st_size", "st_mtime_ns", "st_ctime_ns")


class CopyError(ValueError):
    """First copy failure plus an honest ordinary-publication outcome."""
    def __init__(self, message, outcome):
        super().__init__(message)
        self.outcome = outcome


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _metadata(value):
    return [getattr(value, name) for name in META]


def _directory_id(value):
    return [value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid]


def _encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def _backend_available():
    return (os.name == "posix" and hasattr(os, "O_PATH") and hasattr(os, "O_NOFOLLOW")
            and hasattr(os, "O_DIRECTORY") and hasattr(os, "pread") and hasattr(os, "fchmod")
            and all(value in os.supports_dir_fd for value in (os.open, os.mkdir, os.stat))
            and os.listdir in os.supports_fd)


def _require_backend():
    _need(_backend_available(),
          "Exact signed-media copying needs the Linux anchored-file backend. "
          "Use Linux preparation, or validate/install the original image in place with "
          "`dcent sdcard install --board-target <exact-target> --payload <image-file> "
          "--release-version <expected-version> --release-channel <beta-or-stable> --dry-run`.")


def _canonical(path):
    path = Path(path).absolute()
    _need(path == path.resolve(), "Direct canonical copy paths required")
    return path


def _close_fds(fds):
    errors = []
    while fds:
        fd = fds.pop()
        try:
            os.close(fd)
        except OSError as error:
            errors.append(dict(fd=fd, error=repr(error)))
    if errors:
        raise CopyError("All descriptor closes attempted; some failed", {"all_close_attempted": True, "close_errors": errors})


@contextmanager
def _resources():
    items, primary = [], None
    try:
        yield items
    except BaseException as error:
        primary = error
        raise
    finally:
        errors = []
        for item in reversed(items):
            try:
                item.close()
            except BaseException as error:
                errors.append(dict(kind=type(item).__name__, path=str(getattr(item, 'path', '')),
                                   error=repr(error), details=error.outcome if isinstance(error, CopyError) else None))
        if errors:
            raise CopyError("All copy resource closes attempted; some failed",
                            {"primary_error": repr(primary), "all_resource_close_attempted": True, "close_errors": errors}) from primary


class _Directory:
    def __init__(self, path, *, parent=None):
        self.path, self.parent, self.fds = _canonical(path), parent, []
        try:
            if parent is None:
                before = self.path.lstat()
                _need(stat.S_ISDIR(before.st_mode), "Direct existing directory required")
                self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            else:
                parent.check()
                _need(self.path.parent == parent.path, "Output must be an immediate child of the held parent")
                before = os.stat(self.path.name, dir_fd=parent.fd, follow_symlinks=False)
                _need(stat.S_ISDIR(before.st_mode) and before.st_uid == os.geteuid() and
                      not before.st_mode & 0o077, "Owned private direct output directory required")
                self.fd = os.open(self.path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=parent.fd)
            self.fds.append(self.fd)
            self.identity = _directory_id(before)
            _need(_directory_id(os.fstat(self.fd)) == self.identity, "Directory changed while opening")
            self.check()
        except BaseException as primary:
            try:
                _close_fds(self.fds)
            except BaseException as cleanup:
                raise CopyError("Acquisition failed; all acquired descriptor closes attempted",
                                {"primary_error": repr(primary), "close_error": repr(cleanup),
                                 "close_details": cleanup.outcome if isinstance(cleanup, CopyError) else None}) from primary
            raise

    def check(self):
        if self.parent is not None:
            self.parent.check()
            named = os.stat(self.path.name, dir_fd=self.parent.fd, follow_symlinks=False)
        else:
            _need(self.path == self.path.resolve(), "Directory ancestor changed")
            named = self.path.lstat()
        _need(stat.S_ISDIR(named.st_mode) and _directory_id(named) == self.identity and
              _directory_id(os.fstat(self.fd)) == self.identity, "Named directory identity changed")

    def close(self):
        _close_fds(self.fds)


class _File:
    """Retain separately measured named-lstat and held-fstat metadata rows."""
    def __init__(self, directory, name, maximum):
        self.directory, self.name, self.maximum, self.fds = directory, name, maximum, []
        self.path = directory.path / name
        try:
            directory.check()
            before = _regular(self.path, maximum)
            reference = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory.fd)
            self.fds.append(reference)
            qualified = os.fstat(reference)
            _need(stat.S_ISREG(qualified.st_mode) and qualified.st_nlink == 1 and
                  0 < qualified.st_size <= maximum and os.path.samestat(before, qualified) and
                  before.st_size == qualified.st_size and before.st_mtime_ns == qualified.st_mtime_ns,
                  "Ordinary input changed before readable open")
            self.fd = os.open('/proc/self/fd/' + str(reference), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            self.fds.append(self.fd)
            opened = os.fstat(self.fd)
            _need(_metadata(opened) == _metadata(qualified), "Held ordinary inode changed on readable reopen")
            self.named_metadata, self.held_metadata = _metadata(before), _metadata(opened)
            self.size = opened.st_size
            self.sha = self.hash()
            self._identity()
        except BaseException as primary:
            try:
                _close_fds(self.fds)
            except BaseException as cleanup:
                raise CopyError("Acquisition failed; all acquired descriptor closes attempted",
                                {"primary_error": repr(primary), "close_error": repr(cleanup),
                                 "close_details": cleanup.outcome if isinstance(cleanup, CopyError) else None}) from primary
            raise

    def chunks(self, start=0, stop=None):
        stop = self.size if stop is None else stop
        _need(0 <= start <= stop <= self.size, "Ordinary media read range is out of bounds")
        for offset in range(start, stop, CHUNK):
            expected = min(CHUNK, stop - offset)
            raw = os.pread(self.fd, expected, offset)
            _need(len(raw) == expected, "Short ordinary media input")
            yield raw
        if stop == self.size:
            _need(os.pread(self.fd, 1, self.size) == b"", "Ordinary media input grew")

    def hash(self):
        digest = hashlib.sha256()
        for raw in self.chunks():
            digest.update(raw)
        return digest.hexdigest()

    def _identity(self):
        self.directory.check()
        named = os.stat(self.name, dir_fd=self.directory.fd, follow_symlinks=False)
        _need(_metadata(named) == self.named_metadata and
              _metadata(os.fstat(self.fd)) == self.held_metadata, "Ordinary media named/FD identity changed")

    def check(self):
        self._identity()
        _need(self.hash() == self.sha, "Full ordinary media content changed")
        self._identity()

    def row(self):
        return dict(name=self.name, path=str(self.path), bytes=self.size, sha256=self.sha,
                    named_metadata=self.named_metadata, held_metadata=self.held_metadata)

    def close(self):
        _close_fds(self.fds)


def _bundle(image, resources, directory=None, *, published_pair=False):
    if directory is None:
        directory = _Directory(image.parent)
        resources.append(directory)
    _need(directory.path == image.parent, "Bundle differs from held directory")
    files = []
    for suffix, maximum in PAIR_SUFFIXES if published_pair else SUFFIXES:
        item = _File(directory, image.name + suffix, maximum)
        resources.append(item)  # Register before any later premise can refuse.
        if suffix in ('.sig', '.runtime-image.sig'):
            _need(item.size == 64, "Exact 64-byte current-media signature required")
        files.append(item)
    return files


def _pins(files):
    return [dict(name=item.name, bytes=item.size, sha256=item.sha) for item in files]


def _authenticate(image, target, version, channel, *, published_pair=False):
    from . import current_sd_install
    report = current_sd_install.inspect_current_sd_install(
        image, target, version=version, channel=channel,
        discover_version=published_pair or version is None)
    if published_pair:
        _need(report and report.get("state") == current_sd_install.SIGNED_NATIVE_PAIR_STATE,
              "Published pair changed during authentication")
        return dict(report, source_format=PUBLISHED_PAIR)
    _need(report is not None and report.get("state") != current_sd_install.SIGNED_NATIVE_PAIR_STATE,
          "Recognized current media changed schema during authentication")
    return report


def _capture_pristine_release(image, target, version, channel, resources, *, non_pristine_error):
    """Hold a full bundle or authenticate the exact captured published pair."""
    from . import current_sd_install as install
    from . import current_sd_update as media

    directory = _Directory(image.parent)
    resources.append(directory)
    if is_native_pair_zip(image):
        archive = _File(directory, image.name, MAX_NATIVE_ZIP_BYTES)
        resources.append(archive)
        member, source, outer, _ = decode_native_pair_zip(
            b"".join(archive.chunks()), expected_sha256=archive.sha)
        checked, companions = install._verify_published_snapshot(
            image.with_name(member), target, version, channel, install._trusted_key(),
            source, outer, project_companions=True)
        checked.update(image_path=str(image), source_format=PUBLISHED_ARCHIVE,
                       source_archive={**archive.row(), "image_member": member})
        return [archive], source, companions, checked
    published_pair = install._published_pair(image, target, channel, names=set(os.listdir(directory.fd)))
    files = _bundle(image, resources, directory, published_pair=published_pair)
    if published_pair:
        source = b"".join(files[0].chunks())
        outer = b"".join(files[1].chunks())
        _need(media.pin(outer)["sha256"] == files[1].sha, "Captured signature differs from held release source")
        checked, companions = install._verify_published_snapshot(
            image, target, version, channel, install._trusted_key(), source, outer, project_companions=True)
        checked["source_format"] = PUBLISHED_PAIR
    else:
        checked = _authenticate(image, target, version, channel)
        _need(checked["schema"] in (media.current_native_release.SCHEMA, media.bm1396_sd_media.SCHEMA),
              non_pristine_error)
        source = b"".join(files[0].chunks())
        companions = {suffix: b"".join(item.chunks())
                      for (suffix, _maximum), item in zip(SUFFIXES[1:], files[1:])}
    _need(checked["image_path"] == str(image) and checked["image_sha256"] == files[0].sha
          and checked["image_bytes"] == len(source), "Authenticated image differs from held release source")
    return files, source, companions, checked


def source_image_name(report):
    if report.get("source_format") == PUBLISHED_ARCHIVE:
        return report["source_archive"]["image_member"]
    return Path(report["image_path"]).name


def _check_release_inputs(files, other_files, report):
    for item in files + other_files:
        item.check()
    if report.get("source_format") == PUBLISHED_PAIR:
        from . import current_sd_install as install

        image = files[0]
        names = set(os.listdir(image.directory.fd))
        _need(install._published_pair(image.path, report["board_target"], report["channel"], names=names),
              "Published SD pair changed during preparation")
    if report.get("source_format") == PUBLISHED_ARCHIVE:
        observed = {**files[0].row(), "image_member": source_image_name(report)}
        _need(observed == report["source_archive"], "Published SD ZIP custody changed during preparation")


def _archive_copy_plan(report, raw, outer):
    from .current_sd_install import _published_startup_advisory

    member = source_image_name(report)
    report = _published_startup_advisory(dict(report))
    output_report = dict(report, source_format=PUBLISHED_PAIR)
    del output_report["source_archive"]
    bodies = ((member, raw), (member + ".sig", outer))
    members = [{"name": name, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
               for name, body in bodies]
    return dict(report, copy_profile=COPY_PROFILE, operation="prepare", current_image=None,
                copy_files=members, copy_source_report=output_report)


def inspect_for_copy(path, target, *, version, channel="beta"):
    """Authenticate the original bundle or published pair with its files held."""
    from . import current_sd_install
    from . import current_sd_update
    image, published_pair = current_sd_install.select_current_sd_input(
        path, target, version=version, channel=channel, allow_published=True,
        discover_version=version is None)
    if image is None:
        return None
    if is_native_pair_zip(image):
        _require_backend()
        image = _canonical(image)
        with _resources() as resources:
            files, source, companions, report = _capture_pristine_release(
                image, target, version, channel, resources, non_pristine_error="Original signed native ZIP required")
            _check_release_inputs(files, [], report)
            return _archive_copy_plan(report, source, companions[".sig"])
    if not published_pair and current_sd_install._manifest_document(image).get("schema") in (
            current_sd_update.SCHEMA, current_sd_update.PRESERVED_SCHEMA):
        raise ValueError("Install this prepared retained-data image directly; choose the original signed release for a fresh recovery copy")
    _require_backend()
    image = _canonical(image)
    with _resources() as resources:
        files = _bundle(image, resources, published_pair=published_pair)
        report = _authenticate(image, target, version, channel, published_pair=published_pair)
        _check_release_inputs(files, [], report)
        _need(report['image_path'] == str(image) and report['image_sha256'] == files[0].sha and
              report['image_bytes'] == files[0].size, "Reader image differs from held copy source")
        result = dict(report, copy_profile=COPY_PROFILE, operation="prepare", current_image=None,
                      copy_files=[item.row() for item in files], copy_source_report=report)
    return result


def _receipt(expected):
    receipt = dict(schema=COPY_PROFILE, state="byte_exact_signed_media_copy_verified",
                   board_target=expected['board_target'], version=expected['version'], channel=expected['channel'],
                   source_plan_sha256=hashlib.sha256(_encoded(expected)).hexdigest(),
                   files=[{key: value[key] for key in ('name', 'bytes', 'sha256')} for value in expected['copy_files']],
                   release_files_rewritten=False, device_contact="none")
    if expected.get("source_format") == PUBLISHED_ARCHIVE:
        receipt["source_archive"] = expected["source_archive"]
    return receipt


def _check_expected(expected):
    required = {"copy_profile", "operation", "current_image", "image_path", "image_sha256", "image_bytes",
                "board_target", "version", "channel", "copy_files", "copy_source_report"}
    _need(isinstance(expected, dict) and required <= set(expected) and
          expected.get('copy_profile') == COPY_PROFILE and expected.get('operation') == 'prepare' and
          expected.get('current_image') is None, "Exact reviewed signed-current copy plan required")
    source_format = expected.get("source_format")
    archive = source_format == PUBLISHED_ARCHIVE
    suffixes = PAIR_SUFFIXES if source_format in (PUBLISHED_PAIR, PUBLISHED_ARCHIVE) else SUFFIXES
    _need(isinstance(expected['image_path'], str) and isinstance(expected['copy_source_report'], dict) and
          source_format in (None, PUBLISHED_PAIR, PUBLISHED_ARCHIVE) and
          expected['copy_source_report'].get("source_format") == (PUBLISHED_PAIR if archive else source_format) and
          isinstance(expected['copy_files'], list) and len(expected['copy_files']) == len(suffixes),
          "Exact reviewed copy file table required")
    image = Path(expected['image_path'])
    _need(image.is_absolute(), "Absolute reviewed image path required")
    if archive:
        transport = expected.get("source_archive")
        _need(isinstance(transport, dict) and transport.get("path") == str(image) and
              isinstance(transport.get("image_member"), str) and transport["image_member"].endswith(".img") and
              not any(char in transport["image_member"] for char in "/\\:"),
              "Exact reviewed ZIP custody and image member required")
        image = image.with_name(transport["image_member"])
    for row, (suffix, maximum) in zip(expected['copy_files'], suffixes):
        _need(isinstance(row, dict) and {"name", "bytes", "sha256"} <= set(row),
              "Complete reviewed copy row required")
        _need(row['name'] == image.name + suffix and
              type(row['bytes']) is int and 0 < row['bytes'] <= maximum and
              isinstance(row['sha256'], str) and len(row['sha256']) == 64 and
              all(char in '0123456789abcdef' for char in row['sha256']), "Invalid reviewed copy content pin")
        if not archive:
            _need(row.get('path') == str(image) + suffix, "Exact reviewed ordinary-file path required")
            for key in ('named_metadata', 'held_metadata'):
                metadata = row.get(key)
                _need(isinstance(metadata, list) and len(metadata) == 9 and
                      all(type(value) is int for value in metadata), "Typed ordinary metadata row required")
    _need(expected['image_sha256'] == expected['copy_files'][0]['sha256'] and
          expected['image_bytes'] == expected['copy_files'][0]['bytes'], "Reviewed image pin mismatch")
    return image


def _verify_held(expected, directory, files, *, receipt_required, resources,
                 existing_receipt_prefix=False):
    source = _check_expected(expected)
    output = directory.path
    wanted_names = {entry['name'] for entry in expected['copy_files']}
    receipt_name = source.name + '.copy.json'
    if receipt_required or existing_receipt_prefix:
        wanted_names.add(receipt_name)
    _need(set(os.listdir(directory.fd)) == wanted_names, "Exact current-copy output namespace required")
    _need(_pins(files) == _receipt(expected)['files'], "Copied release bytes differ from the reviewed source")
    observed = _authenticate(output / source.name, expected['board_target'], expected['version'], expected['channel'],
                             published_pair=expected.get('source_format') in (PUBLISHED_PAIR, PUBLISHED_ARCHIVE))
    wanted = dict(expected['copy_source_report'], image_path=str(output / source.name))
    if 'manifest_path' in wanted:
        wanted['manifest_path'] = str(output / (source.name + '.manifest.json'))
    _need(observed == wanted, "Authenticated copied identity differs from selected source")
    for item in files:
        item.check()
    if receipt_required:
        receipt = _File(directory, receipt_name, CHUNK)
        resources.append(receipt)
        _need(b''.join(receipt.chunks()) == _encoded(_receipt(expected)), "Local copy receipt differs")
        receipt.check()
    directory.check()
    _need(set(os.listdir(directory.fd)) == wanted_names, "Copy output namespace changed during authentication/readback")
    return observed


def verify_copy(expected, result):
    """Authenticate exact output bytes; this cannot prove earlier fsync success."""
    source = _check_expected(expected)
    output = _canonical(result['output_directory'])
    _need(result['output_image'] == str(output / source.name) and
          result['preparation_receipt'] == str(output / (source.name + '.copy.json')),
          "Copied output paths differ from selected basename")
    _require_backend()
    with _resources() as resources:
        directory = _Directory(output)
        resources.append(directory)
        files = _bundle(output / source.name, resources, directory,
                        published_pair=expected.get('source_format') in (PUBLISHED_PAIR, PUBLISHED_ARCHIVE))
        observed = _verify_held(expected, directory, files, receipt_required=True, resources=resources)
    return observed


def _write(directory, name, chunks):
    directory.check()
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory.fd)
    primary = None
    try:
        os.fchmod(fd, 0o600)
        opened = os.fstat(fd)
        _need(stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1, "Exclusive ordinary copy output required")
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            write_sparse_chunks(stream, chunks)
            stream.flush()
            os.fsync(fd)
        named = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
        _need(os.path.samestat(opened, named) and named.st_nlink == 1, "Named copied output inode changed")
        directory.check()
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            os.close(fd)
        except OSError as error:
            raise CopyError("Output close failed", {"primary_error": repr(primary), "fd": fd,
                                                   "close_error": repr(error)}) from primary


def _bytes_chunks(body, start=0, stop=None):
    view = memoryview(body)
    stop = len(view) if stop is None else stop
    for offset in range(start, stop, CHUNK):
        yield view[offset:min(stop, offset + CHUNK)]


def _verified_existing_prefix(directory, name, size, digest, chunks):
    directory.check()
    before = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
    _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.geteuid()
          and not before.st_mode & 0o077 and before.st_size <= size,
          f"Existing {name} must be an owned private regular file within the authenticated size")
    if before.st_size:
        with _resources() as resources:
            prefix = _File(directory, name, size)
            resources.append(prefix)
            _need(prefix.named_metadata == _metadata(before), f"Existing {name} changed during prefix verification")
            if prefix.size < size:
                expected = hashlib.sha256()
                for chunk in chunks(0, prefix.size):
                    expected.update(chunk)
                digest = expected.hexdigest()
            _need(prefix.sha == digest, f"Existing {name} differs from the authenticated prefix")
            prefix._identity()
    return before


def _append_existing_prefix(directory, name, chunks, before, *, sparse=False):
    directory.check()
    reference = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory.fd)
    fds = [reference]
    try:
        expected = _metadata(before)
        _need(_metadata(os.fstat(reference)) == expected, f"Existing {name} changed before resume")
        flags = os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC
        if not sparse:
            flags |= os.O_APPEND
        fd = os.open(f"/proc/self/fd/{reference}", flags)
        fds.append(fd)
        with os.fdopen(fd, "wb" if sparse else "ab", closefd=False) as stream:
            named = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
            _need(_metadata(named) == _metadata(os.fstat(stream.fileno())) == expected,
                  f"Existing {name} changed before append")
            if sparse:
                write_sparse_chunks(stream, chunks(before.st_size), start=before.st_size)
            else:
                for chunk in chunks(before.st_size):
                    _need(stream.write(chunk) == len(chunk), f"Short resume write for {name}")
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        _close_fds(fds)


def _lock_copy_directory(directory):
    import fcntl

    try:
        fcntl.flock(directory.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        raise ValueError("Signed-current copy directory is already in use") from error


def _complete_copy_file(directory, name, size, chunks, prefix, *, sparse_resume=False):
    if prefix is None:
        _write(directory, name, chunks())
    elif prefix.st_size < size:
        if sparse_resume:
            _append_existing_prefix(directory, name, chunks, prefix, sparse=True)
        else:
            _append_existing_prefix(directory, name, chunks, prefix)


def _sync_resumed_files(files, prefixes):
    for item in files:
        if item.name in prefixes:
            _need(os.path.samestat(os.fstat(item.fd), prefixes[item.name]),
                  f"Existing {item.name} changed inode during resume")
        os.fsync(item.fd)


def validate_resume_pin(resume, image_sha256):
    if not resume:
        _need(image_sha256 is None, "An expected image SHA-256 is used only with --resume")
        return None
    _need(isinstance(image_sha256, str) and len(image_sha256) == 64
          and all(char in "0123456789abcdefABCDEF" for char in image_sha256),
          "An independently recorded image SHA-256 is required for resume")
    return image_sha256.lower()


def copy_current_sd_media(path, target, *, output, version, channel, expected,
                          resume=False, expected_image_sha256=None):
    """Two reader calls: one fresh source admission and one complete output readback."""
    outcome = dict(accepted=False, requested_output=str(output), output_created=False, release_files_synced=0,
                   receipt_synced=False, directory_fsync_completed=False, parent_fsync_completed=False)
    try:
        _require_backend()
        image_pin = validate_resume_pin(resume, expected_image_sha256)
        _need(inspect_for_copy(path, target, version=version, channel=channel) == expected,
              "Current signed source changed since review")
        image = _check_expected(expected)
        if resume:
            _need(expected["image_sha256"] == image_pin,
                  "Authenticated image SHA-256 differs from the supplied pin")
        output = _canonical(output)
        _need(output != image.parent and image.parent not in output.parents,
              "Copy output must be outside the original image folder")
        with _resources() as resources:
            source_format = expected.get('source_format')
            published_pair = source_format in (PUBLISHED_PAIR, PUBLISHED_ARCHIVE)
            if source_format == PUBLISHED_ARCHIVE:
                source_files, raw, companions, held = _capture_pristine_release(
                    Path(expected["image_path"]), target, version, channel, resources,
                    non_pristine_error="Original signed native ZIP required")
                _need(_archive_copy_plan(held, raw, companions[".sig"]) == expected, "Held ZIP changed before copy")
                copy_sources = {image.name: partial(_bytes_chunks, raw),
                                image.name + ".sig": partial(_bytes_chunks, companions[".sig"])}
            else:
                source_files = _bundle(image, resources, published_pair=published_pair)
                _need([item.row() for item in source_files] == expected['copy_files'], "Held source changed before copy")
                copy_sources = {item.name: item.chunks for item in source_files}
            parent = _Directory(output.parent)
            resources.append(parent)
            parent_stat = os.fstat(parent.fd)
            _need(parent_stat.st_uid == os.geteuid() and not parent_stat.st_mode & 0o022,
                  "Choose an owned output parent without group or world write permission")
            parent.check()
            if not resume:
                os.mkdir(output.name, 0o700, dir_fd=parent.fd)
                outcome['output_created'] = True  # Record claim before a subsequent directory open can fail.
            directory = _Directory(output, parent=parent)
            resources.append(directory)
            _lock_copy_directory(directory)
            receipt_name = image.name + '.copy.json'
            receipt_body = _encoded(_receipt(expected))
            receipt_chunks = partial(_bytes_chunks, receipt_body)
            prefixes = {}
            if resume:
                outcome["existing_output_reused"] = True
                known = {row["name"]: (row["bytes"], row["sha256"], copy_sources[row["name"]])
                         for row in expected["copy_files"]}
                known[receipt_name] = (len(receipt_body), hashlib.sha256(receipt_body).hexdigest(), receipt_chunks)
                existing = set(os.listdir(directory.fd))
                _need(existing <= known.keys(), "Unexpected existing signed-current copy filenames")
                prefixes = {name: _verified_existing_prefix(directory, name, *known[name])
                            for name in sorted(existing)}
                outcome["retained_prefix_bytes"] = {name: prefix.st_size for name, prefix in prefixes.items()}
            for row in expected["copy_files"]:
                name = row["name"]
                _complete_copy_file(directory, name, row["bytes"], copy_sources[name], prefixes.get(name))
                if not resume:
                    outcome['release_files_synced'] += 1
            copied_files = _bundle(output / image.name, resources, directory, published_pair=published_pair)
            if resume:
                _sync_resumed_files(copied_files, prefixes)
                outcome['release_files_synced'] = len(copied_files)
            observed = _verify_held(expected, directory, copied_files, receipt_required=False,
                                    resources=resources, existing_receipt_prefix=receipt_name in prefixes)
            _check_release_inputs(source_files, [], expected)
            _complete_copy_file(directory, receipt_name, len(receipt_body), receipt_chunks, prefixes.get(receipt_name))
            receipt_file = _File(directory, receipt_name, CHUNK)
            resources.append(receipt_file)
            if resume:
                _sync_resumed_files([receipt_file], prefixes)
            outcome['receipt_synced'] = True
            os.fsync(directory.fd)
            outcome['directory_fsync_completed'] = True
            os.fsync(parent.fd)
            outcome['parent_fsync_completed'] = True
            directory.check()
            _check_release_inputs(source_files, copied_files, expected)
            receipt_file.check()
            _need(b''.join(receipt_file.chunks()) == receipt_body, "Local receipt changed before completion")
            _need(set(os.listdir(directory.fd)) == set(copy_sources) | {receipt_name},
                  "Copy output namespace changed before completion")
            result = dict(state="signed_current_media_copy_resumed" if resume else "signed_current_media_copy_prepared",
                          output_directory=str(output),
                          output_image=str(output / image.name), output_image_sha256=expected['image_sha256'],
                          preparation_receipt=str(output / receipt_name), inspection=observed)
            if source_format == PUBLISHED_ARCHIVE:
                result["source_archive"] = expected["source_archive"]
        outcome['all_source_and_output_close_attempted'] = True
        outcome['accepted'] = True
        result['publication'] = outcome
        return result
    except BaseException as error:
        outcome['primary_error'] = repr(error)
        if isinstance(error, CopyError):
            outcome['failure_details'] = error.outcome
        outcome['partial_output_preserved'] = outcome['output_created'] or outcome.get('existing_output_reused', False)
        message = "Signed-current copy failed: " + str(error)
        if outcome['output_created']:
            message += ". Partial output retained at " + str(output) + "; preparation did not complete."
        raise CopyError(message, outcome) from error
