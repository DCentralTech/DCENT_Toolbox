# SPDX-License-Identifier: GPL-3.0-only
"""Bounded transport for one published native SD image and its signature."""

from contextlib import contextmanager
import hashlib
import io
from pathlib import Path
import stat
import struct
import tempfile
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
import zlib

from .native_sd_image import read_regular_snapshot
from .sdcard_writer import _analysis_artifact_refusal

MAX_NATIVE_IMAGE_BYTES = 512 * 1024**2
MAX_NATIVE_ZIP_BYTES = MAX_NATIVE_IMAGE_BYTES + 1024**2
MAX_DIRECTORY_BYTES = 64 * 1024
ZIP_END_RECORD = struct.Struct("<4s4H2IH")
ZIP_END_MAGIC = b"PK\x05\x06"


class NativeSdArchiveError(ValueError):
    """The ZIP could not provide the exact signed native pair."""


def _check_directory_bound(raw, label, *, expected_members=2):
    # Bound the central directory before ZipFile constructs its member list.
    # The small inventory below the payload ceiling fits the standard ZIP directory.
    end = raw.rfind(ZIP_END_MAGIC, max(0, len(raw) - ZIP_END_RECORD.size - 65535))
    if end < 0 or len(raw) - end < ZIP_END_RECORD.size:
        raise ValueError(f"{label} has no complete directory")
    _, disk, start_disk, count, total, size, offset, comment = ZIP_END_RECORD.unpack_from(raw, end)
    if disk or start_disk or count != total or total != expected_members:
        count_name = {2: "two", 3: "three"}.get(expected_members, str(expected_members))
        raise ValueError(f"{label} must contain exactly {count_name} members on one disk")
    if size > MAX_DIRECTORY_BYTES or offset + size != end or end + ZIP_END_RECORD.size + comment != len(raw):
        raise ValueError(f"{label} directory exceeds its bounds or differs from the archive")


def _check_regular_member(info, label):
    name = info.filename
    if (
        not name
        or name != info.orig_filename
        or any(c in name for c in "/\\:")
        or any(ord(c) < 32 for c in name)
        or info.is_dir()
        or info.external_attr & 0x10
        or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG)
        or info.flag_bits & 1
        or info.compress_type not in (ZIP_STORED, ZIP_DEFLATED)
    ):
        raise ValueError(f"{label} members must be plain regular files")


def is_native_pair_zip(path):
    return path.suffix.lower() == ".zip" and not path.is_dir()


def read_native_pair_zip(path, *, expected_sha256=None):
    """Read a flat image/signature pair from an exact regular-file snapshot."""
    try:
        packed = read_regular_snapshot(path, MAX_NATIVE_ZIP_BYTES, label="native SD ZIP")
    except (OSError, ValueError) as error:
        raise NativeSdArchiveError(f"Cannot read native SD ZIP: {error}") from error
    return decode_native_pair_zip(packed, expected_sha256=expected_sha256)


def decode_native_pair_zip(packed, *, expected_sha256=None):
    """Decode one bounded archive snapshot, including one held by the publisher."""
    try:
        return decode_signed_pair_zip(
            packed, label="Native SD ZIP", suffix=".img", max_payload_bytes=MAX_NATIVE_IMAGE_BYTES,
            max_zip_bytes=MAX_NATIVE_ZIP_BYTES, expected_sha256=expected_sha256,
        )
    except ValueError as error:
        raise NativeSdArchiveError(str(error)) from error


def decode_signed_pair_zip(packed, *, label, suffix, max_payload_bytes, max_zip_bytes, expected_sha256=None):
    """Decode a bounded, flat ZIP containing one payload and its raw signature."""
    try:
        if not 0 < len(packed) <= max_zip_bytes:
            raise ValueError(f"{label} exceeds its input bound")
        digest = hashlib.sha256(packed).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise ValueError(f"{label} changed since authentication")
        _check_directory_bound(packed, label)
        with ZipFile(io.BytesIO(packed)) as archive:
            infos = archive.infolist()
            members = {info.filename: info for info in infos}
            if len(infos) != 2 or len(members) != 2:
                raise ValueError(f"{label} must contain exactly two distinct members")
            for info in infos:
                _check_regular_member(info, label)
            payloads = [name for name in members if name.endswith(suffix)]
            if len(payloads) != 1:
                raise ValueError(f"{label} requires one {suffix} file")
            name = payloads[0]
            signature = members.get(name + ".sig")
            if signature is None or signature.file_size != 64:
                raise ValueError(f"{label} requires the matching 64-byte {suffix} signature")
            body = members[name]
            if not 0 < body.file_size <= max_payload_bytes:
                raise ValueError(f"{label} payload exceeds its decompression bound")
            with archive.open(signature) as member:
                outer = member.read(signature.file_size + 1)
            with archive.open(body) as member:
                raw = member.read(body.file_size + 1)
            if len(outer) != signature.file_size or len(raw) != body.file_size:
                raise ValueError(f"{label} member length changed during decoding")
            return name, raw, outer, digest
    except (BadZipFile, EOFError, OSError, RuntimeError, zlib.error) as error:
        raise ValueError(f"Cannot read {label}: {error}") from error


@contextmanager
def native_pair_write_source(path, report):
    """Hold a private, hash-bound raw image while the existing writer runs."""
    archive = report.get("source_archive")
    if archive is None:
        yield path
        return
    refusal = _analysis_artifact_refusal(path)
    if refusal:
        raise NativeSdArchiveError(refusal)
    _, raw, _, _ = read_native_pair_zip(path, expected_sha256=archive["sha256"])
    if hashlib.sha256(raw).hexdigest() != report["image_sha256"]:
        raise NativeSdArchiveError("Native SD ZIP image differs from authenticated bytes")
    try:
        temporary = tempfile.TemporaryDirectory(prefix="dcent-native-sd-")
    except OSError as error:
        raise NativeSdArchiveError(f"Cannot prepare a private native SD image: {error}") from error
    with temporary as directory:
        image = Path(directory) / "native.img"
        try:
            image.write_bytes(raw)
        except OSError as error:
            raise NativeSdArchiveError(f"Cannot stage the signed native SD image: {error}") from error
        del raw
        yield image
