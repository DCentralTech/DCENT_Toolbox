# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact, read-only Android boot geometry for four held S21-generation BMUs.

The incumbent :mod:`held_s21_plus_generation_bmu_evidence` contract already
pins the outer single-BMU containers, their code-9 members, and their failed
root-chain state.  This module adds only the previously opaque member's inner
geometry.  It does not reinterpret the filename as authenticated identity or
transfer the unrelated ``AMLSECU!``-at-offset-zero RSA/AES grammar from
``dcent_toolbox.bmu.decrypt_s21``.

The inspected members start with ``ANDROID!``.  A second ``AMLSECU!`` byte
sequence occurs at member offset ``0x400`` inside the 2048-byte Android header
page.  Its following values are exposed as raw fields only.  They do not prove
a cipher, key, authentication scheme, controller, model, hashboard, transport,
install route, or executable payload.

Only exact local files are admitted.  Inspection reads a regular, single-link,
non-reparse file of the pinned size through one descriptor, consumes exactly
that many bytes in bounded chunks, probes one byte for concurrent growth, and
requires stable descriptor identity and metadata.  No writer, payload decoder,
decryption routine, network/process surface, device path, or runtime selector
is provided.
"""

from __future__ import annotations

import hashlib
import os
import stat
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Sequence, Tuple

ANDROID_MAGIC = b"ANDROID!"
RAW_STAMP_MAGIC = b"AMLSECU!"
ANDROID_HEADER_PAGE_BYTES = 2_048
RAW_STAMP_OFFSET = 0x400
MAX_COMPONENT_BYTES = 32 * 1_024 * 1_024
MAX_OUTER_BYTES = 32 * 1_024 * 1_024
READ_CHUNK_BYTES = 1 * 1_024 * 1_024


class HeldS21AndroidBootEvidenceError(ValueError):
    """An exact artifact or bounded legacy-Android layout check failed."""


@dataclass(frozen=True)
class HeldS21AndroidBootProfile:
    """Detached public description of one exact held file/member pair."""

    profile_id: str
    relative_path: str
    marketing_label: str
    outer_size_bytes: int
    outer_sha256: str
    component_offset: int
    component_size_bytes: int
    component_sha256: str


@dataclass(frozen=True)
class AndroidBootSegmentDigest:
    """One decoded, page-aligned byte range and its exact digest."""

    name: str
    offset: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class LegacyAndroidBootLayout:
    """Pure structural decode of an Android-header/code-9 byte string.

    This type is not an authenticity receipt.  Direct construction and the
    pure decoder never confer evidence or action authority.
    """

    component_size_bytes: int
    component_sha256: str
    header_page_sha256: str
    kernel_load_address: int
    ramdisk_load_address: int
    second_load_address: int
    tags_address: int
    page_size_bytes: int
    raw_header_u32_0x28: int
    raw_header_u32_0x2c: int
    name_raw_hex: str
    cmdline: str
    android_id_raw_hex: str
    conventional_v0_id_sha1_candidate: str
    conventional_v0_id_matches_raw_field: bool
    raw_stamp_offset: int
    raw_stamp_u32_0x408: int
    raw_stamp_u32_0x40c: int
    raw_stamp_ascii16: str
    raw_stamp_words_0x420: Tuple[int, ...]
    geometry_end_offset: int
    trailer_size_bytes: int
    segments: Tuple[AndroidBootSegmentDigest, ...]
    offset_zero_amlsecu_rsa_aes_grammar_applicable: bool = field(default=False, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    decryption_authority: bool = field(default=False, init=False)
    execution_authority: bool = field(default=False, init=False)


@dataclass(frozen=True)
class HeldS21AndroidBootProfileReceipt:
    """Fresh exact-artifact receipt for one held Android/code-9 member."""

    profile_id: str
    relative_path: str
    marketing_label: str
    marketing_label_provenance: str
    outer_size_bytes: int
    outer_sha256: str
    component_offset: int
    component_size_bytes: int
    component_sha256: str
    layout: LegacyAndroidBootLayout
    controller_association: str
    hashboard_association: str
    payload_transformation: str
    receipt_verified: bool = field(default=False, init=False)
    marketing_identity_authority: bool = field(default=False, init=False)
    controller_identity_authority: bool = field(default=False, init=False)
    hashboard_identity_authority: bool = field(default=False, init=False)
    authenticity_authority: bool = field(default=False, init=False)
    decryption_authority: bool = field(default=False, init=False)
    install_authority: bool = field(default=False, init=False)
    recovery_authority: bool = field(default=False, init=False)
    write_authority: bool = field(default=False, init=False)
    runtime_dispatch_authority: bool = field(default=False, init=False)


@dataclass(frozen=True)
class HeldS21AndroidBootEvidenceReceipt:
    """Fresh aggregate receipt for the four exact held artifacts."""

    source_root_label: str
    profiles: Tuple[HeldS21AndroidBootProfileReceipt, ...]
    proof_scope: str
    receipt_verified: bool = field(default=False, init=False)
    filesystem_mutation_authority: bool = field(default=False, init=False)
    device_contact_authority: bool = field(default=False, init=False)
    network_contact_authority: bool = field(default=False, init=False)
    process_execution_authority: bool = field(default=False, init=False)
    decryption_authority: bool = field(default=False, init=False)
    install_authority: bool = field(default=False, init=False)
    recovery_authority: bool = field(default=False, init=False)
    runtime_dispatch_authority: bool = field(default=False, init=False)


# Immutable primitive-only admission data.  The inspector closes over this
# value; the detached public dataclasses below are never consulted for trust.
# Tuple fields after the member pin are: header-page SHA, ramdisk size/hash,
# kernel hash, second hash, trailer hash, raw Android ID (20 non-zero bytes),
# conventional v0 three-component SHA-1 candidate, stamp ASCII16, and stamp
# word @0x424.  The candidate follows the AOSP v0 order: kernel bytes/size,
# ramdisk bytes/size, then second-stage bytes/size.  Header words 0x28/0x2c
# are retained as raw fields because this held dialect is not established.
_PRIVATE_PROFILE_PRIMITIVES = (
    (
        "held-fr-s21-plus",
        "FR-1.15(250422-S21+).bmu",
        "Antminer S21+",
        16_376_832,
        "d2a511bacb9ae8817706bd4ce9a2298b084f9d82b29495288e28b03cfa95a548",
        2_048,
        16_374_272,
        "240e0c72a523dd3c88dc9a41354236bfa6ecc35b4f84a9e2324743c90ef315ea",
        "92a4a9258428741d824ec41b4443f4b1c49f235a89e12a262f41fc421b860d0f",
        10_309_632,
        "363d31f2934c1565559b697f656328865a8f2cbad347807d039d7fc30ebe42df",
        "74ab5acfb91f42b0caef98ee0605cf2d45ff17f1865d08bfe7514919401270a9",
        "c3476b8f17ed92c1253c686cd27869f69381fb7bed85f70a55c7f251bd4cfb16",
        "6ee26be7cd4af5415fed9f3b8e312dd9ecb8e3688624bae5f1cf6f31582d01ba",
        "b477b7fbc1d3c6a087f8aa979306c33f07261041",
        "406022efd1918671c2ed2ad9328fd5ba6f0b87ca",
        "2025042215395616",
        0x005C00E3,
    ),
    (
        "held-fr-s21-plus-plus",
        "FR-1.6(260630-S21++).bmu",
        "Antminer S21++",
        17_071_104,
        "c0ab12a69d15de5cc4f1743d6aca946806f0a209e88ca660954e0440d02abfeb",
        2_048,
        17_068_544,
        "054853ab1fa68ad323ffff9c16f5617e9b1f61b279b7c2cc1d96c965f801f065",
        "a040b00f8c2cf01a46141370d27596b0d9289b7e02568b4cb6101325258062f3",
        11_003_904,
        "07b0979f1ae799ad12f13e12d155de3d78af08d74758bcd528ee6c78a423cfa8",
        "9747ae3aa258d54c2d264a27bce32943817409019da8f014d8ab980c033db0cd",
        "ae5ac1bce4244066cc07cd21ec5a8e27248f15e0e5887daec587167797b9ac0a",
        "71e96ab8001cebb46aee78adb1d8fca0afc57f7c507964a3a8d8dab5eff2af99",
        "caef6b8df4ff83d5f186cc80786e1eb1bd11232a",
        "2b4dc17ff9b422c8e716d2e895042d6e60aadf2a",
        "2026063014570652",
        0x005C0175,
    ),
    (
        "held-fr-s21-pro-plus",
        "FR-1.79(260630-S21-Pro+).bmu",
        "Antminer S21 Pro+",
        16_806_912,
        "8a524711e24bccca82166d5c064a182f84cdd9a3976b5693a660ce0aa9c9c168",
        2_048,
        16_804_352,
        "a5499bc1a7cbebab042f49ed138d0b0fbdb951e117993e9cd4242b6cb9697200",
        "083da00d07b290f820e362d796a016e054fdb01dcd4f507abbb0ae08a27f8e98",
        10_739_712,
        "c43914cfda270940fbd606e40cff0137c38fd735b803b8becb1a603c22f477d5",
        "dbecbd2438af468b18a7a258cd9b771247ae8996da60e5725f2c1df8e229dca6",
        "5c5ef70428c59c2ec2f86750f527059a59d9f6ca90ad448f88153be19961e010",
        "79c826594d36eba1201325b2ca2d1ee687843551770ab2c7649b9c4aefc6a434",
        "f0ab1ad22015203271c959e4ac6bb9e999d584e6",
        "a3af21dcc4f1cf7dfde56abe2d40e1d8eedc8098",
        "2026063017101232",
        0x005C0171,
    ),
    (
        "held-fr-s21-pro-reference",
        "FR-1.115(260709-S21-Pro).bmu",
        "Antminer S21 Pro",
        16_808_960,
        "cd5e09b883b857513910e9d3e7826cb3df12a825a487f6b92d9e975f207f8d6b",
        2_048,
        16_806_400,
        "92277ee42ac02018be8a3082ba042486f0c7bb0246044b9f09bd0824e09f1e7f",
        "17d0cbd3a8834786dc9b87dc9dd4011d522568321ed6cc3c3e343e1c2fda631f",
        10_741_760,
        "95cc04fa608ae979f4a2ad06a360742c8818925136cc095a144a7cef3de5f904",
        "78750a9cb49e4d4b5acbc550b865587d41287418d78c6c79a07109a7b53f7a98",
        "bb440dcc8d2f132352e2c06a7b6c01c4665cebb0ebff9451191d67338dbf8e3c",
        "57d82ea0156c85e43d399eeca8dfd2e7fd6f0e95a3320252043e4057877e3177",
        "435e770f625dfbf4083bd2c22384b2e5f0d0150f",
        "c33606f4a0f40ff27a583618b8cc79dbeb38f72f",
        "2026070910074612",
        0x005C016F,
    ),
)


def _public_profiles(
    _primitive_profiles: Sequence[Tuple[object, ...]] = _PRIVATE_PROFILE_PRIMITIVES,
    _profile_cls: type = HeldS21AndroidBootProfile,
    _tuple: Callable[..., tuple] = tuple,
) -> Tuple[HeldS21AndroidBootProfile, ...]:
    return _tuple(
        _profile_cls(
            profile_id=row[0],
            relative_path=row[1],
            marketing_label=row[2],
            outer_size_bytes=row[3],
            outer_sha256=row[4],
            component_offset=row[5],
            component_size_bytes=row[6],
            component_sha256=row[7],
        )
        for row in _primitive_profiles
    )


S21_ANDROID_BOOT_PROFILES = _public_profiles()


def _align(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment


def _safe_ascii(
    raw: bytes,
    label: str,
    _error_cls: type = HeldS21AndroidBootEvidenceError,
    _any: Callable[..., bool] = any,
    _ord: Callable[[str], int] = ord,
    _unicode_decode_error: type = UnicodeDecodeError,
) -> str:
    try:
        value = raw.decode("ascii")
    except _unicode_decode_error as exc:
        raise _error_cls(f"{label}: non-ASCII bytes") from exc
    if _any(_ord(char) < 0x20 or _ord(char) > 0x7E for char in value):
        raise _error_cls(f"{label}: control byte")
    return value


def decode_legacy_android_boot_component(
    blob: bytes,
    _android_magic: bytes = ANDROID_MAGIC,
    _raw_stamp_magic: bytes = RAW_STAMP_MAGIC,
    _header_page_bytes: int = ANDROID_HEADER_PAGE_BYTES,
    _raw_stamp_offset: int = RAW_STAMP_OFFSET,
    _max_component_bytes: int = MAX_COMPONENT_BYTES,
    _align_fn: Callable[[int, int], int] = _align,
    _ascii_fn: Callable[[bytes, str], str] = _safe_ascii,
    _segment_cls: type = AndroidBootSegmentDigest,
    _layout_cls: type = LegacyAndroidBootLayout,
    _error_cls: type = HeldS21AndroidBootEvidenceError,
    _sha256: Callable[..., object] = hashlib.sha256,
    _sha1: Callable[..., object] = hashlib.sha1,
    _unpack_from: Callable[..., Tuple[int, ...]] = struct.unpack_from,
    _pack: Callable[..., bytes] = struct.pack,
    _isinstance: Callable[..., bool] = isinstance,
    _bytes: Callable[..., bytes] = bytes,
    _bytearray: type = bytearray,
    _memoryview: type = memoryview,
    _len: Callable[..., int] = len,
    _tuple: Callable[..., tuple] = tuple,
    _type_error: type = TypeError,
) -> LegacyAndroidBootLayout:
    """Decode bounded Android boot geometry without granting authenticity.

    ``blob`` must contain the complete code-9 component.  The function is
    pure and materializes no segment bytes.  The ``AMLSECU!`` sequence at
    ``0x400`` is treated as a raw embedded stamp, not as the container magic
    expected at offset zero by :func:`dcent_toolbox.bmu.decrypt_s21.parse_amlsecu`.
    """
    if not _isinstance(blob, (_bytes, _bytearray, _memoryview)):
        raise _error_cls("component must be bytes-like")
    view = _memoryview(blob)
    if view.ndim != 1 or view.itemsize != 1:
        try:
            view = view.cast("B")
        except _type_error as exc:
            raise _error_cls("component must be a byte vector") from exc
    if not view.contiguous:
        raise _error_cls("component must be contiguous")
    size = _len(view)
    if size < _header_page_bytes:
        raise _error_cls("component is smaller than one header page")
    if size > _max_component_bytes:
        raise _error_cls("component exceeds the 32 MiB decode bound")
    if _bytes(view[0:8]) != _android_magic:
        raise _error_cls("ANDROID! magic mismatch at offset zero")

    (
        kernel_size,
        kernel_addr,
        ramdisk_size,
        ramdisk_addr,
        second_size,
        second_addr,
        tags_addr,
        page_size,
        raw_header_u32_0x28,
        raw_header_u32_0x2c,
    ) = _unpack_from("<10I", view, 8)
    if page_size < 512 or page_size > 65_536 or page_size & (page_size - 1):
        raise _error_cls("invalid Android page size")
    if page_size < 0x438:
        raise _error_cls("header page cannot contain the raw stamp window")
    if not kernel_size or not ramdisk_size or not second_size:
        raise _error_cls("held layout requires three non-empty segments")

    kernel_offset = page_size
    ramdisk_offset = kernel_offset + _align_fn(kernel_size, page_size)
    second_offset = ramdisk_offset + _align_fn(ramdisk_size, page_size)
    geometry_end = second_offset + _align_fn(second_size, page_size)
    if geometry_end > size:
        raise _error_cls("page-aligned segment geometry exceeds component")

    name_raw = _bytes(view[48:64])
    cmdline_raw = _bytes(view[64:576]).split(b"\0", 1)[0]
    cmdline = _ascii_fn(cmdline_raw, "cmdline")
    android_id = _bytes(view[576:608])
    if _bytes(view[_raw_stamp_offset : _raw_stamp_offset + 8]) != _raw_stamp_magic:
        raise _error_cls("raw AMLSECU! stamp absent at offset 0x400")
    raw_stamp_u32_0x408, raw_stamp_u32_0x40c = _unpack_from("<II", view, _raw_stamp_offset + 8)
    raw_stamp_ascii16 = _ascii_fn(
        _bytes(view[_raw_stamp_offset + 16 : _raw_stamp_offset + 32]),
        "raw stamp ASCII16",
    )
    if _len(raw_stamp_ascii16) != 16 or not raw_stamp_ascii16.isdigit():
        raise _error_cls("raw stamp ASCII16 is not 16 digits")
    raw_stamp_words = _unpack_from("<6I", view, _raw_stamp_offset + 32)

    ranges = (
        ("kernel", kernel_offset, kernel_size),
        ("ramdisk", ramdisk_offset, ramdisk_size),
        ("second", second_offset, second_size),
        ("trailer", geometry_end, size - geometry_end),
    )
    segments = _tuple(
        _segment_cls(
            name=name,
            offset=offset,
            size_bytes=length,
            sha256=_sha256(view[offset : offset + length]).hexdigest(),
        )
        for name, offset, length in ranges
    )

    candidate = _sha1()
    for _name, offset, length in ranges[:3]:
        candidate.update(view[offset : offset + length])
        candidate.update(_pack("<I", length))
    candidate_digest = candidate.digest()

    return _layout_cls(
        component_size_bytes=size,
        component_sha256=_sha256(view).hexdigest(),
        header_page_sha256=_sha256(view[:page_size]).hexdigest(),
        kernel_load_address=kernel_addr,
        ramdisk_load_address=ramdisk_addr,
        second_load_address=second_addr,
        tags_address=tags_addr,
        page_size_bytes=page_size,
        raw_header_u32_0x28=raw_header_u32_0x28,
        raw_header_u32_0x2c=raw_header_u32_0x2c,
        name_raw_hex=name_raw.hex(),
        cmdline=cmdline,
        android_id_raw_hex=android_id.hex(),
        conventional_v0_id_sha1_candidate=candidate_digest.hex(),
        conventional_v0_id_matches_raw_field=(
            android_id[:20] == candidate_digest and android_id[20:] == _bytes(12)
        ),
        raw_stamp_offset=_raw_stamp_offset,
        raw_stamp_u32_0x408=raw_stamp_u32_0x408,
        raw_stamp_u32_0x40c=raw_stamp_u32_0x40c,
        raw_stamp_ascii16=raw_stamp_ascii16,
        raw_stamp_words_0x420=_tuple(raw_stamp_words),
        geometry_end_offset=geometry_end,
        trailer_size_bytes=size - geometry_end,
        segments=segments,
    )


def _is_reparse_or_symlink(
    path: Path,
    _lstat_mode: Callable[[int], bool] = stat.S_ISLNK,
    _reparse_flag: int = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400),
    _getattr: Callable[..., object] = getattr,
    _bool: Callable[..., bool] = bool,
) -> bool:
    info = path.lstat()
    attributes = _getattr(info, "st_file_attributes", 0)
    return _lstat_mode(info.st_mode) or _bool(attributes & _reparse_flag)


def _reject_reparse_components(
    path: Path,
    _predicate: Callable[[Path], bool] = _is_reparse_or_symlink,
    _error_cls: type = HeldS21AndroidBootEvidenceError,
    _list: Callable[..., list] = list,
    _reversed: Callable[..., object] = reversed,
) -> None:
    absolute = path.absolute()
    chain = _list(_reversed(absolute.parents)) + [absolute]
    for component in chain:
        if component.exists() and _predicate(component):
            raise _error_cls(
                f"symlink/reparse path component refused: {component.name or component}"
            )


def _snapshot_exact_regular_file(
    path: Path,
    expected_size: int,
    *,
    os_open: Callable[..., int] = os.open,
    os_read: Callable[[int, int], bytes] = os.read,
    os_fstat: Callable[[int], os.stat_result] = os.fstat,
    os_close: Callable[[int], None] = os.close,
    _reject_path: Callable[[Path], None] = _reject_reparse_components,
    _is_regular: Callable[[int], bool] = stat.S_ISREG,
    _max_outer_bytes: int = MAX_OUTER_BYTES,
    _chunk_bytes: int = READ_CHUNK_BYTES,
    _error_cls: type = HeldS21AndroidBootEvidenceError,
    _str: Callable[..., str] = str,
    _min: Callable[..., int] = min,
    _len: Callable[..., int] = len,
    _getattr: Callable[..., object] = getattr,
    _open_flags: int = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    ),
) -> bytes:
    if expected_size <= 0 or expected_size > _max_outer_bytes:
        raise _error_cls("outer size is outside the 32 MiB bound")
    _reject_path(path)
    before_path = path.lstat()
    if not _is_regular(before_path.st_mode) or before_path.st_nlink != 1:
        raise _error_cls("artifact must be a single-link regular file")
    if before_path.st_size != expected_size:
        raise _error_cls("artifact size pin mismatch before read")

    descriptor = os_open(_str(path), _open_flags)
    try:
        before = os_fstat(descriptor)
        if not _is_regular(before.st_mode) or before.st_nlink != 1:
            raise _error_cls("opened artifact is not a regular single-link file")
        if before.st_size != expected_size:
            raise _error_cls("artifact size pin mismatch on descriptor")
        if (before.st_dev, before.st_ino) != (before_path.st_dev, before_path.st_ino):
            raise _error_cls("artifact identity changed before descriptor open")

        remaining = expected_size
        chunks = []
        while remaining:
            chunk = os_read(descriptor, _min(_chunk_bytes, remaining))
            if not chunk:
                raise _error_cls("artifact reached EOF before pinned size")
            if _len(chunk) > remaining:
                raise _error_cls("reader returned bytes beyond pinned size")
            chunks.append(chunk)
            remaining -= _len(chunk)
        if os_read(descriptor, 1):
            raise _error_cls("artifact grew beyond pinned size")

        after = os_fstat(descriptor)
        if not _is_regular(after.st_mode) or after.st_nlink != 1:
            raise _error_cls("artifact stopped being a regular single-link file during read")
        stable_fields = (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_mode,
            before.st_nlink,
            _getattr(before, "st_ctime_ns", None),
        )
        after_fields = (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_mode,
            after.st_nlink,
            _getattr(after, "st_ctime_ns", None),
        )
        if after_fields != stable_fields:
            raise _error_cls("artifact metadata changed during read")
        return b"".join(chunks)
    finally:
        os_close(descriptor)


def _make_inspector(
    primitive_profiles: Sequence[Tuple[object, ...]],
    snapshot_reader: Callable[[Path, int], bytes],
    decoder: Callable[[bytes], LegacyAndroidBootLayout],
    _path_cls: type = Path,
    _reject_path: Callable[[Path], None] = _reject_reparse_components,
    _sha256: Callable[..., object] = hashlib.sha256,
    _profile_receipt_cls: type = HeldS21AndroidBootProfileReceipt,
    _aggregate_receipt_cls: type = HeldS21AndroidBootEvidenceReceipt,
    _error_cls: type = HeldS21AndroidBootEvidenceError,
    _object_setattr: Callable[[object, str, object], None] = object.__setattr__,
    _component_offset: int = ANDROID_HEADER_PAGE_BYTES,
    _tuple: Callable[..., tuple] = tuple,
    _isinstance: Callable[..., bool] = isinstance,
    _str: Callable[..., str] = str,
    _int: Callable[..., int] = int,
    _len: Callable[..., int] = len,
    _memoryview: type = memoryview,
) -> Callable[[Path], HeldS21AndroidBootEvidenceReceipt]:
    # Close over an immutable copy so rebinding any module-level public or
    # underscore-prefixed profile value cannot change canonical admission.
    pins = _tuple(_tuple(row) for row in primitive_profiles)

    def mint_verified(instance: object) -> object:
        _object_setattr(instance, "receipt_verified", True)
        return instance

    def inspect(corpus_root: Path) -> HeldS21AndroidBootEvidenceReceipt:
        root_input = _path_cls(corpus_root)
        _reject_path(root_input)
        root = root_input.resolve(strict=True)
        if not root.is_dir():
            raise _error_cls("corpus root is not a directory")

        receipts = []
        for row in pins:
            (
                profile_id,
                relative_path,
                marketing_label,
                outer_size,
                outer_sha256,
                component_offset,
                component_size,
                component_sha256,
                header_page_sha256,
                ramdisk_size,
                ramdisk_sha256,
                kernel_sha256,
                second_sha256,
                trailer_sha256,
                android_id_prefix,
                conventional_id_candidate,
                stamp_ascii16,
                stamp_word_0x424,
            ) = row
            if (
                not _isinstance(relative_path, _str)
                or _path_cls(relative_path).name != relative_path
            ):
                raise _error_cls("private profile path is not one filename")
            candidate = root / relative_path
            snapshot = snapshot_reader(candidate, _int(outer_size))
            if _sha256(snapshot).hexdigest() != outer_sha256:
                raise _error_cls(f"{relative_path}: outer SHA-256 mismatch")
            component_end = _int(component_offset) + _int(component_size)
            if _int(component_offset) != _component_offset or component_end > _len(snapshot):
                raise _error_cls(f"{relative_path}: pinned component range is invalid")
            layout = decoder(_memoryview(snapshot)[_int(component_offset) : component_end])
            segment_map = {segment.name: segment for segment in layout.segments}
            expected_stamp_words = (
                2_048,
                _int(stamp_word_0x424),
                6_031_360,
                2_048,
                6_031_360,
                0,
            )
            checks = (
                (layout.component_size_bytes == component_size, "component size"),
                (layout.component_sha256 == component_sha256, "component SHA-256"),
                (layout.header_page_sha256 == header_page_sha256, "header-page SHA-256"),
                (layout.kernel_load_address == 0x01080000, "kernel load address"),
                (layout.ramdisk_load_address == 0x01000000, "ramdisk load address"),
                (layout.second_load_address == 0x00F00000, "second load address"),
                (layout.tags_address == 0x100, "tags address"),
                (layout.page_size_bytes == 2_048, "page size"),
                (
                    layout.raw_header_u32_0x28 == 0 and layout.raw_header_u32_0x2c == 0,
                    "zero raw header words 0x28/0x2c",
                ),
                (layout.name_raw_hex == "00" * 16, "empty name field"),
                (layout.cmdline == "init=/sbin/init", "cmdline"),
                (
                    layout.android_id_raw_hex == _str(android_id_prefix) + "00" * 12,
                    "raw Android ID field",
                ),
                (
                    layout.conventional_v0_id_sha1_candidate == conventional_id_candidate,
                    "conventional v0 SHA-1 candidate",
                ),
                (
                    layout.conventional_v0_id_matches_raw_field is False,
                    "raw Android ID mismatch observation",
                ),
                (layout.raw_stamp_u32_0x408 == 0x905, "raw stamp word 0x408"),
                (layout.raw_stamp_u32_0x40c == 3, "raw stamp word 0x40c"),
                (layout.raw_stamp_ascii16 == stamp_ascii16, "raw stamp ASCII16"),
                (layout.raw_stamp_words_0x420 == expected_stamp_words, "raw stamp words"),
                (layout.trailer_size_bytes == 512, "trailer size"),
                (segment_map["kernel"].size_bytes == 6_031_360, "kernel size"),
                (segment_map["kernel"].sha256 == kernel_sha256, "kernel SHA-256"),
                (segment_map["ramdisk"].size_bytes == ramdisk_size, "ramdisk size"),
                (segment_map["ramdisk"].sha256 == ramdisk_sha256, "ramdisk SHA-256"),
                (segment_map["second"].size_bytes == 30_720, "second size"),
                (segment_map["second"].sha256 == second_sha256, "second SHA-256"),
                (segment_map["trailer"].sha256 == trailer_sha256, "trailer SHA-256"),
                (
                    layout.offset_zero_amlsecu_rsa_aes_grammar_applicable is False,
                    "offset-zero AMLSECU grammar boundary",
                ),
            )
            for condition, label in checks:
                if not condition:
                    raise _error_cls(f"{relative_path}: {label} pin mismatch")

            receipt = _profile_receipt_cls(
                profile_id=_str(profile_id),
                relative_path=relative_path,
                marketing_label=_str(marketing_label),
                marketing_label_provenance="held-filename-only",
                outer_size_bytes=_int(outer_size),
                outer_sha256=_str(outer_sha256),
                component_offset=_int(component_offset),
                component_size_bytes=_int(component_size),
                component_sha256=_str(component_sha256),
                layout=layout,
                controller_association="unresolved",
                hashboard_association="unresolved",
                payload_transformation="unresolved",
            )
            receipts.append(mint_verified(receipt))

        aggregate = _aggregate_receipt_cls(
            source_root_label=root.name,
            profiles=_tuple(receipts),
            proof_scope="offline-exact-held-artifact-geometry-only",
        )
        return mint_verified(aggregate)  # type: ignore[return-value]

    return inspect


inspect_held_s21_plus_generation_android_boot_evidence = _make_inspector(
    _PRIVATE_PROFILE_PRIMITIVES,
    _snapshot_exact_regular_file,
    decode_legacy_android_boot_component,
)


__all__ = [
    "ANDROID_HEADER_PAGE_BYTES",
    "ANDROID_MAGIC",
    "MAX_COMPONENT_BYTES",
    "MAX_OUTER_BYTES",
    "RAW_STAMP_MAGIC",
    "RAW_STAMP_OFFSET",
    "AndroidBootSegmentDigest",
    "HeldS21AndroidBootEvidenceError",
    "HeldS21AndroidBootEvidenceReceipt",
    "HeldS21AndroidBootProfile",
    "HeldS21AndroidBootProfileReceipt",
    "LegacyAndroidBootLayout",
    "S21_ANDROID_BOOT_PROFILES",
    "decode_legacy_android_boot_component",
    "inspect_held_s21_plus_generation_android_boot_evidence",
]
