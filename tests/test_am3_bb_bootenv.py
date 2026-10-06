"""Independent U-Boot CRC fixtures and exact unit-state preservation checks."""
import hashlib
import struct
import zlib

import pytest

from dcent_toolbox.core.am3_bb_bootenv import (
    ENV_BYTES, parse_environment, patch_boot_selection, verify_environment_restore,
)


def fixture(*, padding=0, entries=None):
    entries = entries or [b"ethaddr=02:00:00:00:00:79", b"serial#=fixture"]
    body = (b"\0".join(entries) + b"\0\0").ljust(ENV_BYTES - 4, bytes([padding]))
    return struct.pack("<I", zlib.crc32(body)) + body


def source(padding=0):
    return fixture(padding=padding, entries=[
        b"ethaddr=02:00:00:00:00:79", b"serial#=BB-FIXTURE-79",
        b"bootcmd=run original", b"bootargs=console=ttyO0,115200n8 root=/dev/ram0 rw",
        b"board_name=A335BNLT", b"empty=",
    ])


def patch(image, **overrides):
    kwargs = dict(expected_sha256=hashlib.sha256(image).hexdigest(),
                  expected={"bootcmd": "run original"},
                  replacements={"bootcmd": "run dcent_verified"})
    kwargs.update(overrides)
    return patch_boot_selection(image, **kwargs)


@pytest.mark.parametrize("padding", [0, 255])
def test_round_trip_changes_only_selector_and_restores_original_bytes(padding):
    original = source(padding)
    changed = patch(original)
    actual = parse_environment(changed)
    assert actual.values() == dict(parse_environment(original).values(), bootcmd="run dcent_verified")
    assert actual.padding == padding
    assert verify_environment_restore(changed, original,
        expected_backup_sha256=hashlib.sha256(original).hexdigest()) == original
    assert patch(original, replacements={"bootcmd": "run original"}) == original


@pytest.mark.parametrize("change", [
    lambda b: b[:-1], lambda b: b + b"\0", lambda b: b[:42] + bytes([b[42] ^ 1]) + b[43:],
    lambda b: b[4:][::-1] + b[:4],
])
def test_reject_corrupt_or_wrong_geometry(change):
    with pytest.raises(ValueError):
        parse_environment(change(source()))


@pytest.mark.parametrize("entries", [
    [b"bootcmd=one", b"bootcmd=two"], [b"broken"], [b"=value"],
    [b"bootcmd=run\nunsafe"], [b"bootcmd=run\xffunsafe"],
])
def test_crc_valid_ambiguous_records_refused(entries):
    with pytest.raises(ValueError):
        parse_environment(fixture(entries=entries))


def test_crc_valid_opaque_tail_refused():
    b = source()
    body = b[4:-1] + b"!"
    with pytest.raises(ValueError, match="trailing"):
        parse_environment(struct.pack("<I", zlib.crc32(body)) + body)


@pytest.mark.parametrize("kwargs", [
    {"expected_sha256": "0" * 64}, {"expected": {"bootcmd": "stale"}},
    {"expected": {}}, {"replacements": {"bootcmd": ""}},
    {"replacements": {"bootcmd": "run\nreset"}},
    {"replacements": {"bootcmd": "x" * ENV_BYTES}},
    {"expected": {"ethaddr": "02:00:00:00:00:79"}, "replacements": {"ethaddr": "other"}},
    {"expected": {"uenvcmd": ""}, "replacements": {"uenvcmd": "new"}},
])
def test_patch_requires_exact_previous_state_and_preserves_identity(kwargs):
    with pytest.raises(ValueError):
        patch(source(), **kwargs)


def test_restore_refuses_other_unit_and_corrupted_current():
    original = source()
    other = fixture(entries=[b"bootcmd=run original", b"ethaddr=02:00:00:00:00:80"])
    with pytest.raises(ValueError, match="identity/config"):
        verify_environment_restore(other, original,
            expected_backup_sha256=hashlib.sha256(original).hexdigest())
    with pytest.raises(ValueError, match="CRC"):
        verify_environment_restore(bytes(ENV_BYTES), original,
            expected_backup_sha256=hashlib.sha256(original).hexdigest())
