# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Unit tests for the shared F-05 staging/free-space preflight helper.

Adversarial campaign 2026-11-03, INSTALL-VS-BITMAIN.md F-05: no flash
route checked whether its staging target could hold the staged payload
before destructive work. These tests pin the shared helper's contract:
tolerant df parsing (POSIX -P and BusyBox plain), exact-numbers
refusals, fail-closed unreadable probes, and the local statvfs gate on
small fake filesystems.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from dcent_toolbox.core.staging_preflight import (
    MIB,
    StagingSpaceError,
    build_df_probe,
    describe_bytes,
    evaluate_remote_staging,
    evaluate_remote_staging_kb,
    format_staging_refusal,
    local_staging_free_bytes,
    parse_df_available_bytes,
    require_local_staging_space,
)

POSIX_DF = (
    "Filesystem                1024-blocks      Used Available Capacity Mounted on\n"
    "/dev/mtdblock12               245760     20480    225280       9% /data\n"
)

BUSYBOX_DF = (
    "Filesystem           1K-blocks      Used Available Use% Mounted on\n"
    "/tmp                    131072     65536     65536  50% /tmp\n"
)


# --- parse_df_available_bytes -------------------------------------------------


def test_parse_posix_df_p_output_returns_available_bytes():
    assert parse_df_available_bytes(POSIX_DF, "/data") == 225280 * 1024


def test_parse_busybox_plain_df_output_returns_available_bytes():
    assert parse_df_available_bytes(BUSYBOX_DF, "/tmp") == 65536 * 1024


def test_parse_prefers_row_anchored_on_the_requested_mount():
    # Multi-filesystem output (e.g. `df` with no argument filtered): the
    # row whose Mounted-on equals the probe mount wins even if a later
    # row exists.
    multi = (
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
        "/dev/root 8192000 4096000 4096000 50% /\n"
        "ubi0:data 245760 10240 235520 5% /data\n"
    )
    assert parse_df_available_bytes(multi, "/data") == 235520 * 1024


def test_parse_falls_back_to_last_plausible_row_without_mount_anchor():
    # Mount column present but not matching the probe (transport-trimmed
    # mount name): the last plausible 6+-token row is used rather than
    # failing open.
    renamed = POSIX_DF.replace("/data", "/dataXY")
    assert parse_df_available_bytes(renamed, "/data") == 225280 * 1024


def test_parse_mount_column_lost_fails_closed():
    # A row whose mount column was trimmed away has 5 tokens — the SAME
    # shape as a GNU df (no -P) wrapped long-device number row, where
    # the number positions differ. Ambiguous → refuse (None), never a
    # misparsed Available.
    trimmed = POSIX_DF.replace("/data", "").rstrip() + "\n"
    assert parse_df_available_bytes(trimmed, "/data") is None


@pytest.mark.parametrize("output", ["", None, "not df output\n", "/dev/x 1 2 3\n"])
def test_parse_unreadable_output_fails_closed_to_none(output):
    assert parse_df_available_bytes(output, "/data") is None


def test_parse_wrapped_long_device_line_fails_closed():
    # GNU df (no -P) wraps long device names onto their own line; the
    # number row then has < 6 tokens and must not be misparsed.
    wrapped = (
        "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
        "/dev/verylongdevicename\n"
        "245760 20480 225280 9% /data\n"
    )
    assert parse_df_available_bytes(wrapped, "/data") is None


# --- evaluate_remote_staging --------------------------------------------------


def test_evaluate_ok_when_free_space_covers_payload():
    assert evaluate_remote_staging(POSIX_DF, "/data", 100 * MIB) is None


def test_evaluate_refuses_with_exact_numbers():
    # POSIX_DF reports 225280 KiB available = exactly 220.0 MiB.
    refusal = evaluate_remote_staging(POSIX_DF, "/data", 221 * MIB)
    assert refusal is not None
    assert refusal.startswith("staging preflight refused at /data:")
    assert "need 221.0 MiB" in refusal
    assert "(231735296 bytes)" in refusal
    assert "have 220.0 MiB" in refusal
    assert "(230686720 bytes) free" in refusal


def test_evaluate_fails_closed_when_probe_unreadable():
    refusal = evaluate_remote_staging("", "/tmp", 40 * MIB)
    assert refusal is not None
    assert "could not read free space" in refusal
    assert "40.0 MiB" in refusal
    assert "refusing before any upload or erase" in refusal


# --- evaluate_remote_staging_kb ------------------------------------------------


def test_evaluate_kb_accepts_pure_number_probe():
    assert evaluate_remote_staging_kb("225280", "/data", 100 * MIB) is None


def test_evaluate_kb_refuses_with_exact_numbers():
    refusal = evaluate_remote_staging_kb("10240", "/data", 100 * MIB)
    assert refusal is not None
    assert "need 100.0 MiB (104857600 bytes)" in refusal
    assert "have 10.0 MiB (10485760 bytes) free" in refusal


@pytest.mark.parametrize("text", ["", None, "unavailable", "12 34"])
def test_evaluate_kb_fails_closed_on_non_numeric(text):
    refusal = evaluate_remote_staging_kb(text, "/data", 100 * MIB)
    assert refusal is not None
    assert "could not read free space" in refusal


# --- formatting + probe builder ------------------------------------------------


def test_build_df_probe_is_posix_first_with_busybox_fallback():
    probe = build_df_probe("/tmp")
    assert probe == "df -Pk /tmp 2>/dev/null || df -k /tmp 2>/dev/null"


def test_describe_bytes_uses_mib_and_kib_scales():
    assert describe_bytes(MIB) == "1.0 MiB"
    assert describe_bytes(int(40.5 * MIB)) == "40.5 MiB"
    assert describe_bytes(2048) == "2 KiB"


def test_format_staging_refusal_carries_path_need_have():
    message = format_staging_refusal("/tmp", 40 * MIB, 12 * MIB)
    assert message == (
        "staging preflight refused at /tmp: "
        "need 40.0 MiB (41943040 bytes), have 12.0 MiB (12582912 bytes) free"
    )


# --- local (statvfs) gate on small fake filesystems ----------------------------


def _fake_statvfs(free_bytes: int, block: int = 4096):
    blocks = free_bytes // block
    result = SimpleNamespace(f_bavail=blocks, f_frsize=block)
    return lambda _path: result


def test_local_gate_passes_when_fake_fs_holds_payload(tmp_path):
    # 10 MiB free fake filesystem, 5 MiB payload.
    require_local_staging_space(tmp_path, 5 * MIB, statvfs=_fake_statvfs(10 * MIB))
    assert local_staging_free_bytes(tmp_path, statvfs=_fake_statvfs(10 * MIB)) == 10 * MIB


def test_local_gate_refuses_with_exact_numbers_on_small_fake_fs(tmp_path):
    with pytest.raises(StagingSpaceError) as excinfo:
        require_local_staging_space(
            tmp_path, 40 * MIB, statvfs=_fake_statvfs(12 * MIB)
        )
    error = excinfo.value
    assert error.path == str(tmp_path)
    assert error.required_bytes == 40 * MIB
    assert error.available_bytes == 12 * MIB
    assert "need 40.0 MiB (41943040 bytes)" in str(error)
    assert "have 12.0 MiB (12582912 bytes) free" in str(error)


def test_local_gate_resolves_not_yet_created_output_dir_to_parent_fs(tmp_path):
    # The SD builder / autoscript author check an output path that does
    # not exist yet; the parent filesystem's numbers must be used.
    target = tmp_path / "nested" / "out.img"
    require_local_staging_space(
        target, 5 * MIB, statvfs=_fake_statvfs(10 * MIB)
    )
    with pytest.raises(StagingSpaceError):
        require_local_staging_space(
            target, 50 * MIB, statvfs=_fake_statvfs(10 * MIB)
        )


def test_local_gate_fails_closed_when_stat_raises(tmp_path, monkeypatch):
    def broken_statvfs(_path):
        raise OSError("cannot stat")

    with pytest.raises(StagingSpaceError) as excinfo:
        require_local_staging_space(
            tmp_path, 5 * MIB, statvfs=broken_statvfs
        )
    assert "could not stat the output filesystem" in str(excinfo.value)
