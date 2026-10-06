# SPDX-License-Identifier: GPL-3.0-only
"""Whole-stock byte coverage, original env decoding and bounded host replay."""
import json
import io
from pathlib import Path
import shlex
import struct
import zlib

import pytest

from dcent_toolbox.core import am2_stock_restore as restore
from dcent_toolbox.core import am2_stock_recovery as stock
from dcent_toolbox.core import am2_stock8_executor as ex
from dcent_toolbox.core.am2_first_install_executor import EXPECTED_PARTITIONS
from tests.test_am2_stock8_executor import setup  # noqa: F401
from tests.test_am2_stock_recovery import backup  # noqa: F401


def record(text, flag):
    payload = text.encode().replace(b"\n", b"\0") + b"\0"
    payload = payload.ljust(131067, b"\0")
    return struct.pack("<I", zlib.crc32(payload)) + bytes([flag]) + payload


def test_original_environment_copy_selection_wrap_and_crc():
    a = record("bootcmd=old\nethaddr=02:00:00:00:00:01\n", 255)
    b = record("bootcmd=current\nethaddr=02:00:00:00:00:01\n", 0)
    raw, policy = restore.original_environment(a+b)
    assert raw.startswith(b"bootcmd=current\n") and policy == "original_keys"
    assert restore.original_environment(b"\xff"*262144) == (None, "originally_erased")
    with pytest.raises(ValueError, match="ambiguous"):
        restore.original_environment(a + record("bootcmd=other\n", 255))
    with pytest.raises(ValueError, match="CRC"):
        restore.original_environment(bytes(262144))


@pytest.mark.parametrize("variant", ["s17-om-20200427", "s17pro-om-20200427",
                                     "s17plus-om-20200602", "t17-om-20200423",
                                     "t17plus-om-20200602"])
def test_independently_proven_s17_t17_spi_boot_prefixes(variant):
    workspace = Path(__file__).resolve().parents[3]
    artifact = workspace / "research/extractions/asicminingsupplies" / variant / "fw/BOOT.bin"
    raw = artifact.read_bytes()
    assert restore.stock_boot_prefix_uses_spi(io.BytesIO(raw))
    changed = raw[:-1] + bytes([raw[-1] ^ 1])
    assert not restore.stock_boot_prefix_uses_spi(io.BytesIO(changed))
    assert not restore.stock_boot_prefix_uses_spi(io.BytesIO(raw[:-1]))


def test_restore_covers_every_stock_byte_except_fw_setenv_records():
    base = [sum(size for _, size in stock.PARTITIONS[:i]) for i in range(8)]
    intervals = sorted((base[w.source_part]+w.source_offset,
                        base[w.source_part]+w.source_offset+w.size) for w in restore.WINDOWS)
    cursor = 0
    for start, end in intervals:
        if cursor == 24*stock.MIB:
            cursor += 262144
        assert start == cursor
        cursor = end
    assert cursor == 256*stock.MIB
    assert restore.WINDOWS[-1].name == "transition-kernel"
    assert all(w.size <= 8*stock.MIB for w in restore.WINDOWS if not w.preserve)
    assert {w.name for w in restore.WINDOWS if w.preserve} == {"stock-boot0", "stock-boot1", "stock-env-tail"}


def test_full_backup_plan_preserves_original_records_and_hashes_all_regions(backup):  # noqa: F811 -- pytest fixture
    part = backup / "full_nand/mtd0.bin"
    manifest = backup / stock.BACKUP_MANIFEST
    original_manifest = manifest.read_bytes()
    with part.open("r+b") as file:
        file.seek(24*stock.MIB); original = file.read(262144)
        file.seek(24*stock.MIB); file.write(record("bootcmd=original\n", 1)*2)
    try:
        data = json.loads(original_manifest)
        data["partitions"][0]["sha256"] = stock._file_sha(part)
        manifest.write_text(json.dumps(data))
        plan = restore.build_stock_restore_plan(backup, "am2-s19jpro-zynq", "02:00:00:00:00:01")
        assert plan["environment"] == "bootcmd=original\n"
        assert len(plan["windows"]) == len(restore.WINDOWS)
        assert plan["kernel_commit_last"] and plan["requires_ram_boot"]
    finally:
        with part.open("r+b") as file:
            file.seek(24*stock.MIB); file.write(original)
        manifest.write_bytes(original_manifest)


def test_full_restore_host_uploads_only_changed_bounded_windows_and_kernel_last(setup, monkeypatch, tmp_path):  # noqa: F811
    inputs, transport, session_path, _ = setup
    installed = ex.execute_am2_stock8_first_install(inputs, transport, session_path, confirm=True)
    rows = [{"name": w.name, "bytes": w.size, "sha256": restore._sha(restore.read_window(inputs.artifact_dir, w))}
            for w in restore.WINDOWS]
    plan = {"schema": "dcent-toolbox.am2-stock8-restore-plan.v1", "windows": rows,
            "environment": "bootcmd=original\n", "backup_sha256": installed["backup_sha256"]}
    monkeypatch.setattr(restore, "build_stock_restore_plan", lambda *args: plan)
    transport.files["/proc/mtd"] = ('dev: size erasesize name\n' + ''.join(
        f'mtd{i}: {size:08x} 00020000 "{name}"\n' for i, (name, size) in enumerate(EXPECTED_PARTITIONS))).encode()
    transport.files["/proc/cmdline"] = b"console=ttyPS0 root=/dev/ram0 rootfstype=squashfs\n"
    calls = []
    def run(command, timeout=600):
        parts = shlex.split(command)
        mode, work, anchor = parts[2:5]
        calls.append(parts)
        if mode == "preflight":
            transport.files[work + "/census"] = ''.join(
                f'{w.name}={"restore" if w.name in {"stock-reserve21", "transition-kernel"} else "matches"}\n'
                for w in restore.WINDOWS).encode()
        state = "preflight_ready" if mode == "preflight" else "stock_restored" if mode == "commit" else "restoring"
        return 0, f"schema=dcentos.am2-stock8-restore-receipt.v1\nrequest_sha256={anchor}\nstate={state}\nreboot_performed=false\n"
    transport.run = run
    report = restore.execute_am2_stock8_restore(session_path, transport, artifact_dir=inputs.artifact_dir,
        capsule=inputs.capsule, restore_session=tmp_path / "restore.json", confirm=True)
    assert report["state"] == "stock_restored"
    assert [p[2] for p in calls] == ["preflight", "begin", "restore", "commit"]
    assert calls[-1][5] == "transition-kernel" and calls[-2][5] == "stock-reserve21"
    assert transport.closed and len(report["verified_windows"]) == len(restore.WINDOWS)
