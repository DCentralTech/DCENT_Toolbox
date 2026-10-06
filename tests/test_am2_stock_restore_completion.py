# SPDX-License-Identifier: GPL-3.0-only
"""Real host sessions/backup/capsule with an ordinary-file restore transport.

The transport models only the target request/receipt boundary. It does not
execute the shipping shell, emulate NAND geometry or establish physical OFF.
"""
import errno
import json
import re
import shlex
import struct
import zlib

import pytest

from dcent_toolbox.core import am2_stock_restore as restore
from dcent_toolbox.core import am2_stock8_executor as ex
from dcent_toolbox.core import am2_stock_recovery as stock
from dcent_toolbox.core.am2_first_install_executor import EXPECTED_PARTITIONS
from tests.test_am2_stock8_executor import RecordingTransport, setup  # noqa: F401
from tests.test_am2_stock_recovery import backup  # noqa: F401


def _original_environment():
    body = b"bootcmd=original\0ethaddr=02:00:00:00:00:01\0\0".ljust(131067, b"\0")
    record = struct.pack("<I", zlib.crc32(body)) + b"\x01" + body
    return record + record


class FileRestoreTransport(RecordingTransport):
    """Fixture-only remote boundary with real ordinary-file window readback."""

    def __init__(self, directory, artifact_dir):
        super().__init__()
        self.root = directory
        self.root.mkdir()
        self.backup = artifact_dir
        self.overlays = self.root / "windows"
        self.overlays.mkdir()
        self.work = self.root / "work"
        self.work.mkdir()
        self.remote_calls = []
        self.written_windows = []
        self.fail_after_commit = False
        self.fail_readback = ""
        self.files["/proc/mtd"] = ("dev: size erasesize name\n" + "".join(
            f'mtd{i}: {size:08x} 00020000 "{name}"\n'
            for i, (name, size) in enumerate(EXPECTED_PARTITIONS))).encode()
        self.files["/proc/cmdline"] = b"console=ttyPS0 root=/dev/ram0 rootfstype=squashfs\n"
        for name in ("stock-reserve21", "transition-kernel"):
            raw = bytearray(self.observe(name))
            raw[0] ^= 1
            (self.overlays / name).write_bytes(raw)

    def location(self, remote):
        assert re.fullmatch(r"/tmp/dcent-am2-stock-restore-[0-9a-f]{32}(?:/(?:[A-Za-z0-9_.-]+))*", remote)
        path = self.work / remote.removeprefix("/tmp/")
        assert path.resolve().is_relative_to(self.work.resolve())
        return path

    def stage(self, directory, files):
        destination = self.location(directory)
        destination.mkdir(parents=True, exist_ok=False)
        for name, raw in files.items():
            assert re.fullmatch(r"[A-Za-z0-9_.-]+", name)
            with (destination / name).open("xb") as stream:
                stream.write(raw)

    def read_file(self, path, limit=1048576):
        if path.startswith("/tmp/dcent-am2-stock-restore-"):
            raw = self.location(path).read_bytes()
            assert len(raw) <= limit
            return raw
        return super().read_file(path, limit)

    def observe(self, name):
        overlay = self.overlays / name
        if overlay.exists():
            return overlay.read_bytes()
        window = next(window for window in restore.WINDOWS if window.name == name)
        return restore.read_window(self.backup, window)

    def run(self, command, timeout=600):
        args = shlex.split(command)
        assert args[:1] == ["sh"] and len(args) in (5, 7)
        mode, remote, anchor = args[2:5]
        assert args[1] == remote + "/restore.sh"
        request_raw = self.location(remote + "/request").read_bytes()
        assert restore._sha(request_raw) == anchor
        request = ex._parse_kv(request_raw.decode())
        self.remote_calls.append(args)
        state, code = "restoring", 0

        def matches(window):
            expected = request[window.name.replace("-", "_") + "_sha256"]
            return restore._sha(self.observe(window.name)) == expected

        if mode == "preflight":
            census = []
            for window in restore.WINDOWS:
                matched = matches(window)
                census.append(f'{window.name}={"matches" if matched else "restore"}\n')
                if window.preserve and not matched:
                    code = 1
            self.location(remote + "/census").write_bytes("".join(census).encode())
            state = "preflight_ready" if code == 0 else "ready"
        elif mode == "begin":
            assert len(args) == 5
        elif mode in ("restore", "commit"):
            name, chunk = args[5:]
            window = next(window for window in restore.WINDOWS if window.name == name)
            assert not window.preserve
            payload = self.location(chunk).read_bytes()
            assert len(payload) == window.size
            assert restore._sha(payload) == request[name.replace("-", "_") + "_sha256"]
            if mode == "commit":
                assert name == "transition-kernel"
                assert all(matches(item) for item in restore.WINDOWS if item.name != name)
            else:
                assert name != "transition-kernel"
            target = self.overlays / name
            target.write_bytes(payload)
            self.written_windows.append(name)
            if self.fail_readback == name:
                with target.open("r+b") as stream:
                    stream.write(bytes([payload[0] ^ 1]))
            if not matches(window):
                code = 1
                state = "stock_kernel_commit_pending" if mode == "commit" else "restoring"
            elif mode == "commit":
                state = "stock_restored"
                code = 1 if self.fail_after_commit else 0
        else:
            raise AssertionError(mode)
        return code, ("schema=dcentos.am2-stock8-restore-receipt.v1\n"
                      f"request_sha256={anchor}\nstate={state}\nreboot_performed=false\n")


@pytest.fixture
def restore_case(setup, tmp_path):  # noqa: F811
    inputs, first, installation_path, _ = setup
    part = inputs.artifact_dir / "full_nand/mtd0.bin"
    manifest_path = inputs.artifact_dir / stock.BACKUP_MANIFEST
    original_manifest = manifest_path.read_bytes()
    with part.open("r+b") as stream:
        stream.seek(24 * stock.MIB)
        original_records = stream.read(262144)
        stream.seek(24 * stock.MIB)
        stream.write(_original_environment())
    data = json.loads(original_manifest)
    data["partitions"][0]["sha256"] = stock._file_sha(part)
    manifest_path.write_text(json.dumps(data))
    try:
        installation = ex.execute_am2_stock8_first_install(inputs, first, installation_path, confirm=True)
        target = FileRestoreTransport(tmp_path / "target-files", inputs.artifact_dir)
        session_path = tmp_path / "restore.json"

        def execute(confirm=True):
            return restore.execute_am2_stock8_restore(
                installation_path, target, artifact_dir=inputs.artifact_dir,
                capsule=inputs.capsule, restore_session=session_path, confirm=confirm)

        yield inputs, installation, target, session_path, execute
    finally:
        with part.open("r+b") as stream:
            stream.seek(24 * stock.MIB)
            stream.write(original_records)
        manifest_path.write_bytes(original_manifest)


def test_terminal_receipt_with_exit_one_cannot_skip_retry_identity(restore_case):
    _, _, target, path, execute = restore_case
    target.fail_after_commit = True
    with pytest.raises(ValueError, match="incomplete"):
        execute()
    failed_raw = path.read_bytes()
    failed = json.loads(failed_raw)
    assert failed["state"] == "stock_restored" and failed["exit_code"] == 1
    assert failed["verified_windows"] == [window.name for window in restore.WINDOWS[:-1]]
    (path.parent / "failed-exit-one.json").write_bytes(failed_raw)
    opens, calls = target.opens, len(target.remote_calls)
    with pytest.raises(ValueError, match="confirmation"):
        execute(confirm=False)
    assert target.opens == opens and path.read_bytes() == failed_raw
    target.files["/sys/class/net/eth0/address"] = b"02:00:00:00:00:02\n"
    with pytest.raises(ValueError, match="live unit differs"):
        execute()
    assert target.opens == opens + 1 and len(target.remote_calls) == calls
    assert target.closed and (path.parent / "failed-exit-one.json").read_bytes() == failed_raw
    target.files["/sys/class/net/eth0/address"] = b"02:00:00:00:00:01\n"
    target.fail_after_commit = False
    result = execute()
    assert result["state"] == "stock_restored" and result["exit_code"] == 0
    assert result["verified_windows"] == [window.name for window in restore.WINDOWS]
    assert [call[2] for call in target.remote_calls[calls:]] == ["preflight", "begin", "commit"]


def test_last_window_record_enospc_cannot_skip_fresh_preserved_readback(restore_case, monkeypatch):
    _, _, target, path, execute = restore_case
    original_write = restore._atomic_json
    fired = []

    def fail_last_inventory(destination, value, **kwargs):
        if (destination == path and value.get("state") == "stock_restored"
                and value.get("verified_windows") == [window.name for window in restore.WINDOWS]
                and not fired):
            fired.append(True)
            raise OSError(errno.ENOSPC, "authored final inventory persistence fault")
        original_write(destination, value, **kwargs)

    monkeypatch.setattr(restore, "_atomic_json", fail_last_inventory)
    with pytest.raises(OSError, match="persistence fault"):
        execute()
    uncertain_raw = path.read_bytes()
    uncertain = json.loads(uncertain_raw)
    assert uncertain["state"] == "stock_restored" and uncertain["exit_code"] == 0
    assert uncertain["verified_windows"] == [window.name for window in restore.WINDOWS[:-1]]
    (path.parent / "failed-last-inventory.json").write_bytes(uncertain_raw)
    original_prefix = target.observe("stock-boot0")
    (target.overlays / "stock-boot0").write_bytes(bytes([original_prefix[0] ^ 1]) + original_prefix[1:])
    calls = len(target.remote_calls)
    with pytest.raises(ValueError, match="incomplete"):
        execute()
    assert [call[2] for call in target.remote_calls[calls:]] == ["preflight"]
    assert target.closed and (path.parent / "failed-last-inventory.json").read_bytes() == uncertain_raw
    (target.overlays / "stock-boot0").write_bytes(original_prefix)
    assert execute()["verified_windows"] == [window.name for window in restore.WINDOWS]


def test_complete_session_reuse_still_requires_confirmation_and_real_capsule(restore_case):
    inputs, _, target, path, execute = restore_case
    result = execute()
    assert result["state"] == "stock_restored"
    original = path.read_bytes()
    opens, calls = target.opens, len(target.remote_calls)
    assert execute() == result
    assert target.opens == opens and len(target.remote_calls) == calls and path.read_bytes() == original
    with pytest.raises(ValueError, match="confirmation"):
        execute(confirm=False)
    capsule = inputs.capsule.read_bytes()
    inputs.capsule.write_bytes(b"corrupt authenticated capsule")
    try:
        with pytest.raises(ValueError):
            execute()
    finally:
        inputs.capsule.write_bytes(capsule)
    assert target.opens == opens and path.read_bytes() == original


def test_completed_session_evidence_fields_cannot_borrow_terminal_label(restore_case):
    _, _, target, path, execute = restore_case
    complete = execute()
    original = path.read_bytes()
    mutations = (
        ("exit_code", 1),
        ("exit_code", False),
        ("phase", "stage2"),
        ("request_sha256", "not-a-digest"),
        ("receipt", {**complete["receipt"], "request_sha256": "0" * 64}),
        ("receipt", {**complete["receipt"], "reboot_performed": "true"}),
        ("receipt", None),
        ("verified_windows", complete["verified_windows"][:-1]),
        ("verified_windows", [complete["verified_windows"][0]] + complete["verified_windows"][:-1]),
    )
    target.files["/sys/class/net/eth0/address"] = b"02:00:00:00:00:02\n"
    for key, value in mutations:
        changed = {**complete, key: value}
        path.write_text(json.dumps(changed))
        opens, calls = target.opens, len(target.remote_calls)
        with pytest.raises(ValueError, match="live unit differs"):
            execute()
        assert target.opens == opens + 1 and len(target.remote_calls) == calls and target.closed
    path.write_bytes(original)


def test_actual_window_readback_failure_stops_before_kernel_commit(restore_case):
    _, _, target, path, execute = restore_case
    target.fail_readback = "stock-reserve21"
    with pytest.raises(ValueError, match="incomplete"):
        execute()
    result = json.loads(path.read_bytes())
    assert result["state"] == "restoring" and result["exit_code"] == 1
    assert target.written_windows == ["stock-reserve21"]
    assert [call[2] for call in target.remote_calls] == ["preflight", "begin", "restore"]
    assert "transition-kernel" not in result["verified_windows"] and target.closed
