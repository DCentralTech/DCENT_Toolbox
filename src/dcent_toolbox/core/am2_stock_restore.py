# SPDX-License-Identifier: GPL-3.0-only
"""Full functional stock8 replay from a checksum-bound original NAND backup.

Only the first 20 MiB and future environment records are excluded from raw
writes. Every other stock byte is compared and, when changed, replayed in a
finite window. Kernel commit is last. Environment replay uses fw_setenv only.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import shlex
import struct
import uuid
import zlib

from dcent_toolbox.core.am2_first_install_executor import (
    Am2FirstInstallError, _sha, _parse_kv, _load_json, _atomic_json,
    validate_partition_map, use_recovery_client_key,
)
from dcent_toolbox.core.am2_stock_recovery import MIB, validate_stock8_backup


@dataclass(frozen=True)
class StockWindow:
    name: str
    source_part: int
    source_offset: int
    size: int
    preserve: bool = False


WINDOWS = (
    StockWindow("stock-boot0", 0, 0, 8*MIB, True),
    StockWindow("stock-boot1", 0, 8*MIB, 12*MIB, True),
    StockWindow("stock-env-tail", 0, 24*MIB+262144, 262144, True),
    StockWindow("stock-config-tail", 0, 24*MIB+524288, 524288),
    StockWindow("stock-boot-tail", 0, 25*MIB, 7*MIB),
    *(StockWindow(f"stock-ramfs{i}", 1, i*8*MIB, 8*MIB) for i in range(4)),
    StockWindow("stock-configs", 2, 0, 8*MIB),
    StockWindow("stock-sig", 3, 0, 2*MIB),
    *(StockWindow(f"stock-upgrade-ramfs{i}", 5, i*8*MIB, 8*MIB) for i in range(2)),
    *(StockWindow(f"stock-upgrade-file{i}", 6, i*8*MIB, 8*MIB) for i in range(7)),
    StockWindow("stock-reserve20", 7, 0, MIB),
    *(StockWindow(f"stock-reserve2{i+1}", 7, MIB+i*8*MIB, 8*MIB) for i in range(7)),
    StockWindow("stock-reserve28", 7, 57*MIB, MIB),
    *(StockWindow(f"stock-reserve2{i+9}", 7, 58*MIB+i*8*MIB, 8*MIB) for i in range(3)),
    StockWindow("stock-reserve212", 7, 82*MIB, 6*MIB),
    StockWindow("stock-reserve10", 4, 0, MIB),
    StockWindow("stock-reserve11", 4, MIB, 8*MIB),
    StockWindow("stock-reserve12", 4, 9*MIB, 5*MIB),
    StockWindow("fpga1", 0, 20*MIB, 2*MIB),
    StockWindow("fpga2", 0, 22*MIB, 2*MIB),
    StockWindow("transition-kernel", 0, 32*MIB, 8*MIB),
)
RESTORE_SCRIPT = Path(__file__).resolve().parents[1] / "_am2_first_install/stock8-restore.sh"
SESSION_SCHEMA = "dcent-toolbox.am2-stock8-restore-session.v1"
# Annotated backend proofs: campaign evidence/i01/held-stock-s19-spi-environment
# and held-stock-s17-t17-spi-environment (independently traced SPI backend).
# This exact U-Boot env_relocate_spec uses SPI0 offset0xe0000/length0x20000;
# neither it nor its compiled stock nandboot reads future NAND env at24MiB.
SPI_ENV_BOOT_PREFIXES = {
    (2788160, "d48645b3a7e6c04b0dcb5049ff8c920abd480bbfe48f100927389d1032839498"),
    (2788544, "5938dad3f8e7a2f8a0ca70b7d9b0497ca7ba7f0ff22033e27be33d6b986032c8"),
    (2735664, "6aaab55cf376aa32c58c0a03ac3ae974cc42582ba006288bec5f76a34d077b91"),
    (2735664, "8ddf0498b19949fcf52cb186c5e31dfb27c06e410817c9193424a44604736648"),
}


def stock_boot_prefix_uses_spi(handle) -> bool:
    """Bind the independently disassembled backend to exact retained bytes."""
    for length, digest in SPI_ENV_BOOT_PREFIXES:
        handle.seek(0)
        raw = handle.read(length)
        if len(raw) == length and _sha(raw) == digest:
            return True
    return False


def original_environment(raw: bytes) -> tuple[bytes | None, str]:
    """Decode both saved 128KiB records, or identify an entirely erased area.

    None means no original environment existed; the caller needs the original
    stock bootloader's source-backed default policy, never deliberate bad CRC.
    """
    if len(raw) != 262144:
        raise Am2FirstInstallError("original environment geometry differs")
    if raw == b"\xff" * len(raw):
        return None, "originally_erased"
    records = []
    for offset in (0, 131072):
        record = raw[offset:offset+131072]
        if struct.unpack_from("<I", record)[0] != zlib.crc32(record[5:]):
            raise Am2FirstInstallError("original environment contains ambiguous CRC records")
        body = record[5:].split(b"\0\0", 1)
        if len(body) != 2:
            raise Am2FirstInstallError("original environment lacks a terminator")
        try:
            values = _parse_kv(body[0].replace(b"\0", b"\n").decode("ascii"))
        except (UnicodeError, ValueError) as error:
            raise Am2FirstInstallError("original environment is not plain replayable data") from error
        records.append((record[4], values))
    a, b = records
    # U-Boot incremental flags: ff -> 00 wrap, otherwise highest is active.
    if a[0] == 255 and b[0] == 0:
        selected = b
    elif b[0] == 255 and a[0] == 0:
        selected = a
    else:
        selected = a if a[0] >= b[0] else b
    if a[0] == b[0] and a[1] != b[1]:
        raise Am2FirstInstallError("original environment active copy is ambiguous")
    return ''.join(f'{k}={v}\n' for k, v in sorted(selected[1].items())).encode(), "original_keys"


def read_window(directory: Path, window: StockWindow) -> bytes:
    path = directory / f"full_nand/mtd{window.source_part}.bin"
    if path.is_symlink() or not path.is_file():
        raise Am2FirstInstallError("stock replay source is not a regular backup")
    with path.open("rb") as handle:
        handle.seek(window.source_offset)
        raw = handle.read(window.size)
    if len(raw) != window.size:
        raise Am2FirstInstallError("stock replay source window is short")
    return raw


def build_stock_restore_plan(directory: Path, target: str, mac: str) -> dict:
    backup_sha = validate_stock8_backup(directory, target, mac)
    rows = [{"name": w.name, "source_part": w.source_part, "source_offset": w.source_offset,
             "bytes": w.size, "sha256": _sha(read_window(directory, w)),
             "policy": "preserve" if w.preserve else "restore_if_changed"} for w in WINDOWS]
    with (directory / "full_nand/mtd0.bin").open("rb") as handle:
        handle.seek(24*MIB)
        original, policy = original_environment(handle.read(262144))
        if original is None:
            if not stock_boot_prefix_uses_spi(handle):
                raise Am2FirstInstallError("erased future environment needs an exact proven stock SPI-boot prefix")
            # These valid records are unused by the pinned stock SPI backend.
            # Original SPI flash is never opened/written by this transaction.
            original = b"dcent_stock_original_environment=erased\n"
            policy = "valid_neutral_records_stock_spi_untouched"
    if validate_stock8_backup(directory, target, mac) != backup_sha:
        raise Am2FirstInstallError("stock backup changed while preparing restore")
    return {"schema": "dcent-toolbox.am2-stock8-restore-plan.v1", "board_target": target,
            "mac": mac, "backup_sha256": backup_sha, "windows": rows,
            "environment_policy": policy, "environment": original.decode() if original is not None else None,
            "kernel_commit_last": True, "requires_ram_boot": True,
            "power_loss_during_reserve_replay_requires_external_recovery": True,
            "reboot_performed": False}


def _completed_restore_session(session: dict) -> bool:
    """Reuse only a fully persisted successful host/target completion.

    The shell can emit its terminal state before exiting unsuccessfully, and
    the host can lose its last window-inventory write after reading a receipt.
    Either case still needs a confirmed retry with the existing target checks.
    """
    anchor = session.get("request_sha256")
    if (session.get("state") != "stock_restored"
            or session.get("phase") != "restore"
            or type(session.get("exit_code")) is not int
            or session["exit_code"] != 0
            or not isinstance(anchor, str)
            or not re.fullmatch(r"[0-9a-f]{64}", anchor)
            or session.get("verified_windows") != [window.name for window in WINDOWS]):
        return False
    return session.get("receipt") == {
        "schema": "dcentos.am2-stock8-restore-receipt.v1",
        "request_sha256": anchor,
        "state": "stock_restored",
        "reboot_performed": "false",
    }


def execute_am2_stock8_restore(installation_session: Path, transport, *,
                              artifact_dir: Path, capsule: Path,
                              restore_session: Path, confirm: bool = False) -> dict:
    """Replay full stock data in RAM recovery, resuming by physical readback.

    A new private target workspace is used on every invocation. Each admitted
    source window is rechecked before upload and occupies at most8MiB target
    staging RAM. Already-restored windows are compared and skipped. Loss of
    power during reserve replay may require the retained external recovery
    image; this function never reboots or claims stock runtime qualification.
    """
    from dcent_toolbox.core.am2_stock8_executor import (
        SESSION_SCHEMA as INSTALL_SCHEMA, executable_stock8_members, _invoke,
    )
    if not confirm:
        raise Am2FirstInstallError("full stock restore requires explicit confirmation")
    installation = _load_json(installation_session)
    if (installation.get("schema") != INSTALL_SCHEMA
            or transport.target_host not in {installation.get("target_host"),
                                             installation.get("recovery_target_host")}
            or not re.fullmatch(r"[0-9a-f]{64}", installation.get("migration_request_sha256", ""))):
        raise Am2FirstInstallError("full stock restore installation/unit session differs")
    plan = build_stock_restore_plan(artifact_dir, installation["board_target"], installation["mac"])
    if plan["backup_sha256"] != installation.get("backup_sha256"):
        raise Am2FirstInstallError("stock restore backup differs from the original installation")
    files, capsule_sha = executable_stock8_members(capsule, installation["board_target"])
    if capsule_sha != installation.get("capsule_sha256"):
        raise Am2FirstInstallError("stock restore capsule differs from the original installation")
    scope = uuid.uuid4().hex
    work = "/tmp/dcent-am2-stock-restore-" + scope
    identity = {key: installation.get(key) for key in
                ("capsule_sha256", "backup_sha256", "board_target", "mac", "hwid",
                 "migration_request_sha256", "recovery_client_public_sha256")}
    session = {"schema": SESSION_SCHEMA, "target_host": transport.target_host,
               "installation_sha256": _sha(json.dumps(identity, sort_keys=True).encode()),
               "backup_sha256": plan["backup_sha256"], "plan": plan,
               "state": "not_contacted", "remote_directory": work, "verified_windows": []}
    if restore_session.exists():
        previous = _load_json(restore_session)
        if (previous.get("schema") != SESSION_SCHEMA or previous.get("plan") != plan
                or previous.get("installation_sha256") != session["installation_sha256"]):
            raise Am2FirstInstallError("retained stock restore transaction differs")
        if _completed_restore_session(previous):
            return previous
        session["previous_remote_directory"] = previous.get("remote_directory")
    else:
        restore_session.parent.mkdir(parents=True, exist_ok=True)
        _atomic_json(restore_session, session, new=True)
    staged = {name: files[name] for name in
              ("am2-nand-window", "fw_printenv", "fw_setenv", "ld-musl-armhf.so.1", "libc.so", "libgcc_s.so.1")}
    staged.update({"restore.sh": RESTORE_SCRIPT.read_bytes(), "env.restore": plan["environment"].encode()})
    hashes = {"writer": "am2-nand-window", "fw_tool": "fw_printenv", "loader": "ld-musl-armhf.so.1",
              "libc": "libc.so", "libgcc": "libgcc_s.so.1", "environment": "env.restore"}
    request = {"schema": "dcentos.am2-stock8-restore-request.v1", "mac": installation["mac"],
               "hwid": installation["hwid"], "backup_sha256": plan["backup_sha256"],
               "installation_sha256": installation["migration_request_sha256"]}
    request.update({key + "_sha256": _sha(staged[name]) for key, name in hashes.items()})
    request.update({row["name"].replace("-", "_") + "_sha256": row["sha256"] for row in plan["windows"]})
    staged["request"] = ''.join(f'{key}={value}\n' for key, value in sorted(request.items())).encode()
    anchor = _sha(staged["request"])
    session.update(request_sha256=anchor, script_sha256=_sha(staged["restore.sh"]))
    _atomic_json(restore_session, session)
    use_recovery_client_key(installation_session, installation, transport)
    try:
        transport.open()
        if transport.read_file("/sys/class/net/eth0/address").decode().strip() != installation["mac"]:
            raise Am2FirstInstallError("stock restore live unit differs")
        validate_partition_map(transport.read_file("/proc/mtd").decode("ascii"))
        cmdline = transport.read_file("/proc/cmdline").decode("ascii")
        if "ubi.mtd=" in cmdline or not re.search(r"(?:^|\s)root=/dev/ram0(?:\s|$)", cmdline):
            raise Am2FirstInstallError("full stock restore must execute in exact RAM recovery")
        transport.stage(work, staged)
        command = f"sh {shlex.quote(work + '/restore.sh')}"
        def invoke(mode: str, window: str = "", chunk: str = "") -> None:
            invocation = f"{command} {mode} {shlex.quote(work)} {anchor}"
            if window or chunk:
                invocation += " " + shlex.quote(window) + " " + shlex.quote(chunk)
            _invoke(transport, restore_session, session, invocation, "restore", anchor)
        invoke("preflight")
        census = _parse_kv(transport.read_file(work + "/census").decode("ascii"))
        if set(census) != {w.name for w in WINDOWS} or not set(census.values()) <= {"matches", "restore"}:
            raise Am2FirstInstallError("stock restore physical census differs")
        invoke("begin")
        for window, row in zip(WINDOWS, plan["windows"]):
            if window.preserve or (census[window.name] == "matches" and window.name != "transition-kernel"):
                session["verified_windows"].append(window.name)
                _atomic_json(restore_session, session)
                continue
            raw = read_window(artifact_dir, window)
            if _sha(raw) != row["sha256"]:
                raise Am2FirstInstallError("stock backup window changed before transfer")
            chunk = work + "/chunk-" + uuid.uuid4().hex
            transport.stage(chunk, {"payload": raw})
            invoke("commit" if window.name == "transition-kernel" else "restore", window.name, chunk + "/payload")
            session["verified_windows"].append(window.name)
            _atomic_json(restore_session, session)
        if session.get("state") != "stock_restored":
            raise Am2FirstInstallError("full stock restore did not complete its final readback")
        return session
    finally:
        transport.close()
