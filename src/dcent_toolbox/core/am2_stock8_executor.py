# SPDX-License-Identifier: GPL-3.0-only
"""Callable stock8 -> RAM recovery -> native AM2 host transaction.

The first stage commits the transition kernel last. Recovery stage2 is inside
the authenticated transition image and receives only bounded unit data. Neither
stage reboots; an explicit reboot separates stages and the saved SSH credential
is selected on reconnect. A receipt never claims hashing or physical recovery.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import json
from pathlib import Path
import re
import shlex
import struct
import uuid

from dcent_toolbox.core import am2_xil_first_install as contract
from dcent_toolbox.core.am2_first_install_executor import (
    Am2FirstInstallError, Am2FirstInstallInputs, Am2TargetTransport,
    BOOT_ENV_KEYS, VENDOR_BOOT_PLACEHOLDER, FPGA_SHA256,
    _atomic_json, _file_sha, _load_json, _parse_kv, _sha, _unique_json,
    capture_ssh_custody, use_recovery_client_key, validate_boot_template,
    validate_fpga_image, validate_kernel_image, validate_rootfs_image,
    validate_static_arm_writer, validate_first_install_config, validate_runtime_rootfs,
)
from dcent_toolbox.core.am2_install_network import static_network, stock_network
from dcent_toolbox.core.am2_stock_payload import PAYLOAD_NAMES, build_stock_migration
from dcent_toolbox.core.am2_stock_recovery import PROC_MTD, build_stock_kernel_recovery, derive_stock8_hwid

STAGE1_PATH = Path(__file__).resolve().parents[1] / "_am2_first_install/stock8-stage1.sh"
SOURCE = contract.SOURCE_STOCK_8PART
SESSION_SCHEMA = "dcent-toolbox.am2-stock8-session.v1"
MEMBERS = {
    "kernel": "payload/kernel", "rootfs": "payload/rootfs",
    "am2-fabric.itb": "payload/am2-fabric.itb",
    "am2-nand-window": "tools/am2-nand-window-armv7",
    "transition.itb": "payload/stock8-transition.itb",
    "system.bit.gz": "payload/system.bit.gz",
    "bootenv1.json": "payload/bootenv1.json",
    "env.defaults": "payload/stock8-boot-defaults.env",
    "fw_printenv": "tools/fw_printenv", "ld-musl-armhf.so.1": "tools/ld-musl-armhf.so.1",
    "libc.so": "tools/libc.so", "libgcc_s.so.1": "tools/libgcc_s.so.1",
    "stock8-stage2.sh": "transition/stock8-stage2.sh",
    "stock8-bootstrap.sh": "transition/stock8-bootstrap.sh",
    "stock8-template.json": "payload/stock8-template.json",
}
HELD_CLOSURE = {
    "fw_printenv": "73345c5e7ee51856f13d442937e4a32ba027c83d833cefff0735167c5ab41df5",
    "ld-musl-armhf.so.1": "f5b75de60c0096aac8ee91ca8e56ca2b62a37d769cd4645b2ba898be8ede21ba",
    "libc.so": "f5b75de60c0096aac8ee91ca8e56ca2b62a37d769cd4645b2ba898be8ede21ba",
    "libgcc_s.so.1": "aaf4f53be11137c1538e713fd8cef4abfb151edb4319e79e9daf27193b6c9d13",
}


@dataclass(frozen=True)
class Am2Stock8Inputs(Am2FirstInstallInputs):
    # None captures the known stock network.conf dialect. An explicit empty
    # file means DHCP; otherwise exact IP/MASK/GW/DNS data, never shell code.
    network_config: Path | None = None


def executable_stock8_members(path: Path, target: str) -> tuple[dict[str, bytes], str]:
    report = contract.inspect_am2_first_install_capsule(path)
    if (report.verdict != "capsule_ready" or report.board_target != target
            or SOURCE not in report.accepted_source_layouts
            or report.transition_mechanism != "boot_chain_repartition"):
        raise Am2FirstInstallError("capsule does not admit this stock8 target/source")
    members, digest, _ = contract._read_capsule_members(path)
    if digest != report.capsule_sha256 or members.get(contract.STAGE1_MEMBER) != STAGE1_PATH.read_bytes():
        raise Am2FirstInstallError("capsule changed or canonical stock8 executor differs")
    try:
        files = {name: members[member] for name, member in MEMBERS.items()}
    except KeyError as error:
        raise Am2FirstInstallError("stock8 capsule lacks an executable recovery input") from error
    files["stage1.sh"] = members[contract.STAGE1_MEMBER]
    validate_stock8_files(files, target)
    if getattr(report, "hardware_recipe", "board-default") == "board-default":
        validate_runtime_rootfs(files["rootfs"], target, report.version)
    else:
        verified = validate_runtime_rootfs(files["rootfs"], target, report.version, recipe=report.hardware_recipe)
        files["first-boot.sha256"] = verified["first_boot_config_sha256"].encode("ascii")
    return files, digest


def validate_stock8_files(files: dict[str, bytes], target: str = "am2-s19jpro-zynq") -> None:
    """Validate frozen package bytes before signing and again after admission."""
    validate_kernel_image(files["kernel"], target)
    validate_rootfs_image(files["rootfs"])
    validate_fpga_image(files["am2-fabric.itb"])
    validate_static_arm_writer(files["am2-nand-window"])
    validate_boot_template(files["bootenv1.json"], 1)
    for name, expected in HELD_CLOSURE.items():
        if _sha(files[name]) != expected:
            raise Am2FirstInstallError("stock8 fw_env executable closure differs from exercised donor")
    files["fw_setenv"] = files["fw_printenv"]
    try:
        import zlib
        decoder = zlib.decompressobj(31)
        bitstream = decoder.decompress(files["system.bit.gz"], 2083860)
        if (len(bitstream) != 2083859 or not decoder.eof or decoder.unused_data
                or decoder.unconsumed_tail or _sha(bitstream) != FPGA_SHA256):
            raise ValueError("recovery FPGA differs")
        metadata = json.loads(files["stock8-template.json"], object_pairs_hook=_unique_json)
        expected = {"schema": "dcentos.am2-stock8-recovery-template.v1",
                    "source_sha256": "dc795c621c0a70fd92c560f54434ab1e4617fe3da97c7e2795780b2bcb7af492",
                    "writer_sha256": _sha(files["am2-nand-window"]),
                    "transition_sha256": _sha(files["transition.itb"]),
                    "transition_bytes": len(files["transition.itb"]),
                    "bootstrap_sha256": _sha(files["stock8-bootstrap.sh"]),
                    "stage2_sha256": _sha(files["stock8-stage2.sh"])}
        if metadata != expected or not 1048576 < len(files["transition.itb"]) <= 8388608:
            raise ValueError("recovery producer receipt differs")
        if (files["transition.itb"][:4] != b"\xd0\x0d\xfe\xed"
                or struct.unpack_from(">I", files["transition.itb"], 4)[0] != len(files["transition.itb"])):
            raise ValueError("transition FIT extent differs")
    except (ValueError, KeyError, TypeError, zlib.error) as error:
        raise Am2FirstInstallError("stock8 authenticated recovery composition differs") from error


def stock8_defaults(raw: bytes, *, mac: str, hwid: str, anchor: str,
                    network: dict[str, str]) -> bytes:
    values = _parse_kv(raw.decode("ascii"))
    if (values.get("nandboot") != "run nandboot_recovery" or values.get("factory_reset") != "no"
            or any(key in values for key in ("uenv_reset", "nandboot_init", "dcent_env_initialization"))
            or any(not re.fullmatch(r"[A-Za-z0-9_]+", key) for key in values)
            or not {"auto_recovery", "nandboot_recovery", "mtdparts"} <= values.keys()):
        raise Am2FirstInstallError("stock8 recovery defaults do not preserve fixed boot policy")
    if any(key.startswith("recovery_net_") for key in values):
        raise Am2FirstInstallError("unit network settings do not belong in a public capsule")
    values.update(ethaddr=mac, miner_hwid=hwid, dcent_stock_request_sha256=anchor,
                  dcent_stock_stage="recovery_prepared",
                  **{key: value for key, value in network.items() if value})
    return "".join(f"{key}={value}\n" for key, value in sorted(values.items())).encode()


def _receipt(output: str, anchor: str, phase: str) -> dict:
    schema = f"dcentos.am2-stock8-{phase}-receipt.v1"
    start = output.rfind("schema=" + schema + "\n")
    if start < 0:
        raise Am2FirstInstallError("stock8 receipt missing; inspect retained session before retry")
    receipt = _parse_kv(output[start:])
    if (set(receipt) != {"schema", "request_sha256", "state", "reboot_performed"}
            or receipt["request_sha256"] != anchor or receipt["reboot_performed"] != "false"):
        raise Am2FirstInstallError("stock8 receipt differs from the admitted transaction")
    return receipt


def _invoke(transport, session_path, session, command, phase, anchor):
    session.update(state="operation_invoked", phase=phase)
    _atomic_json(session_path, session)
    code, output = transport.run(command)
    session.update(exit_code=code, output_tail=output[-65536:])
    _atomic_json(session_path, session)
    receipt = _receipt(output, anchor, phase)
    session.update(receipt=receipt, state=receipt["state"])
    _atomic_json(session_path, session)
    if code:
        raise Am2FirstInstallError("stock8 target operation incomplete; retained session binds its state")


def execute_am2_stock8_first_install(inputs: Am2Stock8Inputs, transport: Am2TargetTransport,
                                    session_path: Path, *, confirm: bool = False) -> dict:
    if not confirm:
        raise Am2FirstInstallError("stock8 first install requires explicit confirmation")
    target = contract.canonical_first_install_target(inputs.board_target)
    if inputs.source_layout != SOURCE or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", inputs.hwid):
        raise Am2FirstInstallError("stock8 source or exact hardware identity differs")
    files, digest = executable_stock8_members(inputs.capsule, target)
    if (inputs.recovery_image.is_symlink() or not inputs.recovery_image.is_file()
            or not 0 < inputs.recovery_image.stat().st_size
            or not re.fullmatch(r"[0-9a-f]{64}", inputs.recovery_sha256)
            or _file_sha(inputs.recovery_image) != inputs.recovery_sha256):
        raise Am2FirstInstallError("externally pinned physical recovery image required")
    from .am2_first_install_executor import _starter_binding
    files["dcentrald.toml"] = validate_first_install_config(inputs.config, **_starter_binding(files))
    if "first-boot.sha256" in files:
        raise Am2FirstInstallError("XIL first install requires independent live PSU topology before deployment")
    session_path.parent.mkdir(parents=True, exist_ok=True)
    scope = uuid.uuid4().hex
    work = "/tmp/dcent-am2-stock8-" + scope
    session = {"schema": SESSION_SCHEMA, "scope": scope, "target_host": transport.target_host,
               "remote_directory": work, "capsule_sha256": digest, "board_target": target,
               "source_layout": SOURCE, "mac": inputs.mac, "hwid": inputs.hwid,
               "stage1_sha256": _sha(files["stage1.sh"]),
               "stage2_sha256": _sha(files["stock8-stage2.sh"]), "state": "not_contacted"}
    _atomic_json(session_path, session, new=True)
    backup = build_stock_kernel_recovery(inputs.artifact_dir, target, inputs.mac,
                                         session_path.with_name(session_path.name + ".stock-kernel"))
    files["kernel-backup.container"] = Path(backup["path"]).read_bytes()
    session.update(backup_sha256=backup["metadata"]["backup_manifest_sha256"],
                   kernel_recovery=backup, recovery_image_sha256=inputs.recovery_sha256)
    _atomic_json(session_path, session)
    try:
        transport.open()
        from .am2_first_install_executor import refuse_braiins_2610
        observed_map = transport.read_file("/proc/mtd")
        refuse_braiins_2610(observed_map.decode("ascii"))
        if (transport.read_file("/sys/class/net/eth0/address").decode().strip() != inputs.mac
                or observed_map != PROC_MTD):
            raise Am2FirstInstallError("live stock unit/map differs from full backup")
        serial = transport.read_file("/config/sn", 4096)
        if derive_stock8_hwid(serial, inputs.mac) != inputs.hwid:
            raise Am2FirstInstallError("live stock serial differs from the admitted hardware identity")
        if inputs.network_config is None:
            network_raw, network_env = stock_network(transport.read_file("/config/network.conf", 16384))
        else:
            path = inputs.network_config
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 16384:
                raise Am2FirstInstallError("explicit network configuration is invalid")
            network_raw, network_env = static_network(path.read_bytes())
        files["network-static"] = network_raw
        session["recovery_target_host"] = network_env.get("recovery_net_ip") or transport.target_host
        capture_ssh_custody(transport, session_path, files, session)
        boot = validate_boot_template(files["bootenv1.json"], 1)
        boot["dcent_vendor_nandboot"] = "run nandboot_recovery"
        files["env.boot"] = "".join(f"{key} {value}\n" for key, value in sorted(boot.items())).encode()
        migration, anchor = build_stock_migration(
            {name: files[name] for name in PAYLOAD_NAMES}, board_target=target, mac=inputs.mac,
            hwid=inputs.hwid, kernel_backup_sha256=backup["sha256"], kernel_backup_size=backup["bytes"],
            original_kernel_sha256=backup["metadata"]["kernel_sha256"])
        files["migration.container"] = migration
        files["env.defaults"] = stock8_defaults(files["env.defaults"], mac=inputs.mac,
                                                hwid=inputs.hwid, anchor=anchor, network=network_env)
        request = {"schema": "dcentos.am2-stock8-stage1-request.v1", "source": SOURCE,
                   "board_target": target, "mac": inputs.mac, "hwid": inputs.hwid,
                   "migration_request_sha256": anchor,
                   "original_kernel_sha256": backup["metadata"]["kernel_sha256"]}
        hashes = {"writer": "am2-nand-window", "transition": "transition.itb",
                  "recovery_fpga": "system.bit.gz", "kernel_backup": "kernel-backup.container",
                  "migration": "migration.container", "defaults": "env.defaults",
                  "fw_tool": "fw_printenv", "loader": "ld-musl-armhf.so.1",
                  "libc": "libc.so", "libgcc": "libgcc_s.so.1"}
        request.update({key + "_sha256": _sha(files[name]) for key, name in hashes.items()})
        files["request"] = "".join(f"{key}={value}\n" for key, value in sorted(request.items())).encode()
        request_sha = _sha(files["request"])
        session.update(request_sha256=request_sha, migration_request_sha256=anchor, state="staging")
        _atomic_json(session_path, session)
        # Do not duplicate the multi-megabyte migration members in target RAM.
        staged = {name: files[name] for name in set(hashes.values()) | {"stage1.sh", "request", "fw_setenv"}}
        transport.stage(work, staged)
        for mode, expected in (("preflight", "preflight_ready"), ("install", "kernel_committed")):
            command = f"sh {shlex.quote(work + '/stage1.sh')} {mode} {shlex.quote(work)} {request_sha}"
            _invoke(transport, session_path, session, command, "stage1", request_sha)
            if session["state"] != expected:
                raise Am2FirstInstallError("stock8 target did not complete the expected stage")
        return session
    finally:
        transport.close()


def resume_am2_stock8_first_install(session_path: Path, transport: Am2TargetTransport, *,
                                   action: str = "status", confirm: bool = False,
                                   recovery_boot: bool = False) -> dict:
    allowed = {"status", "install", "restore-stock-kernel"} if recovery_boot else {"status", "install", "restore-kernel"}
    if action not in allowed or (action != "status" and not confirm):
        raise Am2FirstInstallError("stock8 resume action or confirmation missing")
    session = _load_json(session_path)
    expected_host = session.get("recovery_target_host", session.get("target_host")) if recovery_boot else session.get("target_host")
    if session.get("schema") != SESSION_SCHEMA or expected_host != transport.target_host:
        raise Am2FirstInstallError("stock8 session target differs")
    directory = session.get("remote_directory", "")
    if not re.fullmatch(r"/tmp/dcent-am2-stock8-[0-9a-f]{32}", directory):
        raise Am2FirstInstallError("stock8 remote session directory differs")
    phase = "stage2" if recovery_boot else "stage1"
    anchor = session.get("migration_request_sha256" if recovery_boot else "request_sha256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", anchor):
        raise Am2FirstInstallError("stock8 session lacks the admitted request")
    if recovery_boot:
        use_recovery_client_key(session_path, session, transport)
    try:
        transport.open()
        from .am2_first_install_executor import refuse_braiins_2610
        refuse_braiins_2610(transport.read_file("/proc/mtd", 16384).decode("ascii"))
        if transport.read_file("/sys/class/net/eth0/address").decode().strip() != session["mac"]:
            raise Am2FirstInstallError("stock8 resumed unit identity differs")
        script = "/usr/sbin/dcent-stock-stage2" if recovery_boot else directory + "/stage1.sh"
        request_path = "/tmp/dcent-stock-recovery/inputs/request" if recovery_boot else directory + "/request"
        if (_sha(transport.read_file(script, 131072)) != session.get(phase + "_sha256")
                or _sha(transport.read_file(request_path)) != anchor):
            raise Am2FirstInstallError("stock8 recovery executor/request changed")
        command = f"sh {shlex.quote(script)} {action}"
        if not recovery_boot:
            command += f" {shlex.quote(directory)} {anchor}"
        _invoke(transport, session_path, session, command, phase, anchor)
        if action != "status":
            expected = {
                ("stage1", "install"): "kernel_committed",
                ("stage1", "restore-kernel"): "stock_kernel_restored",
                ("stage2", "install"): "committed",
                ("stage2", "restore-stock-kernel"): "stock_boot_window_restored",
            }[(phase, action)]
            if session["state"] != expected:
                raise Am2FirstInstallError(
                    f"stock8 {phase} {action} did not complete: {session['state']}"
                )
        return session
    finally:
        transport.close()
