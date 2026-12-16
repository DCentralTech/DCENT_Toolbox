# SPDX-License-Identifier: GPL-3.0-only
"""Assemble the reviewed BBCtrl recovery and execution files on development SD media."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from .am3_bb_execution_media import inspect_execution_media
from .am3_bb_sd_authoring import (
    EPOCH_PIN_ENV,
    MIB,
    MIN_IMAGE_MIB,
    P1_START,
    P2_START,
    copy_sparse,
    file_sha,
    mbr,
    run,
    uenv,
)
from .am3_bb_recovery_keys import host_key_identity
from .am3_bb_recovery_media import _custody, _ext_directory, _read
from .am3_bb_recovery_service import authorized_key
from .current_sd_copy import (
    _Directory,
    _File,
    _metadata,
    _require_backend,
    _resources,
)

MAP_SHA256 = "41d44effdfdb4762dd24e5fde4f2c532cd7643ab13c3b4dda8cb7a4fe87fcfab"
MAP_SCHEMA = "dcent.bb-raw-bootz-execution-seven-files.v1"
IMAGE_BYTES = MIN_IMAGE_MIB * MIB
SECTOR_BYTES = 512
BOOT_OFFSET = P1_START * SECTOR_BYTES
DATA_OFFSET = P2_START * SECTOR_BYTES
VOLUME_LABEL = "DCENTBBDEV"
KEY_DIRECTORY = "/dcent-recovery-tools"
OPERATOR_KEY_NAME = "operator.pub"
HOST_KEY_NAME = "ssh_host_ed25519_key"
DEFAULT_ENVIRONMENT = "uEnv.txt"
EXECUTION_ENVIRONMENT = "uEnv.raw-bootz-execution.txt"
RECOVERY_ENVIRONMENT = "uEnv.recovery.txt"


def sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def payload(file_map: Path) -> dict[str, bytes]:
    """Use the reviewed, independently inspected map and its exact member bytes."""
    raw = _read(file_map, 8192)
    if sha(raw) != MAP_SHA256:
        raise ValueError("The execution file map must match the reviewed BBCtrl development generation")
    document = json.loads(raw)
    if document["schema"] != MAP_SCHEMA:
        raise ValueError("The BBCtrl execution file-map schema differs")
    members = {}
    for name, expected in document["files"].items():
        body = _read(file_map.parent / "files" / name, expected["bytes"])
        if len(body) != expected["bytes"] or sha(body) != expected["sha256"]:
            raise ValueError(f"Execution file differs from the reviewed map: {name}")
        members[name] = body
    # Preserve the separate, explicit execution environment. Normal uEnv
    # selects the independently retained recovery files.
    members[DEFAULT_ENVIRONMENT] = uenv("ttyS0")
    return members


def select_boot_entry(members: dict[str, bytes], boot_entry: str) -> None:
    if boot_entry == "recovery":
        return
    if boot_entry != "execution":
        raise ValueError("Choose the recovery or execution boot entry")

    lines = members[EXECUTION_ENVIRONMENT].decode("ascii").splitlines()
    if len(lines) != 2 or not lines[0].startswith("bootargs=") or not lines[1].startswith("bootcmd="):
        raise ValueError("The reviewed execution environment requires bootargs and bootcmd")
    bootargs = lines[0].removeprefix("bootargs=")
    bootcmd = lines[1].removeprefix("bootcmd=")
    members[RECOVERY_ENVIRONMENT] = members[DEFAULT_ENVIRONMENT]
    # The resident SD command resumes by running uenvcmd after import.
    # Keep the reviewed execution arguments and guarded load sequence intact.
    members[DEFAULT_ENVIRONMENT] = (
        f"bootenv={DEFAULT_ENVIRONMENT}\nuenvcmd=setenv bootargs {bootargs}; {bootcmd}\n"
    ).encode("ascii")


def verify_image(image: Path, members: dict[str, bytes], boot: Path, data: Path) -> dict:
    with image.open("rb") as stream:
        if stream.read(SECTOR_BYTES) != mbr(MIN_IMAGE_MIB):
            raise ValueError("Development SD partition table differs")
    inspected = inspect_execution_media(image)
    expected = {name: {"bytes": len(body), "sha256": sha(body)} for name, body in members.items()}
    if inspected["fat_files"] != expected or inspected["fat_sha256"] != file_sha(boot):
        raise ValueError("FAT region differs after assembly")
    if inspected["data_partition"]["sha256"] != file_sha(data):
        raise ValueError("ext4 region differs after assembly")
    return {"fat_sha256": inspected["fat_sha256"], "ext4_sha256": inspected["data_partition"]["sha256"],
            "image_sha256": inspected["image_sha256"]}


def transport_inputs(operator_key: Path, host_key: Path, resources: list) -> tuple[dict[str, bytes], dict, list[_File]]:
    files = []
    for path, maximum in ((operator_key, 1024), (host_key, 83)):
        directory = _Directory(path.absolute().parent)
        resources.append(directory)
        held = _File(directory, path.name, maximum)
        resources.append(held)
        files.append(held)
    info = os.fstat(files[1].fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("Use an owned mode-0600 Dropbear host key")
    operator, host = (b"".join(item.chunks()) for item in files)
    authorized_key(operator)
    identity = host_key_identity(host)
    identity["operator_public_key_sha256"] = sha(operator)
    return {OPERATOR_KEY_NAME: operator, HOST_KEY_NAME: host}, identity, files


def build(file_map: Path, output: Path, *, operator_key: Path | None = None,
          host_key: Path | None = None, boot_entry: str = "recovery") -> dict:
    _require_backend()
    file_map, output = file_map.absolute(), output.absolute()
    if output.is_symlink() or output.exists() or output.suffix != ".img":
        raise ValueError("Choose a new ordinary .img output file")
    if (operator_key is None) != (host_key is None):
        raise ValueError("Supply both the operator public key and the Dropbear host key")
    members = payload(file_map)
    select_boot_entry(members, boot_entry)
    transport = {}
    published = False
    try:
        with _resources() as resources:
            destination = _Directory(output.parent)
            resources.append(destination)
            info = os.fstat(destination.fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("Choose an owned output parent without group or world write permission")
            keys, key_files = {}, []
            data_identity = MAP_SHA256
            if operator_key is not None and host_key is not None:
                keys, transport, key_files = transport_inputs(operator_key, host_key, resources)
                data_identity += ":" + transport["host_key_sha256"]
            data_id = str(uuid.uuid5(uuid.NAMESPACE_URL, data_identity))
            with tempfile.TemporaryDirectory(prefix=".dcent-bbb-media-", dir=destination.path) as folder:
                staging = _Directory(Path(folder), parent=destination)
                resources.append(staging)
                image, boot, data = assemble(staging.path, members, keys, data_id)
                with image.open("rb") as candidate:
                    verified = os.fstat(candidate.fileno())
                    verified_metadata = _metadata(verified)
                    observed = verify_image(image, members, boot, data)
                    staging.check()
                    named = os.stat(image.name, dir_fd=staging.fd, follow_symlinks=False)
                    if (_metadata(named) != verified_metadata
                            or _metadata(os.fstat(candidate.fileno())) != verified_metadata):
                        raise ValueError("Staged image changed during verification")
                    for item in key_files:
                        item.check()
                    os.link(image.name, output.name, src_dir_fd=staging.fd, dst_dir_fd=destination.fd,
                            follow_symlinks=False)
                    published = True
                    os.unlink(image.name, dir_fd=staging.fd)
                    result = _File(destination, output.name, IMAGE_BYTES)
                    resources.append(result)
                    linked = os.fstat(result.fd)
                    if (not os.path.samestat(verified, linked) or linked.st_mode != verified.st_mode
                            or linked.st_uid != verified.st_uid or result.size != IMAGE_BYTES
                            or result.sha != observed["image_sha256"]):
                        raise ValueError("Published image bytes or identity differ from the verified stage")
                    os.fsync(destination.fd)
                    result.check()
                    for item in key_files:
                        item.check()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        if published:
            raise ValueError(f"Output remains at {output} after failed final verification: {error}") from error
        raise
    return {
        "schema": "dcentos.bbctrl-execution-development-media/v1",
        "state": "development_media_assembled_and_read_back",
        "board_target": "am3-bb-s19jpro", "profile": "bbctrl-s19j-20210622",
        "image_path": str(output), "image_bytes": IMAGE_BYTES, "source_map_sha256": MAP_SHA256,
        "fat_files": {name: {"bytes": len(body), "sha256": sha(body)} for name, body in members.items()},
        "data_initial_state": "recovery_transport_ext4" if transport else "empty_ext4", "data_uuid": data_id,
        "default_environment": DEFAULT_ENVIRONMENT, "execution_environment": EXECUTION_ENVIRONMENT,
        "selected_boot_entry": boot_entry,
        "recovery_environment": RECOVERY_ENVIRONMENT if boot_entry == "execution" else DEFAULT_ENVIRONMENT,
        "recovery_credentials_provisioned": bool(transport), "physical_writes": False,
        "physical_boot_validated": False, "release_published": False, **observed,
        **({"recovery_transport": transport} if transport else {}),
    }


def provision_transport(data: Path, stage: Path, keys: dict[str, bytes]) -> None:
    paths = [("/dcent-backups", "040700"), (KEY_DIRECTORY, "040755")]
    commands = ["mkdir " + name for name, _ in paths]
    for index, (name, body) in enumerate(keys.items()):
        source = stage / f"key-{index}"
        with source.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(body)
        target = KEY_DIRECTORY + "/" + name
        commands.append(f"write {source.name} {target}")
        paths.append((target, "0100600"))
    for target, mode in paths:
        commands.extend([f"set_inode_field {target} mode {mode}", f"set_inode_field {target} uid 0",
                         f"set_inode_field {target} gid 0"])
    command_file = stage / "transport.debugfs"
    command_file.write_text("\n".join(commands) + "\n", encoding="ascii")
    run(["debugfs", "-w", "-f", command_file.name, str(data)], cwd=stage, env_extra=EPOCH_PIN_ENV)

    root = _ext_directory(data, "/", stage)
    if set(root) != {"lost+found", "dcent-backups", KEY_DIRECTORY[1:]}:
        raise ValueError("Unexpected recovery transport data directory")
    for name, mode in (("lost+found", 0o40700), ("dcent-backups", 0o40700), (KEY_DIRECTORY[1:], 0o40755)):
        _custody(root[name], mode)
    if _ext_directory(data, "/dcent-backups", stage) or _ext_directory(data, "/lost+found", stage):
        raise ValueError("New recovery backup directories must be empty")
    members = _ext_directory(data, KEY_DIRECTORY, stage)
    if set(members) != set(keys) or len({item["inode"] for item in members.values()}) != len(keys):
        raise ValueError("Unexpected or aliased recovery transport entries")
    for index, (name, body) in enumerate(keys.items()):
        _custody(members[name], 0o100600, maximum=len(body))
        destination = stage / f"readback-key-{index}"
        run(["debugfs", "-R", f"dump {KEY_DIRECTORY}/{name} {destination.name}", str(data)], cwd=stage)
        if _read(destination, len(body)) != body:
            raise ValueError(f"Recovery transport entry differs after readback: {name}")


def assemble(stage: Path, members: dict[str, bytes], keys: dict[str, bytes], data_id: str) -> tuple[Path, Path, Path]:
    tools = ["mkfs.fat", "mmd", "mcopy", "fsck.fat", "mke2fs", "e2fsck"]
    if keys:
        tools.append("debugfs")
    missing = [tool for tool in tools if shutil.which(tool) is None]
    if missing:
        raise ValueError("Install Linux dosfstools, mtools and e2fsprogs. Missing tools: " + ", ".join(missing))
    boot, data, image = stage / "boot.fat", stage / "data.ext4", stage / "sd.img"
    with boot.open("xb") as stream:
        stream.truncate(DATA_OFFSET - BOOT_OFFSET)
    run(["mkfs.fat", "--invariant", "-F", "16", "-n", VOLUME_LABEL, str(boot)], cwd=stage)
    for directory in ("dcent-recovery", "dcent-raw-bootz-execution"):
        run(["mmd", "-i", str(boot), "::/" + directory], cwd=stage)
    member = stage / "member"
    for name, body in members.items():
        member.write_bytes(body)
        run(["mcopy", "-i", str(boot), str(member), "::/" + name], cwd=stage)
    run(["fsck.fat", "-n", str(boot)], cwd=stage)

    with data.open("xb") as stream:
        stream.truncate(IMAGE_BYTES - DATA_OFFSET)
    run(["mke2fs", "-F", "-q", "-t", "ext4", "-L", VOLUME_LABEL,
         "-U", data_id, "-O", "^metadata_csum,^64bit",
         "-E", f"root_owner=0:0,hash_seed={data_id},lazy_itable_init=0,lazy_journal_init=0", str(data)],
        cwd=stage, env_extra=EPOCH_PIN_ENV)
    if keys:
        provision_transport(data, stage, keys)
    run(["e2fsck", "-fn", str(data)], cwd=stage)

    with image.open("xb") as output_stream:
        os.fchmod(output_stream.fileno(), 0o600)
        output_stream.truncate(IMAGE_BYTES)
        output_stream.write(mbr(MIN_IMAGE_MIB))
        copy_sparse(boot, output_stream, BOOT_OFFSET)
        copy_sparse(data, output_stream, DATA_OFFSET)
        output_stream.flush()
        os.fsync(output_stream.fileno())
    return image, boot, data


def _compose_arguments(parser):
    parser.add_argument("--file-map", type=Path, required=True, help="Reviewed file-map.json with its adjacent files/")
    parser.add_argument("--output", type=Path, required=True, help="New DEVELOPMENT_ONLY .img on the host")
    parser.add_argument("--operator-key", type=Path, help="OpenSSH Ed25519 public key for fixed recovery commands")
    parser.add_argument("--host-key", type=Path, help="Private mode-0600 Dropbear Ed25519 host key")
    parser.add_argument("--boot-entry", choices=("recovery", "execution"), default="recovery",
                        help="Select the default development boot entry (default: recovery)")


def register_compose(operations):
    parser = operations.add_parser("compose", help="Prepare a BBCtrl development image on the host")
    _compose_arguments(parser)
    parser.set_defaults(func=run_compose)


def run_compose(args) -> int:
    try:
        result = build(args.file_map, args.output, operator_key=args.operator_key, host_key=args.host_key,
                       boot_entry=args.boot_entry)
        print(json.dumps(result, indent=2, sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Development media preparation failed: {error}", file=sys.stderr)
        return 2
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    _compose_arguments(parser)
    return run_compose(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
