# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Original offline runtime consumed by the existing CV minerfs startup hook.

Only CPU/ABI/CLI checks and proc/device-tree inventory run automatically.
An optional fan diagnostic is packaged for explicit manual use; sysfs capture
and the kernel driver's hardware custody are not qualified by this package.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import io
import json
import os
from pathlib import Path, PurePosixPath
import shlex
import struct
import tarfile
from typing import Mapping

from dcent_toolbox.core import cv_overlay_package as overlay
from dcent_toolbox.core import cv_minerfs_startup_artifact as startup

ARCHIVE_FILE = "runtime-stage.tar.gz"
RUNTIME_BINDING_FILE = "runtime-binding.json"
MAX_ELF_BYTES = 256 * 1024 * 1024
MAX_CONFIG_BYTES = 64 * 1024
_MAX_ARCHIVE_BYTES = 2 * MAX_ELF_BYTES + 1024 * 1024
_MAX_BINDING_BYTES = 128 * 1024


class CvDiagnosticRuntimeError(startup.CvMinerfsArtifactError):
    """Diagnostic inputs or reproduced offline package bytes differ."""


@dataclass(frozen=True)
class CvDiagnosticRuntimePackage:
    archive: bytes
    manifest: Mapping
    files: Mapping[str, tuple[bytes, int]]


def _pinned(data: bytes, expected: str, role: str) -> None:
    if (type(data) is not bytes or not 0 < len(data) <= MAX_ELF_BYTES
            or type(expected) is not str or len(expected) != 64
            or any(c not in "0123456789abcdef" for c in expected)
            or startup._sha(data) != expected):
        raise CvDiagnosticRuntimeError(role + " requires bounded exact SHA-256-pinned bytes")


def _elf(data: bytes) -> dict:
    """Bounded AArch64 executable metadata; permits dependency-free static PIE.

    This does not prove provenance, CPU execution, kernel ABI or CV HAL support.
    """
    def cut(offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > len(data):
            raise CvDiagnosticRuntimeError("ELF range exceeds the supplied executable")
        return data[offset:offset + size]

    if len(data) < 64 or cut(0, 7) != b"\x7fELF\x02\x01\x01":
        raise CvDiagnosticRuntimeError("little-endian ELF64 AArch64 executable required")
    kind, machine, version, entry, phoff, _, _, ehsize, phsize, phnum, *_ = struct.unpack(
        "<HHIQQQIHHHHHH", cut(16, 48))
    if (kind not in (2, 3) or machine != 183 or version != 1 or ehsize != 64
            or phsize != 56 or not 0 < phnum <= 4096):
        raise CvDiagnosticRuntimeError("unsupported AArch64 executable/program-header layout")
    cut(phoff, phsize * phnum)
    executable_entry = False
    for index in range(phnum):
        ptype, flags, offset, address, _, filesz, memsz, _ = struct.unpack(
            "<IIQQQQQQ", cut(phoff + index * phsize, phsize))
        cut(offset, filesz)
        if ptype == 3:
            raise CvDiagnosticRuntimeError("external ELF interpreter is not packaged")
        if ptype == 1:
            if filesz > memsz or address + memsz > 1 << 64:
                raise CvDiagnosticRuntimeError("ELF load segment is invalid")
            executable_entry |= bool(flags & 1 and address <= entry < address + filesz)
        if ptype == 2:
            if not filesz or filesz % 16 or filesz // 16 > 65536:
                raise CvDiagnosticRuntimeError("invalid ELF dynamic table")
            terminated = False
            for position in range(offset, offset + filesz, 16):
                tag, _ = struct.unpack("<qQ", cut(position, 16))
                if tag == 1:
                    raise CvDiagnosticRuntimeError("ELF DT_NEEDED dependencies are not packaged")
                if tag == 0:
                    terminated = True
                    break
            if not terminated:
                raise CvDiagnosticRuntimeError("unterminated ELF dynamic table")
    if not executable_entry:
        raise CvDiagnosticRuntimeError("ELF entry must lie in a file-backed executable load segment")
    return {"class": 64, "endian": "little", "machine": 183,
            "type": kind, "external_interpreter": False, "dt_needed": False,
            "execution_qualified": False}


def _fan_profile(raw: bytes) -> tuple[dict, list[str]]:
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_CONFIG_BYTES:
        raise CvDiagnosticRuntimeError("bounded explicit fan profile JSON required")
    try:
        config = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as error:
        raise CvDiagnosticRuntimeError("invalid fan profile JSON") from error
    keys = {"profile", "sysfs_root", "output_provider", "capture_provider", "fan_map"}
    if (type(config) is not dict or set(config) != keys
            or config["profile"] != "s19kpro-cv-bhb56"
            or any(type(config[k]) is not str or not config[k] or "\x00" in config[k]
                   for k in keys - {"fan_map"})
            or not PurePosixPath(config["sysfs_root"]).is_absolute()):
        raise CvDiagnosticRuntimeError("exact declared profile and explicit paths required")
    for key in ("output_provider", "capture_provider"):
        parts = config[key].split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise CvDiagnosticRuntimeError("explicit relative provider paths required")
    channels = config["fan_map"]
    if (type(channels) is not list or len(channels) != 4
            or any(type(c) is not int for c in channels) or sorted(channels) != [0, 1, 2, 3]):
        raise CvDiagnosticRuntimeError("complete explicit four-channel permutation required")
    if len(startup._json(config)) > MAX_CONFIG_BYTES:
        raise CvDiagnosticRuntimeError("canonical fan profile exceeds the serialized config bound")
    argv = ["--profile", config["profile"], "--sysfs-root", config["sysfs_root"],
            "--output-provider", config["output_provider"],
            "--capture-provider", config["capture_provider"],
            "--fan-map", ",".join(map(str, channels))]
    return config, argv


def _entry_script(daemon_sha256: str, config_sha256: str) -> bytes:
    # The helper is also exercised with a labelled shell stub in contract-only
    # tests. The exported package factory always requires a pinned AArch64 ELF.
    return f'''#!/bin/sh
# First-party diagnostic-only entry. No stock service, config or control changes.
# Noargs is the real S78 hook contract. Overrides are explicit manual/fixture use.
set -u
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
umask 077
ROOT={shlex.quote(overlay.STAGE_ROOT)}
EMULATOR=
case "$#" in
    0) ;;
    2|4)
        [ "$1" = --stage-root ] || exit 2
        ROOT=$2
        if [ "$#" -eq 4 ]; then
            [ "$3" = --emulator ] && [ -x "$4" ] || exit 2
            case "$4" in /*) EMULATOR=$4 ;; *) exit 2 ;; esac
        fi
        ;;
    *) echo "diagnostic-only: invalid explicit manual arguments" >&2; exit 2 ;;
esac
for tool in cp chmod sha256sum timeout env uname cat mktemp; do
    command -v "$tool" >/dev/null 2>&1 || {{ echo "diagnostic-only: required tool absent: $tool" >&2; exit 2; }}
done
# Never accept a precreated intermediate parent under public /tmp. Its owner
# could rename/replace WORK between verification and exec despite WORK0700.
WORK=$(mktemp -d /tmp/dcentos-diagnostic.XXXXXX) || exit 2
chmod 700 "$WORK" || exit 2
fail() {{ echo "diagnostic-only: $1; report=$WORK" >&2; exit 2; }}
timeout -s KILL 5 cp "$ROOT/bin/dcentrald" "$WORK/dcentrald" || fail "daemon copy failed"
printf '%s  %s\n' '{daemon_sha256}' "$WORK/dcentrald" | sha256sum -c - >"$WORK/daemon-integrity.txt" 2>&1 || fail "daemon SHA-256 differs"
timeout -s KILL 5 cp "$ROOT/config/diagnostic.json" "$WORK/diagnostic.json" || fail "config copy failed"
printf '%s  %s\n' '{config_sha256}' "$WORK/diagnostic.json" | sha256sum -c - >"$WORK/config-integrity.txt" 2>&1 || fail "diagnostic config SHA-256 differs"
chmod 700 "$WORK/dcentrald" || fail "private daemon mode failed"
run_info() {{
    destination=$1; shift
    (
        # Shell file-size blocks, not a claimed cross-shell byte unit.
        ulimit -f 64 || exit 2
        if [ -n "$EMULATOR" ]; then
            exec env -i PATH="$PATH" timeout -s KILL 5 "$EMULATOR" "$WORK/dcentrald" "$@"
        else
            exec env -i PATH="$PATH" timeout -s KILL 5 "$WORK/dcentrald" "$@"
        fi
    ) >"$WORK/$destination" 2>&1
}}
run_info version.txt --version || fail "bounded --version failed"
run_info help.txt --help || fail "bounded --help failed"
(
    ulimit -f 64 || exit 2
    echo 'mode=diagnostic-only; mining_started=false; hardware_control=none'
    timeout -s KILL 5 uname -a || exit 2
    for item in /proc/cmdline /proc/device-tree/model; do
        if [ -r "$item" ]; then
            printf '\n%s\n' "$item"
            timeout -s KILL 5 cat "$item" || exit 2
        fi
    done
) >"$WORK/inventory.txt" 2>&1 || fail "bounded proc inventory failed"
printf '%s\n' 'mode=diagnostic-only' 'mining_started=false' "report=$WORK"
cat "$WORK/version.txt"
# No automatic fan diagnostic or full daemon invocation follows this point.
exit 0
'''.encode()


def _manual_fan_script(elf_sha: str, config_sha: str, argv: list[str]) -> bytes:
    args = " ".join(shlex.quote(value) for value in argv)
    return f'''#!/bin/sh
# Manual-only. Userspace reads may trigger kernel capture operations.
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH
umask 077
if [ "$#" -ne 2 ] || [ "$1" != run ] || [ "$2" != --acknowledge-kernel-capture ]; then
    echo 'Manual only: run --acknowledge-kernel-capture; exact kernel mapping/custody remains operator responsibility.' >&2
    exit 2
fi
ROOT={shlex.quote(overlay.STAGE_ROOT)}
WORK=$(mktemp -d /tmp/dcentos-manual-fan.XXXXXX) || exit 2
cp "$ROOT/bin/cv-fan-diagnostic" "$WORK/diagnostic" || exit 2
cp "$ROOT/config/fan-profile.json" "$WORK/profile.json" || exit 2
printf '%s  %s\n' '{elf_sha}' "$WORK/diagnostic" | sha256sum -c - || exit 2
printf '%s  %s\n' '{config_sha}' "$WORK/profile.json" | sha256sum -c - || exit 2
chmod 700 "$WORK/diagnostic" || exit 2
exec env -i PATH="$PATH" "$WORK/diagnostic" {args}
'''.encode()


def build_cv_diagnostic_runtime_package(
    *, daemon: bytes, daemon_sha256: str, fan_diagnostic: bytes | None = None,
    fan_diagnostic_sha256: str | None = None, fan_profile: bytes | None = None,
) -> CvDiagnosticRuntimePackage:
    _pinned(daemon, daemon_sha256, "daemon")
    daemon_elf = _elf(daemon)
    has_fan = any(value is not None for value in (fan_diagnostic, fan_diagnostic_sha256, fan_profile))
    files: dict[str, tuple[bytes, int]] = {"bin/dcentrald": (daemon, 0o755)}
    fan_metadata = None
    if has_fan:
        if fan_diagnostic is None or fan_diagnostic_sha256 is None or fan_profile is None:
            raise CvDiagnosticRuntimeError("manual diagnostic ELF, SHA-256 and explicit profile are all required")
        _pinned(fan_diagnostic, fan_diagnostic_sha256, "manual fan diagnostic")
        metadata = _elf(fan_diagnostic)
        profile, argv = _fan_profile(fan_profile)
        profile_bytes = startup._json(profile)
        files["bin/cv-fan-diagnostic"] = (fan_diagnostic, 0o755)
        files["config/fan-profile.json"] = (profile_bytes, 0o600)
        files["scripts/dcent_fan_manual.sh"] = (
            _manual_fan_script(fan_diagnostic_sha256, startup._sha(profile_bytes), argv), 0o755)
        fan_metadata = {"elf": metadata, "profile_declaration": profile,
                        "automatic_execution": False, "hardware_custody_qualified": False}
    config = startup._json({"schema": "dcentos.cv-diagnostic-config.v1", "mode": "diagnostic-only",
                            "automatic_daemon_arguments": [["--version"], ["--help"]],
                            "inventory": ["uname", "/proc/cmdline", "/proc/device-tree/model"],
                            "fan_capture_automatic": False, "mining_started": False})
    files["config/diagnostic.json"] = (config, 0o600)
    files[overlay.ENTRY_SCRIPT] = (_entry_script(daemon_sha256, startup._sha(config)), 0o755)
    manifest = {
        "schema": "dcentos.cv-diagnostic-runtime-package.v1", "mode": "diagnostic-only",
        "extraction_root": "/nvdata", "stage_root": overlay.STAGE_ROOT,
        "startup_entry": overlay.STAGE_ROOT + "/" + overlay.ENTRY_SCRIPT,
        "manual_fixture_overrides": ["--stage-root", "--emulator"],
        "daemon_elf": daemon_elf, "manual_fan_diagnostic": fan_metadata,
        "automatic_one_shot_timeout_seconds": 5, "automatic_output_file_limit_shell_blocks": 64,
        "files": [{"path": name, "bytes": len(data), "sha256": startup._sha(data), "mode": mode}
                  for name, (data, mode) in sorted(files.items())],
        "mining_started": False, "cv_asic_hal_ready": False, "hardware_boot_qualified": False,
        "authorizes_execution": False, "authorizes_native_installation": False,
        "on_device_runtime_authentication": False, "device_contact": "none",
    }
    files["runtime-manifest.json"] = (startup._json(manifest), 0o644)
    sums = "".join(startup._sha(data) + "  " + name + "\n" for name, (data, _) in sorted(files.items()))
    files["SHA256SUMS"] = (sums.encode(), 0o644)
    root = PurePosixPath(overlay.STAGE_ROOT).name
    directories = {root}
    for name in files:
        directories.update(str(parent) for parent in (PurePosixPath(root) / name).parents if str(parent) != ".")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(directories):
            item = tarfile.TarInfo(name); item.type = tarfile.DIRTYPE; item.mode = 0o755
            tar.addfile(item)
        for name, (data, mode) in sorted(files.items()):
            item = tarfile.TarInfo(root + "/" + name)
            item.mode = mode; item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
    return CvDiagnosticRuntimePackage(gzip.compress(output.getvalue(), mtime=0), manifest, files)


def _runtime_sources(*, diagnostic_daemon: Path, diagnostic_daemon_sha256: str,
                     fan_diagnostic: Path | None = None, fan_diagnostic_sha256: str | None = None,
                     fan_profile: Path | None = None) -> CvDiagnosticRuntimePackage:
    return build_cv_diagnostic_runtime_package(
        daemon=startup._read_regular_file(diagnostic_daemon, limit=MAX_ELF_BYTES),
        daemon_sha256=diagnostic_daemon_sha256,
        fan_diagnostic=(startup._read_regular_file(fan_diagnostic, limit=MAX_ELF_BYTES)
                        if fan_diagnostic is not None else None),
        fan_diagnostic_sha256=fan_diagnostic_sha256,
        fan_profile=(startup._read_regular_file(fan_profile, limit=MAX_CONFIG_BYTES)
                     if fan_profile is not None else None))


def _runtime_binding(package: CvDiagnosticRuntimePackage, artifact, binding: dict) -> dict:
    hook = binding["raw_bridge"]["startup_manifest"]
    if (hook["required_stage_root"] != overlay.STAGE_ROOT
            or hook["required_staged_entry"] != overlay.ENTRY_SCRIPT
            or hook["required_staged_entry_sha256"] != startup._sha(package.files[overlay.ENTRY_SCRIPT][0])):
        raise CvDiagnosticRuntimeError("canonical startup hook no longer names the staged runtime entry")
    return {"schema": "dcentos.cv-minerfs-diagnostic-runtime-binding.v1",
            "transaction_manifest_sha256": artifact.manifest_sha256,
            "startup_binding_sha256": startup._sha(startup._json(binding)),
            "startup_manifest_sha256": startup._sha(startup._json(hook)),
            "startup_script_sha256": hook["startup_script_sha256"],
            "startup_entry": hook["startup_entry"],
            "runtime_entry": overlay.STAGE_ROOT + "/" + overlay.ENTRY_SCRIPT,
            "runtime_entry_sha256": startup._sha(package.files[overlay.ENTRY_SCRIPT][0]),
            "runtime_archive_sha256": startup._sha(package.archive),
            "runtime_archive_bytes": len(package.archive), "runtime_manifest": dict(package.manifest),
            "local_staging_recipe": "Extract runtime-stage.tar.gz under /nvdata; its dcentos/ tree supplies /nvdata/dcentos. No extraction or device contact was performed.",
            "noargs_mode": "diagnostic-only", "mining_started": False,
            "authorizes_execution": False, "authorizes_native_installation": False,
            "on_device_runtime_authentication": False, "device_contact": "none"}


def prepare_cv_minerfs_diagnostic_artifact(*, output_dir: Path, diagnostic_daemon: Path,
                                         diagnostic_daemon_sha256: str,
                                         fan_diagnostic: Path | None = None,
                                         fan_diagnostic_sha256: str | None = None,
                                         fan_profile: Path | None = None, **startup_args):
    if "expected_staged_entry_sha256" in startup_args:
        raise CvDiagnosticRuntimeError("diagnostic entry pin is derived only from the actual generated entry")
    package = _runtime_sources(diagnostic_daemon=diagnostic_daemon,
        diagnostic_daemon_sha256=diagnostic_daemon_sha256, fan_diagnostic=fan_diagnostic,
        fan_diagnostic_sha256=fan_diagnostic_sha256, fan_profile=fan_profile)
    artifact, binding = startup.prepare_cv_minerfs_artifact(output_dir=output_dir,
        expected_staged_entry_sha256=startup._sha(package.files[overlay.ENTRY_SCRIPT][0]), **startup_args)
    runtime = _runtime_binding(package, artifact, binding)
    # Old three files remain exact. This route's distinct completion is last;
    # partial output cannot pass the diagnostic loader and is never overwritten.
    for name, data in ((ARCHIVE_FILE, package.archive), (RUNTIME_BINDING_FILE, startup._json(runtime))):
        with (Path(output_dir) / name).open("xb") as handle:
            handle.write(data); handle.flush(); os.fsync(handle.fileno())
        if startup._read_regular_file(Path(output_dir) / name, limit=len(data), exact=len(data)) != data:
            raise CvDiagnosticRuntimeError("runtime host-file readback differs: " + name)
    return artifact, {**binding, "diagnostic_runtime": runtime}


def load_cv_minerfs_diagnostic_artifact(artifact_dir: Path, *, diagnostic_daemon: Path,
                                      diagnostic_daemon_sha256: str,
                                      fan_diagnostic: Path | None = None,
                                      fan_diagnostic_sha256: str | None = None,
                                      fan_profile: Path | None = None, **startup_args):
    if "expected_staged_entry_sha256" in startup_args:
        raise CvDiagnosticRuntimeError("diagnostic entry pin is derived only from the actual generated entry")
    package = _runtime_sources(diagnostic_daemon=diagnostic_daemon,
        diagnostic_daemon_sha256=diagnostic_daemon_sha256, fan_diagnostic=fan_diagnostic,
        fan_diagnostic_sha256=fan_diagnostic_sha256, fan_profile=fan_profile)
    artifact, binding = startup.load_cv_minerfs_artifact(artifact_dir,
        expected_staged_entry_sha256=startup._sha(package.files[overlay.ENTRY_SCRIPT][0]), **startup_args)
    runtime = _runtime_binding(package, artifact, binding)
    if startup._read_regular_file(Path(artifact_dir) / ARCHIVE_FILE, limit=_MAX_ARCHIVE_BYTES) != package.archive:
        raise CvDiagnosticRuntimeError("runtime archive differs from pinned input reproduction")
    if startup._read_regular_file(Path(artifact_dir) / RUNTIME_BINDING_FILE, limit=_MAX_BINDING_BYTES) != startup._json(runtime):
        raise CvDiagnosticRuntimeError("runtime/startup binding differs from reproduction")
    return artifact, {**binding, "diagnostic_runtime": runtime}
