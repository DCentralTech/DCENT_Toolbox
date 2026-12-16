# SPDX-License-Identifier: GPL-3.0-only
"""Recover a saved NoPIC nvdata snapshot using an isolated Linux UBIFS mount."""
from __future__ import annotations

import base64
import gzip
from hashlib import sha256
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

from .classic_aml_candidate import pin, regular_bytes
from .firmware_validator import SHA256_HEX_RE
from .nopic_aml_candidate import require
from .nopic_operator_config import MAX_CONFIG_BYTES, MODELS, _inspect_config

NV_BYTES = 0xB900000
PEB_BYTES = 0x20000
_RESULT = re.compile(rb"DCENT_NV_FILE size=([0-9]{1,7}) sha256=([0-9a-f]{64})")
_INIT = r'''#!/bin/busybox sh
set -eu
set -o pipefail
export PATH=/bin
/bin/busybox --install -s /bin
trap 'echo DCENT_NV_REFUSED; poweroff -f' EXIT
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
. /modules/load-virtio_pci
. /modules/load-virtio_blk
. /modules/load-nandsim
[ "$(cat /sys/class/mtd/mtd6/size)" = 193986560 ]
[ "$(cat /sys/class/mtd/mtd6/writesize)" = 2048 ]
[ "$(cat /sys/class/mtd/mtd6/erasesize)" = 131072 ]
[ "$(cat /sys/block/vda/ro)" = 1 ]
cat /dev/vda | nandwrite -q -k /dev/mtd6 -
. /modules/load-ubi
. /modules/load-crypto-lzo
. /modules/load-crypto-deflate
. /modules/load-crypto-zstd
. /modules/load-ubifs
[ "$(cat /sys/class/ubi/ubi0/mtd_num)" = 6 ]
[ "$(cat /sys/class/ubi/ubi0/volumes_count)" = 1 ]
[ "$(cat /sys/class/ubi/ubi0/min_io_size)" = 2048 ]
[ "$(cat /sys/class/ubi/ubi0/eraseblock_size)" = 126976 ]
[ "$(cat /sys/class/ubi/ubi0_0/name)" = nvdada_log ]
[ "$(cat /sys/class/ubi/ubi0_0/type)" = dynamic ]
[ "$(cat /sys/class/ubi/ubi0_0/upd_marker)" = 0 ]
[ "$(cat /sys/class/ubi/ubi0_0/corrupted)" = 0 ]
mount -t ubifs -o ro,chk_data_crc ubi0:nvdada_log /mnt
for dir in /mnt/dcentos /mnt/dcentos/data; do [ -d "$dir" ] && [ ! -L "$dir" ]; done
path=/mnt/dcentos/data/dcentrald.toml
[ -f "$path" ] && [ ! -L "$path" ]
[ "$(stat -c %h "$path")" = 1 ]
size=$(stat -c %s "$path")
[ "$size" -gt 0 ] && [ "$size" -le 1048576 ]
digest=$(sha256sum "$path")
echo "DCENT_NV_FILE size=$size sha256=${digest%% *}"
base64 -w0 "$path"
printf '\nDCENT_NV_EOF\n'
umount /mnt
echo DCENT_NV_DONE
trap - EXIT
poweroff -f
'''


def _tool(name: str) -> str:
    path = shutil.which(name)
    require(path is not None, f"Install the Linux recovery host tool {name}")
    return path


def _run(*args: str, **options) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(args, check=True, timeout=240, stderr=subprocess.DEVNULL, **options)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise ValueError(f"Local recovery step failed: {Path(args[0]).name}") from None


def _guest_modules(guest: Path, release: str) -> None:
    loaded = set()
    root = (Path("/lib/modules") / release).resolve()
    parameters = {
        "nandsim": " id_bytes=0xec,0xda,0x10,0x95 parts=16,64,16,128,256,40,1480",
        "ubi": " mtd=6,2048",
    }
    for goal in ("virtio_pci", "virtio_blk", "nandsim", "ubi", "crypto-lzo", "crypto-deflate", "crypto-zstd", "ubifs"):
        commands = []
        for line in _run(_tool("modprobe"), "-S", release, "--show-depends", goal,
                         stdout=subprocess.PIPE, text=True).stdout.splitlines():
            fields = line.split()
            require(len(fields) >= 2 and fields[0] in ("insmod", "builtin"),
                    "Unexpected guest kernel dependency output")
            if fields[0] == "builtin":
                continue
            module = Path(fields[1]).resolve()
            require(root in module.parents, "Guest module is outside the selected kernel release")
            name = module.name.split(".ko", 1)[0]
            require(re.fullmatch(r"[A-Za-z0-9_-]+", name) is not None, "Invalid guest module name")
            if name in loaded:
                continue
            target = guest / "modules" / (name + ".ko")
            if module.suffix == ".ko":
                shutil.copyfile(module, target)
            else:
                decompressor = {".gz": "gzip", ".xz": "xz", ".zst": "zstd"}.get(module.suffix)
                require(decompressor is not None, "Unsupported guest kernel module compression")
                with target.open("xb") as stream:
                    _run(_tool(decompressor), "-dc", str(module), stdout=stream)
            commands.append(f"insmod /modules/{name}.ko{parameters.get(name, '')}")
            loaded.add(name)
        if goal in ("nandsim", "ubi"):
            require(goal in loaded, f"The selected Linux kernel needs a loadable {goal} module")
        (guest / "modules" / f"load-{goal}").write_text("\n".join(commands) + "\n", encoding="ascii")


def _guest_archive(work: Path, release: str) -> Path:
    guest = work / "guest"
    for directory in ("bin", "dev", "proc", "sys", "modules", "mnt"):
        (guest / directory).mkdir(parents=True)
    for tool in ("busybox", "nandwrite"):
        source = _tool(tool)
        destination = guest / "bin" / tool
        shutil.copyfile(source, destination)
        destination.chmod(0o755)
        result = subprocess.run([_tool("ldd"), source], capture_output=True, text=True, timeout=10)
        require("not found" not in result.stdout, f"Missing Linux guest dependency for {tool}")
        for library in re.findall(r"(?m)^\s+(?:\S+\s+=>\s+)?(/[^\s]+)\s+\(", result.stdout):
            copy = guest / library.lstrip("/")
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(library, copy)
            copy.chmod(0o755)
    _guest_modules(guest, release)
    init = guest / "init"
    init.write_text(_INIT, encoding="ascii")
    init.chmod(0o700)
    entries = [str(child.relative_to(guest)) for child in sorted(guest.rglob("*"))]
    archive = work / "guest.cpio.gz"
    data = _run(_tool("cpio"), "--quiet", "-0", "-o", "--owner=0:0", "--format=newc", cwd=guest,
                input=("\0".join(entries) + "\0").encode(), stdout=subprocess.PIPE).stdout
    archive.write_bytes(gzip.compress(data, mtime=0))
    return archive


def _guest_config(transcript: bytes) -> bytes:
    lines = transcript.splitlines()
    records = [(index, match) for index, line in enumerate(lines) if (match := _RESULT.fullmatch(line))]
    require(len(records) == 1 and lines.count(b"DCENT_NV_EOF") == 1
            and lines.count(b"DCENT_NV_DONE") == 1 and b"DCENT_NV_REFUSED" not in lines,
            "UBIFS recovery guest refused the snapshot or did not finish")
    index, match = records[0]
    require(lines[index + 2:index + 4] == [b"DCENT_NV_EOF", b"DCENT_NV_DONE"],
            "UBIFS guest recovery frame was incomplete")
    try:
        raw = base64.b64decode(lines[index + 1], validate=True)
    except ValueError:
        raise ValueError("UBIFS guest recovery frame was invalid") from None
    require(0 < len(raw) <= MAX_CONFIG_BYTES and len(raw) == int(match[1])
            and sha256(raw).hexdigest().encode() == match[2], "UBIFS guest file digest or length differs")
    return raw


def _extract(work: Path, image: Path, kernel: Path, release: str) -> bytes:
    archive = _guest_archive(work, release)
    console = work / "guest.log"
    mounted = Path("/tmp/nvdata-inputs")
    with console.open("xb") as stream:
        _run(_tool("bwrap"), "--unshare-all", "--die-with-parent", "--ro-bind", "/", "/",
             "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/sys", "--tmpfs", "/tmp",
             "--ro-bind", str(work), str(mounted),
             _tool("prlimit"), "--fsize=2097152:2097152", "--",
             _tool("qemu-system-x86_64"), "-M", "q35", "-accel", "tcg", "-cpu", "max", "-m", "640",
             "-no-user-config", "-nodefaults", "-display", "none", "-nic", "none", "-monitor", "none",
             "-serial", "stdio", "-no-reboot", "-kernel", str(mounted / kernel.name),
             "-initrd", str(mounted / archive.name),
             "-append", "console=ttyS0 quiet panic=1", "-drive",
             f"file={mounted / image.name},format=raw,readonly=on,if=virtio", stdout=stream)
    return _guest_config(regular_bytes(console, 2 * 1024**2))


def recover_nvdata_config(image: Path, runtime: Path, *, expected_target: str,
                          expected_image_sha256: str, guest_kernel: Path,
                          kernel_release: str, output: Path | None = None) -> dict:
    require(expected_target in MODELS, "explicit exact NoPIC target required")
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "UBIFS image recovery requires an x86-64 Linux preparation host")
    require(SHA256_HEX_RE.fullmatch(expected_image_sha256) is not None,
            "Independently recorded nvdata image SHA-256 required")
    require(re.fullmatch(r"[0-9][A-Za-z0-9._+-]{0,79}", kernel_release) is not None,
            "Select the release of the trusted Linux guest kernel and local modules")
    raw = regular_bytes(image, NV_BYTES)
    require(len(raw) == NV_BYTES, "A complete 185 MiB ordinary NoPIC nvdata image is required")
    image_pin = pin(raw)
    require(image_pin["sha256"] == expected_image_sha256.lower(), "nvdata image SHA-256 differs from its pin")
    kernel = regular_bytes(guest_kernel, 128 * 1024**2)
    # Omitted trailing erased blocks are already erased in the simulated NAND.
    end = (len(raw.rstrip(b"\xff")) + PEB_BYTES - 1) // PEB_BYTES * PEB_BYTES
    require(end > 0, "nvdata image is empty")
    with tempfile.TemporaryDirectory(prefix="dcent-nopic-nvdata-") as temporary:
        work = Path(temporary)
        media = work / "nvdata.raw"
        media.write_bytes(raw[:end])
        del raw
        trusted_kernel = work / "kernel"
        trusted_kernel.write_bytes(kernel)
        config = _extract(work, media, trusted_kernel, kernel_release)
    return {**_inspect_config(config, runtime, expected_target, output),
            "capture_source": "operator_supplied_nvdata_image", "nvdata_image": image_pin,
            "recovery_filesystem": "UBIFS", "recovery_volume": "nvdada_log",
            "recovery_mount": "read_only_in_isolated_linux_guest", "guest_kernel_sha256": sha256(kernel).hexdigest()}
