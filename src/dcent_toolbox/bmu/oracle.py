# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""qemu-arm FileParser acceptance oracle for BMU miner-type identities.

What this is
============
Bitmain stock firmware ships its own ``FileParser`` binary (the BMU
verifier). The **running-system (minerfs) build** enforces the
miner-type binding: invoked as ``FileParser -f <identity> <image.bmu>
<bitmain.pub>`` it prints ``miner_type <arg>`` / ``miner_type_hash
<h(arg)>, bmu_hash <header>`` and exits ``0`` when
``CityHash64(<identity>) == header.miner_type_hash`` (u64 LE @2), or
exits ``30`` with ``input miner_type and bmu miner type donot match!``
otherwise. That rc 0-vs-30 discrimination is a **device-binary oracle**
for identity preimages — no hash reimplementation required.

This module drives that oracle on a desk host by executing the ARM
binary under ``qemu-arm`` (user-mode emulation) with the device's own
libraries as the sysroot (``qemu-arm -L <sysroot>``).

Enforcement split (matters for which binary you feed the oracle)
================================================================
Held U3S21EXPH firmware carries two different FileParser builds
(evidence: research/security/
2026-10-11-e15-miner-type-hash-preimages-re.md`` §5):

* **update environment** (in ``update.image.gz``, 15,720 B,
  SHA-256 ``cfe4d249845f0e73300750accf4aa758815382752c57b0fc6a9210ff551cfd54``):
  ignores the minerType argument for the hash gate — any ``-f`` value
  exits 0. Useful as a negative control, NOT as an identity oracle.
* **running system** (in ``minerfs.image.gz``, 23,912 B, SHA-256
  ``23dc7156908cf34d6c76a2f3b9c776b98d7fd2995ef886bc3092cbf8698df114``):
  enforces the binding (rc 30 on mismatch). This is the oracle build.
* U3S19XP+H carries its parser in the BOOT.bin cpio (SHA-256
  ``51d0bf0574c84c430bef59df64218cb50fa633d34ffccbd62d02a7e7c453cf7a``),
  also enforcing.

Host dependency
===============
``qemu-arm`` must be on PATH (Debian/Ubuntu package ``qemu-user``; this
is an operator-installed host package — the toolbox never installs or
bundles it). Optional derivation of the oracle binary + sysroot from a
held single-BMU additionally needs ``debugfs`` (``e2fsprogs``) for
ext2/4 components and ``cpio`` for cpio components. Every entry point
degrades to a clear :class:`OracleUnavailableError` / skip rather than
attempting installation.

Scope
=====
Offline, read-only against its inputs. Executes only the operator-
supplied firmware binary under emulation; never touches the network,
devices, or the canonical corpus (callers copy corpus artifacts out
first).
"""

from __future__ import annotations

import gzip
import os
import re
import shutil
import subprocess
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from dcent_toolbox.bmu.parser import city_hash64_bitmain

# === Oracle contract ================================================

QEMU_ARM_DEFAULT = "qemu-arm"
"""Default qemu user-mode emulator binary looked up on PATH."""

FILEPARSER_ACCEPT_RC = 0
"""FileParser exit code when the identity gate passes ("All Done!")."""

FILEPARSER_MINER_TYPE_MISMATCH_RC = 30
"""FileParser exit code when CityHash64(-f arg) != header miner_type_hash."""

FILEPARSER_FILENAME_TOO_LONG_RC = 3
"""FileParser exit code when an input path string overflows its fixed
name buffer ("fileName Too Long!"). The device binary path-checks
BEFORE opening — long absolute paths (deep corpus trees, pytest tmp
dirs) trip it. :meth:`FileParserOracle.run` mitigates by invoking with
a shared-parent cwd and short relative guest-visible paths."""

#: Guest-visible argv strings are kept at or below this length when a
#: common parent directory allows relative invocation.
_MAX_GUEST_ARG_LEN = 80

_MINER_TYPE_HASH_RE = re.compile(r"miner_type_hash\s+([0-9a-fA-F]{8,16})")
_BMU_HASH_RE = re.compile(r"bmu_hash\s+([0-9a-fA-F]{8,16})")


class OracleUnavailableError(RuntimeError):
    """The oracle cannot run on this host (missing qemu-arm / helper)."""


# === Availability probe =============================================


@dataclass(frozen=True)
class OracleAvailability:
    """Result of probing the host for the oracle's dependencies."""

    available: bool
    qemu_path: Optional[str]
    detail: str


def probe_qemu_arm(qemu: str = QEMU_ARM_DEFAULT) -> OracleAvailability:
    """Check that ``qemu-arm`` is resolvable and executable on PATH.

    Does not raise; used by callers to decide between running the oracle
    and emitting a clear skip. The fix when unavailable is an operator
    action: install the ``qemu-user`` distribution package.
    """
    resolved = shutil.which(qemu)
    if resolved is None:
        return OracleAvailability(
            available=False,
            qemu_path=None,
            detail=(
                f"'{qemu}' not found on PATH — the FileParser oracle needs "
                "qemu-arm user-mode emulation (Debian/Ubuntu package "
                "'qemu-user'; install it as the operator, the toolbox "
                "neither installs nor bundles it)"
            ),
        )
    return OracleAvailability(available=True, qemu_path=resolved, detail=f"found {resolved}")


def require_qemu_arm(qemu: str = QEMU_ARM_DEFAULT) -> str:
    """Return the resolved qemu-arm path or raise
    :class:`OracleUnavailableError` with the install hint."""
    probe = probe_qemu_arm(qemu)
    if not probe.available:
        raise OracleUnavailableError(probe.detail)
    return probe.qemu_path or qemu


# === Oracle run =====================================================


@dataclass(frozen=True)
class OracleRun:
    """One FileParser invocation under qemu-arm."""

    identity: str
    """The candidate identity string passed via ``-f``."""
    returncode: Optional[int]
    """Process exit code (``None`` on timeout/launch failure)."""
    stdout: str
    stderr: str
    timeout_s: float
    parser_reported_hash: Optional[int] = None
    """``h(identity)`` as printed by the device binary itself."""
    bmu_hash: Optional[int] = None
    """Header hash as printed by the device binary."""
    error: Optional[str] = None
    """Launch/timeout failure detail when :attr:`returncode` is None."""

    def __post_init__(self) -> None:
        # Keep parsed-hash fields consistent with stdout no matter how the
        # run was constructed (directly, or via FileParserOracle.run).
        if self.parser_reported_hash is None:
            object.__setattr__(
                self, "parser_reported_hash", _parse_hash(_MINER_TYPE_HASH_RE, self.stdout)
            )
        if self.bmu_hash is None:
            object.__setattr__(self, "bmu_hash", _parse_hash(_BMU_HASH_RE, self.stdout))
        if (
            self.returncode == FILEPARSER_FILENAME_TOO_LONG_RC
            and "Too Long" in self.stdout
            and self.error is None
        ):
            object.__setattr__(
                self,
                "error",
                "device binary rejected an input path as too long (fixed name "
                "buffer); shorten the guest-visible paths or run from a "
                "common parent directory",
            )

    @property
    def verdict(self) -> str:
        """``accepted`` / ``rejected_type_mismatch`` / ``inconclusive``."""
        if self.returncode == FILEPARSER_ACCEPT_RC:
            return "accepted"
        if self.returncode == FILEPARSER_MINER_TYPE_MISMATCH_RC:
            return "rejected_type_mismatch"
        return "inconclusive"

    @property
    def accepted(self) -> bool:
        return self.verdict == "accepted"

    @property
    def preimage_confirmed(self) -> bool:
        """True when the device binary's own printed hash equals the house
        :func:`~dcent_toolbox.bmu.parser.city_hash64_bitmain` of the identity
        (the device hash family; stock CityHash64 for <= 32 B, the reversed
        Bitmain branches beyond — 2026-10-12 ghidra-quad lane) —
        i.e. the candidate IS a CityHash64 preimage of the reported hash,
        verified by the device binary, not by our reimplementation."""
        if self.parser_reported_hash is None:
            return False
        return self.parser_reported_hash == city_hash64_bitmain(self.identity.encode("utf-8"))


def _parse_hash(pattern: re.Pattern, text: str) -> Optional[int]:
    m = pattern.search(text)
    if m is None:
        return None
    try:
        return int(m.group(1), 16)
    except ValueError:  # pragma: no cover — regex-validated
        return None


class FileParserOracle:
    """Drive a device FileParser binary under ``qemu-arm``.

    Parameters
    ----------
    qemu:
        qemu-arm binary name/path (default ``qemu-arm`` on PATH).
    timeout_s:
        Per-invocation wall-clock timeout (default 120 s).
    """

    def __init__(self, qemu: str = QEMU_ARM_DEFAULT, timeout_s: float = 120.0) -> None:
        self._qemu = qemu
        self._timeout_s = timeout_s

    @property
    def timeout_s(self) -> float:
        return self._timeout_s

    def run(
        self,
        fileparser: Path,
        bmu_path: Path,
        identity: str,
        pubkey: Path,
        sysroot: Optional[Path] = None,
        miner_type_flag: str = "-f",
    ) -> OracleRun:
        """Execute ``FileParser <flag> <identity> <bmu> <pubkey>`` under
        qemu-arm and classify the outcome.

        ``sysroot`` is passed as ``-L`` (the device's own library tree).
        Raises :class:`OracleUnavailableError` if qemu-arm is missing;
        launch/timeout failures are reported as an inconclusive run with
        :attr:`OracleRun.error` set (never a silent wrong answer).
        """
        qemu_path = require_qemu_arm(self._qemu)
        fileparser = Path(fileparser)
        bmu_path = Path(bmu_path)
        pubkey = Path(pubkey)
        for label, p in (("FileParser", fileparser), ("BMU image", bmu_path), ("pubkey", pubkey)):
            if not p.is_file():
                raise FileNotFoundError(f"{label} not found: {p}")

        # The device binary path-checks its argv strings against a fixed
        # buffer BEFORE opening them ("fileName Too Long!", rc 3). When all
        # guest-visible inputs share a parent directory, invoke from there
        # with short relative paths (the -L sysroot is a host-side qemu
        # option and stays absolute). Absolute fallback otherwise.
        cwd: Optional[Path] = None
        guest_args = {
            "fileparser": str(fileparser),
            "bmu": str(bmu_path),
            "pubkey": str(pubkey),
        }
        try:
            base = Path(os.path.commonpath(
                [fileparser.parent, bmu_path.parent, pubkey.parent]
            ))
        except ValueError:  # different drives (Windows) — absolute fallback
            base = None
        if base is not None:
            rel = {
                "fileparser": fileparser.relative_to(base).as_posix(),
                "bmu": bmu_path.relative_to(base).as_posix(),
                "pubkey": pubkey.relative_to(base).as_posix(),
            }
            if base.is_dir() and all(len(v) <= _MAX_GUEST_ARG_LEN for v in rel.values()):
                guest_args = rel
                cwd = base

        argv: List[str] = [qemu_path]
        if sysroot is not None:
            argv += ["-L", str(Path(sysroot))]
        argv += [
            guest_args["fileparser"],
            miner_type_flag,
            identity,
            guest_args["bmu"],
            guest_args["pubkey"],
        ]
        try:
            proc = subprocess.run(
                argv,
                cwd=None if cwd is None else str(cwd),
                capture_output=True,
                text=True,
                timeout=self._timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return OracleRun(
                identity=identity,
                returncode=None,
                stdout=(exc.stdout or b"").decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or ""),
                stderr=(exc.stderr or b"").decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or ""),
                timeout_s=self._timeout_s,
                error=f"timeout after {self._timeout_s}s",
            )
        except OSError as exc:
            return OracleRun(
                identity=identity,
                returncode=None,
                stdout="",
                stderr=str(exc),
                timeout_s=self._timeout_s,
                error=f"launch failed: {exc}",
            )

        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        # Hash fields are parsed from stdout by OracleRun.__post_init__.
        return OracleRun(
            identity=identity,
            returncode=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            timeout_s=self._timeout_s,
        )

    def check_preimage(
        self,
        fileparser: Path,
        bmu_path: Path,
        identity: str,
        pubkey: Path,
        sysroot: Optional[Path] = None,
        miner_type_flag: str = "-f",
    ) -> OracleRun:
        """Convenience: run the oracle and assert accept + preimage.

        Same as :meth:`run`, but the returned :class:`OracleRun` is the
        complete evidence; callers decide how to react to
        ``run.verdict``/``run.preimage_confirmed``. Provided so the CLI
        can fail closed on anything other than a clean accept.
        """
        return self.run(fileparser, bmu_path, identity, pubkey, sysroot, miner_type_flag)


# === Optional: derive the oracle binary + sysroot from a held single BMU =


@dataclass(frozen=True)
class DerivedFileParserEnv:
    """A FileParser binary + sysroot + key material derived from a
    held single-BMU image (all under ``workdir``)."""

    workdir: Path
    fileparser: Path
    sysroot: Path
    bitmain_pub: Path
    subtype: Optional[str]
    """``/etc/subtype`` value (the stock identity derivation input)."""
    environment: str
    """``minerfs`` (enforcing) or ``update`` (non-enforcing) or ``boot_cpio``."""


def unpack_uimage_gzip_component(data: bytes) -> bytes:
    """Strip the 64-byte uImage header and gunzip the payload.

    Held single-BMU ``minerfs.image.gz`` / ``update.image.gz`` components
    are uImage-wrapped gzip streams (``IH_COMP=none`` with a gzipped
    ramdisk body — the size field is zero, the real body runs to the
    component end). Pure-stdlib; returns the decompressed bytes.
    """
    if len(data) < 64 or data[0] != 0x27 or data[1] != 0x05:
        raise ValueError("not a uImage component (magic 0x27051956 missing)")
    body = data[64:]
    # Some bodies are raw gzip; tolerate zlib-wrapped gzip too.
    try:
        return gzip.decompress(body)
    except (OSError, EOFError, zlib.error):
        return zlib.decompress(body, 16 + zlib.MAX_WBITS)


def _require_host_tool(name: str, package: str) -> str:
    resolved = shutil.which(name)
    if resolved is None:
        raise OracleUnavailableError(
            f"'{name}' not found on PATH — needed to derive the FileParser "
            f"oracle environment from a held BMU (Debian/Ubuntu package "
            f"'{package}'; install it as the operator)"
        )
    return resolved


def derive_fileparser_env(single_bmu: Path, workdir: Path) -> DerivedFileParserEnv:
    """Recover the device's FileParser + libraries from a held single BMU.

    Preference order: the **enforcing** minerfs parser first, then the
    update-env parser (non-enforcing — flagged as such), then the BOOT.bin
    cpio env. Uses ``debugfs`` for ext2 components and ``cpio`` for the
    cpio component; both are probed with clear errors when absent.

    Works on a COPY of the image (the corpus stays read-only) — callers
    copy first; only ``workdir`` is written.
    """
    from dcent_toolbox.bmu.parser import parse_single_bmu

    single_bmu = Path(single_bmu)
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    container = parse_single_bmu(single_bmu)
    by_name = {f.name: f for f in container.header.files}

    component = by_name.get("minerfs.image.gz")
    environment = "minerfs"
    if component is None:
        component = by_name.get("update.image.gz")
        environment = "update"
    if component is not None:
        debugfs = _require_host_tool("debugfs", "e2fsprogs")
        with single_bmu.open("rb") as f:
            f.seek(component.data_offset)
            raw = f.read(component.size)
        fs_blob = unpack_uimage_gzip_component(raw)
        fs_path = workdir / f"{environment}.ext2"
        fs_path.write_bytes(fs_blob)

        def dump(inner_path: str, out_path: Path) -> Optional[bytes]:
            proc = subprocess.run(
                [debugfs, "-R", f"dump {inner_path} {out_path}", str(fs_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not out_path.is_file():
                return None
            return out_path.read_bytes()

        fp_path = workdir / "FileParser"
        if dump("/usr/bin/FileParser", fp_path) is None:
            raise ValueError(f"no /usr/bin/FileParser inside {component.name}")
        fp_path.chmod(0o755)

        sysroot = workdir / f"{environment}-sysroot"
        sysroot.mkdir(parents=True, exist_ok=True)
        # rdump <src> <dst> requires dst to exist and nests content as
        # dst/<basename(src)>; a missing source dir is a benign error
        # (not every image has /lib32). This yields sysroot/lib,
        # sysroot/lib32, sysroot/usr/lib.
        for sub in ("lib", "lib32", "usr/lib"):
            target = sysroot.joinpath(sub).parent
            target.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [debugfs, "-R", f"rdump /{sub} {target}", str(fs_path)],
                capture_output=True,
                text=True,
                check=False,
            )

        pub_path = workdir / "bitmain.pub"
        if dump("/etc/bitmain.pub", pub_path) is None:
            raise ValueError(f"no /etc/bitmain.pub inside {component.name}")
        subtype_bytes = dump("/etc/subtype", workdir / "subtype")
        subtype = subtype_bytes.decode("ascii", errors="replace").strip() if subtype_bytes else None
        return DerivedFileParserEnv(
            workdir=workdir,
            fileparser=fp_path,
            sysroot=sysroot,
            bitmain_pub=pub_path,
            subtype=subtype,
            environment=environment,
        )

    boot = by_name.get("BOOT.bin")
    if boot is not None:
        cpio_tool = _require_host_tool("cpio", "cpio")
        with single_bmu.open("rb") as f:
            f.seek(boot.data_offset)
            raw = f.read(boot.size)
        tree = workdir / "boot-tree"
        tree.mkdir(parents=True, exist_ok=True)
        # BOOT.bin bodies start with the gzip stream at offset 0.
        cpio_bytes = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
        (workdir / "boot.cpio").write_bytes(cpio_bytes)
        subprocess.run(
            [cpio_tool, "-idm", "--quiet"],
            cwd=tree,
            input=cpio_bytes,
            capture_output=True,
            check=False,
        )
        fp_path = tree / "usr/bin/FileParser"
        pub_path = tree / "etc/bitmain.pub"
        if not fp_path.is_file() or not pub_path.is_file():
            raise ValueError("BOOT.bin cpio lacks /usr/bin/FileParser or /etc/bitmain.pub")
        fp_path.chmod(0o755)
        subtype_path = tree / "etc/subtype"
        subtype = (
            subtype_path.read_text(encoding="ascii", errors="replace").strip()
            if subtype_path.is_file()
            else None
        )
        return DerivedFileParserEnv(
            workdir=workdir,
            fileparser=fp_path,
            sysroot=tree,
            bitmain_pub=pub_path,
            subtype=subtype,
            environment="boot_cpio",
        )

    raise ValueError(
        "single BMU carries none of minerfs.image.gz / update.image.gz / BOOT.bin — "
        "no FileParser environment to derive"
    )


__all__ = [
    "QEMU_ARM_DEFAULT",
    "FILEPARSER_ACCEPT_RC",
    "FILEPARSER_MINER_TYPE_MISMATCH_RC",
    "FILEPARSER_FILENAME_TOO_LONG_RC",
    "OracleAvailability",
    "OracleRun",
    "OracleUnavailableError",
    "probe_qemu_arm",
    "require_qemu_arm",
    "FileParserOracle",
    "DerivedFileParserEnv",
    "unpack_uimage_gzip_component",
    "derive_fileparser_env",
]
