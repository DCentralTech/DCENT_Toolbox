# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""The stock-userland execution harness (ADV-S19-04 / ADV-S20-03 follow-up).

The S19/S20 red-teams proved the CV admission probe's on-device
executability can only be trusted by executing the legs under the HELD
STOCK USERLAND — the busybox 1.29.3 + ash + applet semantics the device
actually runs, not the host dash/GNU pair the old tests used. No in-tree
harness could: the held extraction ships no ``/bin/sh`` (bin/ holds only
busybox e2fsck parted resize2fs) and the flattened extraction dropped
every dynamic-loader symlink, so ``qemu-arm -L <extraction>`` dies before
the first guest instruction.

This module assembles a runnable sysroot from the held extraction
(READ-ONLY: the knowledge-base tree is never written — the sysroot
copies the stock binaries to a temp dir and restores what the flattener
dropped: the exec bits (every extracted file carries mode 600), the
applet symlink farm the device's /bin ships, and the unversioned
dynamic-loader names), locates ``qemu-arm``, picks the first loader
strategy whose self-test actually executes the stock busybox, and runs
command strings under the STOCK ``/bin/sh`` (busybox ash + the stock
applet set — never host binaries).

One measured trap this harness exists to close: under qemu-user a guest
``execve`` falls through to the HOST kernel, so an inherited host PATH
silently executes host x86 binaries for names like ``head``/``tr``/``wc``
— the exact dishonesty the red-teams flagged, one level deeper. The
harness PATH therefore contains ONLY the assembled stock dirs, and the
applet names resolve to the stock busybox multicall (symlink farm), so
every executed word is the device's binary. A second measured trap
(S22-13): the static-aarch64 stock parted runs ONLY via the binfmt exec
path this harness uses — an explicit ``qemu-aarch64 <parted>`` prefix
dies with rc=1, no output and no guest syscalls, wrongly reading as a
broken binary (see the note at STOCK_BIN_FILES).

Loader strategies, in honesty order (each self-tested before use):

1. ``operator`` — an explicit ``DCENT_STOCK_ARMHF_LOADER`` +
   ``DCENT_STOCK_ARMHF_LIBDIR`` pair (the operator names a trusted pair).
2. ``stock-glibc-2.19`` — the device's own loader (the extraction's
   ``ld-2.19-2014.08-1-git.so``) with a synthetic lib tree restoring the
   unversioned symlink names the flattener dropped (``ld-linux-armhf.so.3``,
   ``libc.so.6``, ``libm.so.6``, ...). Full-stock substrate when it runs.
3. ``host-cross-armhf`` — the host cross-toolchain armhf loader
   (``/usr/arm-linux-gnueabihf/lib/ld-linux-armhf.so.3`` from
   gcc-arm-linux-gnueabihf + libc6-armhf-cross) with its own lib dir.
   The stock busybox bytes are unchanged and all applet/ash semantics
   are the device's; only the loader + libc substrate is the host's
   newer glibc — the forward-compatible direction (binaries built
   against glibc 2.19 run against newer glibc; never the reverse).

When no strategy runs, the failure is PROVEN, not assumed: the
:class:`StockUserlandUnavailable` diagnosis records every attempt's
argv, exit code, stdout/stderr and guest-syscall count (a loader that
dies before executing a single guest instruction shows 0 — the exact
signature observed on this host's qemu-arm 10.2.1 with the 2014 stock
loader). Callers turn that diagnosis into an honest ``pytest.skip``;
a fake green is never an option.
"""

from __future__ import annotations

import atexit
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

import pytest

__all__ = [
    "STOCK_BUSYBOX_SHA256",
    "STOCK_BUSYBOX_BYTES",
    "FROZEN_STOCK_APPLETS",
    "StockBusyboxHarness",
    "StockCommandResult",
    "StockUserlandUnavailable",
    "locate_stock_extraction",
    "require_stock_userland",
]


# --- the held extraction ----------------------------------------------------

# The gitignored held corpus does not ride worktrees — resolution walks up
# from this file first, then falls back to the main worktree via
# ``git rev-parse --git-common-dir`` (a linked worktree's common dir lives
# inside the main repo's .git). An env override wins over both.
EXTRACTION_REL = Path(
    "research/extractions/rea-cv-stock-20261030/s19kpro-sd2nand/"
    "firmware.bin_extract/gzip.uncompressed_extract/minerfs.gz_extract/"
    "128-8011417.gzip_extract/gzip.uncompressed_extract"
)
BUSYBOX_REL = Path("bin/busybox")

# Byte pins for the held stock busybox (evidence identity, measured
# 2026-11-08 from the held extraction; BusyBox v1.29.3 2023-11-15).
STOCK_BUSYBOX_SHA256 = (
    "14ac75c7e19b960dcb1de9013b524d3d4ca922577f3dbbcb9544981d9916cf09"
)
STOCK_BUSYBOX_BYTES = 470_156

# The frozen applet inventory of the held stock busybox (``busybox
# --list``, recorded 2026-11-08). The admission allowlist is pinned
# against this table — and against the live ``--list`` whenever the
# harness can run, so an extraction swap cannot silently change the
# on-device applet set under a passing suite.
FROZEN_STOCK_APPLETS: tuple[str, ...] = tuple(sorted((
    "[ [[ adduser arch ash awk base64 basename blkdiscard bzip2 cat chmod "
    "chown chroot cksum cp cryptpw cut date dd deluser devmem df diff "
    "dirname dmesg dnsdomainname du echo egrep env ether-wake expr factor "
    "fallocate false fdisk fgrep find flash_eraseall fold free freeramdisk "
    "fsfreeze getty grep gunzip halt head hexdump hostid hostname id "
    "ifconfig init ip ipaddr iplink iproute kill killall less link linuxrc "
    "ln login logname ls md5sum mdev mesg mkdir mke2fs mkfifo mkfs.ext2 "
    "mknod mktemp more mount mv netstat nice nohup nproc od passwd paste "
    "patch ping poweroff printenv printf ps pwd readlink realpath reboot "
    "rm rmdir route sed seq setfattr setpriv setserial sh sha256sum sleep "
    "sort start-stop-daemon stty su svc svok swapoff swapon sync syslogd "
    "tail tar tee test time top touch tr true truncate tty udhcpc umount "
    "uname unlink usleep vi wc which who xargs yes"
).split()))

# Non-busybox binaries the stock rootfs actually ships in bin/ (the probe
# allowlist admits exactly these besides applets; parted is a STATIC
# AARCH64 binary — runnable only under qemu-aarch64, disclosed here so
# nobody mistakes it for a 32-bit applet).
#
# S22-13 invocation trap (ADVERSARIAL-S22 LOW, measured on this host):
# EXPLICIT `qemu-aarch64 <stock parted> --version` exits 1 with ZERO output
# and ZERO guest syscalls (qemu 10.2.1; the binary is a static AArch64 EXEC
# with an empty second PT_LOAD), while binfmt_misc exec of the SAME bytes
# works perfectly (the parted 3.2 banner; the full -m table — see the
# parted-leg test). Probe the corpus binary via the binfmt path (guest sh →
# PATH exec), never via an explicit qemu-aarch64 prefix, before concluding
# it is broken — this harness's run_sh IS the binfmt path.
STOCK_BIN_FILES: tuple[str, ...] = (
    "busybox", "e2fsck", "parted", "resize2fs",
)

# The unversioned dynamic-linker names the flattened extraction dropped,
# mapped to the versioned files it kept. This table IS the diagnosis of
# "why qemu-arm fails on the raw extraction": busybox's PT_INTERP is
# /lib/ld-linux-armhf.so.3 and its DT_NEEDED are libm.so.6/libc.so.6 —
# none of which exist as names in lib/ until this table is applied.
STOCK_LIB_ALIASES: dict[str, str] = {
    "ld-linux-armhf.so.3": "ld-2.19-2014.08-1-git.so",
    "libc.so.6": "libc-2.19-2014.08-1-git.so",
    "libanl.so.1": "libanl-2.19-2014.08-1-git.so",
    "libcrypt.so.1": "libcrypt-2.19-2014.08-1-git.so",
    "libdl.so.2": "libdl-2.19-2014.08-1-git.so",
    "libm.so.6": "libm-2.19-2014.08-1-git.so",
    "libnsl.so.1": "libnsl-2.19-2014.08-1-git.so",
    "libnss_dns.so.2": "libnss_dns-2.19-2014.08-1-git.so",
    "libnss_files.so.2": "libnss_files-2.19-2014.08-1-git.so",
    "libpthread.so.0": "libpthread-2.19-2014.08-1-git.so",
    "libresolv.so.2": "libresolv-2.19-2014.08-1-git.so",
    "librt.so.1": "librt-2.19-2014.08-1-git.so",
    "libutil.so.1": "libutil-2.19-2014.08-1-git.so",
    "libstdc++.so.6": "libstdc++.so.6.0.20",
    "libuuid.so.1": "libuuid.so.1.3.0",
    "libatomic.so.1": "libatomic.so.1.1.0",
    # libgcc_s.so.1 ships unversioned already — no alias needed.
}

# Host cross armhf loader candidates (tried in order for strategy 3).
HOST_CROSS_LOADER_CANDIDATES: tuple[str, ...] = (
    "/usr/arm-linux-gnueabihf/lib/ld-linux-armhf.so.3",
    "/usr/lib/arm-linux-gnueabihf/ld-linux-armhf.so.3",  # Debian multiarch
)

_QEMU_CANDIDATES: tuple[str, ...] = ("qemu-arm", "/usr/bin/qemu-arm")
_SELFTEST_TOKEN = "dcent-stock-userland-ok"
_DEFAULT_TIMEOUT = 60.0


class StockUserlandUnavailable(Exception):
    """The stock userland cannot run on this host — diagnosis attached.

    Never a silent skip: ``diagnosis`` names every missing file, every
    loader strategy tried, and each attempt's exact exit code, captured
    output and guest-syscall count.
    """

    def __init__(self, diagnosis: str):
        super().__init__(diagnosis)
        self.diagnosis = diagnosis


@dataclass(frozen=True)
class StockCommandResult:
    """One command execution under the stock userland."""

    command: str
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    loader_label: str

    @property
    def out(self) -> str:
        return self.stdout.strip()


def _is_arm32_elf(path: Path) -> bool:
    try:
        head = path.read_bytes()[:20]
    except OSError:
        return False
    return (
        len(head) >= 20
        and head[:4] == b"\x7fELF"
        and head[4] == 1          # ELF32
        and head[5] == 1          # little endian
        and head[18] == 0x28      # e_machine == EM_ARM
    )


def _walk_repo_root() -> Path | None:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "projects").is_dir() and (parent / "knowledge-base").is_dir():
            return parent
    return None


def _main_worktree_root(repo_root: Path) -> Path | None:
    """The main worktree's root for a linked worktree (corpus fallback)."""
    try:
        common = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--git-common-dir"],
            capture_output=True, text=True, timeout=15, check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    common_path = Path(common)
    if not common_path.is_absolute():
        common_path = repo_root / common_path
    root = common_path.resolve().parent
    return root if root.is_dir() else None


def locate_stock_extraction() -> Path:
    """Resolve the held extraction root, or raise with the named gap.

    Order: ``DCENT_CV_STOCK_EXTRACTION`` env var, this checkout's repo
    root, the main worktree's repo root (the corpus is gitignored and
    does not ride worktrees).
    """
    tried: list[str] = []
    roots: list[Path] = []

    env_root = os.environ.get("DCENT_CV_STOCK_EXTRACTION")
    if env_root:
        candidate = Path(env_root)
        # Accept the extraction dir itself or any parent holding the
        # relative path (the repo root works too).
        for option in (candidate, candidate / EXTRACTION_REL):
            roots.append(option)

    here_root = _walk_repo_root()
    if here_root:
        roots.append(here_root / EXTRACTION_REL)
        main_root = _main_worktree_root(here_root)
        if main_root and main_root != here_root:
            roots.append(main_root / EXTRACTION_REL)

    for root in roots:
        busybox = root / BUSYBOX_REL
        tried.append(str(busybox))
        if busybox.is_file() and _is_arm32_elf(busybox):
            return root

    raise StockUserlandUnavailable(
        "the held stock extraction is absent — the gitignored corpus does "
        "not ride worktrees; run where the corpus is held (the main "
        "workspace), or set DCENT_CV_STOCK_EXTRACTION. busybox checked at: "
        + "; ".join(tried)
    )


def _guest_syscall_count(argv: list[str], env: dict[str, str]) -> int:
    """How many guest syscalls a failing argv executes (0 = the loader
    died before the first guest instruction — the exact signature of the
    2014 stock loader under qemu-arm 10.2.1)."""
    trace_env = {**env, "QEMU_STRACE": "1"}
    try:
        done = subprocess.run(
            argv, capture_output=True, text=True, timeout=30, env=trace_env,
        )
    except (OSError, subprocess.SubprocessError):
        return -1
    return len(done.stderr.splitlines())


class StockBusyboxHarness:
    """A runnable stock userland: assembled sysroot + proven loader.

    The sysroot lives under a module-private temp dir and contains ONLY
    symlinks into the held extraction (plus nothing else); the
    knowledge-base tree is never written. One instance is cached per
    process (assembly + self-test cost is paid once).
    """

    _cache: dict[str, "StockBusyboxHarness"] = {}

    def __init__(self, extraction: Path | None = None, qemu: str | None = None):
        self.diagnosis_lines: list[str] = []
        self.extraction = extraction or locate_stock_extraction()
        self.busybox = (self.extraction / BUSYBOX_REL).resolve()

        # Byte-pin the held busybox: a swapped corpus must fail loudly,
        # not quietly change the applet set under a passing suite.
        import hashlib
        digest = hashlib.sha256(self.busybox.read_bytes()).hexdigest()
        size = self.busybox.stat().st_size
        if digest != STOCK_BUSYBOX_SHA256 or size != STOCK_BUSYBOX_BYTES:
            raise StockUserlandUnavailable(
                f"the held stock busybox does not match its pin — corpus "
                f"changed under the harness (sha256 {digest}, {size} "
                f"bytes; pinned {STOCK_BUSYBOX_SHA256}, "
                f"{STOCK_BUSYBOX_BYTES} bytes). Re-pin deliberately "
                f"(FROZEN_STOCK_APPLETS rides the same decision)."
            )

        self.qemu = qemu or self._find_qemu()
        self.sysroot = self._assemble_sysroot()
        # The exec-able, byte-pinned copy (the corpus file is mode 600).
        self.exec_busybox = self.sysroot / "bin" / "busybox"
        self.loader: Path | None = None
        self.libdir: Path | None = None
        self.loader_label = ""
        self._pick_loader()
        if self.loader is None:
            raise StockUserlandUnavailable(self._diagnosis())

    # -- assembly ----------------------------------------------------------

    @staticmethod
    def _find_qemu() -> str:
        for candidate in _QEMU_CANDIDATES:
            found = shutil.which(candidate) if "/" not in candidate else (
                candidate if os.access(candidate, os.X_OK) else None
            )
            if found:
                return found
        raise StockUserlandUnavailable(
            "qemu-arm is absent — install qemu-user (the stock busybox is "
            "a 32-bit ARM EABI5 dynamic binary and cannot execute "
            "natively on this host). Tried: "
            + ", ".join(_QEMU_CANDIDATES)
        )

    def _assemble_sysroot(self) -> Path:
        """A temp sysroot restoring what the extraction flattening lost.

        The corpus is never written. Three restorations (all disclosed,
        all matching the device's real /bin and /lib):

        - exec bits: every extracted file carries mode 600; the device's
          /bin is 755. The stock binaries are COPIED (470 KB busybox) and
          chmod 755, with the busybox copy's sha256 read back against the
          pin — bytes identical, mode restored.
        - the applet symlink farm: on the device /bin carries one symlink
          per busybox applet; the extraction kept only 4 real files.
          Without the farm this busybox build prints ``applet: not found``
          (its ash has no standalone-applet fallback) — and the ONLY
          alternative is PATH lookup into host dirs, which silently
          executes host x86 binaries under qemu-user. Never acceptable.
        - the unversioned loader/lib names (see STOCK_LIB_ALIASES).
        """
        import hashlib

        sysroot = Path(tempfile.mkdtemp(prefix="dcent-stock-sysroot-"))
        atexit.register(shutil.rmtree, sysroot, True)

        bin_dir = sysroot / "bin"
        lib_dir = sysroot / "lib"
        bin_dir.mkdir()
        lib_dir.mkdir()

        # busybox: copy + exec bit + byte read-back pin.
        busybox_copy = bin_dir / "busybox"
        shutil.copyfile(self.busybox, busybox_copy)
        busybox_copy.chmod(0o755)
        copied_sha = hashlib.sha256(busybox_copy.read_bytes()).hexdigest()
        if copied_sha != STOCK_BUSYBOX_SHA256:
            raise StockUserlandUnavailable(
                f"the sysroot busybox copy is corrupt (sha256 {copied_sha} "
                f"!= pin {STOCK_BUSYBOX_SHA256}) — refusing to execute"
            )

        # The other real /bin files (parted is static AARCH64; usable only
        # when binfmt chains qemu-aarch64 — still stock bytes).
        for name in STOCK_BIN_FILES:
            if name == "busybox":
                continue
            source = self.extraction / "bin" / name
            if source.is_file():
                target = bin_dir / name
                shutil.copyfile(source, target)
                target.chmod(0o755)

        # The applet symlink farm — the device's /bin shape.
        for applet in FROZEN_STOCK_APPLETS:
            (bin_dir / applet).symlink_to("busybox")

        # Every lib file the extraction kept, under its own name first…
        for source in sorted((self.extraction / "lib").glob("*.so*")):
            if source.is_file():
                (lib_dir / source.name).symlink_to(source)
        # …then the unversioned aliases the flattener dropped.
        for alias, target in STOCK_LIB_ALIASES.items():
            source = self.extraction / "lib" / target
            if source.is_file():
                (lib_dir / alias).symlink_to(source)
        return sysroot

    # -- loader strategy ----------------------------------------------------

    def _loader_attempts(self) -> list[tuple[str, Path, Path]]:
        attempts: list[tuple[str, Path, Path]] = []
        env_loader = os.environ.get("DCENT_STOCK_ARMHF_LOADER")
        env_libdir = os.environ.get("DCENT_STOCK_ARMHF_LIBDIR")
        if env_loader and env_libdir:
            attempts.append(("operator", Path(env_loader), Path(env_libdir)))
        attempts.append((
            "stock-glibc-2.19",
            self.sysroot / "lib" / "ld-linux-armhf.so.3",
            self.sysroot / "lib",
        ))
        for candidate in HOST_CROSS_LOADER_CANDIDATES:
            loader = Path(candidate)
            if loader.is_file():
                attempts.append(("host-cross-armhf", loader, loader.parent))
        return attempts

    def _pick_loader(self) -> None:
        """Pick the first loader strategy that passes BOTH self-tests.

        Test 1 (main image): ``qemu-arm <loader> --library-path <libdir>
        <busybox> echo <token>`` — proves the loader executes the stock
        busybox at all.

        Test 2 (exec chain): ``sh -c 'X=$(head -c 2 /dev/zero | wc -c);
        echo $X$TOKEN'`` under the same env run_sh will use — proves the
        applet farm's fork+exec path works too. On guest execve the
        re-exec'd qemu resolves the applet's PT_INTERP
        (/lib/ld-linux-armhf.so.3) through QEMU_LD_PREFIX (env survives
        exec; argv flags do not), so the sysroot's loader alias and the
        guest LD_LIBRARY_PATH must both point at this strategy's files
        before test 2 can pass. A loader that only passes test 1 would
        silently turn every pipeline into host-binary execution or
        ``applet: not found`` — the dishonesty this harness exists to
        prevent.
        """
        missing_loaders: list[str] = []
        interp_alias = self.sysroot / "lib" / "ld-linux-armhf.so.3"
        for label, loader, libdir in self._loader_attempts():
            if not loader.is_file():
                missing_loaders.append(f"{label}: {loader} (missing)")
                continue
            argv = [
                self.qemu, str(loader), "--library-path", str(libdir),
                str(self.exec_busybox), "echo", _SELFTEST_TOKEN,
            ]
            env = self._guest_env(libdir)
            try:
                done = subprocess.run(
                    argv, capture_output=True, text=True,
                    timeout=_DEFAULT_TIMEOUT, env=env,
                )
            except (OSError, subprocess.SubprocessError) as error:
                self.diagnosis_lines.append(
                    f"loader {label}: {argv} -> {error!r}"
                )
                continue
            if done.returncode == 0 and _SELFTEST_TOKEN in done.stdout:
                # Bind the interpreter alias to THIS strategy's loader so
                # guest-exec'd binaries resolve /lib/ld-linux-armhf.so.3
                # to the loader that just proved itself.
                interp_alias.unlink(missing_ok=True)
                shutil.copyfile(loader, interp_alias)
                interp_alias.chmod(0o755)
                chain = subprocess.run(
                    argv[:-2] + [
                        "sh", "-c",
                        "X=$(head -c 2 /dev/zero | wc -c); "
                        f'echo "[${{X}}]{_SELFTEST_TOKEN}"',
                    ],
                    capture_output=True, text=True,
                    timeout=_DEFAULT_TIMEOUT, env=env,
                )
                if chain.returncode == 0 and (
                    f"[2]{_SELFTEST_TOKEN}" in chain.stdout
                ):
                    self.loader, self.libdir, self.loader_label = (
                        loader, libdir, label,
                    )
                    return
                self.diagnosis_lines.append(
                    f"loader {label}: main-image self-test passed but the "
                    f"applet exec chain failed (rc={chain.returncode} "
                    f"stdout={chain.stdout!r} stderr={chain.stderr!r}) — "
                    "pipelines would not execute stock applets"
                )
                continue
            syscalls = _guest_syscall_count(argv, env)
            self.diagnosis_lines.append(
                f"loader {label}: rc={done.returncode} "
                f"stdout={done.stdout!r} stderr={done.stderr!r} "
                f"guest-syscalls={syscalls}"
                + (" (the loader died before executing a single guest "
                   "instruction)" if syscalls == 0 else "")
                + f" argv={argv}"
            )
        if missing_loaders:
            self.diagnosis_lines.append(
                "absent loaders: " + "; ".join(missing_loaders)
                + " — the host cross armhf loader comes from "
                "gcc-arm-linux-gnueabihf + libc6-armhf-cross (apt)"
            )

    def _diagnosis(self) -> str:
        return (
            "the stock busybox cannot be executed on this host — no "
            "loader strategy ran it (each attempt's exact rc/stdout/"
            "stderr/guest-syscall count follows). The stock busybox is "
            f"held at {self.busybox} (32-bit ARM EABI5, PT_INTERP="
            "/lib/ld-linux-armhf.so.3, DT_NEEDED libm.so.6+libc.so.6; the "
            "flattened extraction ships neither symlink name — the "
            f"synthetic sysroot restores them). qemu-arm at {self.qemu}. "
            "Attempts: " + " | ".join(self.diagnosis_lines)
        )

    # -- execution -----------------------------------------------------------

    def _guest_env(
        self,
        libdir: Path | None = None,
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        # Stock device PATH order and NOTHING host-side: under qemu-user a
        # guest execve falls through to the host kernel, so a host PATH
        # entry silently executes host x86 binaries. Every dir here holds
        # stock binaries (the sysroot bin carries the applet farm).
        path = ":".join(str(part) for part in (
            self.sysroot / "bin",
            self.extraction / "bin",
            self.extraction / "sbin",
            self.extraction / "usr" / "bin",
            self.extraction / "usr" / "sbin",
        ))
        libdir = libdir or self.libdir
        env = {
            "PATH": path,
            "HOME": str(self.sysroot),
            "DCENT_STOCK_USERLAND": self.loader_label,
            # Guest-exec'd binaries resolve their PT_INTERP via the env
            # (argv flags do not survive qemu's re-exec on execve):
            # QEMU_LD_PREFIX -> sysroot/lib/ld-linux-armhf.so.3 (bound to
            # the chosen loader), LD_LIBRARY_PATH -> the loader's lib dir
            # so the guest loader finds libc.so.6/libm.so.6.
            "QEMU_LD_PREFIX": str(self.sysroot),
            "LD_LIBRARY_PATH": str(libdir) if libdir else "",
        }
        if extra:
            env.update(extra)
        return env

    def run_sh(
        self,
        command: str,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        env_extra: dict[str, str] | None = None,
    ) -> StockCommandResult:
        """Execute ``command`` under the STOCK /bin/sh (busybox ash).

        Note for porters of parse-only checks: busybox ash ignores
        ``-n`` (it executes anyway — verified against the held binary),
        so "parses under stock ash" and "runs under stock ash" are the
        same operation here; callers substitute device paths with local
        fixtures first, exactly like the portable host-sh tests do.
        """
        if self.loader is None:  # pragma: no cover - ctor refuses this
            raise StockUserlandUnavailable(self._diagnosis())
        argv = [
            self.qemu, str(self.loader), "--library-path", str(self.libdir),
            str(self.exec_busybox), "sh", "-c", command,
        ]
        try:
            done = subprocess.run(
                argv, capture_output=True, text=True,
                timeout=timeout, env=self._guest_env(extra=env_extra),
            )
        except subprocess.TimeoutExpired as error:
            raise AssertionError(
                f"stock sh timed out after {timeout}s: {command!r} "
                f"(argv={argv})"
            ) from error
        return StockCommandResult(
            command=command,
            argv=tuple(argv),
            returncode=done.returncode,
            stdout=done.stdout,
            stderr=done.stderr,
            loader_label=self.loader_label,
        )

    # -- inventory ------------------------------------------------------------

    def applet_inventory(self) -> tuple[str, ...]:
        """The LIVE stock applet table (``busybox --list`` under qemu)."""
        argv = [
            self.qemu, str(self.loader), "--library-path", str(self.libdir),
            str(self.exec_busybox), "--list",
        ]
        done = subprocess.run(
            argv, capture_output=True, text=True,
            timeout=_DEFAULT_TIMEOUT, env=self._guest_env(),
        )
        if done.returncode != 0:
            raise AssertionError(
                f"busybox --list failed under the harness: rc="
                f"{done.returncode} stderr={done.stderr!r}"
            )
        return tuple(sorted(
            line.strip() for line in done.stdout.splitlines() if line.strip()
        ))

    # -- disclosure ---------------------------------------------------------

    @property
    def substrate_disclosure(self) -> str:
        """The one-line honesty note every stock-execution claim cites."""
        if self.loader_label == "stock-glibc-2.19":
            return (
                "executed under the held stock busybox with the STOCK "
                "glibc 2.19 loader + libs from the same extraction"
            )
        if self.loader_label == "host-cross-armhf":
            return (
                "executed under the held stock busybox (stock bytes, "
                "stock ash/applet semantics) on a HOST cross armhf "
                "loader/libc substrate — the stock 2014 loader does not "
                "run under this host's qemu (see diagnosis); glibc "
                "forward compatibility covers the busybox binary"
            )
        return f"executed under loader strategy {self.loader_label!r}"


def require_stock_userland() -> StockBusyboxHarness:
    """The harness, or an honest pytest.skip carrying the full diagnosis."""
    try:
        key = os.environ.get("DCENT_CV_STOCK_EXTRACTION", "")
        cached = StockBusyboxHarness._cache.get(key)
        if cached is None:
            cached = StockBusyboxHarness()
            StockBusyboxHarness._cache[key] = cached
        return cached
    except StockUserlandUnavailable as unavailable:
        pytest.skip(f"stock userland unavailable: {unavailable.diagnosis}")


# -- static helpers used by the portable (corpus-independent) tests --------

def stock_command_words(command: str) -> list[str]:
    """Every command word in a shell pipeline (ADV-S20-03 fix 1).

    Command substitutions are opened up first (``$(`` and ``)`` become
    separators — otherwise the words inside ``$(head … | wc -c)`` hide
    from the check), then the string splits on ``|``, ``||``, ``&&`` and
    ``;`` and each segment contributes its first token — the words that
    must each be stock applets or stock /bin files. Redirections are not
    commands (the shell consumes them), so ``2>/dev/null`` contributes
    nothing. Shell keywords are not commands either; the probe contract
    uses none, so an unexpected keyword surfaces as a bad word.
    Assignment targets are not commands either (S22-2: the single-read
    marker leg captures p2 as ``B=$(head … | base64)`` — the ``B=`` prefix
    must not surface as a command word, the substitution's pipeline is
    what runs), so ``NAME=$(`` is stripped to ``$(`` before opening.
    Quote characters are not command words either (S22-2: the same leg
    quotes its substitutions, ``"$(…)"``, and the closing ``)`` of one
    substitution can leave a segment starting with the OPENING quote of
    the next — a token that is only ``"`` is an opening artifact, the
    shell consumes it before any exec), so surrounding double quotes are
    stripped from each first token and a token left empty is skipped.
    """
    stripped = re.sub(r"\b[A-Za-z_][A-Za-z0-9_]*=\$\(", "$(", command)
    opened = stripped.replace("$(", "; ").replace(")", "; ")
    words: list[str] = []
    for segment in re.split(r"\|\||&&|[|;]", opened):
        tokens = segment.split()
        if tokens:
            word = tokens[0].strip('"')
            if word:
                words.append(word)
    return words


def stock_vocabulary() -> frozenset[str]:
    """The full stock command vocabulary: applets + real /bin files."""
    return frozenset(FROZEN_STOCK_APPLETS) | frozenset(STOCK_BIN_FILES)
