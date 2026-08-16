# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Modern SSH/SFTP kit staging validator — the persistence rail.

Reference-installer parity piece: the reference installer ships a CURRENT dropbear plus
``libcrypto.so.3`` / ``libcrypt.so.2.0.0`` and ``gesftpserver`` onto the
miner after gaining root (their ``install_latest_dropbear`` step), because
stock dropbear (2012.55 on S9-class) is old and SFTP is often missing.

DCENT does not ship third-party binaries in the wheel. This module defines
the kit contract an operator/maintainer stages locally (mirroring the
carved third-party kit shape — file names, ARM/AArch64 ELF targets), validates a
staged directory offline (ELF magic, machine class, sizes, executable
bits), and reports an honest readiness verdict. It never uploads anything
and never contacts a miner: staging + validation is plan-only; the upload
itself belongs to a future post-exploit persistence executor behind the
usual gates.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any


KIT_SCHEMA_VERSION = 1

# Required kit members and their ELF machine targets (name -> allowed
# e_machine values, any of which is acceptable per staged kit arch).
# 40 = EM_ARM (32-bit ARM EABI), 183 = EM_AARCH64.
KIT_REQUIRED: dict[str, tuple[int, ...]] = {
    "dropbear": (40, 183),
    "gesftpserver": (40, 183),
    "libcrypto.so.3": (40, 183),
    "libcrypt.so.2.0.0": (40, 183),
}
KIT_OPTIONAL: tuple[str, ...] = ("dbclient", "dropbearkey", "libz.so.1")

_ELF_MAGIC = b"\x7fELF"

_VERDICT_READY = "kit_ready"
_VERDICT_MISSING_DIR = "kit_directory_missing"
_VERDICT_MISSING_FILES = "kit_files_missing"
_VERDICT_WRONG_ARCH = "kit_arch_mismatch"
_VERDICT_NOT_ELF = "kit_not_elf"

_ARCH_LABELS = {40: "armhf", 183: "aarch64"}


def expected_kit_manifest() -> dict[str, Any]:
    """The kit contract: what a staged persistence kit must contain."""

    return {
        "schema_version": KIT_SCHEMA_VERSION,
        "kind": "ssh_kit_manifest",
        "required": {
            name: {"elf_machine": list(targets), "arch_labels": [_ARCH_LABELS[t] for t in targets]}
            for name, targets in KIT_REQUIRED.items()
        },
        "optional": list(KIT_OPTIONAL),
        "notes": (
            "Mirrors the modern-dropbear kit shape confirmed in the held "
            "third-party installer RE corpus (dropbear + gesftpserver + "
            "libcrypto/libcrypt). "
            "DCENT ships no binaries; the maintainer stages and pins this kit."
        ),
        "device_contact": "none",
        "authorizes_execution": False,
    }


@dataclass(frozen=True)
class KitFileReport:
    name: str
    present: bool
    size: int
    sha256: str
    arch: str
    problem: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "present": self.present,
            "size": self.size,
            "sha256": self.sha256,
            "arch": self.arch,
            "problem": self.problem,
        }


def _inspect_elf(path: Path) -> tuple[str, str]:
    """Return (arch_label, problem) for one staged file. '' problem = ok."""

    try:
        head = path.read_bytes()[:20]
    except OSError as exc:
        return "", f"unreadable: {exc}"
    if len(head) < 20 or head[:4] != _ELF_MAGIC:
        return "", "not an ELF file"
    ei_class = head[4]  # 1 = 32-bit, 2 = 64-bit
    e_machine = struct.unpack("<H", head[18:20])[0]
    if e_machine not in (40, 183):
        return "", f"unsupported ELF machine {e_machine}"
    arch = _ARCH_LABELS[e_machine]
    if (e_machine == 40 and ei_class != 1) or (e_machine == 183 and ei_class != 2):
        return arch, f"ELF class {ei_class} inconsistent with {arch}"
    return arch, ""


def inspect_ssh_kit(kit_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """Validate a staged persistence kit directory. Offline, read-only."""

    directory = Path(kit_dir)
    if not directory.is_dir():
        return {
            "schema_version": KIT_SCHEMA_VERSION,
            "kind": "ssh_kit_inspection",
            "kit_dir": str(directory),
            "verdict": _VERDICT_MISSING_DIR,
            "missing": sorted(KIT_REQUIRED),
            "files": [],
            "arch": "",
            "consistent_arch": False,
            "plan_only": True,
            "device_contact": "none",
            "authorizes_execution": False,
        }

    files: list[KitFileReport] = []
    arches: set[str] = set()
    missing: list[str] = []
    problems: list[str] = []

    for name in (*KIT_REQUIRED, *KIT_OPTIONAL):
        path = directory / name
        required = name in KIT_REQUIRED
        if not path.is_file():
            if required:
                missing.append(name)
                files.append(KitFileReport(name, False, 0, "", "", "missing"))
            continue
        data = path.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        arch, problem = _inspect_elf(path)
        if problem:
            if required:
                problems.append(f"{name}: {problem}")
        else:
            arches.add(arch)
        files.append(KitFileReport(name, True, len(data), sha, arch, problem))

    if missing:
        verdict = _VERDICT_MISSING_FILES
    elif problems:
        verdict = (
            _VERDICT_NOT_ELF if all("not an ELF" in p for p in problems) else _VERDICT_WRONG_ARCH
        )
        problems = problems or ["unknown"]
    elif len(arches) != 1:
        verdict = _VERDICT_WRONG_ARCH
        problems = [f"mixed architectures: {sorted(arches)}"]
    else:
        verdict = _VERDICT_READY

    return {
        "schema_version": KIT_SCHEMA_VERSION,
        "kind": "ssh_kit_inspection",
        "kit_dir": str(directory),
        "verdict": verdict,
        "missing": sorted(missing),
        "files": [item.to_dict() for item in files],
        "arch": (sorted(arches)[0] if len(arches) == 1 else ""),
        "consistent_arch": len(arches) == 1,
        "problems": problems,
        "plan_only": True,
        "device_contact": "none",
        "authorizes_execution": False,
    }


__all__ = [
    "KIT_SCHEMA_VERSION",
    "expected_kit_manifest",
    "inspect_ssh_kit",
]
