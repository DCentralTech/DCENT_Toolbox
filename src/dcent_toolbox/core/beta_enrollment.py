# SPDX-License-Identifier: GPL-3.0-only
"""Once-per-policy beta risk acknowledgement, separate from operation consent."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import time

SCHEMA = "dcent-toolbox.beta-enrollment/v1"
RISK_TEXT = (
    "DCENT_OS beta firmware can interrupt mining and may require recovery media or repair. "
    "Use only equipment you own or are authorized to maintain. Keep a verified backup and "
    "the correct recovery media. Mining starts only on your request; keep cooling, power "
    "limits and physical shutdown available. Enrollment accepts beta software risk once. "
    "Each write or work trial still requires your explicit operation consent. It does not "
    "waive image signatures, exact hardware identity, backup/readback, electrical limits, "
    "or SafeOff checks. Diagnostic uploads remain separately opt-in."
)
POLICY_SHA256 = hashlib.sha256(RISK_TEXT.encode()).hexdigest()


def enrollment_path() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local")))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config")))
    return base / "dcent-toolbox" / "beta-enrollment.json"


def status() -> bool:
    path = enrollment_path()
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= 4096
                or path.parent.is_symlink()):
            return False
        if os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            return False
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(descriptor, "rb") as stream:
            if not os.path.samestat(info, os.fstat(stream.fileno())):
                return False
            document = json.loads(stream.read(4097))
        return (isinstance(document, dict) and set(document) == {"schema", "policy_sha256", "accepted_at"}
                and document["schema"] == SCHEMA and document["policy_sha256"] == POLICY_SHA256
                and type(document["accepted_at"]) is int and 0 < document["accepted_at"] <= int(time.time()) + 60)
    except (OSError, ValueError, TypeError):
        return False


def enroll(*, accept_risk: bool) -> bool:
    """Return False when already enrolled, without rewriting the acknowledgement."""
    if status():
        return False
    if not accept_risk:
        raise ValueError("read the beta risk text and pass --accept-risk to enroll")
    path = enrollment_path()
    if path.parent.is_symlink():
        raise ValueError("enrollment directory cannot be a symlink")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = json.dumps({"schema": SCHEMA, "policy_sha256": POLICY_SHA256,
                          "accepted_at": int(time.time())}, sort_keys=True).encode() + b"\n"
    # Never overwrite a corrupt/foreign record silently; revoke it explicitly.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    return True


def revoke() -> None:
    path = enrollment_path()
    if path.parent.is_symlink():
        raise ValueError("enrollment directory cannot be a symlink")
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def apply_enrollment(args) -> None:
    """Replace repeated beta wording, never populate evidence or safety overrides."""
    if not status():
        return
    for name in ("accept_am2_persistent_beta", "accept_vnish_aml_rootfs_window",
                 "accept_lab_only_external_media"):
        if hasattr(args, name):
            setattr(args, name, True)
