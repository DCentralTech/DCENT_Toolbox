# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SSH transfer plans for stock Bitmain BeagleBone dropbear."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

from .common import BB_DEFAULT_SSH_CREDENTIALS, shell_quote


@dataclass(frozen=True)
class BBExecUploadPlan:
    remote_path: str
    exec_command: str
    stdin_payload_b64: str
    sha256: str
    credential_candidates: tuple[tuple[str, str], ...] = BB_DEFAULT_SSH_CREDENTIALS

    @property
    def byte_count(self) -> int:
        return len(base64.b64decode(self.stdin_payload_b64.encode("ascii")))


def default_credentials() -> tuple[tuple[str, str], ...]:
    return BB_DEFAULT_SSH_CREDENTIALS


def supports_exec_transfer(*, has_sftp: bool | None) -> bool:
    return has_sftp is False or has_sftp is None


def build_base64_upload_plan(remote_path: str, payload: bytes) -> BBExecUploadPlan:
    quoted_remote = shell_quote(remote_path)
    payload_b64 = base64.b64encode(payload).decode("ascii")
    return BBExecUploadPlan(
        remote_path=remote_path,
        exec_command=f"base64 -d > {quoted_remote}",
        stdin_payload_b64=payload_b64,
        sha256=hashlib.sha256(payload).hexdigest(),
    )


def build_base64_download_command(remote_path: str) -> str:
    return f"base64 {shell_quote(remote_path)}"
