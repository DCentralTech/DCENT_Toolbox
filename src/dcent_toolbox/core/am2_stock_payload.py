# SPDX-License-Identifier: GPL-3.0-only
"""Unit-bound stock8 RAM-recovery inputs; no target contact or signing key."""
from __future__ import annotations

import hashlib
import io
import re
import tarfile

from dcent_toolbox.core.am2_first_install_executor import Am2FirstInstallError
from dcent_toolbox.core.am2_xil_first_install import FIRST_INSTALL_TARGETS

PAYLOAD_NAMES = ("kernel", "rootfs", "am2-fabric.itb", "dcentrald.toml", "env.boot",
                 "ssh-authorized_keys", "ssh-host-rsa", "ssh-host-ed25519", "network-static")
LIMITS = dict(zip(PAYLOAD_NAMES, (2920448, 22728704, 2097152, 1048576, 65536,
                                16384, 16384, 16384, 16384)))
SOURCE = "stock-8part-single-slot"
HEADER_SIZE = 1048576
CONTAINER_SIZE = 57 * 1048576


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def build_stock_migration(payloads: dict[str, bytes], *, board_target: str,
                          mac: str, hwid: str, kernel_backup_sha256: str,
                          kernel_backup_size: int, original_kernel_sha256: str
                          ) -> tuple[bytes, str]:
    """Build the bounded migration window and its future-env request anchor.

    Inputs are already authenticated capsule members and explicit unit config.
    Server private keys remain unit data; none belong in a public capsule.
    """
    if set(payloads) != set(PAYLOAD_NAMES):
        raise Am2FirstInstallError("stock migration payload inventory differs")
    for name, raw in payloads.items():
        minimum = 0 if name in {"ssh-host-rsa", "ssh-host-ed25519", "network-static"} else 1
        if not isinstance(raw, bytes) or not minimum <= len(raw) <= LIMITS[name]:
            raise Am2FirstInstallError(f"stock migration payload size differs: {name}")
    if not payloads["ssh-host-rsa"] and not payloads["ssh-host-ed25519"]:
        raise Am2FirstInstallError("existing server SSH identity is required")
    from dcent_toolbox.core.am2_install_network import static_network
    static_network(payloads["network-static"])
    from cryptography.hazmat.primitives import serialization
    try:
        serialization.load_ssh_public_key(payloads["ssh-authorized_keys"].strip())
    except (ValueError, TypeError) as error:
        raise Am2FirstInstallError("stock migration operator public key is invalid") from error
    if (board_target not in FIRST_INSTALL_TARGETS
            or not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac)
            or mac == "00:00:00:00:00:00"
            or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", hwid)
            or not 1048576 < kernel_backup_size <= 13 * 1048576
            or not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in
                       (kernel_backup_sha256, original_kernel_sha256))):
        raise Am2FirstInstallError("stock migration unit/recovery binding differs")
    request = {"schema": "dcentos.am2-stock8-request.v1", "source": SOURCE,
               "board_target": board_target, "mac": mac, "hwid": hwid,
               "kernel_backup_sha256": kernel_backup_sha256,
               "kernel_backup_size": str(kernel_backup_size),
               "original_kernel_sha256": original_kernel_sha256}
    request.update({name.replace("-", "_").replace(".", "_") + "_sha256": _sha(raw)
                    for name, raw in payloads.items()})
    request_raw = "".join(f"{key}={value}\n" for key, value in sorted(request.items())).encode()
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, raw in sorted({**payloads, "request": request_raw}.items()):
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            member.mode = 0o600
            member.uid = member.gid = member.mtime = 0
            tar.addfile(member, io.BytesIO(raw))
    body = archive.getvalue()
    header = {"schema": "dcentos.am2-stock8-migration.v1", "mac": mac,
              "request_sha256": _sha(request_raw), "payload_size": str(len(body)),
              "payload_sha256": _sha(body)}
    prefix = "".join(f"{key}={value}\n" for key, value in sorted(header.items())).encode()
    if len(prefix) > 512 or HEADER_SIZE + len(body) > CONTAINER_SIZE:
        raise Am2FirstInstallError("stock migration exceeds its physical window")
    return prefix.ljust(HEADER_SIZE, b"\0") + body, _sha(request_raw)
