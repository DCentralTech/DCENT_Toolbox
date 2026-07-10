# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Shared helpers for handling recovered/generated secrets in CLI output.

SEC-1 (2026-06-02): credential-surfacing commands (`harden`, `password`,
`unlock`) historically printed newly-generated root passwords and
recovered `user:pass` strings straight to stdout and into `--json`/`--csv`
output. That is a credential-leak footgun: secrets land in shell history,
CI logs, scrollback, and piped artifacts.

This module provides two primitives both commands route through:

* :func:`redact_secret` — collapse a secret to a non-reversible sentinel
  unless the caller explicitly opted in with ``--show-secrets``.
* :func:`write_password_file` — write a secret payload to a file created
  with ``0600`` permissions (owner read/write only), so the operator can
  capture the credential without it ever touching stdout.

Both are deliberately tiny and dependency-free so they can be unit-tested
in isolation and reused without import cycles.
"""

from __future__ import annotations

import argparse
import os
import stat
import subprocess
from pathlib import Path

# The sentinel that replaces a secret in --json/--csv/table output when
# secrets are NOT explicitly requested. Chosen so automation can grep for
# it and KNOW a value was withheld (vs. an empty string, which is
# ambiguous with "no secret was produced").
REDACTED_SENTINEL = "<redacted>"


class SecretFilePermissionError(RuntimeError):
    """Raised when a secret capture file cannot be made owner-only."""


def _is_windows() -> bool:
    return os.name == "nt"


def _harden_windows_secret_acl(target: Path) -> None:
    """Replace inherited Windows ACLs with a protected current-user DACL."""

    script = r"""
$ErrorActionPreference = 'Stop'
$literalPath = $env:DCENT_SECRET_ACL_TARGET
if ([string]::IsNullOrWhiteSpace($literalPath)) {
    throw 'missing DCENT_SECRET_ACL_TARGET'
}
$item = Get-Item -LiteralPath $literalPath -Force
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$acl = New-Object System.Security.AccessControl.FileSecurity
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    $identity,
    [System.Security.AccessControl.FileSystemRights]::FullControl,
    [System.Security.AccessControl.InheritanceFlags]::None,
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$acl.SetAccessRuleProtection($true, $false)
$acl.AddAccessRule($rule)
Set-Acl -LiteralPath $item.FullName -AclObject $acl
$after = Get-Acl -LiteralPath $item.FullName
$rules = @($after.GetAccessRules($true, $true, [System.Security.Principal.NTAccount]))
if (-not $after.AreAccessRulesProtected) {
    throw 'secret file ACL is still inheriting parent permissions'
}
if ($rules.Count -ne 1) {
    throw "secret file ACL has $($rules.Count) access rules, expected 1"
}
if (-not [string]::Equals(
    $rules[0].IdentityReference.Value,
    $identity,
    [System.StringComparison]::OrdinalIgnoreCase
)) {
    throw "secret file ACL grants $($rules[0].IdentityReference.Value), expected $identity"
}
"""
    env = os.environ.copy()
    env["DCENT_SECRET_ACL_TARGET"] = str(target)
    try:
        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            capture_output=True,
            check=False,
            env=env,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SecretFilePermissionError(
            f"Unable to apply Windows owner-only ACL to {target}: {exc}"
        ) from exc

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "unknown ACL error").strip()
        raise SecretFilePermissionError(
            f"Unable to apply Windows owner-only ACL to {target}: {detail}"
        )


def show_secrets_enabled(args: argparse.Namespace) -> bool:
    """Return True only when the operator passed ``--show-secrets``.

    Defaults to False (fail-closed): secrets are withheld unless the
    operator explicitly opts in. Tolerant of a missing attribute so the
    helper is safe to call from any command namespace.
    """
    return bool(getattr(args, "show_secrets", False))


def redact_secret(value: str, *, show: bool) -> str:
    """Redact ``value`` to the sentinel unless ``show`` is True.

    An empty / falsy value passes through unchanged — there is nothing to
    hide, and emitting the sentinel for "no secret produced" would be
    misleading.
    """
    if not value:
        return value
    if show:
        return value
    return REDACTED_SENTINEL


def add_secret_output_args(parser: argparse.ArgumentParser) -> None:
    """Register the SEC-1 secret-handling flags on a credential command.

    Adds:

    * ``--password-out FILE`` — write recovered/generated secrets to a
      ``0600`` file instead of (and in addition to redacting them from)
      stdout.
    * ``--show-secrets`` — opt back in to including the secret values in
      ``--json`` / ``--csv`` / table output (default: redacted).
    """
    parser.add_argument(
        "--password-out",
        dest="password_out",
        default=None,
        metavar="FILE",
        help=(
            "Write recovered/generated secrets to FILE (created 0600, "
            "owner-only). Secrets are then redacted from stdout / "
            "--json / --csv unless --show-secrets is also given."
        ),
    )
    parser.add_argument(
        "--show-secrets",
        dest="show_secrets",
        action="store_true",
        help=(
            "Include recovered/generated secret values in stdout / "
            "--json / --csv output. Default is to redact them "
            "(use --password-out to capture them to a locked file)."
        ),
    )


def write_password_file(path: str | Path, payload: str) -> Path:
    """Write ``payload`` to ``path`` with ``0600`` permissions.

    The file is created/truncated with mode ``0600`` (owner read+write
    only) BEFORE any secret bytes are written, so the secret is never
    momentarily world-readable. On Windows the helper first creates an empty
    file, replaces inherited ACLs with a protected current-user-only DACL, and
    writes the secret bytes only after that ACL step succeeds.

    Returns the resolved :class:`pathlib.Path` that was written.

    Raises :class:`SecretFilePermissionError` if Windows ACL hardening fails.
    """
    target = Path(path)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)

    data = payload.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(str(target), flags, 0o600)
    os.close(fd)

    if _is_windows():
        _harden_windows_secret_acl(target)

    try:
        fd = os.open(str(target), flags, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)

        # Tighten again in case an existing file had wider POSIX bits.
        os.chmod(str(target), stat.S_IRUSR | stat.S_IWUSR)
    except OSError as exc:
        raise SecretFilePermissionError(
            f"Unable to write owner-only secret file {target}: {exc}"
        ) from exc

    return target.resolve()
