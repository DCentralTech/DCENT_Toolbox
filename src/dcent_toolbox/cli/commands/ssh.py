# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ssh command — `dcent ssh exec|put|get` raw passthrough.

Wraps `transport/ssh.py::{ssh_command, ssh_upload, ssh_download}` (the
existing 3-layer paramiko → Node.js → sshpass cascade) so operators stop
bailing to `tools/ssh_cmd.js` / `tools/sftp_put.js` for ad-hoc SSH.

Three subcommands:

  - `exec <ip> <command...>` — run remote command, stdout→stdout,
    stderr→stderr, exit with remote exit code.
  - `put <ip> <local> <remote>` — upload local file via SFTP (or
    base64-fallback for old dropbear).
  - `get <ip> <remote> <local>` — download remote file via SFTP.

Password resolution order (first hit wins):

  1. `--password <pwd>` — explicit
  2. `--password-file <path>` — read first line of file
  3. `--credentials-key <name>` — lookup in `~/.dcent/credentials.json`
  4. `DCENT_DEFAULT_PASSWORD` env var
  5. Keychain (defensive — best effort, may be unavailable)
  6. Fallback to empty string (paramiko will treat as keyboard-only)

Design notes:

  - Raw passthrough: `dcent ssh exec <ip> 'rm -rf /'` runs verbatim. No
    auto-confirm, no safety gate. The operator chose to invoke ssh
    directly; the toolbox does not second-guess that choice.
  - The existing `ssh_command()` cascade returns `str | None` (no exit
    code visible). For `exec` we add a thin paramiko-direct path that
    exposes (exit_code, stdout, stderr) when paramiko is importable; we
    fall back to `ssh_command()` (which forces exit=0 on success, exit=1
    on failure — best we can do over the Node.js / sshpass cascade).
  - `put` and `get` reuse the existing 3-layer cascade verbatim.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from dcent_toolbox.transport import ssh as ssh_transport
from dcent_toolbox.utils.logging import log


CREDENTIALS_FILE_DEFAULT = "~/.dcent/credentials.json"
DCENT_DEFAULT_PASSWORD_ENV = "DCENT_DEFAULT_PASSWORD"


# ---------------------------------------------------------------------------
# Argparse registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "ssh",
        help="Raw SSH passthrough (exec / put / get)",
        description=(
            "Unified SSH wrapper around the toolbox's 3-layer paramiko → "
            "Node.js → sshpass cascade. Replaces ad-hoc bails to "
            "tools/ssh_cmd.js / tools/sftp_put.js. Raw passthrough — what "
            "you type runs verbatim; no auto-confirm, no safety gates."
        ),
    )
    ssh_sub = p.add_subparsers(dest="ssh_command", required=False, help="SSH subcommand")

    # --- exec ---
    p_exec = ssh_sub.add_parser(
        "exec",
        help="Run a remote command (stdout→stdout, stderr→stderr, exit-on-remote-rc)",
        description=(
            "Execute a remote command. stdout streams to local stdout, "
            "stderr streams to local stderr, the local process exits with "
            "the remote exit code when paramiko is available. Raw "
            "passthrough — what you type runs verbatim."
        ),
    )
    p_exec.add_argument("ip", help="Target miner IP")
    p_exec.add_argument(
        "command", nargs=argparse.REMAINDER,
        help="Remote command (everything after IP). Use -- to disambiguate flags.",
    )
    p_exec.add_argument("--timeout", type=float, default=30.0, help="Per-command timeout (s)")
    p_exec.add_argument("--user", default="root", help="SSH username (default: root)")
    _add_common_ssh_args(p_exec)
    p_exec.set_defaults(func=_run_exec)

    # --- put ---
    p_put = ssh_sub.add_parser(
        "put",
        help="Upload a local file (SFTP with base64-exec fallback)",
        description=(
            "Upload a local file to the miner. Uses paramiko SFTP first, "
            "falls back to sshpass+scp, then to `base64 -d` over the exec "
            "channel for old dropbear servers without sftp-server."
        ),
    )
    p_put.add_argument("ip", help="Target miner IP")
    p_put.add_argument("local", help="Local file path")
    p_put.add_argument("remote", help="Remote destination path")
    p_put.add_argument(
        "--mode", default=None,
        help="Octal mode to chmod the remote file after upload (e.g. 755). Default: unchanged.",
    )
    p_put.add_argument("--timeout", type=float, default=30.0, help="Upload timeout (s)")
    p_put.add_argument("--user", default="root", help="SSH username (default: root)")
    _add_common_ssh_args(p_put)
    p_put.set_defaults(func=_run_put)

    # --- get ---
    p_get = ssh_sub.add_parser(
        "get",
        help="Download a remote file (SFTP with cat|base64 fallback)",
        description=(
            "Download a remote file from the miner. Uses paramiko SFTP "
            "first, falls back to sshpass+scp, then to `cat | base64` "
            "over the exec channel for old dropbear servers."
        ),
    )
    p_get.add_argument("ip", help="Target miner IP")
    p_get.add_argument("remote", help="Remote source path")
    p_get.add_argument("local", help="Local destination path")
    p_get.add_argument(
        "--mkdir", action="store_true",
        help="Auto-create the local parent directory if missing",
    )
    p_get.add_argument("--timeout", type=float, default=120.0, help="Download timeout (s)")
    p_get.add_argument("--user", default="root", help="SSH username (default: root)")
    _add_common_ssh_args(p_get)
    p_get.set_defaults(func=_run_get)

    p.set_defaults(func=_run_help)


def _add_common_ssh_args(parser: argparse.ArgumentParser) -> None:
    """Flags shared by exec / put / get."""
    parser.add_argument(
        "--password", default=None,
        help="SSH password (explicit; overrides all other resolution methods)",
    )
    parser.add_argument(
        "--password-file", default=None,
        help="Path to a file whose first line is the SSH password",
    )
    parser.add_argument(
        "--credentials-key", default=None,
        help=(
            f"Lookup key in {CREDENTIALS_FILE_DEFAULT}. The file is a JSON "
            "object mapping {key: password} or {key: {password: ..., user: ...}}."
        ),
    )
    parser.add_argument(
        "--port", type=int, default=22, help="SSH port (default: 22)",
    )
    parser.add_argument(
        "-i", "--identity-file", default=None, dest="identity_file",
        help="SSH private key path (passed to sshpass/ssh fallback only — paramiko path uses password)",
    )
    parser.add_argument(
        "--verbose", action="store_true",
        help="Verbose logging (per-transport-layer diagnostics)",
    )


# ---------------------------------------------------------------------------
# Password resolution
# ---------------------------------------------------------------------------


def resolve_password(args: argparse.Namespace) -> str:
    """Resolve the SSH password following the documented precedence.

    1. --password
    2. --password-file
    3. --credentials-key (from ~/.dcent/credentials.json)
    4. DCENT_DEFAULT_PASSWORD env
    5. Keychain (best-effort, may be unavailable)
    6. Empty string

    Returns:
        Resolved password (possibly empty string).
    """
    # 1. Explicit --password
    explicit = getattr(args, "password", None)
    if explicit:
        return explicit

    # 2. --password-file
    pwfile = getattr(args, "password_file", None)
    if pwfile:
        try:
            pw = Path(pwfile).expanduser().read_text(encoding="utf-8").splitlines()
            if pw:
                first = pw[0].strip()
                if first:
                    return first
        except Exception as e:
            log.debug(f"password-file read failed for {pwfile}: {e}")

    # 3. --credentials-key
    key = getattr(args, "credentials_key", None)
    if key:
        pw = _read_credentials_file(key)
        if pw:
            return pw

    # 4. Environment
    env_pw = os.environ.get(DCENT_DEFAULT_PASSWORD_ENV)
    if env_pw:
        return env_pw

    # 5. Keychain (best-effort; module may not be importable)
    kc = _try_keychain(key or "default")
    if kc:
        return kc

    # 6. Fallback
    return ""


def _read_credentials_file(key: str) -> str | None:
    """Lookup `key` in ~/.dcent/credentials.json.

    Accepts both shapes:
      {"my-miner": "secret"}
      {"my-miner": {"password": "secret", "user": "root"}}
    """
    path = Path(CREDENTIALS_FILE_DEFAULT).expanduser()
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        log.debug(f"credentials file unreadable: {e}")
        return None
    entry = data.get(key) if isinstance(data, dict) else None
    if entry is None:
        return None
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict):
        pw = entry.get("password")
        if isinstance(pw, str):
            return pw
    return None


def _try_keychain(name: str) -> str | None:
    """Best-effort keychain lookup. Module may not be installed."""
    try:
        import keyring  # type: ignore
    except Exception:
        return None
    try:
        pw = keyring.get_password("dcent-toolbox", name)
        if pw:
            return pw
    except Exception as e:
        log.debug(f"keychain lookup failed for {name}: {e}")
    return None


# ---------------------------------------------------------------------------
# `dcent ssh exec` — exit-code-aware passthrough
# ---------------------------------------------------------------------------


def _ssh_exec_with_exit_code(
    ip: str,
    user: str,
    password: str,
    cmd: str,
    timeout: float,
    port: int = 22,
) -> tuple[int, str, str] | None:
    """Try paramiko-direct exec, exposing exit code + stdout + stderr.

    Returns (exit_code, stdout, stderr) on success, or None when paramiko
    is unavailable so the caller can fall back to the cascade transport.

    This is a thin extension of the existing transport — it does NOT
    re-implement the 3-layer cascade; if paramiko is missing we punt to
    `ssh_transport.ssh_command()` which already handles Node.js + sshpass.
    """
    if not ssh_transport.HAS_PARAMIKO:
        return None

    import paramiko  # noqa: F401 — gated by HAS_PARAMIKO

    client = ssh_transport.paramiko.SSHClient()
    ssh_transport.configure_paramiko_known_hosts(client)
    try:
        client.connect(
            ip,
            port=port,
            username=user,
            password=password,
            timeout=timeout,
            look_for_keys=False,
            allow_agent=False,
            disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]},
        )
    except ssh_transport.paramiko.BadHostKeyException as e:
        ssh_transport.warn_bad_host_key(ip, e)
        try:
            client.close()
        except Exception:
            pass
        return None
    except Exception as e:
        log.debug(f"paramiko connect failed for {ip}: {e}")
        try:
            client.close()
        except Exception:
            pass
        return None

    try:
        stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        out_bytes = stdout.read()
        err_bytes = stderr.read()
        exit_code = stdout.channel.recv_exit_status()
        return (
            exit_code,
            out_bytes.decode("utf-8", errors="replace"),
            err_bytes.decode("utf-8", errors="replace"),
        )
    except Exception as e:
        log.debug(f"paramiko exec failed for {ip}: {e}")
        return None
    finally:
        try:
            client.close()
        except Exception:
            pass


def _run_exec(args: argparse.Namespace) -> None:
    """`dcent ssh exec <ip> <command...>`"""
    if args.verbose:
        log.debug(f"ssh exec target={args.ip} user={args.user} timeout={args.timeout}")
    cmd_parts: list[str] = list(args.command or [])
    if not cmd_parts:
        print("error: no remote command supplied", file=sys.stderr)
        sys.exit(2)
    # argparse.REMAINDER may include a leading '--' if the operator used it
    # to disambiguate. Strip a single leading '--' literal.
    if cmd_parts and cmd_parts[0] == "--":
        cmd_parts = cmd_parts[1:]
    if not cmd_parts:
        print("error: no remote command supplied", file=sys.stderr)
        sys.exit(2)
    remote_cmd = " ".join(cmd_parts)

    password = resolve_password(args)

    # Preferred path: paramiko, exit-code-aware
    result = _ssh_exec_with_exit_code(
        ip=args.ip,
        user=args.user,
        password=password,
        cmd=remote_cmd,
        timeout=args.timeout,
        port=args.port,
    )
    if result is not None:
        exit_code, stdout_text, stderr_text = result
        if stdout_text:
            sys.stdout.write(stdout_text)
            sys.stdout.flush()
        if stderr_text:
            sys.stderr.write(stderr_text)
            sys.stderr.flush()
        sys.exit(exit_code)

    # Cascade fallback: existing transport hides exit code, so we can only
    # signal "command produced output" (exit 0) vs "transport failed" (exit 1).
    output = asyncio.run(
        ssh_transport.ssh_command(
            ip=args.ip,
            user=args.user,
            password=password,
            cmd=remote_cmd,
            timeout=args.timeout,
        )
    )
    if output is None:
        print(f"error: ssh exec failed against {args.ip} (all 3 transport layers exhausted)",
              file=sys.stderr)
        sys.exit(1)
    sys.stdout.write(output)
    sys.stdout.flush()
    sys.exit(0)


# ---------------------------------------------------------------------------
# `dcent ssh put` / `dcent ssh get`
# ---------------------------------------------------------------------------


def _run_put(args: argparse.Namespace) -> None:
    """`dcent ssh put <ip> <local> <remote>`"""
    local_path = Path(args.local).expanduser()
    if not local_path.exists():
        print(f"error: local file does not exist: {local_path}", file=sys.stderr)
        sys.exit(2)

    password = resolve_password(args)
    if args.verbose:
        log.debug(
            f"ssh put target={args.ip} user={args.user} "
            f"local={local_path} remote={args.remote} timeout={args.timeout}"
        )

    ok = asyncio.run(
        ssh_transport.ssh_upload(
            ip=args.ip,
            user=args.user,
            password=password,
            local_path=str(local_path),
            remote_path=args.remote,
            timeout=args.timeout,
        )
    )
    if not ok:
        print(f"error: ssh put failed against {args.ip}", file=sys.stderr)
        sys.exit(1)

    # Optional chmod after upload — fire-and-forget exec; failures are warnings.
    if args.mode:
        mode_norm = _normalize_mode(args.mode)
        if mode_norm is None:
            print(f"warning: invalid --mode '{args.mode}', skipping chmod", file=sys.stderr)
        else:
            chmod_cmd = f"chmod {mode_norm} {_shell_quote(args.remote)}"
            try:
                asyncio.run(
                    ssh_transport.ssh_command(
                        ip=args.ip,
                        user=args.user,
                        password=password,
                        cmd=chmod_cmd,
                        timeout=10.0,
                    )
                )
            except Exception as e:
                print(f"warning: post-upload chmod failed: {e}", file=sys.stderr)

    print(f"uploaded {local_path} -> {args.ip}:{args.remote}")
    sys.exit(0)


def _run_get(args: argparse.Namespace) -> None:
    """`dcent ssh get <ip> <remote> <local>`"""
    local_path = Path(args.local).expanduser()
    if args.mkdir:
        try:
            local_path.parent.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            print(f"error: failed to create parent directory: {e}", file=sys.stderr)
            sys.exit(2)

    password = resolve_password(args)
    if args.verbose:
        log.debug(
            f"ssh get target={args.ip} user={args.user} "
            f"remote={args.remote} local={local_path} timeout={args.timeout}"
        )

    ok = asyncio.run(
        ssh_transport.ssh_download(
            ip=args.ip,
            user=args.user,
            password=password,
            remote_path=args.remote,
            local_path=str(local_path),
            timeout=args.timeout,
        )
    )
    if not ok:
        print(f"error: ssh get failed against {args.ip}", file=sys.stderr)
        sys.exit(1)

    print(f"downloaded {args.ip}:{args.remote} -> {local_path}")
    sys.exit(0)


def _run_help(args: argparse.Namespace) -> None:
    """Default when `dcent ssh` is invoked with no subcommand."""
    print(
        "dcent ssh — raw SSH passthrough (3-layer cascade).\n"
        "Subcommands:\n"
        "  exec <ip> <command...>   Run a remote command\n"
        "  put  <ip> <local> <remote>  Upload a file\n"
        "  get  <ip> <remote> <local>  Download a file\n"
        "\n"
        "Run `dcent ssh <subcommand> --help` for full options.",
        file=sys.stderr,
    )
    sys.exit(2)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _normalize_mode(mode: str) -> str | None:
    """Normalize an --mode value to an octal triplet usable with chmod.

    Accepts '755', '0755', '0o755'. Returns None on invalid input.
    """
    s = mode.strip()
    try:
        if s.startswith("0o") or s.startswith("0O"):
            n = int(s[2:], 8)
        elif s.startswith("0") and len(s) > 1:
            n = int(s, 8)
        else:
            n = int(s, 8)
    except ValueError:
        return None
    if n < 0 or n > 0o7777:
        return None
    return f"{n:o}"


def _shell_quote(s: str) -> str:
    """Defang shell metachars in a remote path argument."""
    return "'" + s.replace("'", "'\\''") + "'"
