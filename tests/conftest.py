"""Pytest temp-directory hygiene for sandboxed Windows runs.

Also pins this worktree's ``src/`` ahead of any editable-install
``site-packages`` entry so tests resolve ``dcent_toolbox`` to the code
under this directory, not a sibling worktree's checkout. Without this
fixture, parallel worktrees that all have ``pip install -e`` against the
same repo end up colliding when only one worktree gets blessed.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
import uuid
from pathlib import Path

import pytest

# Suite-wide fixture registration: L04's stock8-executor `setup` consumes
# am2_signed_rootfs; modules that chain that fixture (e.g. firstlight CLI
# tests) resolve it only when the fixture is importable from conftest.
from tests.am2_runtime_fixture import am2_signed_rootfs  # noqa: F401


# Pin our src/ to the head of sys.path so the test session resolves
# dcent_toolbox.* from this worktree rather than whichever sibling
# worktree pip last blessed with -e. This must run before any test
# imports — putting it at module scope on conftest is the earliest
# safe hook pytest offers.
_HERE = Path(__file__).resolve().parent
_SRC = (_HERE.parent / "src").resolve()
_SRC_STR = str(_SRC)
if _SRC.exists() and _SRC_STR not in sys.path:
    sys.path.insert(0, _SRC_STR)
# Also bump us ahead of any prior site-packages entry that may have
# loaded the same package from a sibling worktree.
else:
    try:
        sys.path.remove(_SRC_STR)
    except ValueError:
        pass
    sys.path.insert(0, _SRC_STR)
# If the package is already imported from a different location, drop it
# so the next `import dcent_toolbox` resolves to OUR src/.
_pkg_path = sys.modules.get("dcent_toolbox", None)
if _pkg_path is not None:
    pkg_file = getattr(_pkg_path, "__file__", "") or ""
    if pkg_file and not pkg_file.startswith(_SRC_STR):
        for mod_name in list(sys.modules):
            if mod_name == "dcent_toolbox" or mod_name.startswith(
                "dcent_toolbox."
            ):
                del sys.modules[mod_name]


@pytest.fixture(scope="session")
def event_loop_policy():
    """Force the SelectorEventLoop on Windows for async tests.

    pytest-asyncio (>=0.23) reads this fixture to build the loop for
    ``@pytest.mark.asyncio`` tests. On Windows the default
    ProactorEventLoop deadlocks in `windows_events._poll` when the
    pytest-asyncio scoped-runner closes the loop during teardown — every
    test passes, then the process hangs forever at `runners.close()`
    (confirmed via faulthandler). The SelectorEventLoop has no IOCP
    `_poll` close-path, so the teardown deadlock cannot occur. The
    offline test suite uses `asyncio.to_thread`/`subprocess`, never
    asyncio subprocess transports, so dropping Proactor is safe here.
    """
    import asyncio
    import sys

    if sys.platform == "win32":
        return asyncio.WindowsSelectorEventLoopPolicy()
    return asyncio.DefaultEventLoopPolicy()


_TMP_ENV = "DCENT_TOOLBOX_TEST_TMPDIR"


def _safe_tmp_root() -> Path:
    configured = os.environ.get(_TMP_ENV)
    root = Path(configured).expanduser() if configured else Path(__file__).resolve().parents[1] / "build" / "pytest-tmp"
    root.mkdir(parents=True, exist_ok=True)

    probe = root / ".write-check"
    probe.write_text("ok", encoding="utf-8")
    probe.unlink()
    return root


def _safe_prefix(node_name: str) -> str:
    prefix = re.sub(r"[^A-Za-z0-9_.-]+", "-", node_name).strip("-")
    return f"{prefix[:48] or 'test'}-"


@pytest.fixture
def tmp_path(request: pytest.FixtureRequest) -> Path:
    """Use a project-owned temp root instead of locked OS/repo basetemp dirs."""

    root = _safe_tmp_root()
    path = root / f"{_safe_prefix(request.node.name)}{uuid.uuid4().hex[:8]}"
    path.mkdir(mode=0o700)
    probe = path / ".write-check"
    probe.write_text("ok", encoding="utf-8")
    probe.unlink()
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


# ── Marker registration (REL-18 slow lane, REL-40 socket opt-out) ─────
def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "slow: long-running byte-identity vectors — run in full CI, "
        "skipped by `-m \"not slow\"` for a fast default lane",
    )
    config.addinivalue_line(
        "markers",
        "allow_socket: opt this test out of the REL-40 guard that blocks "
        "outbound TCP connect() to non-loopback hosts (loopback is always "
        "allowed regardless of this marker)",
    )


# ── REL-40: refuse outbound TCP to the real miner fleet during tests ──
# There was a documented past live-miner hang (paramiko `sock.connect` to
# an offline miner IP inside a thread-pool executor). The offline suite
# must NEVER contact a real miner. This autouse guard raises a clear,
# host-naming error on any outbound TCP (SOCK_STREAM) connect() to a
# non-loopback address.
#
# Scope = TCP only. Every miner protocol the toolbox speaks is TCP (SSH,
# HTTP, CGMiner JSON-RPC :4028, Stratum). UDP is intentionally NOT guarded:
# the only UDP `connect` in the codebase is the route-selector local-IP
# trick in `utils/network.py` (sends no packet, swallows all errors) and
# the IP-reporter UDP listener tests — none of which reach a miner.
# Loopback (127.0.0.0/8, ::1, localhost, unspecified) stays allowed so
# local test servers (serve/metrics) and the Windows selector-loop
# self-pipe keep working. Opt a single test out with
# `@pytest.mark.allow_socket`.
import ipaddress as _ipaddress  # noqa: E402
import socket as _socketmod  # noqa: E402

# Low nibble of socket.type holds the base type; Linux ORs in SOCK_NONBLOCK
# (0x800) / SOCK_CLOEXEC (0x80000) on asyncio's non-blocking sockets, which
# must be masked off before comparing to SOCK_STREAM.
_SOCK_TYPE_MASK = 0xF

_ALLOW_REMOTE_SOCKET = False  # per-test toggle, driven by the marker below


def _host_is_local(host) -> bool:
    """True if `host` cannot reach a remote miner (loopback/unspecified/
    non-string). A real hostname other than localhost counts as remote."""
    if not isinstance(host, str):
        return True  # fd/None/bytes-less addr — not classic miner traffic
    h = host.strip().lower()
    if h in ("", "localhost", "0.0.0.0", "::", "::1"):
        return True
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if "%" in h:  # strip IPv6 zone id
        h = h.split("%", 1)[0]
    if h.startswith("::ffff:"):  # IPv4-mapped IPv6
        h = h.split(":")[-1]
    try:
        return _ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False  # a real hostname (not localhost) — treat as remote


def _is_stream_inet(sock) -> bool:
    try:
        if getattr(sock, "family", None) not in (
            _socketmod.AF_INET, _socketmod.AF_INET6
        ):
            return False
        return (sock.type & _SOCK_TYPE_MASK) == _socketmod.SOCK_STREAM
    except Exception:  # noqa: BLE001 — never let the guard itself break a test
        return False


@pytest.fixture(scope="session", autouse=True)
def _block_remote_tcp():
    real_connect = _socketmod.socket.connect
    real_connect_ex = _socketmod.socket.connect_ex

    def _check(self, address):
        if _ALLOW_REMOTE_SOCKET:
            return
        if not _is_stream_inet(self):
            return
        host = address[0] if isinstance(address, tuple) and address else address
        if _host_is_local(host):
            return
        raise RuntimeError(
            "REL-40 socket guard: BLOCKED outbound TCP connect() to "
            f"non-loopback host {host!r} (addr={address!r}). The offline "
            "test suite must never contact a real miner. If this test "
            "intentionally connects to a non-loopback listener, mark it "
            "with @pytest.mark.allow_socket."
        )

    def _guarded_connect(self, address):
        _check(self, address)
        return real_connect(self, address)

    def _guarded_connect_ex(self, address):
        _check(self, address)
        return real_connect_ex(self, address)

    _socketmod.socket.connect = _guarded_connect
    _socketmod.socket.connect_ex = _guarded_connect_ex
    try:
        yield
    finally:
        _socketmod.socket.connect = real_connect
        _socketmod.socket.connect_ex = real_connect_ex


@pytest.fixture(autouse=True)
def _honor_allow_socket_marker(request: pytest.FixtureRequest):
    """Per-test toggle for the session TCP guard based on the
    @pytest.mark.allow_socket marker."""
    global _ALLOW_REMOTE_SOCKET
    prev = _ALLOW_REMOTE_SOCKET
    _ALLOW_REMOTE_SOCKET = (
        request.node.get_closest_marker("allow_socket") is not None
    )
    try:
        yield
    finally:
        _ALLOW_REMOTE_SOCKET = prev


@pytest.fixture(autouse=True)
def _no_live_verify_mining_detect(monkeypatch: pytest.MonkeyPatch) -> None:
    """Live verify-mining must not port-scan during the offline suite."""
    from dcent_toolbox.cli.commands import verify_mining as vm
    from dcent_toolbox.core.device_capabilities import observations_from_mapping

    monkeypatch.setattr(
        vm,
        "_observe_live_target",
        lambda ip: observations_from_mapping({"ip": ip}),
    )
