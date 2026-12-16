"""`create_install_plan` GATHER Node-upload fallback (lab unit deploy blocker, 2026-05-17).

The d93fc4a1 on-disk DCENT_OS identity fallback is correct (proven by
`test_preflight_dcentos_disk_identity.py`) — but it only fires if the
GATHER_STATE probe output actually reaches `parse_miner_state()`.

On the live XIL S19j Pro lab unit (`dropbear_2025.88`) paramiko's
`SSHSession.upload_bytes` dies with `EOFError`. `core/preflight.py`
`gather_miner_state()` survives this because it has a
`NodeSSHSession.upload_bytes` fallback (`gather_state_via_node_fallback`).
`core/installer.py` `create_install_plan()`'s GATHER did NOT — its only
fallback was an inline one-shot that returns empty for the ~9 KB script,
so `firmware_type=''` ≠ `dcentos`, the d93fc4a1 on-disk fallback was
never reached, and lab unit blocked as `board_target=unknown` even though
it is a perfectly identifiable am2-s19j DCENT_OS unit.

This module proves the fix: the installer's GATHER except chain now
reuses the SAME proven `gather_state_via_node_fallback` routine, so the
lab unit dropbear case resolves `am2-s19j` with NO override — and the
fail-closed counter-proof (both transports down → stays `unknown` →
install still blocks) still holds.
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core import preflight
from dcent_toolbox.core.installer import create_install_plan
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.miner import Miner

# Reuse the canonical lab unit-shaped GATHER builder so this test and the
# detector test stay in lockstep on the on-disk identity contract.
from tests.test_preflight_dcentos_disk_identity import _gather


# ---------------------------------------------------------------------------
# Fakes: a paramiko session whose upload_bytes dies like lab unit dropbear_2025.88
# ---------------------------------------------------------------------------


class _EOFParamikoSession:
    """Models lab unit: connects fine, but `upload_bytes` raises EOFError
    (dropbear_2025.88) AND the transport is then dead so the direct-exec
    retry on the same session also fails — exactly the reproduced trace."""

    user = "root"
    password = "dcentral"

    def __init__(self):
        self.is_connected = True

    async def connect(self):
        return None

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644):
        # The reproduced lab unit failure mode.
        raise EOFError("dropbear_2025.88 closed the SFTP channel")

    async def exec_command(self, cmd: str, timeout: float = 30.0):
        # Persistent session is dead after the failed upload.
        self.is_connected = False
        raise RuntimeError("persistent session closed during gather upload")

    def close(self):
        return None


# ---------------------------------------------------------------------------
# Fix proof: lab unit dropbear EOFError + Node fallback succeeds → am2-s19j, no override
# ---------------------------------------------------------------------------


def _am2_s19j_package() -> InstallPackage:
    manifest = PackageManifest(
        version="0.9.0",
        package_type="sysupgrade",
        board_family="am2",
        board_target="am2-s19j",
    )
    return InstallPackage(
        rootfs=b"hsqs" + b"\x00" * 16,
        manifest=manifest,
        manifest_bytes=b'{"board_target": "am2-s19j"}',
    )


def test_installer_gather_node_fallback_resolves_dot25(monkeypatch):
    """paramiko `upload_bytes` -> EOFError (the lab unit dropbear_2025.88
    case) + the Node-upload GATHER fallback succeeds with the lab unit`
    on-disk `/etc/dcentos/*` content => firmware_type=dcentos +
    board_target=am2-s19j, and the package board-match passes with NO
    override."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _EOFParamikoSession()

    node_calls: list[tuple[str, str, str]] = []

    async def _fake_node_fallback(ip, user, pwd, timeout=30.0):
        # Prove the installer is calling the SHARED preflight routine
        # (not a reinvented copy) and feeding the lab unit on-disk identity in.
        node_calls.append((ip, user, pwd))
        return _gather()

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)
    # Patch the canonical routine on its home module so the installer's
    # late `from ... import gather_state_via_node_fallback` picks it up.
    monkeypatch.setattr(
        preflight, "gather_state_via_node_fallback", _fake_node_fallback
    )
    monkeypatch.delenv("DCENT_ALLOW_PACKAGE_BOARD_MISMATCH", raising=False)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="203.0.113.25"),
            package=_am2_s19j_package(),
        )
    )

    # The shared preflight Node routine was the path that delivered the state.
    assert node_calls, (
        "installer GATHER must fall back to the SHARED "
        "gather_state_via_node_fallback when paramiko upload EOFErrors"
    )
    assert node_calls[0][0] == "203.0.113.25"

    assert plan.source_firmware == "dcentos"
    assert plan.board_family == "am2"
    assert plan.board_target == "am2-s19j"

    board_mismatch_blockers = [
        b
        for b in plan.blockers
        if "detected board_target=unknown" in b
        or "detected board_family=unknown" in b
    ]
    assert board_mismatch_blockers == [], (
        "Node-fallback GATHER should make the lab unit package board-match "
        f"pass naturally with no override; got: {plan.blockers}"
    )


def test_installer_gather_prefers_paramiko_when_it_works(monkeypatch):
    """Precedence: when paramiko `upload_bytes` succeeds the Node
    fallback is NOT called (mirrors preflight order — working transport
    first, Node strictly the fallback)."""

    class _GoodParamikoSession:
        user = "root"
        password = "dcentral"
        is_connected = True

        async def connect(self):
            return None

        async def upload_bytes(self, data, remote_path, mode=0o644):
            return None

        async def exec_command(self, cmd, timeout=30.0):
            return 0, _gather()

        def close(self):
            return None

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _GoodParamikoSession()

    node_calls: list[str] = []

    async def _fake_node_fallback(ip, user, pwd, timeout=30.0):
        node_calls.append(ip)
        return _gather()

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)
    monkeypatch.setattr(
        preflight, "gather_state_via_node_fallback", _fake_node_fallback
    )

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="203.0.113.25"),
            package=_am2_s19j_package(),
        )
    )

    assert node_calls == [], (
        "Node fallback must NOT run when paramiko upload_bytes works "
        "(precedence preserved)"
    )
    assert plan.board_target == "am2-s19j"


# ---------------------------------------------------------------------------
# Fail-closed counter-proof: BOTH transports down -> stays unknown -> blocked
# ---------------------------------------------------------------------------


def test_installer_gather_fail_closed_when_both_transports_fail(monkeypatch):
    """Counter-proof: paramiko upload EOFErrors AND the Node fallback
    ALSO fails (returns None — SSH down / files absent) AND the inline
    one-shot returns None => the unit stays `unknown` and the
    mismatched package is STILL blocked. No fabricated identity."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _EOFParamikoSession()

    async def _fake_node_fallback(ip, user, pwd, timeout=30.0):
        return None  # Node transport also fails for lab unit (fail-closed input)

    async def _fake_one_shot(ip, user, pwd, cmd, timeout=30.0):
        return None  # inline one-shot also returns nothing

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)
    monkeypatch.setattr(
        preflight, "gather_state_via_node_fallback", _fake_node_fallback
    )
    import dcent_toolbox.transport.ssh as ssh_mod

    monkeypatch.setattr(ssh_mod, "ssh_command", _fake_one_shot)
    monkeypatch.delenv("DCENT_ALLOW_PACKAGE_BOARD_MISMATCH", raising=False)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="203.0.113.25"),
            package=_am2_s19j_package(),
        )
    )

    assert plan.board_target == "unknown", (
        "all-transports-down must NOT fabricate an identity"
    )
    assert plan.blockers, "a genuinely unidentifiable lab unit must still block"


# ---------------------------------------------------------------------------
# The shared routine itself is fail-closed (no fabricated state on failure)
# ---------------------------------------------------------------------------


def test_shared_node_fallback_returns_none_on_transport_failure(monkeypatch):
    """`gather_state_via_node_fallback` returns None (not a partial /
    fabricated string) when the Node transport raises — the fail-closed
    contract both callers depend on."""

    class _BrokenNodeSession:
        def __init__(self, *a, **k):
            pass

        async def connect(self):
            raise RuntimeError("node transport down")

        def close(self):
            return None

    import dcent_toolbox.transport.ssh_session as ss

    monkeypatch.setattr(ss, "NodeSSHSession", _BrokenNodeSession)

    out = asyncio.run(
        preflight.gather_state_via_node_fallback(
            "203.0.113.25", "root", "dcentral", timeout=5.0
        )
    )
    assert out is None


def test_shared_node_fallback_returns_none_on_nonzero_exit(monkeypatch):
    """A non-zero remote exit code from the GATHER script => None
    (never a half-written state)."""

    class _NonZeroNodeSession:
        def __init__(self, *a, **k):
            pass

        async def connect(self):
            return None

        async def upload_bytes(self, data, remote_path, mode=0o644):
            return None

        async def exec_command(self, cmd, timeout=30.0):
            return 1, "partial garbage"

        def close(self):
            return None

    import dcent_toolbox.transport.ssh_session as ss

    monkeypatch.setattr(ss, "NodeSSHSession", _NonZeroNodeSession)

    out = asyncio.run(
        preflight.gather_state_via_node_fallback(
            "203.0.113.25", "root", "dcentral", timeout=5.0
        )
    )
    assert out is None
