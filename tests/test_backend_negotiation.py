# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Backend capability negotiation + third-party entry-points plugin discovery."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from dcent_toolbox import backends as be
from dcent_toolbox.backends import (
    CapabilityError,
    backend_capabilities,
    backend_supports,
    require_capability,
)
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.core.platform_vocab import Capability


# ── feature negotiation (declaration ↔ dispatch) ──────────────────────────
def test_backend_supports_by_firmware_and_enum_or_string():
    assert backend_supports(FirmwareType.BRAIINSOS, Capability.POOLS_RW) is True
    assert backend_supports(FirmwareType.BRAIINSOS, "pools-rw") is True
    # BraiinsOS backend does not declare flash-ota
    assert backend_supports(FirmwareType.BRAIINSOS, Capability.FLASH_OTA) is False
    # BitAxe does declare it
    assert backend_supports(FirmwareType.BITAXE, Capability.FLASH_OTA) is True


def test_backend_supports_accepts_a_miner():
    miner = Miner(ip="127.0.0.1", firmware=FirmwareType.BITAXE)
    assert backend_supports(miner, Capability.NVS_GEN) is True
    assert backend_capabilities(miner)  # non-empty


def test_require_capability_raises_clearly_when_unsupported():
    with pytest.raises(CapabilityError) as exc:
        require_capability(FirmwareType.BRAIINSOS, Capability.FLASH_OTA)
    assert "flash-ota" in str(exc.value)
    # supported → no raise
    require_capability(FirmwareType.BRAIINSOS, Capability.POOLS_RW)


def test_unknown_firmware_declares_nothing():
    assert backend_capabilities(FirmwareType.UNKNOWN) == ()
    assert backend_supports(FirmwareType.UNKNOWN, Capability.DETECT) is False


# ── entry-points plugin discovery ─────────────────────────────────────────
def test_load_backend_plugins_calls_a_registrar(monkeypatch):
    monkeypatch.setattr(be, "_LOADED_PLUGIN_NAMES", [])
    called = []

    def registrar():
        called.append(True)

    fake_ep = SimpleNamespace(name="acme-backend", load=lambda: registrar)
    monkeypatch.setattr(be, "_iter_entry_points", lambda group: [fake_ep])

    loaded = be.load_backend_plugins()
    assert called == [True]
    assert "acme-backend" in loaded
    assert "acme-backend" in be.loaded_plugin_names()


def test_load_backend_plugins_is_idempotent(monkeypatch):
    monkeypatch.setattr(be, "_LOADED_PLUGIN_NAMES", [])
    calls = []
    fake_ep = SimpleNamespace(name="acme", load=lambda: (lambda: calls.append(1)))
    monkeypatch.setattr(be, "_iter_entry_points", lambda group: [fake_ep])
    be.load_backend_plugins()
    be.load_backend_plugins()  # second call must not re-run the registrar
    assert calls == [1]


def test_broken_plugin_is_skipped_not_fatal(monkeypatch):
    monkeypatch.setattr(be, "_LOADED_PLUGIN_NAMES", [])

    def boom():
        raise ImportError("plugin is broken")

    bad_ep = SimpleNamespace(name="bad", load=boom)
    good_called = []
    good_ep = SimpleNamespace(name="good", load=lambda: (lambda: good_called.append(1)))
    monkeypatch.setattr(be, "_iter_entry_points", lambda group: [bad_ep, good_ep])

    loaded = be.load_backend_plugins()  # must not raise
    assert "bad" not in loaded
    assert "good" in loaded
    assert good_called == [1]


def test_class_style_plugin_is_not_called(monkeypatch):
    # A backend class (already registered by @register_backend at import) is
    # returned by load() — the loader must NOT invoke it (it's not a registrar).
    monkeypatch.setattr(be, "_LOADED_PLUGIN_NAMES", [])

    class FakeBackend:
        instantiated = False

        def __init__(self):
            type(self).instantiated = True

    fake_ep = SimpleNamespace(name="cls", load=lambda: FakeBackend)
    monkeypatch.setattr(be, "_iter_entry_points", lambda group: [fake_ep])
    be.load_backend_plugins()
    assert FakeBackend.instantiated is False
    assert "cls" in be.loaded_plugin_names()
