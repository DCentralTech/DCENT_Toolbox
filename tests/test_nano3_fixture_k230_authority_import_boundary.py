# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def test_authority_surface_imports_without_usb_or_k230_transport() -> None:
    source_root = Path(__file__).resolve().parents[1] / "src"
    script = f"""
import builtins
import sys

sys.path.insert(0, {str(source_root)!r})
original_import = builtins.__import__

def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
    forbidden = (
        name == "usb"
        or name.startswith("usb.")
        or name == "serial"
        or name.startswith("serial.")
        or name == "dcent_toolbox.transport"
        or name.startswith("dcent_toolbox.transport.")
    )
    if forbidden:
        raise RuntimeError(f"authority import crossed device-contact boundary: {{name}}")
    return original_import(name, globals, locals, fromlist, level)

builtins.__import__ = guarded_import
for module_name in (
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_protocol",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_journal",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_runtime",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_https",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_protocol",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_stdio",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_bootstrap",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_credentials",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_dependencies_main",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_backend_profile",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_yubihsm_tpm2_ptp",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_hardware_main",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_profile",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_event_log_evidence",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_provisioning_evidence",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_quote_evidence",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_main",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package_materializer",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package_materializer_main",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_protocol",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_runtime",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_service",
    "dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_time_protocol",
):
    __import__(module_name, fromlist=("*",))

assert not any(
    name == "dcent_toolbox.transport" or name.startswith("dcent_toolbox.transport.")
    for name in sys.modules
)
"""

    completed = subprocess.run(
        [sys.executable, "-I", "-c", script],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert completed.returncode == 0, completed.stderr


def test_public_types_remain_compatible_with_contact_side_reexports() -> None:
    from dcent_toolbox.core import nano3_fixture_first_usb as first_usb
    from dcent_toolbox.core import nano3_fixture_identity as identity
    from dcent_toolbox.core import nano3_fixture_k230_acquisition_journal as journal
    from dcent_toolbox.core import nano3_fixture_k230_acquisition_profile as profile
    from dcent_toolbox.core import nano3_fixture_k230_acquisition_state as state
    from dcent_toolbox.core import nano3_fixture_k230_session as session

    assert first_usb.Nano3FirstUsbFixtureIdentity is identity.Nano3FirstUsbFixtureIdentity
    assert first_usb.Nano3FirstUsbTargetIdentity is identity.Nano3FirstUsbTargetIdentity
    assert session.Nano3FixtureK230AcquisitionProfile is profile.Nano3FixtureK230AcquisitionProfile
    assert (
        journal.Nano3FixtureK230AcquisitionJournalSnapshot
        is state.Nano3FixtureK230AcquisitionJournalSnapshot
    )
    assert (
        journal.Nano3FixtureK230AcquisitionJournalError
        is state.Nano3FixtureK230AcquisitionJournalError
    )


def test_contact_side_profile_canonicalizer_preserves_session_error_contract() -> None:
    from dcent_toolbox.core import nano3_fixture_k230_session as session

    try:
        session.canonical_nano3_fixture_k230_acquisition_profile_bytes(object())
    except session.Nano3FixtureK230SessionError:
        pass
    else:
        raise AssertionError("legacy session canonicalizer accepted an inexact profile")


def test_contact_and_authority_snapshot_canonicalizers_are_byte_identical() -> None:
    from dcent_toolbox.core import nano3_fixture_k230_acquisition_journal as journal
    from dcent_toolbox.core import nano3_fixture_k230_acquisition_state as state

    digest = "1" * 64
    snapshot = state.Nano3FixtureK230AcquisitionJournalSnapshot(
        schema=state.NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_SCHEMA,
        fixture_asset_id="fixture-01",
        controller_firmware_sha256=digest,
        acquisition_profile_sha256="2" * 64,
        sequence=0,
        status="ready",
        predecessor_state_sha256="0" * 64,
        ticket_sha256=None,
        ticket_signature_sha256=None,
        response_id=None,
        first_usb_record_sha256=None,
        first_usb_signature_sha256=None,
        live_fingerprint_sha256=None,
        response_record_sha256=None,
        response_signature_sha256=None,
    )

    authority_bytes = state.canonical_nano3_fixture_k230_acquisition_journal_snapshot_bytes(
        snapshot
    )
    contact_bytes = journal.canonical_nano3_fixture_k230_acquisition_journal_snapshot_bytes(
        snapshot
    )

    assert authority_bytes == contact_bytes
    assert authority_bytes.endswith(b"\n")
