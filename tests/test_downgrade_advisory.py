"""Anti-downgrade advisory for `dcent install` (priority-5, upgrade/rollback reliability).

The daemon's browser-OTA path fails CLOSED on a downgrade; operator-driven CLI installs
do NOT block (a rollback to an earlier D-Central image is legitimate) but must surface the
downgrade so it is never silent. Only meaningful DCENT_OS -> older DCENT_OS.
"""

from dcent_toolbox.core.installer import downgrade_advisory


def test_dcentos_downgrade_is_surfaced():
    msg = downgrade_advisory("dcentos", "0.20.1", "0.19.0")
    assert msg is not None
    assert "Downgrade" in msg
    assert "0.19.0" in msg and "0.20.1" in msg


def test_dcentos_same_version_no_warning():
    assert downgrade_advisory("dcentos", "0.20.1", "0.20.1") is None


def test_dcentos_upgrade_no_warning():
    assert downgrade_advisory("dcentos", "0.20.1", "0.21.0") is None


def test_v_prefixed_versions_compare():
    assert downgrade_advisory("dcentos", "v0.20.1", "v0.19.0") is not None
    assert downgrade_advisory("dcentos", "v0.19.0", "v0.20.1") is None


def test_cross_firmware_never_warns():
    # Installing DCENT_OS over BraiinsOS is not a "downgrade" even though the raw
    # version strings would compare (22.08.1 > 0.20.1). Different firmware lineage.
    assert downgrade_advisory("braiinsos", "22.08.1", "0.20.1") is None
    assert downgrade_advisory("luxos", "2023.11.1", "0.20.1") is None
    assert downgrade_advisory("stock", "", "0.20.1") is None


def test_missing_versions_no_warning():
    assert downgrade_advisory("dcentos", "", "0.20.1") is None
    assert downgrade_advisory("dcentos", "0.20.1", "") is None


def test_unparseable_version_never_fabricates():
    # A version with no numeric parts must not raise or falsely claim a downgrade.
    assert downgrade_advisory("dcentos", "unknown", "also-bad") is None
