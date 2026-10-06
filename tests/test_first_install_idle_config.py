# SPDX-License-Identifier: GPL-3.0-only
"""Install leaf consumers retain only explicitly idle configuration bytes."""
import os

import pytest

from dcent_toolbox.core.am2_first_install_executor import (
    Am2FirstInstallError, validate_first_install_config,
)


@pytest.mark.parametrize("body", [b"", b"[mining]\nenabled=true\n", b"[mining]\n",
    b"[mining]\nenabled=0\n", b"mining=false\n", b"[mining]\nenabled='false'\n",
    b"[mining]\nenabled=false\nenabled=true\n", b"\xff", b"x" * (1024**2 + 1)],
    ids=["empty", "active", "missing", "integer", "scalar", "string", "duplicate", "encoding", "oversize"])
def test_missing_ambiguous_or_active_configuration_is_refused(tmp_path, body):
    path = tmp_path / "config.toml"
    path.write_bytes(body)
    with pytest.raises(Am2FirstInstallError):
        validate_first_install_config(path)


def test_exact_idle_bytes_are_retained_and_a_later_change_is_revalidated(tmp_path):
    path = tmp_path / "config.toml"
    original = b'[mining]\nenabled=false\n[pool]\nworker="private.worker"\n'
    path.write_bytes(original)
    assert validate_first_install_config(path) == original
    path.write_bytes(original.replace(b"enabled=false", b"enabled=true"))
    with pytest.raises(Am2FirstInstallError, match="mining.enabled=false"):
        validate_first_install_config(path)


def test_hard_link_or_directory_cannot_supply_install_config(tmp_path):
    path = tmp_path / "config.toml"
    path.write_bytes(b"[mining]\nenabled=false\n")
    os.link(path, tmp_path / "alias.toml")
    with pytest.raises(Am2FirstInstallError):
        validate_first_install_config(path)
    with pytest.raises(Am2FirstInstallError):
        validate_first_install_config(tmp_path)
