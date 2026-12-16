# SPDX-License-Identifier: GPL-3.0-only
"""Discovery names for published DCENT_OS sysupgrade archives."""

from __future__ import annotations

import os
from pathlib import Path
import re

# Checked against the release producers. Names select candidates; the signed
# bytes and exact manifest board bind authority.
SYSUPGRADE_RELEASE_STEMS = {
    "am1-s9": "DCENTOS_XIL1_S9",
    "am2-s19j": "DCENTOS_XIL3_S19jPro",
    "am2-s19apro": "DCENTOS_XIL3_S19aPro",
    "am2-s19j-classic": "DCENTOS_XIL3_S19jClassic",
    "am2-s19-hydro": "DCENTOS_XIL3_S19Hydro",
    "am2-t19-hydro": "DCENTOS_XIL3_T19Hydro",
    "am2-s19pro-hydro": "DCENTOS_XIL3_S19ProHydro",
    "am2-s19pro-plus-hydro": "DCENTOS_XIL3_S19ProPlusHydro",
    "am2-s19xp-hydro": "DCENTOS_XIL3_S19XPHydro",
    "am2-s19exp-hydro": "DCENTOS_XIL3_S19eXPHydro",
    "am2-t19pro-hydro": "DCENTOS_XIL3_T19ProHydro",
    "am2-s21-hydro": "DCENTOS_XIL3_S21Hydro",
    "am2-s21xp-hydro": "DCENTOS_XIL3_S21XPHydro",
    "am2-s21xp-hydro-hv": "DCENTOS_XIL3_S21XPHydroHV",
    "am2-s21plus-hydro": "DCENTOS_XIL3_S21PlusHydro",
    "am2-s21plus-hydro-hv": "DCENTOS_XIL3_S21PlusHydroHV",
    "am2-s21e-hydro": "DCENTOS_XIL3_S21eHydro",
    "am2-s21e-xp-hydro": "DCENTOS_XIL3_S21eXPHydro",
    "am3-s19k": "DCENTOS_AML3_S19kPro",
    "am3-s19kpro": "DCENTOS_AML3_S19kProNoPic",
    "am3-s19xp": "DCENTOS_AML3_S19XP",
    "am3-s19jxp": "DCENTOS_AML3_S19jXP",
    "am3-s19jproa": "DCENTOS_AML3_S19jProA",
    "am3-s19jproplus": "DCENTOS_AML3_S19jProPlus",
    "am3-s19jpro-aml": "DCENTOS_AML3_S19jPro",
    "am3-s21": "DCENTOS_AML3_S21",
    "am3-s21pro": "DCENTOS_AML3_S21Pro",
    "am3-s21xp": "DCENTOS_AML3_S21XP",
    "am3-t21": "DCENTOS_AML3_T21",
}
_TARGET_BY_STEM = {stem: target for target, stem in SYSUPGRADE_RELEASE_STEMS.items()}
_PUBLISHED_NAME = re.compile(r"(DCENTOS_[A-Za-z0-9_]+)_(?:(?:beta|stable)[0-9]{8}|v0\.11\.0)\.tar")


def published_sysupgrade_target(filename: str) -> str | None:
    """Return the exact board hinted by an official archive basename."""
    match = _PUBLISHED_NAME.fullmatch(filename)
    return _TARGET_BY_STEM.get(match[1]) if match else None


def has_published_sysupgrade_pair(path: Path) -> bool:
    return bool(published_sysupgrade_target(path.name)) and os.path.lexists(path.with_suffix(".tar.sig"))


def published_sysupgrade_board_choices(folder: Path) -> tuple[str, ...]:
    """List board names suggested by ordinary archive filenames, without opening them."""
    try:
        if folder.is_symlink() or not folder.is_dir():
            return ()
        targets = {
            target for entry in folder.iterdir()
            if (target := published_sysupgrade_target(entry.name))
            and not entry.is_symlink() and entry.is_file()
        }
    except OSError:
        return ()
    return tuple(sorted(targets))


def select_published_sysupgrade_pair(path: Path, board_target: str) -> Path:
    """Select one exact published name and require its adjacent signature."""
    from dcent_toolbox.core.install_methods import canonical_install_policy_target

    target = canonical_install_policy_target(board_target)
    if target not in SYSUPGRADE_RELEASE_STEMS:
        raise ValueError(f"Unknown published sysupgrade board target: {board_target!r}")
    path = path.expanduser()
    if path.is_symlink():
        raise ValueError("Published sysupgrade input cannot be a symlink")
    if path.is_dir():
        candidates = [entry for entry in path.iterdir() if published_sysupgrade_target(entry.name) == target]
        if len(candidates) > 1:
            names = ", ".join(sorted(entry.name for entry in candidates))
            raise ValueError(
                f"Multiple published archives match {target}. Supply the exact .tar path for one of {names}."
            )
        if not candidates:
            raise ValueError(f"No published sysupgrade archive matches {target} in {path}.")
        path = candidates[0]
    if published_sysupgrade_target(path.name) != target:
        raise ValueError(f"Published sysupgrade filename does not match the requested board {target}.")
    if not has_published_sysupgrade_pair(path):
        raise ValueError(f"Keep the published .tar.sig beside {path.name}.")
    return path
