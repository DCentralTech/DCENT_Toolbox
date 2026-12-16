# SPDX-License-Identifier: GPL-3.0-only
"""Exact B6 stock associations used by the signed image producer and reader.

A match checks the signed metadata's meaning. The image and installed hardware
have separate verification paths.
"""
import json
from importlib.resources import files

TRIAL_CHANNELS = ("experimental", "lab-preview")
FIELDS = {"stock_sha256", "member_sha256", "release", "selector", "controller", "medium", "engine", "route"}


def stock_rows():
    resource = files("dcent_toolbox").joinpath("data").joinpath("b6_stock_profiles.json")
    return json.loads(resource.read_text("ascii"))


def has_stock_profile(board):
    return any(row["board_target"] == board for row in stock_rows())


def check_profile(board, profile):
    if not isinstance(profile, dict) or set(profile) != FIELDS:
        raise ValueError("invalid B6 profile fields")
    for row in stock_rows():
        if (board == row["board_target"] and profile["selector"] in row["selectors"]
                and all(profile[key] == row[key] for key in FIELDS - {"selector"})):
            return
    raise ValueError("B6 board, release, member or work profile differs")


def trial_channel_admitted(board, channel):
    """Use the same resolved per-board policy exported for the installed daemon."""
    resource = files("dcent_toolbox").joinpath("data").joinpath("board_runtime_policy.json")
    doc = json.loads(resource.read_text("ascii"))
    if doc.get("schema") != "dcentos-board-runtime-policy/v1" or channel not in TRIAL_CHANNELS:
        return False
    rows = [r for r in doc.get("targets", []) if r.get("board_target") == board]
    return (len(rows) == 1 and rows[0].get("release_channel") == channel
            and rows[0].get("daemon_hardware") is True and rows[0].get("boot_safeoff") is True
            and rows[0].get("ota_storage") is False and rows[0].get("persistent_update_allowed") is False)
