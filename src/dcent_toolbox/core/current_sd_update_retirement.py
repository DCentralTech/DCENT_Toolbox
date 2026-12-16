# SPDX-License-Identifier: GPL-3.0-only
"""Private, bound staging for an already checked managed-daemon retirement."""
from __future__ import annotations

import json
import os
import re
import stat
import struct

from . import current_sd_copy as custody
from . import current_sd_update as media
from .native_sd_image import _unique

MAGIC = b"DCENT native SD retirement stage v1\n"
HEADER_LIMIT = 64 * 1024
BINDING_LIMIT = 4096
ROLES = ("data", "backup", "pristine")
LIMITS = {"data": media.DATA_BYTES, "backup": media.MAX_GZIP, "pristine": media.MAX_GZIP}
STAGE_LIMIT = len(MAGIC) + BINDING_LIMIT + 4 + HEADER_LIMIT + sum(LIMITS.values())
COMMANDS = (["-w", "-R", "rm /dcentrald"], ["-f", "-n"])


def _hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _pin(value, maximum, *, minimum=1):
    return (isinstance(value, dict) and set(value) == {"bytes", "sha256"}
            and type(value["bytes"]) is int and minimum <= value["bytes"] <= maximum and _hash(value["sha256"]))


def validate_tool_runs(records):
    custody._need(isinstance(records, list) and len(records) == 2,
                  "Two local retirement tool records required")
    for record, arguments in zip(records, COMMANDS):
        custody._need(isinstance(record, dict) and set(record) == {
            "tool", "arguments", "returncode", "log", "direct_child_reaped"}
            and record["direct_child_reaped"] is True and type(record["returncode"]) is int
            and record["returncode"] == 0 and record["arguments"] == arguments
            and _pin(record["log"], 65536, minimum=0),
            "Exact successful local retirement tool record required")
        tool = record["tool"]
        custody._need(isinstance(tool, dict) and set(tool) == {
            "name", "path", "bytes", "sha256", "named_metadata", "held_metadata"}
            and isinstance(tool["path"], str) and os.path.isabs(tool["path"])
            and tool["name"] == os.path.basename(tool["path"])
            and _pin({key: tool[key] for key in ("bytes", "sha256")}, 128 * 1024**2)
            and all(isinstance(tool[key], list) and len(tool[key]) == len(custody.META)
                    and all(type(value) is int for value in tool[key])
                    for key in ("named_metadata", "held_metadata")),
            "Exact local retirement tool identity required")


def _prefix(binding):
    custody._need(0 < len(binding) <= BINDING_LIMIT, "Bounded retirement binding required")
    return MAGIC + binding


def stage_chunks(binding, data, backup, pristine, tool_runs):
    validate_tool_runs(tool_runs)
    roles = {"data": data, "backup": backup, "pristine": pristine}
    header = media.encoded({"roles": {name: media.pin(body) for name, body in roles.items()},
                            "tool_runs": tool_runs})
    custody._need(0 < len(header) <= HEADER_LIMIT, "Bounded retirement stage header required")
    yield _prefix(binding) + struct.pack("<I", len(header)) + header
    for name in ROLES:
        yield from custody._bytes_chunks(roles[name])


def read_stage(directory, name, binding, resources):
    """Recognize a complete exact stage, or identify a private interrupted prefix."""
    directory.check()
    seen = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
    custody._need(stat.S_ISREG(seen.st_mode) and seen.st_uid == os.geteuid() and seen.st_nlink == 1
                  and not seen.st_mode & 0o077 and seen.st_size <= STAGE_LIMIT,
                  "Private ordinary retirement stage required")
    if seen.st_size == 0:
        return None, None, seen
    stage = custody._File(directory, name, STAGE_LIMIT)
    resources.append(stage)
    custody._need(stage.named_metadata == custody._metadata(seen), "Retirement stage changed before open")
    prefix = _prefix(binding)
    cursor = len(prefix)
    observed = b"".join(stage.chunks(0, min(cursor, stage.size)))
    custody._need(prefix.startswith(observed), "Retirement stage binding differs")
    if stage.size < cursor + 4:
        return stage, None, seen
    header_size, = struct.unpack("<I", b"".join(stage.chunks(cursor, cursor + 4)))
    custody._need(0 < header_size <= HEADER_LIMIT, "Invalid retirement stage header size")
    cursor += 4
    if stage.size < cursor + header_size:
        return stage, None, seen
    header = b"".join(stage.chunks(cursor, cursor + header_size))
    desc = json.loads(header, object_pairs_hook=_unique)
    custody._need(isinstance(desc, dict) and set(desc) == {"roles", "tool_runs"}
                  and media.encoded(desc) == header and isinstance(desc["roles"], dict)
                  and set(desc["roles"]) == set(ROLES), "Exact retirement stage header required")
    validate_tool_runs(desc["tool_runs"])
    pins = desc["roles"]
    custody._need(all(_pin(pins[role], LIMITS[role]) for role in ROLES)
                  and pins["data"]["bytes"] == media.DATA_BYTES, "Exact staged retirement role extents required")
    cursor += header_size
    end = cursor + sum(pins[name]["bytes"] for name in ROLES)
    custody._need(stage.size <= end, "Excess bytes after the staged retirement roles")
    if stage.size < end:
        return stage, None, seen
    roles = {}
    for name in ROLES:
        stop = cursor + pins[name]["bytes"]
        body = b"".join(stage.chunks(cursor, stop))
        custody._need(media.pin(body) == pins[name], "Staged retirement role differs: " + name)
        roles[name] = body
        cursor = stop
    stage._identity()
    return stage, (roles["data"], roles["backup"], roles["pristine"], desc["tool_runs"]), seen


def discard_incomplete(directory, name, seen):
    """Retire only the exact unsealed private inode, before any release output exists."""
    directory.check()
    named = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
    custody._need(custody._metadata(named) == custody._metadata(seen),
                  "Incomplete retirement stage changed before replacement")
    os.unlink(name, dir_fd=directory.fd)
    os.fsync(directory.fd)
