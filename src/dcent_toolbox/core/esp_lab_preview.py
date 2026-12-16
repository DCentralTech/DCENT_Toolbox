"""Bind an Experimental ESP installation to a signed payload, one device and one PCB."""
import hashlib
import re

from .board_catalog import lookup_esp_board_version

PREFIX = b"DCENTAXE-REV-V1["
WARNING = ("Experimental Lab preview. Confirm the printed PCB revision and review USB recovery. "
           "Installation grants no running-image mining consent.")
FOLLOW_UP = ("Report this board revision and image digest at https://github.com/DCentralTech/DCENT_OS/issues "
             "or collect a redacted dcent support bundle.")


def revision_stamp(data):
    if PREFIX not in data:
        return None
    match = re.search(rb"DCENTAXE-REV-V1\[([a-z0-9-]+)\|([a-zA-Z0-9.-]*)\]", data)
    if data.count(PREFIX) != 1 or match is None:
        raise ValueError("Ambiguous ESP revision restriction")
    if not match[2]:
        return None
    return match[1].decode(), match[2].decode()


def verified_entry(data, gate, role):
    stamp = revision_stamp(data)
    manifest = gate.manifest if gate.manifest_verified else None
    entry = (getattr(manifest, "data", {}) or {}).get("labPreview")
    if not stamp and entry is None:
        return None
    if not stamp or not manifest or not isinstance(entry, dict):
        raise ValueError("Revision-pinned image requires its verified Lab preview manifest")
    board, revision = stamp
    row = lookup_esp_board_version(revision)
    field = {"factory": "factorySha256", "update": "updateSha256"}[role]
    if (not row or row.board_target != board or manifest.board_target != board
            or entry.get("controller") != row.power_controller or entry.get("boardTarget") != board
            or entry.get("revision") != revision or entry.get("tier") != "Experimental"
            or entry.get("route") != "esp-pool-single" or entry.get("install") != "Lab preview"
            or entry.get(field) != hashlib.sha256(data).hexdigest()):
        raise ValueError("Lab preview target, silicon, route or payload mismatch")
    return entry


def scope(device, stamp, role, digest):
    return f"esp-lab-v1@{device}@{stamp[0]}@{stamp[1]}@{role}@{digest}"


def decision(entry, role, device, revision, accepted):
    digest = entry[{"factory": "factorySha256", "update": "updateSha256"}[role]]
    bound = scope(device, (entry["boardTarget"], entry["revision"]), role, digest)
    allowed = bool(device and revision == entry["revision"] and accepted is True)
    return {"lab_scope": bound, "lab_acknowledged": allowed, "lab_tier": "Experimental",
            "lab_warning": WARNING, "pcb_revision": entry["revision"]}


def usb_options(fields):
    if not fields or not fields.get("lab_acknowledged"):
        return {}
    return {"lab_scope": fields["lab_scope"], "lab_electrical_scope": fields.get("risk_scope")}
