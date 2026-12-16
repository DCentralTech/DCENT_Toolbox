"""Review and submit the running native image's scoped crash-cut decision."""

from __future__ import annotations

import hashlib
import json
import re

from dcent_toolbox.transport.http import extract_session_token, http_get_json, http_post

FLAG = "--accept-crash-cut-gap"
WARNING = ("If the mining software crashes, this board may keep supplying power to the hashboards. "
           "I accept this risk for the displayed device and image.")
TARGETS = frozenset({
    "am2-s17p", "am2-s17pro", "am2-s17plus", "am2-t17", "am2-t17plus",
    "am2-s19pro", "am2-s19", "am2-t19", "am2-s19a", "am2-s19plus",
    "am1-s9", "am1-s9i", "am1-s9j", "am1-s9se", "am1-s9k",
})
BINDING_FIELDS = ("device_id", "board_target", "revision", "route", "owner", "image_sha256", "risk_version", "evidence_class")


async def native_rail_decision(ip, accepted, revoked, *, plan_only, confirmed_revision, owner_password, show):
    """Only a protected, versioned consent endpoint can record this decision."""
    url = f"https://{ip}/api/mining/crash-cut-gap"
    state = await http_get_json(url, client=None) or {}
    row = {"device": ip, "scope": "", "submitted": False, "acknowledged": False}
    if not isinstance(state, dict) or state.get("schema") != "dcentos.crash-cut-gap/v1":
        return {**row, "detail": "Running image has no verified crash-cut consent binding."}
    binding = {name: state.get(name) for name in BINDING_FIELDS}
    if (not all(isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9._:/-]{1,160}", v) for v in binding.values())
            or any(v.casefold() in {"unknown", "unverified"} for v in binding.values())
            or not re.fullmatch(r"[a-f0-9]{64}", binding["image_sha256"])
            or binding["board_target"] not in TARGETS or state.get("gap") is not True
            or state.get("evidence_class") not in {"experimental", "lab-preview"}
            or not isinstance(state.get("challenge"), str) or not state["challenge"]):
        return {**row, "detail": "Incomplete running image, owner, revision or challenge."}
    # Hash the canonical subject, including the operator-selected address.
    subject = dict(binding, address=ip)
    scope = hashlib.sha256(json.dumps(subject, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    row.update(scope=scope, binding=subject, warning=WARNING, flag=FLAG,
               acknowledged=state.get("accepted") is True)
    show(f"{WARNING}\n{json.dumps(subject, sort_keys=True)}\n{FLAG} {scope}")
    if plan_only or (scope not in accepted and scope not in revoked):
        return {**row, "detail": "Review this device and image before choosing its named acknowledgement."}
    if confirmed_revision != binding["revision"] or (scope in accepted and scope in revoked):
        return {**row, "detail": "Confirm the printed revision and choose one decision."}
    action = FLAG if scope in accepted else "--revoke-crash-cut-gap"
    session = await http_post(f"https://{ip}/api/auth/session",
                              json_data={"password": owner_password(ip), "label": "toolbox-crash-cut"},
                              headers={"X-Requested-With": "XMLHttpRequest"}, client=None)
    try:
        token = extract_session_token(session.json()) if session is not None and session.status_code == 200 else None
    except (ValueError, AttributeError):
        token = None
    if not token:
        return {**row, "detail": "Owner session required."}
    response = await http_post(url, json_data={"binding": binding, "action": action, "challenge": state["challenge"]},
                               headers={"Authorization": f"Bearer {token}", "X-Requested-With": "XMLHttpRequest"},
                               client=None)
    if response is not None and response.status_code == 200:
        try:
            receipt = response.json()
        except ValueError:
            receipt = None
        if (isinstance(receipt, dict) and receipt.get("binding") == binding
                and receipt.get("accepted") is (action == FLAG)):
            return {**row, "submitted": True, "acknowledged": receipt["accepted"],
                    "detail": "Running image recorded this device's decision."}
    return {**row, "detail": "No matching device receipt. Review the current binding before retrying."}
