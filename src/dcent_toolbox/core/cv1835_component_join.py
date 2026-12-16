# SPDX-License-Identifier: GPL-3.0-only
"""Offline evidence reconciliation for overlapping B5 and B6 CV components.

Receipt pins and named reviewers must come from independent custody. The caller
supplies artifact bytes for hashing. This reader grants no hardware authority.
"""
from dataclasses import dataclass
import hashlib
import json


@dataclass(frozen=True)
class ReceiptPin:
    reviewer: str
    sha256: str


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def checked_json(raw, expected):
    if digest(raw) != expected:
        raise ValueError("receipt digest differs from independent custody")
    return json.loads(raw)


def stock_match(b5, b6, stock_pins, target, selector):
    """Join one B5 measured-parent record with exactly one B6 machine selector."""
    first = checked_json(b5, stock_pins["B5"])["rows"]
    second = checked_json(b6, stock_pins["B6"])["profiles"]
    matches = [row for row in first if (row["target"], row["selector"]) == (target, selector)]
    machines = [row for row in second for board in row["selectors"]
                if (row["board_target"], board) == (target, selector)]
    if len(matches) != 1 or len(machines) != 1:
        raise ValueError("one B5 row and one B6 selector required")
    row, machine = matches[0], machines[0]
    fields = {"controller": "controller", "parent_sha256": "stock_sha256",
              "inner_sha256": "member_sha256", "asic_id": "chip_id",
              "chips_per_chain": "count", "interval": "interval", "medium": "medium"}
    expected_fields = {*fields, "target", "selector", "subtype", "chain_count"}
    if set(row) != expected_fields:
        raise ValueError("unexpected or missing stock fields")
    if any(row.get(left) is None or row[left] != machine.get(right) for left, right in fields.items()):
        raise ValueError("stock parent, controller, geometry or medium differs")
    if (row["controller"] != "Cv1835" or not row.get("subtype") or row["medium"] not in {"Air", "Water"}
            or not row.get("chain_count") or not machine.get("id")):
        raise ValueError("incomplete stock selector")
    for number in ("chips_per_chain", "interval", "chain_count"):
        if type(row[number]) is not int or row[number] <= 0:
            raise ValueError("invalid stock geometry")
    return {**row, "b6_profile": machine["id"]}


def _reviews(raw_receipts, pins, binding, stage):
    if set(raw_receipts) != {"B5", "B6"} or set(pins) != {"B5", "B6"}:
        raise ValueError("both independent lane reviews required")
    reviewers = [pins[lane].reviewer for lane in ("B5", "B6")]
    if not all(reviewers) or reviewers[0] == reviewers[1]:
        raise ValueError("distinct independently identified reviewers required")
    receipt_hashes = {}
    for lane in ("B5", "B6"):
        pin = pins[lane]
        content = checked_json(raw_receipts[lane], pin.sha256)
        expected = {"schema": "cv-component-review/v1", "lane": lane, "reviewer": pin.reviewer,
                    "decision": "component-approved", "stage": stage, "binding": binding}
        if content != expected:
            raise ValueError("component review scope or binding differs")
        receipt_hashes[lane] = pin.sha256
    return receipt_hashes


def reconcile(b5, b6, stock_pins, target, selector, *, endpoint, route, build, reviews,
              review_pins, signed=None, signed_reviews=None, signed_pins=None, custody=None, custody_pin=None):
    """Check stock, both pre-F approvals and optionally both post-sign approvals + WP-33s.

    The signed-artifact identity comes from bytes and a separately pinned
    custodian's verification record. This does not perform signature validation.
    Physical safety evidence remains outside the returned component binding.
    """
    stock = stock_match(b5, b6, stock_pins, target, selector)
    if not all(isinstance(name, str) and name.strip() for name in (endpoint, route)) or not build:
        raise ValueError("missing endpoint, route or development bytes")
    binding = {"stock": stock, "endpoint": endpoint, "route": route, "build_sha256": digest(build)}
    pre = _reviews(reviews, review_pins, binding, "pre-F")
    needed = ["installed selector and endpoint", "PSU identity and power-loss behavior",
              "independent rail-off readback", "watchdog and release panic cut",
              "fresh calibrated thermal observations"]
    if stock["medium"] == "Water":
        needed.extend(["coolant flow and temperature", "pump/flow loss and confirmed cutoff"])
    else:
        needed.extend(["fan tachometer loss", "cut before PWM adjustment and home cap"])
    result = {"binding": binding, "pre_F_reviews": pre, "post_sign_reviews": None,
              "signed_custody_sha256": None, "outstanding_electrical_evidence": needed}
    post = (signed, signed_reviews, signed_pins, custody, custody_pin)
    if all(value is None for value in post):
        return result
    if not all(post):
        raise ValueError("incomplete post-sign evidence")
    final_binding = {**binding, "signed_sha256": digest(signed)}
    after = _reviews(signed_reviews, signed_pins, final_binding, "post-sign")
    reviewers = {pin.reviewer for pins in (review_pins, signed_pins) for pin in pins.values()}
    if not custody_pin.reviewer or custody_pin.reviewer in reviewers:
        raise ValueError("independent signed-artifact custodian required")
    verified = checked_json(custody, custody_pin.sha256)
    expected = {"schema": "cv-signed-custody/v1", "authority": "WP-33s", "reviewer": custody_pin.reviewer,
                "verification": "release-signature-verified", "binding": final_binding,
                "pre_F_receipts": pre, "post_sign_receipts": after}
    if verified != expected:
        raise ValueError("WP-33s custody differs from the reviewed artifacts")
    return {**result, "binding": final_binding, "post_sign_reviews": after,
            "signed_custody_sha256": custody_pin.sha256}
