# SPDX-License-Identifier: GPL-3.0-only
"""Cross-check PSU attributions against the separately built B6 member ledger."""
import json
from collections import Counter
from copy import deepcopy
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parents[3] / "internal development notes"
IDENTITY = json.loads((DOCS / "identity.json").read_text())
TABLE = json.loads((DOCS / "psu-attribution.json").read_text())

# Number of exact records plus the origin, scope and minimum observation.
EXPECTED = {
    "am2-s23e-u2h": (2, "apw21-native", "static-decoder", "APW21"),
    "am3-t21": (1, "t21", "unknown", "open"),
    "t21-xil": (1, "t21", "stock-declaration", "APW11A"),
    "cv1835-t21": (1, "t21", "stock-declaration", "APW11A"),
    "amlogic-s21plus": (1, "psu-keys", "third-party-model", "194, 193 and 106"),
    "amlogic-s21imm": (1, "psu-keys", "third-party-model", "via PIC"),
    "amlogic-s21xpimm": (1, "psu-keys", "third-party-model", "via bus switch"),
    "am2-s21xp-hydro-hv": (1, "hv", "publisher-attribution", "APW11G0"),
    "am2-s21plus-hydro-hv": (2, "hv", "publisher-attribution", "APW11G0"),
    "amlogic-s23": (1, "aml-s23", "unknown", "open"),
    "amlogic-u3s23h": (1, "aml-s23", "unknown", "open"),
}
SOURCE_PINS = {
    "apw21-native": "9c3dc431faf6e9d9d28e727e7af7a2ea034793b6093b0e461dcc8a43aef8b3aa",
    "t21": "e9e8b0087551b00050b8734d2dbcdba6d1572c80b9f8df18a8446b8d4ac7c18c",
    "psu-keys": "ae7d210a63b0bc028813a67c56a2bb896435afdfa9cd729ab4d66875d6ce66f8",
    "hv": "9cf1aae3feb10e66a04a0f63e7061fa471e6a7309ecc38e477ba80564ff0f01f",
    "aml-s23": "be98e5ce936ca5a7edf381dcfa6a079bb461f3c43c5eaef1986150ed0fcea860",
}


def check(table):
    identities = set()
    for package in IDENTITY["packages"]:
        for member in package["members"]:
            pair = (package["sha256"], member["sha256"])
            identities.add((*pair, member["target"], member["subtype"]))
            # Two immersion PSU claims name the hashboard in the signed AML subtype.
            if member["target"] in ("amlogic-s21imm", "amlogic-s21xpimm"):
                identities.add((*pair, member["target"], member["subtype"].removeprefix("AMLCtrl_")))
            for name in member["selectors"]:
                identities.add((*pair, name["target"], name["selector"]))

    if {k: v["sha256"] for k, v in table["sources"].items()} != SOURCE_PINS:
        raise ValueError("source receipt mismatch")
    counts = Counter(r["target"] for r in table["records"])
    if counts != {k: v[0] for k, v in EXPECTED.items()}:
        raise ValueError("target membership mismatch")
    seen = set()
    for row in table["records"]:
        key = tuple(row[k] for k in ("stock_sha256", "member_sha256", "target", "selector"))
        if key not in identities:
            raise ValueError("foreign member or selector")
        if key in seen:
            raise ValueError("repeated identity")
        seen.add(key)
        _, source, scope, marker = EXPECTED[row["target"]]
        if row["source"] != source or row["scope"] != scope:
            raise ValueError("source scope mismatch")
        if marker not in row.get("observation", ""):
            raise ValueError("missing observation")


def test_psu_attribution_all_named_sources_and_members():
    check(TABLE)


@pytest.mark.parametrize(("field", "reason"), [
    ("member_sha256", "foreign member"), ("source", "source scope"),
    ("scope", "source scope"), ("observation", "missing observation"),
    ("receipt", "source receipt"), ("replay", "repeated identity"),
])
def test_psu_attribution_one_fault_controls(field, reason):
    table = deepcopy(TABLE)
    first, second = table["records"][:2]
    t21 = next(row for row in table["records"] if row["target"] == "t21-xil")
    if field == "receipt":
        table["sources"]["apw21-native"]["sha256"] = SOURCE_PINS["t21"]
    elif field == "replay":
        second["selector"] = first["selector"]
    else:
        first[field] = "" if field == "observation" else t21[field]
    with pytest.raises(ValueError, match=reason):
        check(table)
