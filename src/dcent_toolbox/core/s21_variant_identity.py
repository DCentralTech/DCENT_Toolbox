# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact denied S21 variant identities, without controller or install inference.

Marketing names are meaningful only after a caller has established the
Amlogic family. Exact prefixed keys already encode that family. This helper
does not recognize suffixes, stock-build compatibility or hardware revisions.
"""

S21_VARIANT_TARGETS = frozenset({
    "amlogic-s21plus",
    "amlogic-s21proplus",
    "amlogic-s21plusplus",
    "amlogic-s21imm",
    "amlogic-s21xpimm",
    "amlogic-s21ehydro",
})

_MODEL_TARGETS = {
    "s21+": "amlogic-s21plus",
    "s21 pro+": "amlogic-s21proplus",
    "s21pro+": "amlogic-s21proplus",
    "s21++": "amlogic-s21plusplus",
    # Exact current first-party display labels; no cooling/suffix inference.
    "s21 (immersion)": "amlogic-s21imm",
    "s21 xp (immersion)": "amlogic-s21xpimm",
    "s21e hydro": "amlogic-s21ehydro",
}


def exact_s21_variant_target(value: str) -> str:
    """Return an exact key or empty; caller owns controller corroboration."""
    lowered = " ".join((value or "").strip().lower().split())
    if lowered in S21_VARIANT_TARGETS:
        return lowered
    if lowered.startswith("antminer "):
        lowered = lowered[len("antminer "):]
    return _MODEL_TARGETS.get(lowered, "")
