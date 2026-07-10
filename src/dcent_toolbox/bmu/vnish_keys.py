# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""VNish OTA verifier key constants (W15.E1, Wave 5 Q7).

Wave 5 Q7 (HIGH confidence) confirms VNish v1.2.7 firmware uses
**RSA 4096-bit exclusively** for OTA signing. No ECDSA P-256 keys
exist in BOOT.BIN, PEM files, or signature files.

Source: independent reverse-engineering of the VNish signing artifacts
(the conclusion is that NO ECDSA keys exist, only RSA-4096).

Signing chain (per W11.6 RE):

1. ``master-public.pem`` (baked in rootfs at ``/etc/keys/``) verifies
   ``sign-public.pem.sig``.
2. ``sign-public.pem`` (per-release) verifies ``fw.tar.gz.sig``.
3. Algorithm: SHA-256 with RSA (``openssl dgst -sha256 -verify``).

The two RSA-4096 keys are identical across all three VNish variants
(AML, BB, XIL) — fingerprints are documented constants for verifier
reference. Actual PEM bytes are NOT in the repo (Bitmain holds the
private keys; verifier only needs to know which fingerprint a given
firmware was signed with).

The 4× ECDSA P-256 sentinel (:data:`VNISH_PUBKEYS_AVAILABLE`) is
preserved as a backward-compatibility constant set to ``False`` —
no ECDSA path will ever be enabled because no ECDSA keys exist.
The :data:`VNISH_PUBKEYS` list is preserved as an empty list with
a permanent-empty contract documented in its docstring.
"""

from __future__ import annotations

from typing import List

# === Sentinels =======================================================
# Wave 5 Q7 conclusion: No ECDSA P-256 keys exist in VNish v1.2.7.
# The legacy ECDSA path stays disabled at the verifier (no keys
# to populate).
VNISH_PUBKEYS_AVAILABLE: bool = False
"""Backward-compat alias preserved from W11.6. ECDSA path is disabled.

This constant remains ``False`` permanently. Wave 5 Q7 (HIGH
confidence) demonstrated that VNish v1.2.7 contains no ECDSA P-256
keys anywhere — not in BOOT.BIN, not in PEM files, not in .SIG files.
Setting this to ``True`` without first extracting ECDSA keys (which
do not exist) would silently approve forged signatures."""

VNISH_RSA_4096_ONLY: bool = True
"""Wave 5 Q7: VNish v1.2.7 uses RSA-4096 dual-key chain exclusively."""

# === RSA-4096 fingerprints (master-public.pem, sign-public.pem) ======
# Source: Wave 5 Q7 §Appendix B. Identical across AML/BB/XIL variants.
VNISH_MASTER_PUBLIC_PEM_SHA256: str = (
    "7c7a63c128bfa537dce4376ddcfa2abd5673d8f0567f836f93780399ac5bde56"
)
"""SHA-256 fingerprint of VNish ``master-public.pem`` (RSA-4096).

Identical across the three VNish v1.2.7 variants (AML / BB / XIL).
The PEM itself is shipped inside VNish rootfs at ``/etc/keys/`` and
is NOT bundled in this repo. This fingerprint exists so that an
operator with a candidate ``master-public.pem`` can confirm
provenance before trusting it as a layer-1 root."""

VNISH_SIGN_PUBLIC_PEM_SHA256: str = (
    "a5f2f5b0caa4242489d43db1c0c279978d79b58e8be78ec30e7cf58cb81e8b77"
)
"""SHA-256 fingerprint of VNish ``sign-public.pem`` (RSA-4096) for
the current v1.2.7 release. Per-release; rotates between firmware
versions but is verified by ``master-public.pem`` regardless."""

# === RSA-2048 .SIG file size (for legacy detection paths) ============
VNISH_SIG_FILE_BYTES: int = 256
"""Length of RSA-2048 .SIG files in VNish OTA bundles.

The ``UIMAGE.SIG`` / ``UPDATE~1.SIG`` / ``DEVICE~1.SIG`` /
``MINERB~1.SIG`` files in older VNish bundles are 256 bytes — exactly
consistent with RSA-2048 (NOT ECDSA P-256, which would be 64 bytes
for a single raw r||s pair, or 256 bytes for 4× r||s but with the
narrow scalar-range constraint Wave 5 Q7 confirmed never matches in
practice). Newer v1.2.7 bundles use the dual-RSA-4096 chain
described in the module docstring."""


# ============================================================================
# Backward-compatibility shims for W11.6 callers
# ============================================================================
# The W11.6 verifier path (verify._verify_vnish_ecdsa_p256_4x) still imports
# these symbols. Keeping them as empty/inert constants lets the verifier load
# without import errors while ensuring the ECDSA verification path remains
# disabled — pubkeys is empty, so verification cannot silently approve any
# signature.

VNISH_PUBKEYS: List[bytes] = []
"""Permanently empty per Wave 5 Q7 — no VNish ECDSA pubkeys exist.

The W11.6 verifier's :func:`assert_vnish_pubkeys_loaded()` raises
:class:`NotImplementedError` whenever this list is empty (which is
always). This list MUST NOT be populated speculatively — Wave 5 Q7
proved that no ECDSA keys exist to extract."""

DEFAULT_THRESHOLD_K: int = 3
"""Wave-11 default k-of-4 threshold. Inert under Wave 5 Q7 (no
ECDSA path can ever execute), but kept as an importable constant
because :mod:`dcent_toolbox.bmu.verify` and the CLI still reference
it as a default."""

DEFAULT_SIGNATURE_COUNT: int = 4
"""Wave-11 4× signature count. Inert under Wave 5 Q7."""

ECDSA_P256_RAW_SIG_LEN: int = 64
"""Wave-11 raw r||s ECDSA P-256 signature length. Inert under
Wave 5 Q7 (no ECDSA verification will execute)."""

VNISH_SIG_FILE_LEN: int = 256
"""Wave-11 .SIG file length constant. Equal to
:data:`VNISH_SIG_FILE_BYTES`. Inert under Wave 5 Q7."""


def assert_vnish_pubkeys_loaded() -> None:
    """Raise :class:`NotImplementedError` because no ECDSA pubkeys exist.

    Wave 5 Q7 conclusion: VNish v1.2.7 has no ECDSA P-256 keys
    anywhere. This assertion always fires; the verifier ECDSA path
    is permanently disabled.
    """
    if not VNISH_PUBKEYS_AVAILABLE or len(VNISH_PUBKEYS) != DEFAULT_SIGNATURE_COUNT:
        raise NotImplementedError(
            "VNish ECDSA P-256 pubkeys are not (and will never be) "
            "populated: Wave 5 Q7 (HIGH confidence) proved VNish "
            "v1.2.7 uses RSA-4096 exclusively. Use the RSA verify "
            "path against master-public.pem / sign-public.pem (see "
            "vnish_ecdsa_pubkey_extraction.md §1 + §9 + §10). "
            "Source: dcent_toolbox.bmu.vnish_keys."
        )
