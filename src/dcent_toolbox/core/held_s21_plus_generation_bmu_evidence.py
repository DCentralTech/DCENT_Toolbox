# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Read-only evidence profiles for held S21+, S21++, and S21 Pro+ BMUs.

The profiles are exact local-artifact assertions built on the canonical BMU
manifest and verifier.  They intentionally do not interpret a header
``miner_type_hash`` as authenticated marketing-model identity: the held S21+
and S21 Pro packages share the same header value, and neither marketing label
passes the canonical miner-type gate.

No function in this module contacts a device or network, writes an output
file, selects an install/recovery route, substitutes payloads, or grants
runtime identity.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Tuple

from dcent_toolbox.bmu import city_hash64, verify_bmu
from dcent_toolbox.core.held_bitmain_bmu_corpus_manifest import (
    HeldBitmainBmuManifestError,
    build_held_bitmain_bmu_manifest,
)

SCHEMA_VERSION = 1
S21_PRO_SHARED_HEADER_MINER_TYPE_HASH = 0xD8154E422CF62711


class HeldS21PlusGenerationEvidenceError(ValueError):
    """An exact profile or its fail-closed evidence state did not match."""


@dataclass(frozen=True)
class HeldSingleBmuPin:
    """Exact outer, component, and header pins for one held single BMU."""

    profile_id: str
    relative_path: str
    marketing_model_label: str
    size_bytes: int
    sha256: str
    header_miner_type_hash: int
    component_size_bytes: int
    component_sha256: str


S21_PLUS_GENERATION_PROFILES: Tuple[HeldSingleBmuPin, ...] = (
    HeldSingleBmuPin(
        profile_id="held-fr-s21-plus",
        relative_path="FR-1.15(250422-S21+).bmu",
        marketing_model_label="Antminer S21+",
        size_bytes=16_376_832,
        sha256="d2a511bacb9ae8817706bd4ce9a2298b084f9d82b29495288e28b03cfa95a548",
        header_miner_type_hash=S21_PRO_SHARED_HEADER_MINER_TYPE_HASH,
        component_size_bytes=16_374_272,
        component_sha256="240e0c72a523dd3c88dc9a41354236bfa6ecc35b4f84a9e2324743c90ef315ea",
    ),
    HeldSingleBmuPin(
        profile_id="held-fr-s21-plus-plus",
        relative_path="FR-1.6(260630-S21++).bmu",
        marketing_model_label="Antminer S21++",
        size_bytes=17_071_104,
        sha256="c0ab12a69d15de5cc4f1743d6aca946806f0a209e88ca660954e0440d02abfeb",
        header_miner_type_hash=0x09D01FBDA379D0B2,
        component_size_bytes=17_068_544,
        component_sha256="054853ab1fa68ad323ffff9c16f5617e9b1f61b279b7c2cc1d96c965f801f065",
    ),
    HeldSingleBmuPin(
        profile_id="held-fr-s21-pro-plus",
        relative_path="FR-1.79(260630-S21-Pro+).bmu",
        marketing_model_label="Antminer S21 Pro+",
        size_bytes=16_806_912,
        sha256="8a524711e24bccca82166d5c064a182f84cdd9a3976b5693a660ce0aa9c9c168",
        header_miner_type_hash=0x55F1D49CEF9C579D,
        component_size_bytes=16_804_352,
        component_sha256="a5499bc1a7cbebab042f49ed138d0b0fbdb951e117993e9cd4242b6cb9697200",
    ),
)

S21_PRO_SUBTYPE_REFERENCE = HeldSingleBmuPin(
    profile_id="held-fr-s21-pro-subtype-reference",
    relative_path="FR-1.115(260709-S21-Pro).bmu",
    marketing_model_label="Antminer S21 Pro",
    size_bytes=16_808_960,
    sha256="cd5e09b883b857513910e9d3e7826cb3df12a825a487f6b92d9e975f207f8d6b",
    header_miner_type_hash=S21_PRO_SHARED_HEADER_MINER_TYPE_HASH,
    component_size_bytes=16_806_400,
    component_sha256="92277ee42ac02018be8a3082ba042486f0c7bb0246044b9f09bd0824e09f1e7f",
)


def _require(condition: bool, detail: str) -> None:
    if not condition:
        raise HeldS21PlusGenerationEvidenceError(detail)


def _hex64(value: int) -> str:
    return f"0x{value:016x}"


def _validated_profile_record(
    corpus_root: Path,
    pin: HeldSingleBmuPin,
    artifact: Dict[str, Any],
) -> Dict[str, Any]:
    context = pin.relative_path
    _require(artifact.get("format") == "single_bmu", f"{context}: not a single BMU")
    _require(artifact.get("size_bytes") == pin.size_bytes, f"{context}: size pin mismatch")
    _require(artifact.get("sha256") == pin.sha256, f"{context}: SHA-256 pin mismatch")
    header = artifact.get("header", {})
    _require(
        header.get("miner_type_hash") == _hex64(pin.header_miner_type_hash),
        f"{context}: header miner-type hash pin mismatch",
    )

    tuple_record = artifact.get("tuple", {})
    _require(
        tuple_record.get("model") == pin.marketing_model_label,
        f"{context}: filename-derived marketing label changed",
    )
    _require(
        tuple_record.get("evidence_source") == "filename-and-component-layout-inference",
        f"{context}: marketing-label provenance unexpectedly strengthened",
    )
    _require(
        tuple_record.get("execution_identity_authorized") is False,
        f"{context}: execution identity must stay unauthorized",
    )

    integrity = artifact.get("integrity", {})
    miner_pem = integrity.get("miner_pem", {})
    master_signature = integrity.get("master_signature", {})
    _require(
        integrity.get("structural_status") == "verified",
        f"{context}: structural integrity not verified",
    )
    _require(integrity.get("size_matches") is True, f"{context}: structural size mismatch")
    _require(
        integrity.get("file_count_matches_bitmap") is True,
        f"{context}: component bitmap mismatch",
    )
    _require(
        integrity.get("signature_chain_status") == "failed",
        f"{context}: root-chain state changed; explicit review required",
    )
    _require(
        miner_pem.get("rsa2048_well_formed") is True,
        f"{context}: embedded miner key is not RSA-2048",
    )
    _require(
        miner_pem.get("signature_verified") is False and miner_pem.get("root_key_id") is None,
        f"{context}: miner-root authentication state changed; explicit review required",
    )
    _require(
        master_signature.get("verified_by_embedded_miner_key") is True,
        f"{context}: master signature did not verify",
    )

    components = artifact.get("children", [])
    _require(len(components) == 1, f"{context}: expected one code-9 component")
    component = components[0]
    component_signature = component.get("signature", {})
    _require(component.get("type_id") == 9, f"{context}: expected code-9 datafile")
    _require(
        component.get("size_bytes") == pin.component_size_bytes,
        f"{context}: component size pin mismatch",
    )
    _require(
        component.get("sha256") == pin.component_sha256,
        f"{context}: component SHA-256 pin mismatch",
    )
    _require(
        component_signature.get("verified_by_embedded_miner_key") is True,
        f"{context}: component signature did not verify",
    )

    source_path = corpus_root / pin.relative_path
    baseline = verify_bmu(source_path)
    _require(baseline.scheme == "single_bmu", f"{context}: canonical verifier scheme changed")
    _require(
        baseline.overall_status() == "FAIL_SINGLE_BMU",
        f"{context}: root-unauthenticated canonical verdict changed",
    )
    _require(baseline.single_bmu is not None, f"{context}: missing single-BMU report")
    baseline_single = baseline.single_bmu
    _require(
        baseline_single.miner_pem_verified is False,
        f"{context}: canonical miner-root state changed",
    )
    _require(
        baseline_single.master_signature_verified is True,
        f"{context}: canonical master signature failed",
    )
    _require(
        all(item.signature_verified is True for item in baseline_single.components),
        f"{context}: canonical component signature failed",
    )

    marketing = verify_bmu(source_path, miner_type=pin.marketing_model_label)
    _require(
        marketing.overall_status() == "FAIL_MINER_TYPE",
        f"{context}: marketing miner-type gate must remain FAIL_MINER_TYPE",
    )
    _require(marketing.single_bmu is not None, f"{context}: missing marketing verify report")
    marketing_single = marketing.single_bmu
    _require(
        marketing_single.miner_type_match is False,
        f"{context}: header hash must not authenticate the marketing label",
    )
    expected_marketing_hash = city_hash64(pin.marketing_model_label.encode("utf-8"))
    _require(
        expected_marketing_hash != pin.header_miner_type_hash,
        f"{context}: marketing-label hash collision requires explicit review",
    )

    return {
        "profile_id": pin.profile_id,
        "path": pin.relative_path,
        "marketing_model_label": {
            "value": pin.marketing_model_label,
            "provenance": "held-filename-only",
            "authenticated_by_header_hash": False,
            "identity_authorized": False,
        },
        "outer": {
            "size_bytes": pin.size_bytes,
            "sha256": pin.sha256,
            "format": "single_bmu",
        },
        "header_miner_type_hash": _hex64(pin.header_miner_type_hash),
        "marketing_label_cityhash64": _hex64(expected_marketing_hash),
        "canonical_verifier": {
            "without_marketing_gate": baseline.overall_status(),
            "with_marketing_gate": marketing.overall_status(),
            "marketing_hash_match": marketing_single.miner_type_match,
            "miner_pem_root_authenticated": baseline_single.miner_pem_verified,
            "master_signature_verified": baseline_single.master_signature_verified,
            "all_component_signatures_verified": all(
                item.signature_verified is True for item in baseline_single.components
            ),
        },
        "component": {
            "type_id": component["type_id"],
            "name": component["name"],
            "payload_scope": component["payload_scope"],
            "size_bytes": pin.component_size_bytes,
            "sha256": pin.component_sha256,
            "signature_sha256": component_signature["sha256"],
            "signature_verified_by_embedded_miner_key": True,
            "decryption_claim": "none",
        },
        "signature_integrity": {
            "structural_status": integrity["structural_status"],
            "root_chain_status": integrity["signature_chain_status"],
            "miner_pem_sha256": miner_pem["sha256"],
            "miner_pem_signature_sha256": miner_pem["signature_sha256"],
            "miner_pem_root_authenticated": False,
            "master_signature_sha256": master_signature["sha256"],
            "master_signature_verified_by_embedded_miner_key": True,
        },
        "shares_s21_pro_header_miner_type_hash": (
            pin.header_miner_type_hash == S21_PRO_SUBTYPE_REFERENCE.header_miner_type_hash
        ),
        "proof_scope": "offline-held-artifact-evidence-only",
        "install_authority": False,
        "recovery_authority": False,
        "payload_substitution_authority": False,
        "marketing_identity_authority": False,
        "runtime_dispatch_authority": False,
    }


def build_held_s21_plus_generation_evidence(corpus_root: Path) -> Dict[str, Any]:
    """Build exact fail-closed evidence for the three held marketing profiles."""
    root = Path(corpus_root)
    try:
        manifest = build_held_bitmain_bmu_manifest(root)
    except (HeldBitmainBmuManifestError, FileNotFoundError, OSError) as exc:
        raise HeldS21PlusGenerationEvidenceError(
            f"canonical held-BMU manifest failed: {exc}"
        ) from exc
    artifacts = {item["path"]: item for item in manifest["artifacts"]}
    required = (*S21_PLUS_GENERATION_PROFILES, S21_PRO_SUBTYPE_REFERENCE)
    missing = [pin.relative_path for pin in required if pin.relative_path not in artifacts]
    _require(not missing, f"required held BMUs missing: {', '.join(missing)}")

    validated = {
        pin.relative_path: _validated_profile_record(root, pin, artifacts[pin.relative_path])
        for pin in required
    }
    profiles = [validated[pin.relative_path] for pin in S21_PLUS_GENERATION_PROFILES]
    reference = validated[S21_PRO_SUBTYPE_REFERENCE.relative_path]
    s21_plus = profiles[0]
    shared = (
        s21_plus["header_miner_type_hash"]
        == reference["header_miner_type_hash"]
        == _hex64(S21_PRO_SHARED_HEADER_MINER_TYPE_HASH)
    )
    _require(shared, "S21+ / S21 Pro shared subtype-hash proof changed")

    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "held_s21_plus_generation_single_bmu_evidence",
        "generator": "dcent_toolbox.core.held_s21_plus_generation_bmu_evidence",
        "source_root_label": root.name,
        "proof_scope": {
            "classification": "offline-held-artifact-evidence-only",
            "device_contact": "none",
            "network_contact": "none",
            "filesystem_mutation": False,
            "output_file_writer_provided": False,
            "install_authority": False,
            "recovery_authority": False,
            "payload_substitution_authority": False,
            "marketing_identity_authority": False,
            "runtime_dispatch_authority": False,
        },
        "profiles": profiles,
        "s21_pro_subtype_reference": reference,
        "s21_plus_s21_pro_subtype_proof": {
            "s21_plus_path": S21_PLUS_GENERATION_PROFILES[0].relative_path,
            "s21_pro_reference_path": S21_PRO_SUBTYPE_REFERENCE.relative_path,
            "s21_plus_header_miner_type_hash": s21_plus["header_miner_type_hash"],
            "s21_pro_header_miner_type_hash": reference["header_miner_type_hash"],
            "hashes_equal": shared,
            "marketing_models_distinct": True,
            "marketing_identity_authorized": False,
            "runtime_dispatch_authorized": False,
            "conclusion": (
                "The shared header hash is subtype/dispatch evidence only. It cannot "
                "authenticate either marketing-model label."
            ),
        },
    }


def render_held_s21_plus_generation_evidence(corpus_root: Path) -> str:
    """Return canonical deterministic JSON with a trailing newline."""
    return (
        json.dumps(
            build_held_s21_plus_generation_evidence(corpus_root),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        + "\n"
    )


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Render held S21+/S21++/S21 Pro+ BMU evidence to stdout."
    )
    parser.add_argument("corpus_root", type=Path, help="Directory containing the held BMUs")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Print canonical JSON to stdout and fail closed on stderr."""
    args = _argument_parser().parse_args(argv)
    try:
        rendered = render_held_s21_plus_generation_evidence(args.corpus_root)
    except (HeldS21PlusGenerationEvidenceError, OSError, ValueError) as exc:
        print(f"held-s21-plus-generation-evidence: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
