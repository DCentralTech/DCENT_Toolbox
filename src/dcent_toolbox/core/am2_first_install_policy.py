# SPDX-License-Identifier: GPL-3.0-only
"""Join the signed XIL first-install package to its origin and runtime recipe."""
from hashlib import sha256

from .am2_xil_first_install import CAPSULE_SCHEMA as V1_CAPSULE, SOURCE_STOCK_8PART

V2_CAPSULE = "dcentos.am2_xil_first_install.v2"
LOKI = "am2-s19j-xil25-loki"
XIL = "am2-s19jpro-zynq"
# Persistent Loki AM2 images bind first_boot_config_sha256 to XIL_CONFIG
# (etc/dcentrald/xil_override.toml), matching signed_runtime_image.first_boot_path().
STARTER = "etc/dcentrald/xil_override.toml"
CLASSIC = "braiins-dual-ubi-mtd7-mtd8"


def release_0110(version):
    return str(version).split("+", 1)[0].split("-", 1)[0] == "0.11.0"


def capsule_recipe(schema, target, version, sources, declared):
    if schema == V1_CAPSULE:
        if target == XIL and release_0110(version):
            raise ValueError("0.11.0 XIL first install requires a versioned Loki capsule")
        if declared is not None:
            raise ValueError("legacy first-install capsule cannot declare a hardware recipe")
        return "board-default"
    if (schema != V2_CAPSULE or target != XIL or not release_0110(version) or declared != LOKI
            or not isinstance(sources, (tuple, list)) or len(sources) != 1
            or sources[0] not in (CLASSIC, SOURCE_STOCK_8PART)):
        raise ValueError("XIL Loki capsule must bind its exact board, release and one supported origin")
    return LOKI


def verified_starter(document, files, recipe):
    """Called with the result of ordinary trusted-key runtime verification."""
    if recipe != LOKI:
        return None
    starter = files.get(STARTER)
    if (document.get("manifest_profile") != "dcentos-runtime-image/v2"
            or document.get("board_target") != "am2-s19j"
            or document.get("hardware_recipe") != LOKI or not release_0110(document.get("version"))
            or not isinstance(starter, bytes) or not starter
            or sha256(starter).hexdigest() != document.get("first_boot_config_sha256")):
        raise ValueError("signed Loki runtime and immutable first-boot starter differ")
    return starter


def starter_binding(report, verified_files):
    if getattr(report, "hardware_recipe", "board-default") == "board-default":
        return {}
    if report.hardware_recipe != LOKI:
        raise ValueError("unrecognized first-install recipe")
    # capsule_scope has verified the inner runtime and both immutable config
    # roles against the authenticated capsule and returned those same bytes.
    starter = verified_files.get(STARTER)
    if not isinstance(starter, bytes) or not starter:
        raise ValueError("signed first-install starter missing from authenticated root")
    return {"signed_digest": sha256(starter).hexdigest().encode("ascii")}


def require_origin_commit(session, source):
    from .am2_first_install_executor import Am2FirstInstallError, RECEIPT_SCHEMA, TRANSACTION_SCHEMA
    from .am2_stock8_executor import SESSION_SCHEMA
    import re

    receipt = session.get("receipt")
    stock = source == SOURCE_STOCK_8PART
    anchor = session.get("migration_request_sha256" if stock else "request_sha256")
    if (source not in (SOURCE_STOCK_8PART, CLASSIC)
            or session.get("schema") != (SESSION_SCHEMA if stock else TRANSACTION_SCHEMA)
            or not isinstance(anchor, str) or not re.fullmatch(r"[0-9a-f]{64}", anchor)
            or session.get("source_layout") != source or session.get("state") != "committed"
            or not isinstance(receipt, dict) or receipt.get("request_sha256") != anchor
            or receipt.get("schema") != ("dcentos.am2-stock8-stage2-receipt.v1" if stock else RECEIPT_SCHEMA)
            or receipt.get("state") != "committed" or receipt.get("reboot_performed") != "false"
            or (stock and session.get("phase") != "stage2")):
        raise Am2FirstInstallError("retained first-install receipt differs from the origin-bound commit")
