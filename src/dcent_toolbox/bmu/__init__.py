# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bitmain BMU container parser + verifier (read-only).

The BMU container is the firmware update format Bitmain uses across S19j Pro
control board variants (Zynq, AM335x BB, Cvitek CV1835, Amlogic). This
module parses the container framing and verifies the two-layer signature
chain documented in the dev-kit at
``DCENT_OS_DEVELOPMENT_KIT_FROMRE1/bms19j_pro_porting_plan.md`` §4-5.

Scope
=====
This module is **read-only inspection only**. It does NOT:

- Implement BMU upload as a DCENT_OS install path. BMU upload requires
  the stock ``FileParser`` binary, ``daemonc`` on 127.0.0.1:22322 (which
  carries the ``daemons`` privesc per
  ), and 4 different RSA
  keys spread across the bootloader, kernel, rootfs, and DTB partitions.
  Out of scope.
- Decrypt AES-encrypted payloads. The bootloader (CVCtrl/AMLCtrl) and
  the kernel/initramfs partitions are AES-encrypted with OTP-derived
  keys. Decryption would require either the OTP key (extracted via
  hardware glitching) or a side-channel — out of scope.
- Touch network. No HTTP, no SSH, no I2C. Pure local file IO.

Public API
==========
- :func:`parser.parse_bmu(path)` — return a :class:`BmuContainer`
- :func:`parser.extract_bmu(path, out_dir)` — write each partition to a
  separate ``.bin`` file
- :func:`verify.verify_bmu(path)` — return a
  :class:`VerificationReport`
"""

from dcent_toolbox.bmu.parser import (
    BmuContainer,
    BmuPartition,
    BmuGlobalHeader,
    BmuSignedHeader,
    BmuFileDescriptor,
    BmuSingleContainer,
    BmuSingleHeader,
    city_hash64,
    city_hash64_bitmain,
    extract_bmu,
    parse_bmu,
    parse_single_bmu,
    is_single_bmu,
    BMU_MAGIC,
    SIGNED_PARTITION_MAGIC,
    SINGLE_BMU_MAGIC,
    SINGLE_BMU_HEADER_LEN,
    SINGLE_BMU_COMPONENT_NAMES,
    PARTITION_TABLE_OFFSET,
    PARTITION_TABLE_STRIDE,
)
from dcent_toolbox.bmu.verify import (
    BITMAIN_ROOT_PUBKEY_PEM,
    BITMAIN_ROOT_PUBKEYS,
    BITMAIN_S21_HYD_ROOT_PUBKEY_PEM,
    BITMAIN_S21_HYD_ADV_PUBKEY_PEM,
    EcdsaP256VerificationDetail,
    PayloadVerification,
    SchemeName,
    SingleBmuComponentVerification,
    SingleBmuVerification,
    VerificationReport,
    verify_bmu,
    verify_miner_type,
)
from dcent_toolbox.bmu.vnish_keys import (
    DEFAULT_SIGNATURE_COUNT,
    DEFAULT_THRESHOLD_K,
    ECDSA_P256_RAW_SIG_LEN,
    VNISH_MASTER_PUBLIC_PEM_SHA256,
    VNISH_PUBKEYS,
    VNISH_PUBKEYS_AVAILABLE,
    VNISH_RSA_4096_ONLY,
    VNISH_SIG_FILE_BYTES,
    VNISH_SIG_FILE_LEN,
    VNISH_SIGN_PUBLIC_PEM_SHA256,
)
from dcent_toolbox.bmu.decrypt_s21 import (
    AMLSECU_AES_IV_SIZE,
    AMLSECU_HEADER_SIZE,
    AMLSECU_MAGIC,
    AMLSECU_VALID_RSA_WRAP_SIZES,
    AmlsecuContainer,
    AmlsecuParseError,
    decrypt_amlsecu_with_key,
    extract_payload_section,
    extract_rsa_wrap_section,
    parse_amlsecu,
)
from dcent_toolbox.bmu.amlsecu_boot import (
    AMLSECU_BLOCK_OFFSET,
    AMLSECU_HEADER_SIGNATURE_OFFSET,
    AMLSECU_HEADER_SIGNATURE_SIZE,
    AMLSECU_RECORD_SIZE,
    AMLSECU_VERSION_OBSERVED,
    FLEET_KEY_DIGEST_SHA256,
    KNOWN_BOOT_MAGICS,
    AmlsecuBootHeader,
    AmlsecuBootParseError,
    AmlsecuBootRecord,
    parse_amlsecu_boot,
    parse_digest_prefixed_enc,
)
from dcent_toolbox.bmu.identity import (
    UNRESOLVED_MINER_TYPE_HASHES,
    MinerTypeIdentity,
    RESOLVED_MINER_TYPE_IDENTITIES,
    derive_merge_inner_identity,
    derive_stock_subtype_identity,
    describe_header_hash,
    identity_for_header_hash,
    identity_for_single_bmu,
    identities_for_merge,
    merge_inner_identity_matches,
    resolved_identity_strings,
    unresolved_reason_for_hash,
    verify_identity,
)
from dcent_toolbox.bmu.oracle import (
    FILEPARSER_ACCEPT_RC,
    FILEPARSER_FILENAME_TOO_LONG_RC,
    FILEPARSER_MINER_TYPE_MISMATCH_RC,
    QEMU_ARM_DEFAULT,
    DerivedFileParserEnv,
    FileParserOracle,
    OracleAvailability,
    OracleRun,
    OracleUnavailableError,
    derive_fileparser_env,
    probe_qemu_arm,
    require_qemu_arm,
    unpack_uimage_gzip_component,
)

__all__ = [
    "BmuContainer",
    "BmuPartition",
    "BmuGlobalHeader",
    "BmuSignedHeader",
    "BmuFileDescriptor",
    "BmuSingleContainer",
    "BmuSingleHeader",
    "VerificationReport",
    "PayloadVerification",
    "EcdsaP256VerificationDetail",
    "SingleBmuComponentVerification",
    "SingleBmuVerification",
    "SchemeName",
    "BMU_MAGIC",
    "SIGNED_PARTITION_MAGIC",
    "SINGLE_BMU_MAGIC",
    "SINGLE_BMU_HEADER_LEN",
    "SINGLE_BMU_COMPONENT_NAMES",
    "PARTITION_TABLE_OFFSET",
    "PARTITION_TABLE_STRIDE",
    "city_hash64",
    "city_hash64_bitmain",
    "parse_single_bmu",
    "is_single_bmu",
    "verify_miner_type",
    "BITMAIN_ROOT_PUBKEY_PEM",
    "BITMAIN_ROOT_PUBKEYS",
    "BITMAIN_S21_HYD_ROOT_PUBKEY_PEM",
    "BITMAIN_S21_HYD_ADV_PUBKEY_PEM",
    # Wave 11 ECDSA P-256 4× exports (kept inert post-Wave 5 Q7)
    "DEFAULT_SIGNATURE_COUNT",
    "DEFAULT_THRESHOLD_K",
    "ECDSA_P256_RAW_SIG_LEN",
    "VNISH_PUBKEYS",
    "VNISH_PUBKEYS_AVAILABLE",
    "VNISH_SIG_FILE_LEN",
    # W15.E1 — VNish RSA-4096 canonical constants (Wave 5 Q7)
    "VNISH_MASTER_PUBLIC_PEM_SHA256",
    "VNISH_RSA_4096_ONLY",
    "VNISH_SIG_FILE_BYTES",
    "VNISH_SIGN_PUBLIC_PEM_SHA256",
    # W15.E4 — S21 BMU AMLSECU! container parser (extract-only)
    "AMLSECU_AES_IV_SIZE",
    "AMLSECU_HEADER_SIZE",
    "AMLSECU_MAGIC",
    "AMLSECU_VALID_RSA_WRAP_SIZES",
    "AmlsecuContainer",
    "AmlsecuParseError",
    "decrypt_amlsecu_with_key",
    "extract_payload_section",
    "extract_rsa_wrap_section",
    "parse_amlsecu",
    # 2026-10-12 amlsecu-decode lane — verified AMLSECU boot-header parser
    "AMLSECU_BLOCK_OFFSET",
    "AMLSECU_HEADER_SIGNATURE_OFFSET",
    "AMLSECU_HEADER_SIGNATURE_SIZE",
    "AMLSECU_RECORD_SIZE",
    "AMLSECU_VERSION_OBSERVED",
    "FLEET_KEY_DIGEST_SHA256",
    "KNOWN_BOOT_MAGICS",
    "AmlsecuBootHeader",
    "AmlsecuBootParseError",
    "AmlsecuBootRecord",
    "parse_amlsecu_boot",
    "parse_digest_prefixed_enc",
    # 2026-10-12 toolbox-oracle lane — identity derivation + preimage
    # table (doc §6.1) and the qemu-arm FileParser oracle (doc §6.2)
    "MinerTypeIdentity",
    "RESOLVED_MINER_TYPE_IDENTITIES",
    "UNRESOLVED_MINER_TYPE_HASHES",
    "derive_stock_subtype_identity",
    "derive_merge_inner_identity",
    "merge_inner_identity_matches",
    "identity_for_header_hash",
    "resolved_identity_strings",
    "verify_identity",
    "identities_for_merge",
    "identity_for_single_bmu",
    "unresolved_reason_for_hash",
    "describe_header_hash",
    "QEMU_ARM_DEFAULT",
    "FILEPARSER_ACCEPT_RC",
    "FILEPARSER_FILENAME_TOO_LONG_RC",
    "FILEPARSER_MINER_TYPE_MISMATCH_RC",
    "OracleAvailability",
    "OracleRun",
    "OracleUnavailableError",
    "probe_qemu_arm",
    "require_qemu_arm",
    "FileParserOracle",
    "DerivedFileParserEnv",
    "unpack_uimage_gzip_component",
    "derive_fileparser_env",
    "parse_bmu",
    "extract_bmu",
    "verify_bmu",
]
