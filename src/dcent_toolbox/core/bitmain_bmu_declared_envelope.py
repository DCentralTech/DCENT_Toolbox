"""Bounded declared framing inventory; no I/O, trust verification or write authority.

Profiles are explicit historical candidates, not miner/model detection. All ranges
are caller-byte offsets. Hashes describe data only; no signature is verified.
"""
import hashlib

MAX_BYTES = 32 * 1024 * 1024
BMU_PROFILE = "public-single-bmu-2048-rsa256"
ANDROID_PROFILE = "android-4.4-legacy608-le"


class DeclaredEnvelopeError(ValueError):
    """Caller bytes do not satisfy the selected bounded framing profile."""


class AmlFramingError(ValueError):
    """The input is outside the selected bounded Source profile."""


def _authority():
    return {
        "external_trust_established": False,
        "vendor_origin_authenticated": False,
        "signature_verified": False,
        "signature_coverage_established": False,
        "SHA_coverage_established": False,
        "encryption_state_inferred": False,
        "hardware_identity_qualified": False,
        "partition_mapping_authorized": False,
        "installation_or_write_authority": False,
        "boot_qualified": False,
        "hashing_qualified": False,
        "thermal_qualified": False,
        "boot_hashing_thermal_qualified": False,
        "competitor_parity_or_superiority_qualified": False,
    }


def _input(data, profile, expected):
    if type(data) is not bytes:
        raise DeclaredEnvelopeError("input-type")
    if len(data) > MAX_BYTES:
        raise DeclaredEnvelopeError("input-bound")
    if type(profile) is not str or profile != expected:
        raise DeclaredEnvelopeError("profile")


def _range(data, start, end, *, raw=False):
    if not 0 <= start <= end <= len(data):
        raise DeclaredEnvelopeError("range-bound")
    view = memoryview(data)[start:end]
    result = {"span": (start, end), "bytes": end - start,
              "sha256": hashlib.sha256(view).hexdigest()}
    if raw:
        result["raw_hex"] = view.hex()
    return result


def inspect_bmu_declared_envelope(data, *, profile):
    """Describe the explicit public single-BMU profile, without exporting bytes.

    Descriptor codes and the content mask remain independent raw fields. The
    declared-size word is retained, never used as a length oracle. Embedded key
    and signature bytes are opaque; they grant no authentication or capability.
    """
    _input(data, profile, BMU_PROFILE)
    if len(data) < 2048:
        raise DeclaredEnvelopeError("bmu-header-truncated")
    if data[0] != 0x26:
        raise DeclaredEnvelopeError("bmu-magic")
    mask = int.from_bytes(data[11:13], "big")
    count = data[1304]
    if count > 16:
        raise DeclaredEnvelopeError("bmu-count-bound")
    if count != bin(mask).count("1"):
        raise DeclaredEnvelopeError("bmu-count-mask")
    key_size = int.from_bytes(data[22:24], "big")
    if key_size > 1024:
        raise DeclaredEnvelopeError("bmu-key-bound")
    descriptors = []
    for ordinal in range(count):
        start = 1309 + ordinal * 5
        descriptors.append((start, data[start],
                            int.from_bytes(data[start + 1:start + 5], "big")))
    payload_end = 2048 + sum(size for _start, _code, size in descriptors)
    expected_end = payload_end + 256 * count + 256
    if expected_end != len(data):
        raise DeclaredEnvelopeError("bmu-extent")
    parts = []
    cursor = 2048
    for ordinal, (start, code, size) in enumerate(descriptors):
        end = cursor + size
        signature_start = payload_end + ordinal * 256
        parts.append({
            "ordinal": ordinal,
            "raw_type_code": code,
            "descriptor_span": (start, start + 5),
            "descriptor_raw_hex": data[start:start + 5].hex(),
            "declared_payload_bytes": size,
            "payload": _range(data, cursor, end),
            "payload_prefix_hex": data[cursor:min(end, cursor + 32)].hex(),
            "signature": _range(data, signature_start, signature_start + 256, raw=True),
        })
        cursor = end
    table_end = 1309 + count * 5
    return {
        "schema": "BMU-explicit-declared-envelope-inventory/v1",
        "profile": profile,
        "profile_match_is_not_firmware_acceptance": True,
        "input_bytes": len(data),
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "header": _range(data, 0, 2048, raw=True),
        "first2_raw_hex": data[:2].hex(),
        "type_hash_raw_hex": data[2:10].hex(),
        "unknown_bytes_1_10_21_hex": bytes((data[1], data[10], data[21])).hex(),
        "date_like_raw_hex": data[13:21].hex(),
        "content_mask_raw_hex": data[11:13].hex(),
        "content_mask_u16_BE": mask,
        "file_count": count,
        "declared_size_field_raw": int.from_bytes(data[1305:1309], "big"),
        "declared_size_field_raw_hex": data[1305:1309].hex(),
        "embedded_key": _range(data, 24, 24 + key_size, raw=True),
        "key_container_padding": _range(data, 24 + key_size, 1048, raw=True),
        "embedded_key_signature": _range(data, 1048, 1304, raw=True),
        "descriptor_table_span": (1309, table_end),
        "remaining_header": _range(data, table_end, 2048, raw=True),
        "payload_span": (2048, payload_end),
        "parts": parts,
        "footer_signature": _range(data, payload_end + 256 * count, expected_end, raw=True),
        "authority": _authority(),
    }


def inspect_android_legacy_framing(data, *, profile):
    """Inventory explicit legacy608 LE geometry, padding and residual bytes.

    Raw40/44 never select another profile. Address/name/cmdline/id fields stay
    opaque metadata; optional AML parsing is a separate explicit caller action.
    """
    _input(data, profile, ANDROID_PROFILE)
    if len(data) < 608:
        raise DeclaredEnvelopeError("android-header-truncated")
    if data[:8] != b"ANDROID!":
        raise DeclaredEnvelopeError("android-magic")
    word = lambda offset: int.from_bytes(data[offset:offset + 4], "little")
    page = word(36)
    if not 608 <= page <= MAX_BYTES or page > len(data):
        raise DeclaredEnvelopeError("android-page-bound")
    sizes = (word(8), word(16), word(24))
    cursor = page
    components = []
    padding = []
    for name, size in zip(("kernel", "ramdisk", "second"), sizes):
        end = cursor + size
        aligned_end = cursor + ((size + page - 1) // page) * page
        if not cursor <= end <= aligned_end <= len(data):
            raise DeclaredEnvelopeError("android-component-bound")
        components.append({"name": name, "present": size != 0,
                           "declared_bytes": size, "data": _range(data, cursor, end)})
        padding.append({"after": name, "data": _range(data, end, aligned_end)})
        cursor = aligned_end
    return {
        "schema": "Android-explicit-legacy608-LE-framing-inventory/v1",
        "profile": profile,
        "profile_match_is_not_firmware_acceptance": True,
        "input_bytes": len(data),
        "input_sha256": hashlib.sha256(data).hexdigest(),
        "legacy_prefix_raw_hex": data[:608].hex(),
        "page_size": page,
        "kernel_addr_raw": word(12),
        "ramdisk_addr_raw": word(20),
        "second_addr_raw": word(28),
        "tags_addr_raw": word(32),
        "raw_offset40_u32_LE": word(40),
        "raw_offset44_u32_LE": word(44),
        "raw_offset40_44_hex": data[40:48].hex(),
        "name_raw_hex": data[48:64].hex(),
        "cmdline_raw_hex": data[64:576].hex(),
        "id_raw_hex": data[576:608].hex(),
        "legacy_required_component_sizes_present": sizes[0] != 0 and sizes[1] != 0,
        "header_page_padding": _range(data, 608, page),
        "components": components,
        "page_padding": padding,
        "aligned_end": cursor,
        "unassigned_tail": _range(data, cursor, len(data)),
        "unassigned_tail_is_not_assumed_signature_or_padding": True,
        "authority": _authority(),
    }


def inspect_amlsecu_prefix(prefix, *, payload_size, profile):
    """Read at most three fixed records from caller-supplied immutable bytes.

    payload_size bounds only the prefix; record offset bases and size/hash/
    signature semantics remain unknown. No component span is authorized.
    The result is ordinary mutable data, never an installation capability.
    """
    if type(prefix) is not bytes:
        raise AmlFramingError("prefix-type")
    if type(payload_size) is not int:
        raise AmlFramingError("payload-type")
    if not 1 <= payload_size <= 33554432:
        raise AmlFramingError("payload-bound")
    if type(profile) is not str:
        raise AmlFramingError("profile")
    if profile == "legacy-amlsecu-0905-at1024":
        offset = 1024
    elif profile == "alternate-amlsecu-0905-at2048":
        offset = 2048
    else:
        raise AmlFramingError("profile")
    if len(prefix) > 4096:
        raise AmlFramingError("prefix-bound")
    if len(prefix) > payload_size:
        raise AmlFramingError("prefix-exceeds-payload")
    if len(prefix) < offset + 320:
        raise AmlFramingError("extension-truncated")
    if prefix[:8] != b"ANDROID!":
        raise AmlFramingError("android-magic")
    header = prefix[offset:offset + 320]
    if header[:8] != b"AMLSECU!":
        raise AmlFramingError("aml-magic")
    version = int.from_bytes(header[8:12], "little")
    if version != 0x0905:
        raise AmlFramingError("profile-version")
    count = int.from_bytes(header[12:16], "little")
    if count > 3:
        raise AmlFramingError("block-count")
    records = []
    for ordinal in range(3):
        start = 32 + ordinal * 96
        slot = header[start:start + 96]
        records.append({
            "ordinal": ordinal,
            "active_by_raw_count": ordinal < count,
            "Android_relative_slot_span": (offset + start, offset + start + 96),
            "raw_hex": slot.hex(),
            "offset_u32_LE": int.from_bytes(slot[0:4], "little"),
            "raw_length_u32_LE": int.from_bytes(slot[4:8], "little"),
            "signature_length_u32_LE": int.from_bytes(slot[8:12], "little"),
            "alignment_u32_LE": int.from_bytes(slot[12:16], "little"),
            "total_length_u32_LE": int.from_bytes(slot[16:20], "little"),
            "pad_raw_hex": slot[20:32].hex(),
            "image_hash_named_raw_hex": slot[32:64].hex(),
            "key_id_hash_named_raw_hex": slot[64:96].hex(),
        })
    return {
        "schema": "AMLSECU-explicit-Source-profile-raw-field-inventory/v1",
        "profile": profile,
        "profile_match_is_not_vendor_acceptance": True,
        "prefix_bytes": len(prefix),
        "payload_bytes_caller_bound": payload_size,
        "Android_raw_40_44_hex": prefix[40:48].hex(),
        "extension_span": (offset, offset + 320),
        "extension_raw_hex": header.hex(),
        "version_u32_LE": version,
        "block_count_u32_LE": count,
        "empty_count_is_not_firmware_acceptance": count == 0,
        "timestamp_raw_hex": header[16:32].hex(),
        "slots": records,
        "authority": _authority(),
    }
