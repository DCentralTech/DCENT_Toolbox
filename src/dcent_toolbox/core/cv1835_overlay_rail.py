# SPDX-License-Identifier: GPL-3.0-only
"""Parasitic overlay rail validation and safety contract checker for CV1835.

Covers:
1. Exact parent / controller / selector / starting-firmware binding (zero
   collapse to legacy `cv1835-s19jpro` or `cv1835-s19kpro`).
2. Canonical `dcentos-cv-service/v1` parasitic overlay archive, `defaults.toml`,
   `entry` wrapper, and AArch64 ELF64 `.dcent.runtime` `0.11.0` layout checks.
3. A6 individual BM1362 `0x2C` and `0x34` UART write prohibition checks
   (asserting each register independently, never only pair absence).
4. EEPROM `0x50-0x57` write-deny coverage across all 8 addresses and WP-25/RG-40
   zero pre-identity I2C bus probe enforcement, plus PIC1704 `fw=0x86` and
   short-form voltage-setpoint refusals.
5. Clean fail-closed admission reporting until real hardware eFuse/loader and
   independent per-selector rail-off readbacks are captured.

Stdlib-only so it runs in constrained offline environments without external
crypto packages; full Ed25519 signature verification stays delegated to
`cv1835_release_candidate.verify_trial_archive` when `cryptography` is present.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import tarfile
import tomllib
from typing import Any, Mapping, Sequence

from .cv1835_service_lifecycle import (
    AdmissionDecision,
    EXACT_M1_SELECTORS,
    EXACT_M2_COMPONENT_SELECTORS,
    HOME_FAN_PWM_MAX,
    HardwareAdmissionEvidence,
    SHA256_RE,
    evaluate_hardware_admission,
)
from .cv1835_service_products import CHANNELS, PRODUCT_ORIGINS


DAEMON_MEMBER = "usr/sbin/dcentrald"
ENTRY_MEMBER = "usr/libexec/dcent/cv1835-entry"
DEFAULTS_MEMBER = "etc/dcentrald.toml"
MANIFEST_MEMBER = "etc/dcentos/runtime-image.json"
SIGNATURE_MEMBER = "etc/dcentos/runtime-image.sig"
CANONICAL_MEMBERS = (
    DAEMON_MEMBER,
    ENTRY_MEMBER,
    DEFAULTS_MEMBER,
    MANIFEST_MEMBER,
    SIGNATURE_MEMBER,
)
MEMBER_LIMITS: Mapping[str, int] = {
    DAEMON_MEMBER: 256 * 1024 * 1024,
    ENTRY_MEMBER: 4096,
    DEFAULTS_MEMBER: 4096,
    MANIFEST_MEMBER: 4096,
    SIGNATURE_MEMBER: 64,
}
MEMBER_MODES: Mapping[str, int] = {
    DAEMON_MEMBER: 0o755,
    ENTRY_MEMBER: 0o755,
    DEFAULTS_MEMBER: 0o644,
    MANIFEST_MEMBER: 0o644,
    SIGNATURE_MEMBER: 0o644,
}
BUILD_PROFILE_MAGIC = b"dcentos-build-identity/v1".ljust(32, b"\0")
BUILD_IDENTITY_SIZE = 196
AARCH64_EM = 183

# Legacy collapsed generic names that MUST NEVER be accepted as exact service
# targets or overlay rail products.
LEGACY_GENERIC_CV_TARGETS = frozenset({
    "cv1835",
    "cv1835-s19jpro",
    "cv1835-s19jpro-nopic",
    "cv1835-s19jpro-plus-nopic",
    "cv1835-s19kpro",
    "cv1835-s19kpro-nopic",
    "cv1835-s19xp",
    "cv1835-s19jxp",
    "cv1835-t21",
    "cv1835-s21plus-hydro",
})

EEPROM_PROTECTED_ADDRESSES = frozenset(range(0x50, 0x58))
A6_PROHIBITED_REGISTERS = (0x2C, 0x34)
PIC1704_REFUSED_FW_VERSION = 0x86

_FORBIDDEN_ENTRY_PATTERNS = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"\bdd\b",
        r"\b(s?gdisk|parted|fdisk|blkdiscard|mkfs)\b",
        r"\b(flash_erase|nandwrite|fw_setenv)\b",
        r"\b(insmod|modprobe|rmmod|devmem)\b",
        r"/dev/mmcblk",
        r"/dev/mem",
        r"/sys/class/gpio",
    )
)


def bm1362_crc5(body: bytes) -> int:
    """5-bit CRC (poly 0x05, init 0x1F) over BM1362/BM1366 command bytes [2..10]."""
    crc = 0x1F
    for byte in body:
        for shift in range(7, -1, -1):
            feedback = ((crc >> 4) ^ (byte >> shift)) & 1
            crc = (crc << 1) & 0x1F
            if feedback:
                crc ^= 0x05
    return crc


@dataclass(frozen=True)
class A6AuditResult:
    frames_checked: int
    writes_0x2c: int
    writes_0x34: int
    passed: bool


def validate_bm1362_write_stream(frames_hex: Sequence[str]) -> A6AuditResult:
    """Enforce A6: zero BM1362 release writes to 0x2C and 0x34 independently.

    Rejects:
    - empty frame streams
    - malformed frame length, preamble (`55 aa`), opcode (not `0x41`/`0x51`),
      length byte (not `0x09`), or CRC5 mismatch
    - ANY write to register `0x2C` (even in isolation)
    - ANY write to register `0x34` (even in isolation)
    """
    if not frames_hex:
        raise ValueError("empty BM1362 UART write stream")
    counts = {0x2C: 0, 0x34: 0}
    for idx, encoded in enumerate(frames_hex):
        if not isinstance(encoded, str):
            raise ValueError(f"frame {idx}: expected hex string")
        try:
            raw = bytes.fromhex(encoded)
        except ValueError as err:
            raise ValueError(f"frame {idx}: invalid hex") from err
        if len(raw) != 11 or raw[:2] != b"\x55\xaa":
            raise ValueError(f"frame {idx}: invalid UART write preamble or length")
        if raw[2] not in (0x41, 0x51) or raw[3] != 0x09:
            raise ValueError(f"frame {idx}: invalid UART write opcode/length")
        if raw[10] != bm1362_crc5(raw[2:10]):
            raise ValueError(f"frame {idx}: UART write CRC5 mismatch")
        reg = raw[5]
        if reg in counts:
            counts[reg] += 1

    if counts[0x2C] != 0 or counts[0x34] != 0:
        raise ValueError(
            f"A6 prohibited BM1362 register writes detected: 0x2c={counts[0x2C]} 0x34={counts[0x34]}"
        )
    return A6AuditResult(
        frames_checked=len(frames_hex),
        writes_0x2c=counts[0x2C],
        writes_0x34=counts[0x34],
        passed=True,
    )


def validate_eeprom_write_deny(
    bus_events: Sequence[tuple[str, str, int]],
    *,
    require_passive_control: bool = True,
) -> dict[str, Any]:
    """Verify EEPROM write-deny across EVERY address 0x50..0x57 individually.

    Event format: `(boundary, operation, address_7bit)` where:
    - `("caller", "write", addr)` records a write attempt on `0x50..0x57`
    - `("guard", "denied", addr)` records the guard refusing that write
    - `("mock-bus", "read", 0x48)` records an optional passive positive control
    Any backend write (`("mock-bus", "write", ...)` or unknown backend event)
    raises ValueError immediately.
    """
    attempted: set[int] = set()
    denied: set[int] = set()
    passive_reads: list[int] = []
    for boundary, op, addr in bus_events:
        if type(addr) is not int or not (0 <= addr < 0x80):
            raise ValueError(f"invalid 7-bit I2C address: {addr!r}")
        if (boundary, op) == ("caller", "write"):
            if addr not in EEPROM_PROTECTED_ADDRESSES:
                raise ValueError(f"unexpected non-EEPROM write attempt at 0x{addr:02x}")
            if addr in attempted:
                raise ValueError(f"duplicate EEPROM write attempt at 0x{addr:02x}")
            attempted.add(addr)
        elif (boundary, op) == ("guard", "denied"):
            if addr not in attempted or addr in denied:
                raise ValueError(f"uncorrelated or duplicate EEPROM denial at 0x{addr:02x}")
            denied.add(addr)
        elif (boundary, op) == ("mock-bus", "read"):
            if addr != 0x48:
                raise ValueError(f"unexpected passive backend read at 0x{addr:02x}")
            passive_reads.append(addr)
        else:
            raise ValueError(f"prohibited backend transfer or unknown event: {(boundary, op, hex(addr))}")

    missing_attempts = sorted(EEPROM_PROTECTED_ADDRESSES - attempted)
    missing_denials = sorted(EEPROM_PROTECTED_ADDRESSES - denied)
    if missing_attempts or missing_denials:
        raise ValueError(
            f"incomplete EEPROM 0x50-0x57 write-deny coverage: "
            f"missing_attempts={[hex(a) for a in missing_attempts]} "
            f"missing_denials={[hex(a) for a in missing_denials]}"
        )
    if require_passive_control and passive_reads != [0x48]:
        raise ValueError("missing passive backend positive control at 0x48")
    return {
        "attempted": sorted(attempted),
        "denied": sorted(denied),
        "backend_writes": 0,
        "passive_control_reads": passive_reads,
    }


def validate_pre_identity_gather(bus_events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Enforce WP-25 / RG-40: ZERO I2C bus probes before exact CV classification."""
    pre_identity_transfers: list[dict[str, Any]] = []
    classified = False
    for event in bus_events:
        kind = event.get("kind")
        if kind == "identity-classified":
            target = str(event.get("board_target", ""))
            if target in LEGACY_GENERIC_CV_TARGETS or target not in EXACT_M1_SELECTORS:
                raise ValueError(f"invalid or collapsed CV target classification: {target!r}")
            classified = True
        elif kind in ("i2c-probe", "i2c-read", "i2c-write"):
            addr = event.get("address")
            if type(addr) is not int or not (0 <= addr < 0x80):
                raise ValueError(f"invalid I2C address in gather trace: {addr!r}")
            if not classified:
                pre_identity_transfers.append({"kind": kind, "address": addr})
            if kind == "i2c-write" and addr in EEPROM_PROTECTED_ADDRESSES:
                raise ValueError(f"prohibited EEPROM write at 0x{addr:02x}")
        elif kind == "passive-dt-read":
            continue
        else:
            raise ValueError(f"unknown gather event kind: {kind!r}")

    if pre_identity_transfers:
        raise ValueError(
            f"WP-25/RG-40 violation: {len(pre_identity_transfers)} pre-identity I2C probe(s) before classification"
        )
    return {
        "classified": classified,
        "pre_identity_i2c_probes": 0,
    }


def validate_pic1704_guard(fw_version: int, operation: str) -> None:
    """Enforce PIC1704 safety guards: refuse fw=0x86 voltage writes and short-form setpoints."""
    if operation == "short_form_set_voltage":
        raise ValueError("PIC1704 short-form voltage setpoint is permanently refused")
    if operation in ("set_voltage", "voltage_write") and fw_version == PIC1704_REFUSED_FW_VERSION:
        raise ValueError("PIC1704 fw=0x86 refuses voltage writes without explicit lab override")
    if operation == "pic_reset":
        raise ValueError("PIC1704 RESET is forbidden in shipped service routes")


def validate_defaults_toml(raw: bytes) -> dict[str, Any]:
    """Validate the packaged CV1835 defaults.toml contract."""
    if not (0 < len(raw) <= MEMBER_LIMITS[DEFAULTS_MEMBER]):
        raise ValueError("defaults.toml outside size bounds")
    config = tomllib.loads(raw.decode("utf-8"))
    expected = {
        "pool": {"url": "", "protocol": "sv1"},
        "mining": {"enabled": True},
        "autotuner": {"enabled": False},
        "thermal": {"fan_max_pwm": HOME_FAN_PWM_MAX},
        "mode": {"active": "home"},
        "watchdog": {"enabled": True},
        "hash_on_disconnect": {"enabled": False},
        "donation": {"enabled": False},
    }
    if json.dumps(config, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("CV overlay defaults.toml diverges from A7/D19/RG-22/RG-35/PWM-30 contract")
    return config


def validate_entry_script(raw: bytes) -> None:
    """Validate the parasitic overlay service entry wrapper."""
    if not (0 < len(raw) <= MEMBER_LIMITS[ENTRY_MEMBER]):
        raise ValueError("entry script outside size bounds")
    text = raw.decode("utf-8")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or lines[0] != "#!/bin/sh":
        raise ValueError("entry wrapper must start with #!/bin/sh")
    if "exec /usr/sbin/dcentrald" not in lines:
        raise ValueError("entry wrapper must exec /usr/sbin/dcentrald")
    for pattern in _FORBIDDEN_ENTRY_PATTERNS:
        if pattern.search(text):
            raise ValueError(f"entry wrapper contains forbidden command pattern: {pattern.pattern}")


def parse_aarch64_build_identity(daemon: bytes) -> dict[str, Any]:
    """Parse ELF64 little-endian AArch64 header and 196-byte `.dcent.runtime` section (stdlib-only)."""
    if len(daemon) < 64 or daemon[:6] != b"\x7fELF\x02\x01":
        raise ValueError("daemon is not a little-endian ELF64 binary")
    (
        e_type, e_machine, _e_ver, _e_entry, e_phoff, e_shoff,
        _e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", daemon, 16)
    if e_machine != AARCH64_EM:
        raise ValueError(f"expected AArch64 ELF (e_machine=183), got {e_machine}")
    if e_type not in (2, 3) or not (0 < e_phnum <= 4096) or not (0 < e_shnum <= 4096) or e_shstrndx >= e_shnum:
        raise ValueError("unsupported ELF header/table counts")
    if e_phentsize != 56 or e_shentsize != 64:
        raise ValueError("unsupported ELF64 table layout")
    if e_shoff == 0 or e_shoff + e_shnum * e_shentsize > len(daemon):
        raise ValueError("truncated ELF section header table")
    if e_phoff + e_phnum * e_phentsize > len(daemon):
        raise ValueError("truncated ELF program header table")

    sections = [
        struct.unpack_from("<IIQQQQIIQQ", daemon, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    str_sec = sections[e_shstrndx]
    str_off, str_size = str_sec[4], str_sec[5]
    if str_size > 65536 or str_off + str_size > len(daemon):
        raise ValueError("truncated or oversized ELF shstrtab")
    shstrtab = daemon[str_off:str_off + str_size]

    matches = []
    for sec in sections:
        sh_name = sec[0]
        if sh_name >= len(shstrtab) or b"\0" not in shstrtab[sh_name:]:
            raise ValueError("malformed ELF section name")
        if shstrtab[sh_name:].split(b"\0", 1)[0] == b".dcent.runtime":
            matches.append(sec)
    if len(matches) != 1:
        raise ValueError("expected exactly one .dcent.runtime section")

    _, sh_type, sh_flags, sh_addr, sh_offset, sh_size, *_ = matches[0]
    if sh_type != 1 or (sh_flags & 7) != 2 or sh_size != BUILD_IDENTITY_SIZE:
        raise ValueError("runtime identity must be immutable 196-byte allocated read-only section")
    if sh_offset + sh_size > len(daemon):
        raise ValueError("truncated .dcent.runtime section")

    mapped = False
    for i in range(e_phnum):
        ptype, pflags, poffset, vaddr, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", daemon, e_phoff + i * e_phentsize
        )
        if (
            ptype == 1
            and (pflags & 6) == 4
            and filesz <= memsz
            and poffset + filesz <= len(daemon)
            and poffset <= sh_offset
            and sh_offset + sh_size <= poffset + filesz
            and sh_addr == vaddr + sh_offset - poffset
        ):
            mapped = True
            break
    if not mapped:
        raise ValueError("runtime identity is not mapped by a read-only PT_LOAD segment")

    runtime_sec = daemon[sh_offset:sh_offset + sh_size]
    if runtime_sec[:32] != BUILD_PROFILE_MAGIC:
        raise ValueError("invalid .dcent.runtime build profile magic")
    pubkey = runtime_sec[36:68]
    version_raw = runtime_sec[68:196].split(b"\0", 1)[0].decode("ascii")
    return {
        "elf_type": e_type,
        "machine": e_machine,
        "public_key_hex": pubkey.hex(),
        "version": version_raw,
    }


def validate_exact_identity_binding(identity: Mapping[str, Any]) -> dict[str, Any]:
    """Ensure exact parent/controller/selector/origin binding with zero legacy collapse."""
    expected_keys = {
        "board_target",
        "controller",
        "selector",
        "starting_firmware",
        "stock_inner_sha256",
        "stock_parent_sha256",
    }
    if set(identity) != expected_keys:
        raise ValueError("manifest identity must contain exact closed key set")
    target = str(identity["board_target"])
    if target in LEGACY_GENERIC_CV_TARGETS:
        raise ValueError(f"legacy collapsed CV target rejected: {target}")
    spec = EXACT_M1_SELECTORS.get(target)
    if spec is None:
        raise ValueError(f"unregistered exact CV target: {target}")
    if identity["controller"] != spec.controller:
        raise ValueError(f"controller mismatch: expected {spec.controller}, got {identity['controller']}")
    if identity["selector"] != spec.selector:
        raise ValueError(f"selector mismatch: expected {spec.selector}, got {identity['selector']}")
    if identity["stock_parent_sha256"] != spec.stock_parent_sha256:
        raise ValueError("stock_parent_sha256 mismatch")
    if spec.stock_inner_sha256 is not None and identity["stock_inner_sha256"] != spec.stock_inner_sha256:
        raise ValueError("stock_inner_sha256 mismatch")
    if not SHA256_RE.fullmatch(str(identity["stock_inner_sha256"])):
        raise ValueError("invalid stock_inner_sha256")
    if PRODUCT_ORIGINS.get(target) != identity["starting_firmware"]:
        raise ValueError(
            f"starting_firmware {identity['starting_firmware']!r} not registered for {target!r}"
        )
    return {
        "board_target": target,
        "family": spec.family,
        "controller": spec.controller,
        "selector": spec.selector,
        "asic": spec.asic,
        "supervisor_kind": spec.supervisor_kind,
        "chips_per_chain": spec.chips_per_chain,
        "starting_firmware": identity["starting_firmware"],
    }


def validate_manifest_bytes(raw: bytes) -> dict[str, Any]:
    """Validate a canonical `dcentos-cv-service/v1` manifest JSON document."""
    if not (0 < len(raw) <= MEMBER_LIMITS[MANIFEST_MEMBER]):
        raise ValueError("manifest outside size bounds")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("manifest must be a JSON object")
    canonical = (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if raw != canonical:
        raise ValueError("manifest is not in canonical sorted-key JSON format")
    expected_top = {"channel", "identity", "manifest_profile", "members", "route", "version"}
    if set(doc) != expected_top:
        raise ValueError("manifest top-level keys diverge from closed dcentos-cv-service/v1 schema")
    if doc["manifest_profile"] != "dcentos-cv-service/v1":
        raise ValueError("unexpected manifest_profile")
    if doc["route"] != "competitor_migration":
        raise ValueError("unexpected manifest route")
    if doc["channel"] not in CHANNELS:
        raise ValueError(f"invalid CV preview channel: {doc['channel']!r}")
    if doc["version"] != "0.11.0":
        raise ValueError(f"expected 0.11.0 manifest version, got {doc['version']!r}")
    bound = validate_exact_identity_binding(doc["identity"])
    members = doc["members"]
    if not isinstance(members, dict) or set(members) != {DAEMON_MEMBER, ENTRY_MEMBER, DEFAULTS_MEMBER}:
        raise ValueError("manifest members diverge from exact 3-file payload set")
    for name, meta in members.items():
        if (
            not isinstance(meta, dict)
            or set(meta) != {"bytes", "sha256"}
            or type(meta["bytes"]) is not int
            or not (0 < meta["bytes"] <= MEMBER_LIMITS[name])
            or not SHA256_RE.fullmatch(str(meta["sha256"]))
        ):
            raise ValueError(f"invalid manifest member metadata for {name}")
    return {"manifest": doc, "binding": bound}


def validate_overlay_archive(raw: bytes) -> dict[str, Any]:
    """Validate a parasitic CV overlay tar archive's structure, bindings, and defaults.

    Note: this structural validator checks archive layout, canonical member
    digests, ELF64 AArch64 build identity, defaults, entry script, and exact
    parent/controller/selector binding. Cryptographic Ed25519 signature
    acceptance remains required via `cv1835_release_candidate.verify_trial_archive`
    and hardware admission stays fail-closed until bench/signing receipts exist.
    """
    max_archive = sum(MEMBER_LIMITS.values()) + 20480
    if not (0 < len(raw) <= max_archive):
        raise ValueError("overlay archive outside size bounds")
    members: dict[str, bytes] = {}
    order: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for info in archive:
            if (
                info.name not in MEMBER_LIMITS
                or info.name in members
                or info.type != tarfile.REGTYPE
                or not (0 < info.size <= MEMBER_LIMITS[info.name])
                or (info.mode & 0o777) != MEMBER_MODES[info.name]
            ):
                raise ValueError(f"invalid overlay archive member: {info.name!r}")
            extracted = archive.extractfile(info)
            assert extracted is not None
            members[info.name] = extracted.read(info.size)
            order.append(info.name)
    if tuple(order) != CANONICAL_MEMBERS:
        raise ValueError("overlay archive member order or set is non-canonical")
    if len(members[SIGNATURE_MEMBER]) != 64:
        raise ValueError("detached signature must be exactly 64 bytes")

    parsed_manifest = validate_manifest_bytes(members[MANIFEST_MEMBER])
    manifest = parsed_manifest["manifest"]
    validate_defaults_toml(members[DEFAULTS_MEMBER])
    validate_entry_script(members[ENTRY_MEMBER])
    elf_info = parse_aarch64_build_identity(members[DAEMON_MEMBER])
    if elf_info["version"] != manifest["version"]:
        raise ValueError("ELF .dcent.runtime version differs from manifest version")

    for name in (DAEMON_MEMBER, ENTRY_MEMBER, DEFAULTS_MEMBER):
        data = members[name]
        expected_meta = manifest["members"][name]
        if len(data) != expected_meta["bytes"] or hashlib.sha256(data).hexdigest() != expected_meta["sha256"]:
            raise ValueError(f"member {name} bytes/sha256 mismatch against manifest")

    identity = manifest["identity"]
    admission = evaluate_hardware_admission(
        HardwareAdmissionEvidence(
            board_target=identity["board_target"],
            channel=manifest["channel"],
            starting_firmware=identity["starting_firmware"],
            stock_parent_sha256=identity["stock_parent_sha256"],
            controller=identity["controller"],
            selector=identity["selector"],
        )
    )
    return {
        "archive_sha256": hashlib.sha256(raw).hexdigest(),
        "binding": parsed_manifest["binding"],
        "channel": manifest["channel"],
        "elf": elf_info,
        "signature_present_bytes": len(members[SIGNATURE_MEMBER]),
        "signature_cryptographically_verified": False,
        "admission": {
            "admitted": admission.admitted,
            "energize_allowed": admission.energize_allowed,
            "field_action_authorized": admission.field_action_authorized,
            "blocking_reasons": list(admission.blocking_reasons),
        },
    }


def validate_loader_evidence_file(path: Path) -> dict[str, Any]:
    """Verify loader-evidence.json keeps all loaders fail-closed for field action."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    matched = doc.get("matched_loaders", [])
    unmatched = doc.get("unmatched", {})
    if not matched or not isinstance(unmatched, dict):
        raise ValueError("invalid loader-evidence.json structure")
    for row in matched:
        if row.get("field_action_authorized") is not False:
            raise ValueError(f"unexpected field_action_authorized=True for loader {row.get('sha256')}")
    if unmatched.get("field_action_authorized") is not False:
        raise ValueError("unexpected field_action_authorized=True for unmatched loaders")
    return {
        "matched_count": len(matched),
        "unmatched_disposition": unmatched.get("disposition"),
        "all_field_actions_closed": True,
    }


def build_selector_admission_matrix(
    loader_evidence_path: Path | None = None,
) -> dict[str, Any]:
    """Emit the honest fail-closed admission matrix for all 12 M1 + 4 M2 selectors."""
    rows: list[dict[str, Any]] = []
    for target, spec in sorted(EXACT_M1_SELECTORS.items()):
        origin = PRODUCT_ORIGINS.get(target, "")
        decision: AdmissionDecision = evaluate_hardware_admission(
            HardwareAdmissionEvidence(
                board_target=target,
                channel="lab-preview",
                starting_firmware=origin,
                stock_parent_sha256=spec.stock_parent_sha256,
                controller=spec.controller,
                selector=spec.selector,
            )
        )
        rows.append(
            {
                "tier": "M1",
                "board_target": target,
                "controller": spec.controller,
                "selector": spec.selector,
                "asic": spec.asic,
                "supervisor_kind": spec.supervisor_kind,
                "chips_per_chain": spec.chips_per_chain,
                "registered_candidate": target in PRODUCT_ORIGINS,
                "admitted": decision.admitted,
                "energize_allowed": decision.energize_allowed,
                "field_action_authorized": decision.field_action_authorized,
                "blocking_reasons": list(decision.blocking_reasons),
            }
        )
    for target, spec in sorted(EXACT_M2_COMPONENT_SELECTORS.items()):
        rows.append(
            {
                "tier": "M2-component",
                "board_target": target,
                "controller": spec.controller,
                "selector": spec.selector,
                "asic": spec.asic,
                "supervisor_kind": spec.supervisor_kind,
                "chips_per_chain": spec.chips_per_chain,
                "medium": spec.medium,
                "registered_candidate": False,
                "admitted": False,
                "energize_allowed": False,
                "field_action_authorized": False,
                "blocking_reasons": [
                    "m2_stock_component_lacks_work_transport_and_electrical_cutoff",
                    "independent_rail_off_readback_missing",
                    "wp50_field_action_not_authorized",
                ],
            }
        )
    report: dict[str, Any] = {
        "schema": "dcentos.cv1835-overlay-admission-matrix/v1",
        "m1_selector_count": len(EXACT_M1_SELECTORS),
        "m2_selector_count": len(EXACT_M2_COMPONENT_SELECTORS),
        "any_energize_allowed": any(row["energize_allowed"] for row in rows),
        "any_field_action_authorized": any(row["field_action_authorized"] for row in rows),
        "selectors": rows,
    }
    if loader_evidence_path is not None and loader_evidence_path.is_file():
        report["loader_evidence"] = validate_loader_evidence_file(loader_evidence_path)
    return report


P3_OVERLAY_SCHEMA = "dcentos.cv1835-p3-reversible-overlay/v1"
P3_EXPECTED_START_LBA = 43008
P3_EXPECTED_SIZE_LBAS = 65536
P3_EXPECTED_CAPACITY_BYTES = 33554432
P3_REQUIRED_FORBIDDEN_TARGETS = frozenset({
    "fip.bin",
    "gpt.img",
    "boot.emmc",
    "ramboot.itb",
    "mmcblk0boot0",
    "mmcblk0boot1",
    "mmcblk0p1",
})
P3_SUPPORTED_FAMILIES = frozenset({
    "cv1835-s19jpro",
    "cv1835-s19kpro",
    "cv1835-s19xp",
    "cv1835-s19jxp",
    "cv1835-t21",
    "cv1835-s21plus-hydro",
}) | frozenset(EXACT_M1_SELECTORS)


def validate_p3_overlay_manifest(raw: bytes) -> dict[str, Any]:
    """Validate a Layer B reversible p3 (minerfs) overlay manifest.

    Enforces brick-prevention invariants: target is strictly p3/minerfs at
    LBA 43008 (32 MiB), backup is required, and fip.bin/gpt.img/boot.emmc/p1
    are explicitly untouched and forbidden.
    """
    if not (0 < len(raw) <= 8192):
        raise ValueError("p3 overlay manifest outside size bounds")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("p3 overlay manifest must be a JSON object")
    if doc.get("schema") != P3_OVERLAY_SCHEMA:
        raise ValueError(f"unexpected p3 overlay schema: {doc.get('schema')!r}")
    target = str(doc.get("board_target", ""))
    if target not in P3_SUPPORTED_FAMILIES:
        raise ValueError(f"unsupported CV1835 p3 overlay target: {target!r}")
    if doc.get("target_partition") != "p3" or doc.get("target_window") != "minerfs":
        raise ValueError("reversible CV1835 overlay MUST target only p3 / minerfs")
    if (
        doc.get("start_lba") != P3_EXPECTED_START_LBA
        or doc.get("size_lbas") != P3_EXPECTED_SIZE_LBAS
        or doc.get("capacity_bytes") != P3_EXPECTED_CAPACITY_BYTES
    ):
        raise ValueError("p3 overlay geometry differs from held 32 MiB @ LBA 43008 contract")
    overlay_bytes = doc.get("overlay_bytes")
    if type(overlay_bytes) is not int or not (0 < overlay_bytes <= P3_EXPECTED_CAPACITY_BYTES):
        raise ValueError("p3 overlay_bytes out of bounds")
    if not SHA256_RE.fullmatch(str(doc.get("overlay_sha256", ""))):
        raise ValueError("invalid p3 overlay_sha256")
    for flag in (
        "reversible_backup_required",
        "fip_untouched",
        "gpt_untouched",
        "p1_kernel_fit_untouched",
    ):
        if doc.get(flag) is not True:
            raise ValueError(f"p3 overlay invariant {flag} must be true")
    forbidden = doc.get("forbidden_targets")
    if not isinstance(forbidden, list) or not P3_REQUIRED_FORBIDDEN_TARGETS.issubset(set(forbidden)):
        raise ValueError("p3 overlay manifest must explicitly forbid fip.bin, gpt.img, boot.emmc, and mmcblk0p1")
    return {
        "schema": P3_OVERLAY_SCHEMA,
        "board_target": target,
        "target_partition": "p3",
        "overlay_bytes": overlay_bytes,
        "overlay_sha256": doc["overlay_sha256"],
        "boot_chain_protected": True,
    }
