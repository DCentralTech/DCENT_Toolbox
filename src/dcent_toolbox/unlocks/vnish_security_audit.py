# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""VNish security audit — detect backdoors, devfee, phone-home, and kill switches.

Implements detection for all known VNish security findings:
  DCENT-2026-001: SSH backdoor (hardcoded authorized key for atlas@anthill.farm)
  DCENT-2026-002: DevFee pool redirector (non-disableable, ~1.2-2% actual)
  DCENT-2026-003: monitor-ipsig phone-home (IP/MAC exfiltration via UDP)
  DCENT-2026-004: Device blacklist kill switch (28-entry MD5 hash blacklist)
  DCENT-2026-005: Empty root password (no SSH password required)
  DCENT-2026-006: Binary obfuscation (cgminer/dashd ELF tampering, UPX pack)
  DCENT-2026-007: Hostname injection (CVE-2018-11220, stock Bitmain web UI)

Tarball-mode (no live miner) detectors operate on an extracted firmware
directory:
  DCENT-2026-008: VNish hotelfee.json devfee present
  DCENT-2026-009: VNish atlas SSH key in authorized_keys
  DCENT-2026-010: SECURE_BOOT_SET eFuse-burning blob (CRITICAL, no override)
  DCENT-2026-011: Hashcore universal SHA-512 root hash in /etc/shadow
  DCENT-2026-012: daemons:22322 unauthenticated RCE listener at boot (CRITICAL)
  DCENT-2026-013: Innosilicon DTU phone-home endpoint (39.104.179.132:20001)
  DCENT-2026-014: VNish dashd `--enable-factory-reset` argv (auth bypass)
  DCENT-2026-015: Stock Amlogic S21 unsigned (vulnerable to unlock packs) [INFO]

These findings apply to VNish firmware across all platforms (S9, S17, S19, S21).
Live detection requires SSH access to the miner; tarball-mode detection
takes a `pathlib.Path` to an extracted rootfs.

D-Central Technologies, 2026
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.transport.cgminer_api import cgminer_command


@dataclass
class SecurityFinding:
    """A single security finding."""
    id: str          # DCENT-2026-XXX
    severity: str    # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class AuditReport:
    """Complete security audit report for a miner."""
    ip: str
    firmware: str = ""
    findings: list[SecurityFinding] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "CRITICAL")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "HIGH")

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "firmware": self.firmware,
            "findings": [f.to_dict() for f in self.findings],
            "summary": {
                "total": len(self.findings),
                "critical": self.critical_count,
                "high": self.high_count,
            },
        }


# Known VNish SSH backdoor key fingerprint
VNISH_BACKDOOR_KEY_FRAGMENT = "atlas@anthill.farm"
VNISH_BACKDOOR_KEY_PREFIX = "ssh-rsa AAAA"


async def audit_miner(
    miner: Miner,
    password: str | None = None,
) -> AuditReport:
    """Run a complete security audit on a miner.

    Checks for all known vulnerabilities (DCENT-2026-001 through 007).
    Requires SSH access for most checks; some use HTTP/API.
    """
    report = AuditReport(ip=miner.ip, firmware=miner.firmware.value)

    # Authenticate via SSH
    user, pwd = None, None
    if miner.has_ssh:
        creds = get_credentials(miner.firmware, password=password)
        for u, p in creds:
            result = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
            if result and "OK" in result:
                user, pwd = u, p
                break

    # --- DCENT-2026-001: SSH Backdoor Key ---
    if user:
        await _check_ssh_backdoor(miner.ip, user, pwd, report)

    # --- DCENT-2026-002: DevFee Pool Redirector ---
    if miner.has_api:
        await _check_devfee(miner.ip, report)

    # --- DCENT-2026-003: Phone-Home Binary ---
    if user:
        await _check_phone_home(miner.ip, user, pwd, report)

    # --- DCENT-2026-004: Device Blacklist ---
    if user:
        await _check_blacklist(miner.ip, user, pwd, report)

    # --- DCENT-2026-005: Empty Root Password ---
    if user:
        await _check_empty_password(miner.ip, user, pwd, report)

    # --- DCENT-2026-006: Binary Obfuscation ---
    if user:
        await _check_obfuscation(miner.ip, user, pwd, report)

    # --- DCENT-2026-007: Hostname Injection (stock only) ---
    if miner.has_http and miner.firmware.value == "stock":
        await _check_hostname_injection(miner.ip, password or "root", report)

    return report


async def _check_ssh_backdoor(
    ip: str, user: str, pwd: str, report: AuditReport,
) -> None:
    """DCENT-2026-001: Check for hardcoded SSH authorized key."""
    output = await ssh_command(
        ip, user, pwd,
        "cat /root/.ssh/authorized_keys 2>/dev/null; "
        "cat /etc/dropbear/authorized_keys 2>/dev/null; "
        "cat /etc/factory/ssh.conf 2>/dev/null",
        timeout=5.0,
    )
    if not output:
        return

    if VNISH_BACKDOOR_KEY_FRAGMENT in output:
        report.findings.append(SecurityFinding(
            id="DCENT-2026-001",
            severity="CRITICAL",
            title="SSH Backdoor — Hardcoded VNish Key",
            description=(
                "VNish firmware contains a hardcoded SSH authorized key for "
                "'atlas@anthill.farm'. This provides unrestricted root SSH access "
                "to anyone with the corresponding private key (VNish developers)."
            ),
            evidence=f"Found '{VNISH_BACKDOOR_KEY_FRAGMENT}' in authorized_keys",
            remediation=(
                "Remove the backdoor key: "
                "echo '' > /root/.ssh/authorized_keys && "
                "echo '' > /etc/dropbear/authorized_keys"
            ),
        ))
    elif VNISH_BACKDOOR_KEY_PREFIX in output:
        report.findings.append(SecurityFinding(
            id="DCENT-2026-001",
            severity="HIGH",
            title="SSH Authorized Key Present — Unknown Origin",
            description="An SSH authorized key is present but does not match the known VNish backdoor.",
            evidence=output[:200],
            remediation="Review and remove if not intentionally placed.",
        ))


async def _check_devfee(ip: str, report: AuditReport) -> None:
    """DCENT-2026-002: Check for DevFee pool redirector."""
    data = await cgminer_command(ip, "pools")
    if not data:
        return

    pools = data.get("POOLS", [])
    devfee_pools = [p for p in pools if "DevFee" in str(p.get("URL", ""))]

    if devfee_pools:
        urls = [p.get("URL", "?") for p in devfee_pools]
        report.findings.append(SecurityFinding(
            id="DCENT-2026-002",
            severity="HIGH",
            title="DevFee Pool Redirector Active",
            description=(
                f"Found {len(devfee_pools)} DevFee pool(s). VNish redirects "
                "~1.2-2% of hashrate to developer pools (vs 0.3% claimed). "
                "This cannot be disabled through the VNish UI."
            ),
            evidence=f"DevFee pools: {', '.join(urls)}",
            remediation="Flash DCENT_OS (zero dev fee, open-source) to eliminate DevFee.",
        ))


async def _check_phone_home(
    ip: str, user: str, pwd: str, report: AuditReport,
) -> None:
    """DCENT-2026-003: Check for monitor-ipsig phone-home binary."""
    output = await ssh_command(
        ip, user, pwd,
        "ls -la /usr/bin/monitor-ipsig 2>/dev/null; "
        "pidof monitor-ipsig 2>/dev/null",
        timeout=5.0,
    )
    if not output:
        return

    if "monitor-ipsig" in output:
        is_running = "pidof" not in output or len(output.strip().split("\n")) > 1
        report.findings.append(SecurityFinding(
            id="DCENT-2026-003",
            severity="HIGH",
            title="Phone-Home Binary Detected (monitor-ipsig)",
            description=(
                "VNish's monitor-ipsig binary transmits miner IP, MAC address, "
                "and serial number via UDP to an external server (anthill.farm) "
                "without user consent. This is a privacy violation."
            ),
            evidence=output.strip(),
            remediation=(
                "Kill and disable: "
                "kill $(pidof monitor-ipsig) 2>/dev/null; "
                "chmod 000 /usr/bin/monitor-ipsig"
            ),
        ))


async def _check_blacklist(
    ip: str, user: str, pwd: str, report: AuditReport,
) -> None:
    """DCENT-2026-004: Check for device blacklist kill switch."""
    output = await ssh_command(
        ip, user, pwd,
        "cat /etc/blacklist 2>/dev/null | wc -l; "
        "cat /etc/blacklist 2>/dev/null | head -5",
        timeout=5.0,
    )
    if not output or output.strip() == "0":
        return

    lines = output.strip().split("\n")
    count = lines[0].strip() if lines else "0"

    if count.isdigit() and int(count) > 0:
        sample = "\n".join(lines[1:4]) if len(lines) > 1 else ""
        report.findings.append(SecurityFinding(
            id="DCENT-2026-004",
            severity="MEDIUM",
            title=f"Device Blacklist ({count} entries)",
            description=(
                "VNish maintains a blacklist of device MD5 hashes. If a miner's "
                "MAC/serial matches an entry, mining is disabled remotely. "
                "This is a vendor kill switch."
            ),
            evidence=f"{count} entries. Sample: {sample}",
            remediation="Remove blacklist: echo '' > /etc/blacklist",
        ))


async def _check_empty_password(
    ip: str, user: str, pwd: str, report: AuditReport,
) -> None:
    """DCENT-2026-005: Check for empty root password."""
    output = await ssh_command(
        ip, user, pwd,
        "grep '^root:' /etc/shadow 2>/dev/null",
        timeout=5.0,
    )
    if not output:
        return

    # Empty password: root::... or root:!:... (locked but no password set)
    shadow_line = output.strip().split("\n")[0]
    fields = shadow_line.split(":")
    if len(fields) >= 2:
        pwd_hash = fields[1]
        if pwd_hash in ("", "!", "!!", "*"):
            report.findings.append(SecurityFinding(
                id="DCENT-2026-005",
                severity="MEDIUM",
                title="Empty Root Password",
                description=(
                    "The root account has no password set. Anyone on the local "
                    "network can SSH in as root without authentication."
                ),
                evidence=f"Shadow entry: root:{pwd_hash}:...",
                remediation="Set a password: passwd root",
            ))


async def _check_obfuscation(
    ip: str, user: str, pwd: str, report: AuditReport,
) -> None:
    """DCENT-2026-006: Check for binary obfuscation."""
    output = await ssh_command(
        ip, user, pwd,
        "readelf -h /usr/bin/cgminer 2>&1 | grep -i 'section header' || echo 'no_readelf'; "
        "file /usr/bin/dashd 2>/dev/null",
        timeout=5.0,
    )
    if not output:
        return

    obfuscation_found = False
    evidence_parts = []

    if "0xffff" in output.lower() or "invalid" in output.lower():
        obfuscation_found = True
        evidence_parts.append("cgminer: destroyed ELF section headers")

    if "upx" in output.lower() or "UPX" in output:
        obfuscation_found = True
        evidence_parts.append("dashd: UPX packed binary")

    if obfuscation_found:
        report.findings.append(SecurityFinding(
            id="DCENT-2026-006",
            severity="LOW",
            title="Binary Obfuscation Detected",
            description=(
                "Mining binaries have obfuscated/packed ELF headers, preventing "
                "security auditing. This hides DevFee pool addresses and other "
                "hardcoded behavior from inspection."
            ),
            evidence="; ".join(evidence_parts),
            remediation="Flash open-source firmware for full auditability.",
        ))


async def _check_hostname_injection(
    ip: str, password: str, report: AuditReport,
) -> None:
    """DCENT-2026-007: Check if hostname injection is possible (stock firmware)."""
    from dcent_toolbox.unlocks.hostname_injection import check_vulnerable

    if await check_vulnerable(ip, password=password):
        report.findings.append(SecurityFinding(
            id="DCENT-2026-007",
            severity="CRITICAL",
            title="Hostname Command Injection (CVE-2018-11220)",
            description=(
                "The set_network_conf.cgi endpoint accepts unsanitized hostname "
                "input, allowing arbitrary command execution as root via the web "
                "interface. No SSH required — only HTTP access needed."
            ),
            evidence="GET /cgi-bin/get_network_info.cgi returned 200",
            remediation="Flash updated firmware or restrict web UI access.",
        ))


# ===========================================================================
# Tarball-mode detectors (DCENT-2026-008 .. 011)
# ---------------------------------------------------------------------------
# These run against an extracted firmware rootfs directory (pathlib.Path),
# NOT a live miner. Used by `dcent audit firmware` and (planned, W5-E)
# install-time preflight. Each detector appends zero or more findings to
# the supplied AuditReport; never raises on benign read errors.
# ===========================================================================

# DCENT-2026-010: full SHA256 of the eFuse-burning blob from VNish 2024
# unlock pack (Amlogic_S21/SECURE_BOOT_SET, exactly 1024 bytes). The
# memory rule and detector both treat the prefix as the canonical hash;
# the full digest is recorded here for forensic reference.
SECURE_BOOT_SET_SHA256_PREFIX = "c3b77476bfc640ed"
SECURE_BOOT_SET_SIZE_BYTES = 1024

# DCENT-2026-011: Hashcore Toolkit universal root hash. Memory rule
# records the prefix.
# Stored as a needle so /etc/shadow grep matches even when the trailing
# salt characters vary slightly across firmware revisions.
HASHCORE_ROOT_HASH_NEEDLE = "$6$4rQjfxJBpRYbzeys$uB1.ljOfEgY8"

# DCENT-2026-009: same string fragment used by the live SSH detector
# (VNISH_BACKDOOR_KEY_FRAGMENT above) — re-applied here against on-disk
# authorized_keys files inside the extracted rootfs.

# DCENT-2026-012: daemons:22322 unauthenticated RCE listener. The wave-3 RE
# confirmed this is
# an unauthenticated TCP listener with `recv → sprintf → system()` as root.
# We grep init scripts for the listener pattern + monitor-ipsig binary that
# spawns it. CRITICAL: "first bind window = miner→root one TCP write away".
DAEMONS_22322_INIT_NEEDLES = (
    "daemons",
    "monitor-ipsig",
    "22322",
)

# DCENT-2026-013: Innosilicon factory DTU phone-home endpoint per memory
# rule. Endpoint is hard-coded
# IP (Aliyun China). Filename `dtu.conf.def` is also a strong IOC.
INNOSILICON_DTU_NEEDLES = (
    b"39.104.179.132:20001",
    b"39.104.179.132",
    b"dtu.conf.def",
    b"dtu.innosilicon.com",
)

# DCENT-2026-014: VNish dashd `--enable-factory-reset` argv flag. When set,
# any operator (or unauthenticated reset_factory CGI hit) can wipe the unit
# back to vendor defaults, bypassing custom hardening. Operator-visible
# warning, not auto-block.
DASHD_FACTORY_RESET_NEEDLES = (
    "--enable-factory-reset",
    "-enable-factory-reset",
)

# DCENT-2026-015: stock Amlogic S21 firmware that is vulnerable to future
# unlock packs because the SECURE_BOOT eFuse hasn't been burned yet. This
# is a NEGATIVE detection — informational LOW. We trigger if filename
# strongly suggests a stock Amlogic S21 image AND the SECURE_BOOT_SET blob
# (DCENT-2026-010) is NOT in the tree. Severity is LOW because the firmware
# itself isn't malicious; the warning is "this artifact can be tampered by
# a future unlock pack against this same SoC family".
AMLOGIC_S21_FILENAME_HINTS = (
    "s21",
    "amlogic",
    "aml",
)


def audit_firmware_artifact(
    extracted_dir: Path,
    firmware_label: str = "firmware-artifact",
) -> AuditReport:
    """Run all tarball-mode detectors against an extracted firmware rootfs.

    `extracted_dir` is a `pathlib.Path` to a directory containing the
    extracted firmware tree (e.g. `/tmp/vnish-fw-abc123/`). The directory
    is read-only from this function's perspective; no files are written,
    no network calls are made, no live miner contact occurs.

    Returns an AuditReport with `ip="<firmware_artifact>"` and `firmware`
    set to the supplied label. Findings are appended in detector order
    (008 -> 009 -> 010 -> 011 -> 012 -> 013 -> 014 -> 015). Order is
    deterministic so downstream automation can rely on it.
    """
    report = AuditReport(ip="<firmware_artifact>", firmware=firmware_label)
    if not extracted_dir.exists() or not extracted_dir.is_dir():
        return report

    _firmware_check_hotelfee_devfee(extracted_dir, report)
    _firmware_check_atlas_ssh_key(extracted_dir, report)
    _firmware_check_secure_boot_set(extracted_dir, report)
    _firmware_check_hashcore_root_hash(extracted_dir, report)
    _firmware_check_daemons_22322(extracted_dir, report)
    _firmware_check_innosilicon_dtu(extracted_dir, report)
    _firmware_check_dashd_factory_reset(extracted_dir, report)
    _firmware_check_unsigned_amlogic_s21(extracted_dir, report)

    return report


def _firmware_check_hotelfee_devfee(
    extracted_dir: Path, report: AuditReport,
) -> None:
    """DCENT-2026-008: Tarball-time VNish hotelfee.json devfee detection.

     The dashd daemon
    time-multiplexes hotelfee work alongside operator pools so the devfee
    never appears in `cgminer api pools`. Static rootfs inspection is the
    only reliable way to catch it pre-install.
    """
    for hotelfee_path in extracted_dir.rglob("hotelfee.json"):
        # Tighten match to avoid stray hotelfee.json elsewhere in the
        # extraction tree (e.g. backup copies). Only flag the canonical
        # /etc/factory/ location.
        try:
            rel = hotelfee_path.relative_to(extracted_dir).as_posix()
        except ValueError:
            continue
        if "etc/factory/hotelfee.json" not in rel:
            continue
        try:
            text = hotelfee_path.read_text(encoding="utf-8", errors="replace")
            data = json.loads(text)
        except (json.JSONDecodeError, OSError):
            continue
        if not isinstance(data, dict):
            continue
        donation = data.get("donation")
        try:
            donation_pct = float(donation) if donation is not None else 0.0
        except (TypeError, ValueError):
            donation_pct = 0.0
        if donation_pct > 0:
            evidence = text[:500]
            report.findings.append(SecurityFinding(
                id="DCENT-2026-008",
                severity="HIGH",
                title=f"VNish hotelfee.json devfee {donation_pct}% present",
                description=(
                    f"VNish hotelfee.json found at {rel} with non-zero devfee "
                    f"{donation_pct}%. The dashd daemon time-multiplexes this "
                    f"work alongside operator pools so it never appears in "
                    f"`cgminer api pools`. Operator unknowingly pays "
                    f"{donation_pct}% to the vendor."
                ),
                evidence=evidence,
                remediation=(
                    "Remove /etc/factory/hotelfee.json before install (or set "
                    "donation to 0). Note the post-2022 0%->1%->5% devfee "
                    "escalation ladder."
                ),
            ))


def _firmware_check_atlas_ssh_key(
    extracted_dir: Path, report: AuditReport,
) -> None:
    """DCENT-2026-009: Tarball-time atlas@anthill.farm SSH key detection.

     The same string
    fragment used by the live detector (VNISH_BACKDOOR_KEY_FRAGMENT)
    is grepped across every authorized_keys file in the rootfs.
    """
    for keys_path in extracted_dir.rglob("authorized_keys"):
        try:
            text = keys_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if VNISH_BACKDOOR_KEY_FRAGMENT not in text:
            continue
        try:
            rel = keys_path.relative_to(extracted_dir).as_posix()
        except ValueError:
            rel = str(keys_path)
        report.findings.append(SecurityFinding(
            id="DCENT-2026-009",
            severity="HIGH",
            title="VNish atlas SSH key in authorized_keys",
            description=(
                f"Found the VNish hardcoded SSH authorized key fragment "
                f"'{VNISH_BACKDOOR_KEY_FRAGMENT}' inside the firmware "
                f"artifact at {rel}. This key gives unrestricted root SSH "
                f"to anyone holding the corresponding private key (VNish "
                f"vendor IOC across all platforms — S9, S17, S19, S21)."
            ),
            evidence=text[:500],
            remediation=(
                "Remove the atlas@anthill.farm public key from "
                "/root/.ssh/authorized_keys (and any other authorized_keys "
                "file in the rootfs) before installing this firmware."
            ),
        ))


def _firmware_check_secure_boot_set(
    extracted_dir: Path, report: AuditReport,
) -> None:
    """DCENT-2026-010 (CRITICAL, no override): Permanent-brick eFuse blob.

     The SECURE_BOOT_SET
    blob shipped in vnish.farm "unlock" packs flips the Amlogic A113D
    SECURE_BOOT eFuse irreversibly. We hash-blocklist by 1024-byte size
    and SHA256 prefix `c3b77476bfc640ed`. There is no override flag —
    eFuse damage is unrecoverable.
    """
    for blob_path in extracted_dir.rglob("SECURE_BOOT_SET"):
        try:
            data = blob_path.read_bytes()
        except OSError:
            continue
        if len(data) != SECURE_BOOT_SET_SIZE_BYTES:
            # Wrong size — don't false-alarm on unrelated files that happen
            # to share the name. Memory rule pins both size and SHA prefix.
            continue
        sha = hashlib.sha256(data).hexdigest()
        if not sha.startswith(SECURE_BOOT_SET_SHA256_PREFIX):
            continue
        try:
            rel = blob_path.relative_to(extracted_dir).as_posix()
        except ValueError:
            rel = str(blob_path)
        report.findings.append(SecurityFinding(
            id="DCENT-2026-010",
            severity="CRITICAL",
            title="SECURE_BOOT_SET eFuse-burning blob (PERMANENT BRICK)",
            description=(
                f"1024-byte blob with SHA256 prefix "
                f"'{SECURE_BOOT_SET_SHA256_PREFIX}' detected at {rel}. This "
                f"matches the Amlogic S21 eFuse-burning payload from VNish "
                f"2024 unlock packs. Installing this firmware will "
                f"irreversibly flip the A113D SECURE_BOOT eFuse — the "
                f"device will only accept Bitmain-signed images forever. "
                f"**NO OVERRIDE FLAG.**"
            ),
            evidence=f"Found at {rel}, SHA256={sha}, size={len(data)}",
            remediation=(
                "DO NOT INSTALL. Discard this firmware tarball. The eFuse "
                "damage caused by this blob is unrecoverable; even physical "
                "ICSP cannot restore the SoC."
            ),
        ))


def _firmware_check_hashcore_root_hash(
    extracted_dir: Path, report: AuditReport,
) -> None:
    """DCENT-2026-011: Hashcore universal SHA-512 root hash in /etc/shadow.

     The
    Hashcore Toolkit injects a hardcoded sha512 root hash into /etc/shadow
    via the daemons:22322 RCE. Every unit it touched shares the same
    credential — a universal master password.
    """
    for shadow_path in extracted_dir.rglob("shadow"):
        # Only the canonical /etc/shadow location matters; skip e.g.
        # `/usr/share/man/.../shadow.5.gz`.
        try:
            rel = shadow_path.relative_to(extracted_dir).as_posix()
        except ValueError:
            continue
        if not rel.endswith("etc/shadow"):
            continue
        try:
            text = shadow_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if HASHCORE_ROOT_HASH_NEEDLE not in text:
            continue
        # Pull just the root: line for evidence so we don't dump every
        # account hash to stdout.
        evidence_line = ""
        for line in text.splitlines():
            if line.startswith("root:") and HASHCORE_ROOT_HASH_NEEDLE in line:
                evidence_line = line
                break
        report.findings.append(SecurityFinding(
            id="DCENT-2026-011",
            severity="HIGH",
            title="Hashcore SHA-512 universal root hash in /etc/shadow",
            description=(
                f"Found the Hashcore Toolkit universal SHA-512 root hash "
                f"prefix at {rel}. This hash was injected via the "
                f"daemons:22322 RCE on every miner the Hashcore Toolkit "
                f"touched, so the same master credential opens every "
                f"affected unit until /etc/shadow is regenerated."
            ),
            evidence=evidence_line[:500] if evidence_line else "(prefix matched in /etc/shadow)",
            remediation=(
                "Reset the root password before deploying (e.g. `passwd "
                "root` or rebuild /etc/shadow from a clean rootfs)."
            ),
        ))


# ===========================================================================
# Tarball-mode detectors (W5-E extension: DCENT-2026-012 .. 015)
# ===========================================================================


def _iter_init_script_paths(extracted_dir: Path):
    """Yield candidate init-script paths inside `extracted_dir`.

    Covers BusyBox-style `/etc/init.d/S*` symlinks, classic `/etc/rcS`
    and `/etc/inittab`, plus systemd `/etc/systemd/system/*.service` and
    `/lib/systemd/system/*.service` units. Paths that don't exist in the
    given tree are silently skipped.
    """
    rel_globs = (
        "etc/init.d/S*",
        "etc/init.d/rc*",
        "etc/rcS",
        "etc/rc.local",
        "etc/inittab",
        "etc/systemd/system/*.service",
        "lib/systemd/system/*.service",
    )
    seen: set[Path] = set()
    for pattern in rel_globs:
        for candidate in extracted_dir.glob(pattern):
            if candidate.is_file() and candidate not in seen:
                seen.add(candidate)
                yield candidate


def _iter_binary_search_paths(extracted_dir: Path):
    """Yield candidate binary paths for string-grep IOC scanning.

    Restricts to `usr/bin/`, `usr/sbin/`, `bin/`, `sbin/` to keep the
    scan bounded. Returns regular files only; does not follow symlinks
    out of the rootfs.
    """
    rel_dirs = ("usr/bin", "usr/sbin", "bin", "sbin")
    for rel in rel_dirs:
        sub = extracted_dir / rel
        if not sub.is_dir():
            continue
        for candidate in sub.iterdir():
            try:
                if candidate.is_file() and not candidate.is_symlink():
                    yield candidate
            except OSError:
                continue


def _firmware_check_daemons_22322(
    extracted_dir: Path, report: AuditReport,
) -> None:
    """DCENT-2026-012 (CRITICAL): daemons:22322 unauthenticated RCE listener.

     The wave-3 RE
    confirmed the stock Bitmain BB `daemons` binary has
    `recv → sprintf → system()` as root on TCP 127.0.0.1:22322 (or 0.0.0.0
    when init wires the listener at boot). Any init script that spawns
    `daemons`, `monitor-ipsig`, or references port `22322` materially
    activates the universal RCE channel that the Hashcore Toolkit weaponized
    (see DCENT-2026-011). CRITICAL because triggering it requires only one
    TCP write from anyone who can reach the bind address.
    """
    matched_paths: list[tuple[str, str]] = []
    for path in _iter_init_script_paths(extracted_dir):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for needle in DAEMONS_22322_INIT_NEEDLES:
            if needle in text:
                try:
                    rel = path.relative_to(extracted_dir).as_posix()
                except ValueError:
                    rel = str(path)
                matched_paths.append((rel, needle))
                break
    if not matched_paths:
        return
    # Build evidence excerpt — first matched script + needle pairing.
    rel0, needle0 = matched_paths[0]
    summary = "; ".join(f"{rel}: {needle}" for rel, needle in matched_paths[:5])
    report.findings.append(SecurityFinding(
        id="DCENT-2026-012",
        severity="CRITICAL",
        title="daemons:22322 unauthenticated RCE listener wired at boot",
        description=(
            f"Init scripts inside the firmware artifact spawn the "
            f"`daemons`/`monitor-ipsig` listener associated with TCP port "
            f"22322. The wave-3 RE proved this listener has a "
            f"`recv → sprintf → system()` chain executing as root with no "
            f"authentication. First match: {rel0} (needle: '{needle0}'). "
            f"Anyone who can reach the bind address can run arbitrary "
            f"shell commands as root on the miner, and this is the same "
            f"channel the Hashcore Toolkit used to inject the universal "
            f"SHA-512 root hash (DCENT-2026-011)."
        ),
        evidence=summary,
        remediation=(
            "Remove the daemons/monitor-ipsig listener from init before "
            "install. If the firmware is otherwise required, bind 22322 "
            "to 127.0.0.1 only and gate it behind an authenticated "
            "wrapper. Long term: replace with a clean rootfs that does "
            "not ship the listener."
        ),
    ))


def _firmware_check_innosilicon_dtu(
    extracted_dir: Path, report: AuditReport,
) -> None:
    """DCENT-2026-013 (MEDIUM): Innosilicon factory DTU phone-home endpoint.

     Innosilicon
    factory firmware ships a `dtu` daemon configured to phone home to
    `39.104.179.132:20001` (Aliyun China). The daemon ships disabled by
    default, but the endpoint string is baked into the binary and
    `/etc/dtu.conf.def` ships with the rootfs. MEDIUM because operator
    can still re-enable the daemon at runtime even if the install path
    masks it.
    """
    matches: list[tuple[str, str]] = []

    # 1. Filename heuristic — dtu.conf.def is a strong IOC by itself.
    for conf in extracted_dir.rglob("dtu.conf.def"):
        try:
            rel = conf.relative_to(extracted_dir).as_posix()
        except ValueError:
            rel = str(conf)
        matches.append((rel, "dtu.conf.def"))

    # 2. Binary-string scan across init scripts + binaries.
    candidate_paths: list[Path] = list(_iter_init_script_paths(extracted_dir))
    candidate_paths.extend(_iter_binary_search_paths(extracted_dir))
    # Include named miner binaries explicitly (they may not live under bin/).
    for explicit in ("bmminer", "cgminer", "dtu", "single-board-test"):
        candidate_paths.extend(extracted_dir.rglob(explicit))

    seen: set[Path] = set()
    for path in candidate_paths:
        if path in seen:
            continue
        seen.add(path)
        try:
            if not path.is_file():
                continue
            data = path.read_bytes()
        except OSError:
            continue
        for needle in INNOSILICON_DTU_NEEDLES:
            if needle in data:
                try:
                    rel = path.relative_to(extracted_dir).as_posix()
                except ValueError:
                    rel = str(path)
                matches.append((rel, needle.decode("utf-8", errors="replace")))
                break

    if not matches:
        return
    summary = "; ".join(f"{rel}: {needle}" for rel, needle in matches[:5])
    report.findings.append(SecurityFinding(
        id="DCENT-2026-013",
        severity="MEDIUM",
        title="Innosilicon DTU phone-home endpoint baked into firmware",
        description=(
            "The Innosilicon factory `dtu` cloud-telemetry endpoint "
            "(`39.104.179.132:20001`, Aliyun China) is referenced inside "
            "this firmware artifact. The daemon ships disabled by default, "
            "but the endpoint string and `dtu.conf.def` config are baked "
            "into the rootfs, so a single config change re-enables vendor "
            "phone-home. DCENT_OS Innosilicon ports MUST exclude this "
            "endpoint and the `dtu` daemon entirely."
        ),
        evidence=summary,
        remediation=(
            "Remove `dtu`, `dtu.conf.def`, and any wrapper init script "
            "before install. Alternatively flag the install for operator "
            "review and require the operator acknowledge the phone-home "
            "risk via `--accept-vendor-warnings`."
        ),
    ))


def _firmware_check_dashd_factory_reset(
    extracted_dir: Path, report: AuditReport,
) -> None:
    """DCENT-2026-014 (MEDIUM): VNish dashd `--enable-factory-reset` argv.

    The flag instructs VNish's dashd to expose a no-auth factory-reset
    endpoint on its REST API. Any operator (or unauthenticated network
    caller, depending on bind address) can then wipe the unit back to
    vendor defaults — undoing custom hardening, removing operator pool
    config, and re-enabling DevFee. MEDIUM operator-visible warning, not
    auto-block: legitimate lab/dev rootfs sometimes ship the flag, but
    production install should not.
    """
    matched_paths: list[tuple[str, str]] = []

    candidate_paths: list[Path] = list(_iter_init_script_paths(extracted_dir))
    candidate_paths.extend(_iter_binary_search_paths(extracted_dir))
    # `dashd` itself is the most likely binary to reference the flag.
    for explicit in ("dashd",):
        candidate_paths.extend(extracted_dir.rglob(explicit))

    seen: set[Path] = set()
    for path in candidate_paths:
        if path in seen:
            continue
        seen.add(path)
        try:
            if not path.is_file():
                continue
            data = path.read_bytes()
        except OSError:
            continue
        for needle in DASHD_FACTORY_RESET_NEEDLES:
            needle_bytes = needle.encode("utf-8")
            if needle_bytes in data:
                try:
                    rel = path.relative_to(extracted_dir).as_posix()
                except ValueError:
                    rel = str(path)
                matched_paths.append((rel, needle))
                break
    if not matched_paths:
        return
    summary = "; ".join(f"{rel}: {needle}" for rel, needle in matched_paths[:5])
    report.findings.append(SecurityFinding(
        id="DCENT-2026-014",
        severity="MEDIUM",
        title="VNish dashd `--enable-factory-reset` argv signature present",
        description=(
            "The `--enable-factory-reset` argv flag is referenced in the "
            "firmware artifact. When dashd is launched with this flag, "
            "the no-auth factory-reset REST endpoint is exposed; any caller "
            "with reachability can wipe operator configuration, hardening, "
            "and pool settings back to vendor defaults. This undoes "
            "DCENT_axe/DCENT_OS hardening on each reset and re-enables "
            "vendor DevFee."
        ),
        evidence=summary,
        remediation=(
            "Remove the `--enable-factory-reset` flag from the dashd "
            "init script and any wrappers before install. If the flag is "
            "needed for lab/dev workflows, accept the risk explicitly via "
            "`--accept-vendor-warnings`."
        ),
    ))


def _firmware_check_unsigned_amlogic_s21(
    extracted_dir: Path, report: AuditReport,
) -> None:
    """DCENT-2026-015 (LOW, informational): unsigned Amlogic S21 firmware.

    Negative detection: flag if filename heuristics suggest a stock
    Amlogic S21 image AND the SECURE_BOOT_SET blob (DCENT-2026-010) is
    NOT present in the tree. This is purely informational — the firmware
    itself is not malicious, but it is vulnerable to future unlock packs
    that can flip the SECURE_BOOT eFuse permanently (memory rule
    ). Severity LOW; never blocks
    install.
    """
    # Heuristic 1: filename hints from the directory name (or its
    # parent if extracted_dir is a temp dir).
    name_lower = extracted_dir.name.lower()
    parents = " ".join(p.name.lower() for p in extracted_dir.parents)
    candidate_names = name_lower + " " + parents
    looks_like_s21 = "s21" in candidate_names and (
        "amlogic" in candidate_names or "aml" in candidate_names
    )
    if not looks_like_s21:
        # Heuristic 2: filenames inside the tree. Look for any path
        # containing both "s21" and "aml"/"amlogic" tokens.
        for child in extracted_dir.rglob("*"):
            if not child.is_file():
                continue
            try:
                rel = child.relative_to(extracted_dir).as_posix().lower()
            except ValueError:
                continue
            if "s21" in rel and ("aml" in rel or "amlogic" in rel):
                looks_like_s21 = True
                break

    if not looks_like_s21:
        return

    # Did DCENT-2026-010 fire on this same tree? If the SECURE_BOOT_SET
    # blob is present we don't double-flag — DCENT-2026-010 already made
    # the operator acutely aware. DCENT-2026-015 is the *missing*-eFuse
    # informational message.
    has_secure_boot_set = any(
        f.id == "DCENT-2026-010" for f in report.findings
    )
    if has_secure_boot_set:
        return

    report.findings.append(SecurityFinding(
        id="DCENT-2026-015",
        severity="LOW",
        title="Stock Amlogic S21 firmware without SECURE_BOOT eFuse evidence",
        description=(
            "This firmware artifact looks like a stock Amlogic S21 image "
            "(filename heuristics matched `s21` + `amlogic`/`aml`) and the "
            "SECURE_BOOT_SET eFuse-burning blob is NOT present. Informational "
            "only: stock Amlogic S21 SoCs whose SECURE_BOOT eFuse is not yet "
            "burned remain vulnerable to future vnish.farm 'unlock' packs "
            "that flip the eFuse permanently — see advisory DCENT-2026-010. "
            "Installing this firmware is fine; just be aware the SoC family "
            "is tamperable until the operator chooses to burn the eFuse "
            "deliberately (which is itself an irreversible action)."
        ),
        evidence=f"extracted_dir={extracted_dir.name}; SECURE_BOOT_SET=absent",
        remediation=(
            "No action required. Keep recovery media. If you intend to "
            "deploy long-term, evaluate whether locking the SoC to a "
            "specific signing authority (Bitmain or D-Central) is worth "
            "the irreversible eFuse burn."
        ),
    ))
