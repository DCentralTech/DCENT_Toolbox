# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-stock-label unlock strategy dispatcher — DCENT's own architecture.

Reference-installer parity implementation (Wave 2 of the OTA roadmap): one front door
that maps an observed Bitmain **stock firmware label** to the unlock
strategy DCENT can run — mirroring the per-label dispatch pattern confirmed in the held
third-party installer RE corpus, built entirely from our own
capabilities.

Honesty contract:

* **Fail-closed.** An unknown label never falls through to a generic
  strategy; it dispatches to ``no_strategy`` with the observation the
  registry needs next.
* **Statuses, not promises.** ``ready`` strategies map to real existing
  toolbox executors (plan-first, ``--yes``-gated downstream). ``re_pending``
  labels are proven exploitable by a third party (per-label exploit
  modules / race exploit) but DCENT's own payload is not built — they are engineering
  targets, never surfaced as runnable. ``operator_gated`` strategies are
  performed by the operator in the vendor's own UI — the toolbox plans
  and verifies the result, never drives the stock push itself.
  ``blocked`` lanes state the rail shift.
* **Offline and plan-only.** This module never contacts a miner; live label
  probing lives in :mod:`dcent_toolbox.cli.commands.stock_unlock`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Any


STRATEGY_SCHEMA_VERSION = 1

# Lock-window boundaries (shared truth with locked_install.amlogic_otg_unlock;
# restated here so the dispatcher is self-contained and testable offline).
AMLOGIC_LOCK_START = date(2024, 3, 1)
AMLOGIC_USB_BLOCK_START = date(2025, 9, 1)
ZYNQ_WEB_LOCK_START = date(2019, 7, 1)
ZYNQ_RUNME_EXACT = date(2019, 7, 31)

FAMILY_AML = "amlogic"
FAMILY_XIL = "zynq"
FAMILY_BB = "beaglebone"
FAMILY_CV = "cvitek"
KNOWN_FAMILIES = frozenset({FAMILY_AML, FAMILY_XIL, FAMILY_BB, FAMILY_CV})

STATUS_READY = "ready"
STATUS_RE_PENDING = "re_pending"
STATUS_OPERATOR_GATED = "operator_gated"
STATUS_BLOCKED = "blocked"
STATUS_NO_STRATEGY = "no_strategy"

# Bitmain current-gen stock labels confirmed exploitable by third-party (RE corpus
# 2026-08-14) — FR-<ver>(<yymmdd>[-model]). DCENT payload: not built.
_THIRD_PARTY_PROVEN_LABELS: dict[str, str] = {
    "FR-1.12": "per-label module (251009)",
    "FR-1.76": "per-label module (251015)",
    "FR-1.104": "per-label module (251202)",
    "FR-1.28": "race exploit (S19k Pro)",
}

_LABEL_RE = re.compile(
    r"FR-(?P<ver>\d+\.\d+)(?:\s*\(\s*(?P<date>\d{6})(?P<rest>[^)]*)\))?",
    re.IGNORECASE,
)
_ISO_DATE_RE = re.compile(r"(20\d{2})-(\d{2})-(\d{2})")


@dataclass(frozen=True)
class StockLabel:
    """A parsed Bitmain stock firmware label."""

    raw: str
    fr_version: str  # "FR-1.76" normalised, "" when absent
    build_date: date | None  # from yymmdd in the label, or an ISO date
    model_tag: str  # e.g. "S21-Pro+" when the label carries one

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw": self.raw,
            "fr_version": self.fr_version,
            "build_date": self.build_date.isoformat() if self.build_date else "",
            "model_tag": self.model_tag,
        }


def parse_stock_label(raw: str) -> StockLabel:
    """Parse a stock firmware version string into a dispatch key.

    Accepts current-gen labels like ``FR-1.76(251015-S5ff)`` /
    ``FR-1.39(260318-S21-Pro+)`` and falls back to any ISO date in the
    string (older stock reports dates without an FR tag).
    """

    text = (raw or "").strip()
    if not text:
        raise ValueError("empty stock firmware label")
    fr_version = ""
    build: date | None = None
    model_tag = ""
    match = _LABEL_RE.search(text)
    if match:
        fr_version = f"FR-{match.group('ver')}"
        yymmdd = match.group("date")
        if yymmdd:
            yy, mm, dd = int(yymmdd[:2]), int(yymmdd[2:4]), int(yymmdd[4:6])
            build = date(2000 + yy, mm, dd)
        model_tag = (match.group("rest") or "").strip(" -")
        # Strip third-party-style hash tails like "S5ff" — keep model words only
        # (a tail is S + >=3 hex chars, so real model words like "S21" or
        # "S19k" survive).
        words = [w for w in re.split(r"[-_\s]+", model_tag) if w]
        keep = []
        for word in words:
            if re.fullmatch(r"S[0-9a-fA-F]{3,}", word):
                break
            keep.append(word)
        model_tag = "-".join(keep)
    if build is None:
        iso = _ISO_DATE_RE.search(text)
        if iso:
            build = date(int(iso.group(1)), int(iso.group(2)), int(iso.group(3)))
    return StockLabel(raw=text, fr_version=fr_version, build_date=build, model_tag=model_tag)


@dataclass(frozen=True)
class UnlockStrategy:
    strategy_id: str
    families: tuple[str, ...]
    status: str
    summary: str
    plan_command: str
    gates: str = ""
    evidence: str = ""
    applies_when: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "strategy_id": self.strategy_id,
            "families": list(self.families),
            "status": self.status,
            "summary": self.summary,
            "plan_command": self.plan_command,
            "gates": self.gates,
            "evidence": self.evidence,
            "applies_when": self.applies_when,
            "authorizes_execution": False,
            "device_contact": "none",
        }


def _strategies() -> tuple[UnlockStrategy, ...]:
    return (
        UnlockStrategy(
            strategy_id="zynq-prejul2019-cgi-overwrite",
            families=(FAMILY_XIL,),
            status=STATUS_READY,
            summary="Pre-July-2019 Zynq stock: CGI-overwrite signature bypass + SSH enabler.",
            plan_command="dcent unlock <ip> --plan --method pre-july",
            gates="Execution needs an explicit --method plus --yes downstream.",
            evidence="live-proven class (sig_bypass_matrix PRE_JUL_2019)",
        ),
        UnlockStrategy(
            strategy_id="zynq-jul312019-runme-patcher",
            families=(FAMILY_XIL,),
            status=STATUS_READY,
            summary="Exact Jul-31-2019 Zynq stock: runme.sh patcher (Unlocker2-derived).",
            plan_command="dcent unlock <ip> --plan --method july2019",
            gates="Exact-build only; other Jul-2019 builds are UNKNOWN_NEEDS_HARDWARE.",
            evidence="PROVEN BYPASSABLE (2026-06-02 investigation)",
        ),
        UnlockStrategy(
            strategy_id="zynq-postjul2019-sd-rail",
            families=(FAMILY_XIL,),
            status=STATUS_BLOCKED,
            summary=(
                "Post-Jul-2019 Zynq stock has NO web strategy; the rail "
                "shifts to SD boot (RSA eFuse unburned) or the U-Boot UART "
                "console."
            ),
            plan_command="dcent sdcard matrix",
            evidence="sig_bypass POST_JUL_2019 = NOT_BYPASSABLE; rail table row 9",
            applies_when="web strategies above did not match",
        ),
        UnlockStrategy(
            strategy_id="bb-22322-root-privesc",
            families=(FAMILY_BB,),
            status=STATUS_READY,
            summary=(
                "BeagleBone (AM335x) stock — SSH ships ON as miner (uid "
                "1000, /bin/sh, sha512 hash in shadow; dropbear runs -w "
                "and root's shadow is locked, so root login is refused) "
                "and root comes from the tcp/22322 listener privesc. "
                "APPLY RAIL NOW FULLY DECODED from held plaintext stock "
                "(2026-08-15, sd2nand-BBCtrl 20210622): the board is "
                "stock BeagleBone Black class AM335x (dtb root "
                "ti,am335x-bone / ti,am33xx, slot A335BNLT "
                "'Bone-LT-eMMC-2G', model 'TI AM335x BeagleBone'; Linux "
                "3.8.13+ @0x80008000; U-Boot 2013.04; the BMU 'BOOT.bin' "
                "is the uImage-wrapped u-boot proper, load 0x80800000). "
                "The stock BMU (header label 'S19j-P', 6 components, "
                "exact-size parse) applies LIVE and DIRECT: upgrade.cgi "
                "(root CGI) -> `/usr/sbin/daemonc $file` -> "
                "update-daemon (7,240 B, update-daemon.c, argv[0] "
                "dispatch; `daemons` = TCP server 127.0.0.1:22322 that "
                "recv()s and system()s AS ROOT — 'Come On WUHAN', 'Shell "
                "Exec Successfully!') -> `/usr/sbin/updateporc.sh` runs "
                "`FileParser -s S19` (the label arg is hardcoded 'S19' "
                "while the BMU header carries 'S19j-P' — prefix-or-"
                "ignored semantics, no embedded type table in the "
                "16,020-B build) and then writes NAND IMMEDIATELY — no "
                "staging volume, no marker, no update-ramdisk two-stage "
                "unlike XIL: mtd4 u-boot, mtd6 fdt, mtd7 kernel, mtd8 "
                "root, mtd10 sigImage @0x0 + backup @0x100000; success "
                "-> `echo 2 > /tmp/miner_act` -> S52miner_act does sleep "
                "3 + reboot. Same CRL-aware openssl chain as XIL "
                "(bitmain.pub -> miner.pem.sig -> miner.pem -> every "
                "component sig; crl.tar.gz and miner.btm.tar.gz verified "
                "by the ROOT key; makeSigImg rebuilds sigImage with 0xFF "
                "separators + 7kreserve). Full NAND map from the dtb "
                "(128 MiB): mtd0-3 spl x4 @0x0/0x20000/0x40000/0x60000, "
                "mtd4 u-boot @0x80000 (1.75 MiB), mtd5 bootenv "
                "@0x240000, mtd6 fdt @0x260000, mtd7 kernel @0x280000 "
                "(5 MiB), mtd8 root @0x800000 (20 MiB, gz cpio RAM "
                "rootfs — volatile /, same persistence class as XIL/CV), "
                "mtd9 config, mtd10 sig, mtd11 nvdata (96 MiB). /config "
                "= jffs2 mtd9 and /var/log/miner = jffs2 mtd11 (the "
                "ubifs path in S37 is commented dead code). SD recovery: "
                "uEnv.txt boots kernel+initrd+dtb from mmc p1 and the "
                "ramdisk S37 runs the SAME updateporc.sh on /mnt/mmc/bin/"
                "update.bmu after clear_config (keeps only /config/mac)."
            ),
            plan_command="dcent install <ip> --auto-unlock --dry-run",
            gates=(
                "Operator-gated (--yes + confirm); install never proceeds "
                "non-root. The signed-BMU lane is CLOSED BY KEY: BB's "
                "/etc/bitmain.pub (sha256 bba5d1c4...) is a DIFFERENT "
                "root key from XIL's (00b72c28...) — per-board-family "
                "roots; the chain verified end-to-end on held bytes "
                "(root -> pem -> all 6 components), so acceptance needs "
                "Bitmain's BB-family private key. Because the BB apply "
                "writes live mtd4/6/7/8/10 directly, an interrupted OTA "
                "has NO on-board fallback (SD reflash is the recovery) — "
                "DCENT first install rides the stock 22322 foothold for "
                "root, then writes the same slots with our own image."
            ),
            evidence=(
                "bitmain_bb_access.py IOC DCENT-2026-012; held "
                "antminer-stock/s19jpro stock-20210622 sd2nand-BBCtrl: "
                "bin/update.bmu parsed with our own bmu/parser ('S19j-P' "
                "header, exact size), components + sigs extracted, chain "
                "VERIFIED with openssl against the extracted /etc/"
                "bitmain.pub; live rootfs + update ramdisk (gz cpio) "
                "extracted: upgrade.cgi, updateporc.sh (live + ramdisk "
                "copies differ by two cosmetic $res checks), FileParser "
                "strings (RSA_verify + SHA256 only), update-daemon "
                "strings (22322, 'Come On WUHAN'), S37bitmainer_setup, "
                "S52miner_act, S67update-daemon, shadow/passwd"
            ),
            applies_when="BeagleBone/AM335x control board stock firmware",
        ),
        UnlockStrategy(
            strategy_id="aml-prelock-direct",
            families=(FAMILY_AML,),
            status=STATUS_READY,
            summary="Pre-Mar-2024 Amlogic stock is not locked — no unlock needed.",
            plan_command="dcent amlogic-unlock <ip> --plan",
            evidence="AMLOGIC_LOCK_START boundary (amlogic_otg_unlock)",
        ),
        UnlockStrategy(
            strategy_id="aml-locked-otg-downgrade",
            families=(FAMILY_AML,),
            status=STATUS_READY,
            summary=(
                "Mar-2024..Aug-2025 locked Amlogic stock: assisted USB-OTG "
                "downgrade to a pre-lock signed image, then install."
            ),
            plan_command="dcent amlogic-unlock <ip> --plan",
            gates="--live-burn + --yes; model-matched pre-lock image is a hard anti-brick gate.",
            evidence="amlogic_otg_unlock UNLOCKABLE_OTG window",
        ),
        UnlockStrategy(
            strategy_id="aml-official-upgrade-escape",
            families=(FAMILY_AML,),
            status=STATUS_OPERATOR_GATED,
            summary=(
                "Escape the locked window without OTG hardware: apply a "
                "Bitmain-OFFICIAL signed stock upgrade through the vendor's "
                "own web UI. The firmware lock only ever blocked third-party "
                "uploads, so an official signed upgrade always installs; a "
                "locked-era unit upgraded to a current-gen (post-Sept-2025) "
                "build lands in the per-label installable generation. The "
                "operator performs the upgrade — the toolbox never drives a "
                "stock push; re-probe the label afterwards and re-dispatch."
            ),
            plan_command="dcent stock-unlock probe <ip>",
            gates=(
                "Vendor-documented escape ('upgrade to a later stock "
                "firmware version first'); per-build exceptions exist, so "
                "the post-upgrade label must be re-probed and re-dispatched "
                "before any install claim. A DCENT install can follow only "
                "once DCENT's own per-label lane ships."
            ),
            evidence=(
                "vendor compatibility/FAQ guidance for the locked middle "
                "window; advisor AML ladder 'official-upgrade escape' step"
            ),
            applies_when=(
                "locked Amlogic stock that still accepts Bitmain-official "
                "signed upgrades (the no-OTG alternative to the downgrade, "
                "or the exit for a current-gen label outside the proven set)"
            ),
        ),
        UnlockStrategy(
            strategy_id="aml-current-gen-per-label",
            families=(FAMILY_AML,),
            status=STATUS_RE_PENDING,
            summary=(
                "Sept-2025+ Amlogic stock: per-label exploit required "
                "(third-party-proven for FR-1.12/251009-S, FR-1.76/251015-S, "
                "FR-1.104/251202-, and the FR-1.28 'augustus' race). Vector "
                "class decoded 2026-08-14: crafted Bitmain BMU container "
                "(per parser generation) uploaded as update.bmu to the "
                "stock upgrade CGI. BYTE-LEVEL MECHANISM DECODED "
                "2026-08-15 (Ghidra decompile of the held installer's "
                "builder FUN_01776760/FUN_01776ad0): the payload is a "
                "tar.gz carrying ABSOLUTE-TARGET SYMLINKS 'etc'→'/etc' "
                "and 'www'→'/www' followed by file entries etc/"
                "bitmain-adv.pub, etc/sudoers, www/pages/cgi-bin/"
                "shell.cgi that resolve THROUGH the symlinks onto the "
                "live rootfs — the stock-side extractor follows absolute "
                "symlinks, and the fixed-filename defenses are bypassed "
                "because the FILE names look benign while the symlinks "
                "carry the redirect (the 'append symlink' step-named "
                "open is CLOSED). Build sequence (step table + "
                "decompile): RSA key gen → public key PEM → append "
                "symlink (etc,www) → append file → tar into_inner → "
                "gz finish → 'build BMU A' / 'build BMU B v2' (the two "
                "container-format generations, selected per stock "
                "parser generation) → authenticated multipart POST of "
                "update.bmu to /cgi-bin/upgrade.cgi; the runtime-"
                "generated RSA pubkey is planted as the stock "
                "verification-key file etc/bitmain-adv.pub (augustus: "
                "keypair generated → upload → poll shell.cgi). The "
                "delivered envelope is a '{type:root}' marker + tar.gz "
                "— the current-gen stock deputy consumes {type:...} "
                "command envelopes ('daemonc' itself never occurs in "
                "the installer: stock-side only). Deputy map: "
                "DaemonConfused primary, eclipse fallback, the 'updatem' "
                "stock helper ('making updatem executable' / 'cleaning "
                "updatem'), then sudoers miner+www-data NOPASSWD + "
                "shell.cgi executed by the stock httpd as root + "
                "dropbear restarted WITHOUT -w. STOCK-SIDE GATE "
                "(named): the held AML stock corpus is ENCRYPTED AT "
                "REST — the 20221226 merge AMLCtrl inner is an "
                "ANDROID! boot image whose kernel AND ramdisk are "
                "high-entropy (and the zynq initramfs extraction is a "
                "735-byte stub), so no plaintext apply-side parser is "
                "held and the BMU A/B v2 byte layouts + the extractor's "
                "exact tar context CANNOT be desk-verified from held "
                "stock (matches the S19k lane's corpus-absent "
                "findings). DCENT's own payloads are NOT built — "
                "registered engineering target, never a runnable claim."
            ),
            plan_command="dcent stock-unlock plan --label <label> --board-family amlogic",
            gates=(
                "Building requires clean-room RE of the stock BMU/upgrade "
                "parser per generation (our extract-bmu/verify-bmu tooling "
                "is the running start) plus our own root chain; the "
                "decoded third-party mechanism (absolute-symlink tar "
                "overlay + adv-key plant) is the ANALYSIS-ONLY template — "
                "never copy foreign payloads, and a DCENT builder must "
                "treat 'the stock extractor follows absolute symlinks' "
                "as UNVERIFIED until a plaintext stock parser generation "
                "is held (AML stock images are encrypted at rest today)."
            ),
            evidence=(
                "held third-party installer RE corpus, release 0.16.4 "
                "(per-label modules silk_rope/{v1_12,v1_76,v1_104} + the "
                "augustus FR-1.28 race; session-5 Ghidra decode: builder "
                "FUN_01776760 appends symlink('etc'→'/etc') + "
                "symlink('www'→'/www') then files etc/bitmain-adv.pub, "
                "etc/sudoers, www/pages/cgi-bin/shell.cgi, output = "
                "'{type:root}' + tar.gz; corpus README §PAYLOAD "
                "TEMPLATES + session-5 addendum) + held "
                "bitmain-stock-s19jpro-20221226 AMLCtrl inner (ANDROID! "
                "boot image, kernel+ramdisk high-entropy = encrypted at "
                "rest — no plaintext AML apply parser in corpus)"
            ),
        ),
        UnlockStrategy(
            strategy_id="zynq-current-gen-per-label",
            families=(FAMILY_XIL,),
            status=STATUS_RE_PENDING,
            summary=(
                "Post-Jul-2019 Zynq stock (incl. the S19j Pro XIL era, "
                "2021-2023): the per-stock-label BMU lane — APPLY SIDE "
                "NOW FULLY DECODED from held PLAINTEXT stock (2026-08-15; "
                "unlike AML, nothing on the XIL rail is encrypted at "
                "rest). Live rootfs extracted from the held BMUs with our "
                "own bmu/parser (20210515 + s19j 20221226): upgrade.cgi "
                "(root CGI) drops the upload at /tmp/$$/update.bmu and "
                "calls `/usr/sbin/daemonc $file`; update-daemon "
                "(update-daemon.c, 9,660 B, argv[0] dispatch) — `daemons` "
                "is a TCP server on 127.0.0.1:22322 that recv()s a string "
                "and system()s it AS ROOT ('Shell Exec Successfully!', "
                "'Come On WUHAN'), `daemonc` is the client sending "
                "'/usr/sbin/updateporc.sh <path>' — the DaemonConfused "
                "foothold (b) in STOCK binaries, 2021 AND 2022 builds. "
                "updateporc.sh runs `/usr/bin/FileParser -f <type> FILE "
                "/etc/bitmain.pub`, stages the WHOLE bmu to ubifs mtd6 "
                "vol update_file, then set_marker `flash_erase /dev/mtd0 "
                "0x1B00000 0x1` (one-block update-request marker). Boot "
                "apply (update.image.gz ramdisk Update.sh, byte-identical "
                "2021→2022): FileParser -s splits, then SHELL-level "
                "openssl chain bitmain.pub → miner.pem.sig → miner.pem → "
                "every component sig, plus crl.tar.gz → crl.sig verified "
                "by the ROOT key (CRL REVOCATION of payload keys); "
                "makeSigImg rebuilds the mtd3 sigImage (concatenated sigs "
                "+ 0xFF separators + 7kreserve); writeToNand mtd map: "
                "mtd0 BOOT.bin x3 @0x0/0x800000/0x1000000 + dtb "
                "@0x1A00000 + uImage @0x2000000 + marker @0x1B00000, mtd1 "
                "minerfs (volatile RAM rootfs image), mtd3 sigImage "
                "+backup @0x100000, mtd5 update ramdisk; /config=ubifs "
                "mtd2, /var/log/miner=mtd4. PER-LABEL HEADER ENCODING "
                "VERIFIED ON HELD BYTES: 2020-21 gens store RAW 'S19' at "
                "header @2 (updateporc hardcodes -f S19); current gen "
                "stores CityHash64(/etc/subtype) — city_hash64("
                "'zynq7007_BHB42XXX')=0x1def947662ceb57a matches the s19j "
                "20221226 + s19jpro-plus 7007 20230628 headers exactly, "
                "and updateporc now derives it via miner_type.cgi jq "
                ".subtype (/etc/subtype, topol.conf fallback). "
                "/etc/bitmain.pub (451-B RSA-2048 PEM) is IDENTICAL "
                "across 2021 live rootfs + update ramdisk + 2022 rootfs, "
                "the chain VERIFIES end-to-end on held bytes (root→pem→"
                "all 7 components), and it is NOT the S21x-era root key "
                "already pinned. Third label 0x883b7c5d69fe738b = "
                "city_hash64('CVCtrl_BHB42XXX') — cross-verified with the "
                "prior FileParser Ghidra decode; the BOOT-only BMUs "
                "(s19jpro-a 20221226 + s19jpro-plus 20230628, bitmap "
                "0xe000) are CV-board updates. DCENT payloads remain NOT "
                "built."
            ),
            plan_command="dcent stock-unlock plan --label <label> --board-family zynq",
            gates=(
                "The signed BMU lane is CLOSED BY KEY: acceptance requires "
                "a miner_pem signed by the XIL-generation bitmain.pub "
                "(CRL-aware) — Bitmain's private key, not held; verified "
                "end-to-end on held bytes. The DCENT first-install rail "
                "on XIL therefore rides the stock DaemonConfused foothold "
                "(daemonc 22322 arg-injection, desk-proven in stock "
                "binaries both generations) for root, then rail-shifts "
                "(env/SD — RSA eFuse unburned) or writes NAND directly "
                "including the mtd3 sigImage slot. CORPUS CORRECTION: "
                "antminer-stock/s19jpro holds only ONE XIL image (20210515 "
                "sd2nand-zynq7007); 20210622 is BBCtrl, 20211119 is AML "
                "(encrypted), and the 20221226 'merge-release' file is "
                "the CV update ramdisk cpio — the held CURRENT-GEN XIL "
                "BMUs are s19j/stock-20221226 + s19jpro-plus 7007 "
                "20230628 (full set) and s19jpro-a 20221226 + "
                "s19jpro-plus 20230628 (BOOT-only). Residual: the "
                "master-signature preimage (trailing 256 B) is not pinned "
                "(sha256 over the plain 2048-B header fails; pem + "
                "per-component sigs fully verified). Any DCENT artifact "
                "for this lane stays authorizes_execution=false until the "
                "dcentos zynq payload promotion gate + our own root "
                "chain; never copy foreign payloads (analysis-only "
                "corpus)."
            ),
            evidence=(
                "held antminer-stock/s19jpro 20210515 sd2nand-zynq7007 "
                "BMU (extracted: BOOT.bin/dtb/uImage/minerfs/update/crl/"
                "miner.btm + per-component 256-B sigs; chain VERIFIED "
                "with openssl against the extracted /etc/bitmain.pub); "
                "held s19j stock-20221226 BMU (subtype-hash header, same "
                "root key, chain verified; /etc/subtype="
                "zynq7007_BHB42XXX read from its minerfs); held "
                "s19jpro-a 20221226 + s19jpro-plus 20230628 BOOT-only "
                "BMUs; Update.sh + updateporc.sh + FileParser + "
                "update-daemon strings from the extracted live/update "
                "ramdisks; held ePIC corpus Xilinx kit + VNish 1.2.7 "
                "s19jpro-xil installer as third-party lands-on-XIL proof"
            ),
            applies_when="post-Jul-2019 Zynq stock where the SD rail is not wanted",
        ),
        UnlockStrategy(
            strategy_id="cvitek-daemons-bmu-rail",
            families=(FAMILY_CV,),
            status=STATUS_RE_PENDING,
            summary=(
                "CVitek stock foothold rail — PROTOCOL + PARSER FULLY "
                "DECODED (desk-proven on the held CV S19j Pro 20221226 "
                "stock rootfs, sessions 2026-08-14/15): "
                "upgrade.cgi (root CGI) writes the uploaded update.bmu to "
                "/tmp/$$/ and calls `/usr/sbin/daemonc <path>`; daemonc "
                "(same 7 KB update-daemon.c binary as daemons, argv[0] "
                "dispatch) sends ONLY the path string to 127.0.0.1:22322 "
                "(daemons server, loopback-bound on CV); the server runs "
                "`system('/usr/sbin/updateporc.sh <path>')` UNQUOTED and "
                "replies '200'. updateporc.sh then: miner_type/subtype "
                "probe → /usr/bin/FileParser -f/-s <subtype> splits the "
                "BMU into /tmp/tmpfw/ and RSA-verifies miner.pem against "
                "/etc/bitmain.pub ('Debug') with /etc/bitmain-release.pub "
                "('Release') as an ACCEPTED FALLBACK ROOT — two "
                "authorities, both filesystem files → the BMU-carried "
                "miner.pem then verifies a SHA-256 ladder (header hash + "
                "per-member data/sig hashes) against a 256-byte trailing "
                "signature → blkdiscard+dd straight to /dev/mmcblk0p1/"
                "p3/p4. FileParser binary now FULLY DECODED (Ghidra + "
                "Unicorn emulation of the held 20 KB ELF, session "
                "2026-08-15): '&' header 0x800 bytes, bmu_hash@2 bound "
                "to CityHash64(subtype) — the CV build computes STOCK "
                "CityHash64 for strings <=32 (verified against the "
                "official cityhash reference; Bitmain-modified constants "
                "live only in the >32 paths, per the XIL parser build "
                "whose constants are .data-loaded) — content mask@0xB "
                "(bit 15-type, full package = 0xfe00), member count@0x518, "
                "member table@0x51D (type byte + BE u32 size; layout "
                "[header][members][0x100 sigs][0x100 package sig], sizes "
                "must sum to file size), and the -s member-write path "
                "writes a FIXED filename enum (0=BOOT.bin 1=devicetree."
                "dtb 2=uImage 3=minerfs.image.gz 4=update.image.gz "
                "5=crl.tar.gz 6=miner.btm.tar.gz 7=reserve 9=datafile) "
                "under /tmp/tmpfw/ — NO path traversal, NO "
                "member-controlled names, RSA chain sound: foothold "
                "(a) member-write confusion is RULED OUT. Foothold (b) "
                "now SCOPED by a full sweep of the held web (all 24 "
                "cgi-bin CGIs + consumers, session 2026-08-15): "
                "upgrade.cgi/upgrade_clear.cgi build the daemonc path as "
                "/tmp/$$/update.bmu — shell PID + FIXED name; the "
                "multipart headers are skipped by line count (the "
                "client-supplied filename is NEVER parsed) and the body "
                "is raw-catted then trimmed by byte arithmetic — ZERO "
                "user-controlled bytes reach the unquoted "
                "system(prefix+path), so (b) is RULED OUT as a remote "
                "web entry. daemonc is referenced ONLY by upgrade*.cgi "
                "and 22322 only by the update-daemon binary — no other "
                "web surface feeds the deputy. The one non-integer "
                "writer into /tmp/miner_act (create_log_backup.cgi, "
                "user-influenced tar line) is closed by its consumer "
                "/etc/init.d/S52miner_act, which strictly regex-validates "
                "the tar name (antminer_log[-_]YYYY-MM-DD...tar) and "
                "every /nvdata/YYYY-MM/DD dir word and deletes the seed "
                "on mismatch; set_miner_conf pools land in cgminer.conf "
                "via quoted echoes (JSON consumer), set_network_conf is "
                "regex-validated — NO remote command injection in the "
                "held CV web. Privilege map: lighttpd + CGIs run as "
                "www-data (server.username www-data, cgi.assign .cgi → "
                "/bin/sh); the 22322 server runs as ROOT (S67update-"
                "daemon starts daemons at boot, loopback-bound) — the "
                "rail is a www-data→root deputy gated by the sound RSA "
                "chain. Net CV posture: REMOTE (authenticated web) = "
                "ecosystem-signed BMU only — foothold (c), replay/"
                "downgrade class, hash ladder blocks member swaps; LOCAL "
                "(SSH creds or any local exec/SSRF to loopback:22322) = "
                "instant root via (b), which stands as a second-stage "
                "primitive only (any local process can reimplement the "
                "trivial daemonc protocol and pass an arbitrary path). "
                "The Bitmain merge "
                "release is a 0xABABABAB outer bundle with per-board "
                "inner '&' BMUs (the held s19jpro merge carries 7: two "
                "full-7, two 6-member, two datafile-only, one 3-member "
                "CV update); the XIL inner rootfs carries the SAME "
                "update-daemon binary ('Come On WUHAN', 22322) and the "
                "same FileParser -f subtype contract, staging the BMU to "
                "a UBI mtd6 update volume for a bootloader-side apply — "
                "the update rail is BOARD-UNIFORM at the binary level. "
                "OPEN (named): the exact build-time subtype strings the "
                "merge parts hash (City64('CVCtrl_BHB42XXX') = "
                "0x883b7c5d69fe738b != the held CV part's 0x8b73fe695d7c"
                "3b88 — the merge targets the PRE-update firmware's "
                "subtype); needs one captured stock /etc/subtype per "
                "board generation. Emulation harness checked in at "
                "tools/ghidra/bmu_miner_type_hash.py. Third-party proof "
                "the rail lands: VNish 1.2.7 (build 2025-12-22) ships a "
                "CV S19j Pro installer whose bootos.sh runs ON the stock "
                "rootfs as a userspace overlay — boot chain untouched, "
                "FIP irrelevant; their toolkit's default unlock IS "
                "foothold (b) (rust_ffi_plugin .rdata strings prefixed "
                "'daemonc \\;…' — the 22322 arg injection used as the "
                "local→root ladder: lock miner, give root a shell, "
                "dropbear -w→-B, inject a known SHA-512 root hash). "
                "OVERLAY PERSISTENCE DECODED (2026-08-15): stock / is a "
                "VOLATILE RAM rootfs (updateporc.sh dd map: p1=boot.emmc "
                "kernel, p3=minerfs.gz COMPRESSED RAMDISK image, "
                "p4=sig.bin); persistent partitions are p5 /config, "
                "p6 /tmp/miner, p7 /nvdata (S00partition); a full sweep "
                "of stock inittab + rcS + every S??* script finds NO "
                "boot-time exec from persistent storage — NO BOOT HOOK "
                "EXISTS to install on CV (VNish's persistent S03mount "
                "hook ships only on the rw-rootfs NAND boards XIL/AML); "
                "the only overlay shape is stage on /nvdata + runtime "
                "re-apply as root + SSH re-bootstrap after every power "
                "cycle (VNish ships the 'Phoenix' SSH janitor for "
                "exactly this), and uninstall is structural: rm -rf the "
                "staged dir + reboot → pristine stock. The DCENT package "
                "CONTRACT now exists: core/cv_overlay_package.py (desk "
                "builder; generated runtime applier + uninstall + "
                "fail-closed manifest stamped authorizes_execution="
                "false, foreign-corpus marker guard at package time) — "
                "the PAYLOAD side waits on the dcentos cv1835 promotion "
                "gate (evidence-only/fail-closed board, no defconfig). "
                "DCENT's own payloads are NOT built — registered "
                "engineering target, never a runnable claim. (The SD "
                "rail remains structurally impossible — a different "
                "rail.)"
            ),
            plan_command="dcent board-advisor --family cv",
            gates=(
                "No web-side injection exists to build on (full CGI "
                "sweep): the remote lane is ecosystem-signed-BMU-only, "
                "so building legitimately requires the per-board-"
                "generation subtype strings captured and the parser-build "
                "hash verified with the checked-in emulation harness, "
                "plus our own root chain; the CV userspace package "
                "CONTRACT + desk builder exist (core/cv_overlay_package."
                "py — volatile-rootfs runtime-overlay shape, /nvdata "
                "staging, re-bootstrap after every power cycle is the "
                "decoded persistence model, not a defect to engineer "
                "around) while the PAYLOAD waits on the dcentos cv1835 "
                "promotion gate (evidence-only/fail-closed board); "
                "foothold (b) is usable only as "
                "a second stage after a LOCAL foothold (SSH creds or "
                "local exec — outside OTA scope). Never copy foreign "
                "payloads (analysis-only corpus) — the builder's marker "
                "guard enforces this at package time."
            ),
            evidence=(
                "held bitmain-stock-s19jpro-20221226/unpacked/inner/"
                "CVCtrl_extracted (S67update-daemon + upgrade.cgi + "
                "update-daemon ELF fully disassembled: argv[0] dispatch, "
                "127.0.0.1:22322, system('/usr/sbin/updateporc.sh '+path) "
                "unquoted + etc/bitmain.pub + etc/bitmain-release.pub + "
                "usr/sbin/updateporc.sh + usr/bin/FileParser 20 KB "
                "OpenSSL-linked ELF FULLY DECODED 2026-08-15: Ghidra "
                "101-function analysis + Unicorn emulation of the "
                "minerType hash = stock CityHash64 <=32 chars, fixed "
                "member filename enum, RSA_verify(NID_sha256) root + "
                "miner.pem SHA-256 hash ladder); ALL 24 www/pages/"
                "cgi-bin CGIs swept 2026-08-15 (upgrade.cgi path = "
                "PID+fixed name, multipart filename never parsed; "
                "create_log_backup.cgi → S52miner_act strict-regex "
                "consumer; no remote command injection) + etc/lighttpd/"
                "lighttpd.conf (www-data, .cgi → /bin/sh) + etc/init.d/"
                "S67update-daemon (daemons as root) + S52miner_act; "
                "held merge release "
                "stock-20221226_dup2/dup3 (0xABABABAB outer, 7 per-board "
                "inner '&' BMUs, XIL rootfs carries the same "
                "update-daemon + FileParser subtype contract, "
                "zynq7007_BHB42XXX subtype string); held VNish 1.2.7 "
                "s19kpro-cv installer FULLY DECODED 2026-08-15 (scripts/"
                "boot = 13 KB static ARM ELF whose only meaningful "
                "strings exec /nvdata/anthillos/scripts/bootos.sh; "
                "bootos.sh = runtime kill of lighttpd/daemons/cgminer + "
                "/config bind redirect to /nvdata + overlay extract "
                "to / + anthill service start; remove_firmware = rm -rf "
                "/nvdata/anthillos + reboot; update_firmware = runme.sh "
                "+ RSA-SHA256 .sig vs /etc/keys/master-public.pem; "
                "fw-info platform 'cv') + toolkit decode (rust_ffi_"
                "plugin 'daemonc \\;' unlock ladder + 'Phoenix' CV "
                "volatile-rootfs SSH janitor; BIBLE_2026_05_02_VNISH_"
                "TOOLKIT_PACK.md) + stock fstab/inittab/rcS/S00partition "
                "(p5/p6/p7 map; ZERO boot-time exec from persistent "
                "storage) + updateporc.sh dd map (p1/p3/p4 = kernel/"
                "ramdisk/sig)"
            ),
        ),
    )


def list_strategies() -> list[dict[str, Any]]:
    return [item.to_dict() for item in _strategies()]


@dataclass(frozen=True)
class DispatchResult:
    strategy_id: str
    status: str
    label: dict[str, Any]
    board_family: str
    plan_command: str
    summary: str
    gates: str
    evidence: str
    third_party_proven: bool
    alternatives: tuple[dict[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": STRATEGY_SCHEMA_VERSION,
            "kind": "stock_unlock_dispatch",
            "device_contact": "none",
            "authorizes_execution": False,
            "plan_only": True,
            "strategy_id": self.strategy_id,
            "status": self.status,
            "label": self.label,
            "board_family": self.board_family,
            "plan_command": self.plan_command,
            "summary": self.summary,
            "gates": self.gates,
            "evidence": self.evidence,
            "third_party_proven_label": self.third_party_proven,
            "alternatives": [dict(item) for item in self.alternatives],
        }


def dispatch_stock_unlock(raw_label: str, board_family: str) -> DispatchResult:
    """Dispatch one observed stock label to DCENT's honest strategy.

    Fail-closed by construction: unknown labels land on ``no_strategy``
    with the exact next observation required.
    """

    family = (board_family or "").strip().lower()
    aliases = {"xil": FAMILY_XIL, "am1": FAMILY_XIL, "am2": FAMILY_XIL,
               "bb": FAMILY_BB, "am3-bb": FAMILY_BB, "beaglebone": FAMILY_BB,
               "aml": FAMILY_AML, "am3": FAMILY_AML, "cv": FAMILY_CV,
               "cv1835": FAMILY_CV}
    family = aliases.get(family, family)
    if family not in KNOWN_FAMILIES:
        raise ValueError(
            f"unknown board family {board_family!r}; expected one of "
            f"{', '.join(sorted(KNOWN_FAMILIES))} (aliases xil/bb/aml/cv accepted)"
        )
    label = parse_stock_label(raw_label)
    build = label.build_date

    def _escape_alternative() -> dict[str, str]:
        strategy = next(
            s for s in _strategies() if s.strategy_id == "aml-official-upgrade-escape"
        )
        return {
            "strategy_id": strategy.strategy_id,
            "status": strategy.status,
            "plan_command": strategy.plan_command,
            "note": (
                "no-OTG alternative: official Bitmain signed stock upgrade "
                "via the vendor web UI, then re-probe and re-dispatch"
            ),
        }

    def result(
        strategy: UnlockStrategy,
        *,
        third_party: bool = False,
        alternatives: tuple[dict[str, str], ...] = (),
    ) -> DispatchResult:
        return DispatchResult(
            strategy_id=strategy.strategy_id,
            status=strategy.status,
            label=label.to_dict(),
            board_family=family,
            plan_command=strategy.plan_command,
            summary=strategy.summary,
            gates=strategy.gates,
            evidence=strategy.evidence,
            third_party_proven=third_party,
            alternatives=alternatives,
        )

    if family == FAMILY_CV:
        # Challenge-session correction (2026-08-14): the old blanket
        # "denied, swap only" conflated the SD/boot rail (structurally
        # impossible — BootROM eMMC-first + FIP) with the USERSPACE update
        # rail (desk-proven present on held CV stock: daemons listener +
        # upgrade.cgi→daemonc BMU parser; VNish/ePIC install on CV through
        # it today). Honest verdict: re_pending engineering target.
        return result(next(s for s in _strategies() if s.strategy_id == "cvitek-daemons-bmu-rail"))

    if family == FAMILY_BB:
        return result(next(s for s in _strategies() if s.strategy_id == "bb-22322-root-privesc"))

    if family == FAMILY_AML:
        third_party_proven = label.fr_version in _THIRD_PARTY_PROVEN_LABELS
        if build is not None and build >= AMLOGIC_USB_BLOCK_START:
            # Current-gen (Sept-2025+): only the per-label lane exists.
            if third_party_proven:
                return result(
                    next(s for s in _strategies() if s.strategy_id == "aml-current-gen-per-label"),
                    third_party=True,
                )
            return DispatchResult(
                strategy_id="no_strategy",
                status=STATUS_NO_STRATEGY,
                label=label.to_dict(),
                board_family=family,
                plan_command="dcent board-advisor --family aml",
                summary=(
                    "Current-gen (>=2025-09-01) Amlogic stock with a label "
                    "outside the third-party-proven set. No DCENT strategy exists; "
                    "this label is a NEW per-label RE target (or the unit "
                    "takes the official-upgrade escape to a known generation)."
                ),
                gates="",
                evidence="dispatcher fail-closed default for unknown current-gen labels",
                third_party_proven=False,
                alternatives=(_escape_alternative(),),
            )
        if build is not None and build >= AMLOGIC_LOCK_START:
            return result(
                next(s for s in _strategies() if s.strategy_id == "aml-locked-otg-downgrade"),
                alternatives=(_escape_alternative(),),
            )
        if build is not None:
            return result(next(s for s in _strategies() if s.strategy_id == "aml-prelock-direct"))
        # No date parsed: FR-x labels imply the current generation.
        if label.fr_version:
            third_party_proven = label.fr_version in _THIRD_PARTY_PROVEN_LABELS
            if third_party_proven:
                return result(
                    next(s for s in _strategies() if s.strategy_id == "aml-current-gen-per-label"),
                    third_party=True,
                )
        return DispatchResult(
            strategy_id="no_strategy",
            status=STATUS_NO_STRATEGY,
            label=label.to_dict(),
            board_family=family,
            plan_command="dcent amlogic-unlock <ip> --plan",
            summary=(
                "Amlogic stock label without a parseable build date or "
                "known FR tag; run the read-only lock-window classifier on "
                "the unit to resolve the window."
            ),
            gates="",
            evidence="dispatcher fail-closed default for undated labels",
            third_party_proven=False,
        )

    # Zynq families.
    if build is None:
        return DispatchResult(
            strategy_id="no_strategy",
            status=STATUS_NO_STRATEGY,
            label=label.to_dict(),
            board_family=family,
            plan_command="dcent unlock <ip> --plan",
            summary="Zynq stock label without a parseable date; observe the firmware date first.",
            gates="",
            evidence="dispatcher fail-closed default",
            third_party_proven=False,
        )
    if build < ZYNQ_WEB_LOCK_START or build == date(2019, 7, 1):
        return result(next(s for s in _strategies() if s.strategy_id == "zynq-prejul2019-cgi-overwrite"))
    if build == ZYNQ_RUNME_EXACT:
        return result(next(s for s in _strategies() if s.strategy_id == "zynq-jul312019-runme-patcher"))
    # Post-Jul-2019 (incl. the S19j Pro XIL era): the per-stock-label BMU
    # rail is the network lane (third-party-proven on XIL); the SD rail
    # stays the physical fallback — surfaced as an alternative, not the
    # primary, so the operator sees the network path exists.
    sd_rail = next(s for s in _strategies() if s.strategy_id == "zynq-postjul2019-sd-rail")
    return result(
        next(s for s in _strategies() if s.strategy_id == "zynq-current-gen-per-label"),
        alternatives=(
            {
                "strategy_id": sd_rail.strategy_id,
                "status": sd_rail.status,
                "plan_command": sd_rail.plan_command,
                "note": (
                    "physical fallback when the network lane is refused: SD "
                    "boot bypasses every signature check (RSA eFuse "
                    "unburned) — a rail-shift, not 'unflashable'"
                ),
            },
        ),
    )


__all__ = [
    "STRATEGY_SCHEMA_VERSION",
    "DispatchResult",
    "StockLabel",
    "UnlockStrategy",
    "dispatch_stock_unlock",
    "list_strategies",
    "parse_stock_label",
]
