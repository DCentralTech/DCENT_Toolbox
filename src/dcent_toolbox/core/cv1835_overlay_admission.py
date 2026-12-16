"""CV1835 overlay-route admission — the read-only on-unit probe contract
and its offline verdict evaluator (wave 2, CVITEK-DONOR-RE §5d).

The rail's first law: a p3 window we cannot attribute is not writable.
Admission proves, from read-only observations only, that a unit is the
admitted model, carries the exact stock GPT/boot law (CVITEK-DONOR-RE §1),
has a virgin marker partition, an attributable p3 first member, and no
incompatible incumbent. Anything unknown refuses with the reason named.

Verdict classes:
- ADMIT — every gate passed for a registered target with a pinned stock
  p3 reference.
- MIGRATE_VNISH_FIRST — a VNish overlay unit (their ``remove_firmware``
  must run and the suffix be verified erased before we proceed).
- REFUSED — anything else, reason first-classed.

The evaluator is pure: callers (a future device leg, tests) pass an
observation mapping gathered by :data:`ADMISSION_PROBE` — the exact
read-only command list, ordered, no writes anywhere.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

__all__ = [
    "ADMISSION_PROBE",
    "CV1835_STOCK_P3_FIRST_MEMBER_BYTES",
    "CV1835_STOCK_P3_REFERENCES",
    "Cv1835AdmissionVerdict",
    "VerdictKind",
    "admission_probe_for",
    "evaluate_cv1835_admission",
]

# The §1.2 stock GPT law (first LBA per partition label) — u-boot-compiled-in
# contract; any drift means our boot-law assumptions expire.
STOCK_GPT_FIRST_LBAS: dict[str, int] = {
    "kernel": 0x2000,
    "marker": 0xA000,
    "minerfs": 0xA800,
    "sig": 0x1A800,
    "config": 0x1B800,
    "miner": 0x1FDA0,
    "nvdata": 0x24380,
}
MINERFS_SECTORS = 65_536  # 32 MiB at 512 B
STOCK_KERNEL_RELEASE = "4.9.38-tag-"

# Pinned stock p3 first-member references (sha256 of the FIRST gzip member
# bytes — the attribution gate). Only references actually pinned from held
# stock bytes live here; a missing reference is itself a verdict input.
#
# The 2026-11-05 CV-STOCK-P3-REFERENCES lane pinned five of seven rails from
# held artifacts (every first member byte-exact-verified: the single-BMU
# header size-law (count+9)·256+Σsizes matched on all extractions, and
# s19jpro was double-verified across two held containers). Era choice per
# rail is recorded in internal development notes
# §5 — a pinned sha admits only that build era (the law working as designed);
# the alternates stay in that report for a one-line era flip.
# Still reference-pending: cv1835-u3s19xph only (no such file ever existed on
# any official surface — the clean bounded negative; bench capture or a
# catalog-generation change are the routes). s21plus-hydro registered
# 2026-11-06 (the acquisition-20261106 delisted-merge donor).
CV1835_STOCK_P3_REFERENCES: dict[str, str] = {
    # s19jpro — held stock CV update member 2022-12-26 (BOOT.bin of the
    # CVCtrl_BHB42XXX single BMU; the only era held).
    "cv1835-s19jpro":
        "bcc7c116a80c55a627cf787c5aeb58763685b26959c7b412098bfbeb1edb4a76",
    # s19kpro — the platform ground-truth donor (2023-11-15 sd2nand, CIMG
    # payload span). Alt held era 2024-04-09 merge BOOT.bin:
    # 303ed5ed492cc9f99a8cc25d925ea88275d171ee54611059a7ec790d5dcb3d6a.
    # CORRECTED 2026-11-07 (the s19kpro authoring lane's weld caught a
    # one-nibble transcription typo here: this row read …b40cd6d37… while
    # the held bytes — BOTH corpus copies, tar sha f9e73a4a… unchanged —
    # and the source report CV-STOCK-P3-REFERENCES.md §2/§5 both carry
    # …b40cd6c37…). Re-verified from held bytes at correction time; the
    # error direction was fail-closed (real units refused), never silent.
    "cv1835-s19kpro":
        "3c4a4bdb7ed84d73f78220b298bcdb709b40cd6c37acceb969c7190035451424",
    # s19xp — 2024-11-07 merge era (newest). Alt held era 2022-10-31 sd2nand:
    # af8b0965697804d3d9439fb947bb7b6b3776485eb754c44ad0809558414167be.
    "cv1835-s19xp":
        "475b79d85d81f8e9e135b31e88e87bdc4fe6e4d30ef1a3943d2616382c77a738",
    # t21 — held stock CV update member 2024-09-26 (only era held).
    "cv1835-t21":
        "e5baa7ed1a51248bdc27b02ff0eb265a79992c75a71378e5bb360df63061404e",
    # u3s19xpplush — FR-1.4(251215-U3S19XP+H) BOOT.bin (only era held).
    "cv1835-u3s19xpplush":
        "f400d1d3fe1d20deac3ddbdd947ade4fb93fd6476908e807c2bf9ba08aea8b41",
    # s21plus-hydro — ACQUIRED 2026-11-06 (acquisition-20261106): the
    # delisted 2025-02-19 merge release still live on Bitmain's S3 (twin
    # objects byte-identical, MD5 == S3 ETag). The CVCtrl_H6HB70701
    # partition the 2025-10 FR-1.23 dropped. Only era held.
    "cv1835-s21plus-hydro":
        "7794cd988adac05b1be17855421b1ceb6eab55fb8f8290a1171ddedd7f235813",
}

# The first-member length per registered model — what the probe's
# ``head -c <FIRST_MEMBER_END>`` substitutes. Measured from the same held
# bytes as the shas above; a registered reference without its L is an
# incomplete registration (asserted by the admission tests).
CV1835_STOCK_P3_FIRST_MEMBER_BYTES: dict[str, int] = {
    "cv1835-s19jpro": 7_896_208,
    "cv1835-s19kpro": 8_011_289,
    "cv1835-s19xp": 8_027_028,
    "cv1835-t21": 8_052_604,
    "cv1835-u3s19xpplush": 8_074_161,
    "cv1835-s21plus-hydro": 8_064_637,
}

# compile_time line-2 → model row. Line 2 comes from the SAME build as the
# pinned sha above; on real stock builds it is the model discriminator —
# miner_type_hash is board-not-model (S19 XP and S19k Pro share
# CVCtrl_BHB56XXX), and some builds carry a board string here instead of a
# model name (measured, not assumed — BHB42XXX/HHB68XXX rows below).
_COMPILE_TIME_MODELS: dict[str, str] = {
    "Antminer BHB42XXX": "cv1835-s19jpro",
    "Antminer S19k Pro": "cv1835-s19kpro",   # both held eras use this string
    "Antminer S19 XP": "cv1835-s19xp",       # both held eras use this string
    "Antminer T21": "cv1835-t21",
    "Antminer HHB68XXX": "cv1835-u3s19xpplush",
    "Antminer H6HB70701": "cv1835-s21plus-hydro",  # the 2025-02-19 merge era
}

# The ordered read-only probe contract (§5d). A device leg executes exactly
# these; no command writes, mounts, or sends anything.
ADMISSION_PROBE: tuple[tuple[str, str], ...] = (
    ("cpuinfo", "grep -c cv183x /proc/cpuinfo"),
    ("kernel_release", "uname -r"),
    ("compile_time_line2", "sed -n 2p /usr/bin/compile_time"),
    # ADV-S18 LOW + the busybox correction: NAME is required (START alone
    # cannot produce the label→LBA Mapping gate 2 consumes), and the leg
    # must stay POSIX/busybox-sh clean — the earlier paste-with-process-
    # substitution rewrite was a bashism busybox ash cannot execute (the
    # same dead-on-arrival class the od -v fix closed). One partx call,
    # two columns, parseable by the device leg.
    # ADV-S19-01 [device-verified]: busybox ash 1.29.3 has no process
    # substitution and the stock rootfs has NO partx (it ships parted — a
    # static aarch64 binary in /bin). Raw machine-mode parted output; the
    # label->LBA Mapping is built host-side by the observation consumer.
    ("gpt_first_lbas", "parted -m /dev/mmcblk0 unit s print 2>/dev/null || true"),
    ("minerfs_sectors", "cat /sys/block/mmcblk0/mmcblk0p3/size"),
    # ADV-S19-02 + S20-01 [device-verified] + S22-2: the stock busybox od has
    # no -A/-t, and a ONE-count shape cannot distinguish virgin from
    # UNREADABLE (head on a missing node emits nothing; wc prints 0 either
    # way — the fail-open the S20 red-team caught). The observation is TWO
    # counts, "<total> <nonzero>", and since S22-2 BOTH counts come from ONE
    # read of p2: the pre-S22-2 leg opened p2 twice and the evaluator only
    # checked read#1's total, so read#1-ok + read#2-truncated-delivering-
    # zeros observed "4096 0" and ADMITTED (ADVERSARIAL-S22 §S22-2, proven
    # under the held busybox). The single read rides a base64 capture
    # because busybox ash 1.29.3 command substitution DROPS NUL bytes
    # (measured: 4096 zeros -> an empty variable, so a raw-bytes variable
    # shape would refuse every virgin marker) — base64 is the lossless
    # NUL-free carrier, and both counts decode from the same captured
    # bytes. No process substitution (busybox ash has none); no fifo (the
    # probe writes nothing anywhere). total != 4096 = unreadable or
    # truncated = REFUSE; nonzero > 0 = written = refuse.
    ("marker_head_counts",
     "B=$(head -c 4096 /dev/mmcblk0p2 | base64); "
     "printf '%s %s' \"$(printf '%s' \"$B\" | base64 -d | wc -c)\" "
     "\"$(printf '%s' \"$B\" | base64 -d | tr -d '\\0' | wc -c)\""),
    ("p3_first_member_sha256",
     "head -c <FIRST_MEMBER_END> /dev/mmcblk0p3 | sha256sum"),
    ("incumbent_vnish", "test -e /nvdata/anthillos && echo present || echo absent"),
    ("incumbent_bos_ram", "test -e /nvdata/bos && echo present || echo absent"),
    ("fw_info", "cat /etc/fw-info /etc/fw-info.json 2>/dev/null || true"),
    # ADV-S19-08: plain cat — hexdump -C's ASCII gutter made an all-zero
    # shadow classify NONZERO (fail-closed but rail-dead), and the sysfs
    # node is text. Unreadable (empty) refuses in the evaluator.
    ("efuse_shadow", "cat /sys/class/cvi-base/base_efuse_shadow 2>/dev/null || true"),
)


def admission_probe_for(target: str) -> tuple[tuple[str, str], ...]:
    """The probe with ``<FIRST_MEMBER_END>`` resolved for a registered target.

    An unregistered target keeps the placeholder — its p3-sha leg cannot
    run, so the evaluation fails closed on the missing probe result and the
    no-reference refusal names the flip requirement (the honest state; the
    placeholder is never silently zero or whole-partition).
    """
    length = CV1835_STOCK_P3_FIRST_MEMBER_BYTES.get(target)
    if length is None:
        return ADMISSION_PROBE
    return tuple(
        (name, command.replace("<FIRST_MEMBER_END>", str(length)))
        for name, command in ADMISSION_PROBE
    )


class VerdictKind(Exception):
    """Never raised — a typing anchor documenting the verdict strings."""


@dataclass(frozen=True)
class Cv1835AdmissionVerdict:
    """One admission evaluation outcome."""

    kind: str  # "admit" | "migrate_vnish_first" | "refused"
    target: str
    reasons: tuple[str, ...]

    @property
    def admitted(self) -> bool:
        return self.kind == "admit"


def evaluate_cv1835_admission(
    target: str,
    observations: Mapping[str, Any],
    *,
    stock_p3_references: Mapping[str, str] | None = None,
    compile_time_models: Mapping[str, str] | None = None,
) -> Cv1835AdmissionVerdict:
    """Evaluate one unit's probe observations for one target cell.

    ``observations`` keys mirror :data:`ADMISSION_PROBE` names. Missing
    keys are treated as failed probes (fail-closed), never skipped.
    """
    references = dict(CV1835_STOCK_P3_REFERENCES)
    if stock_p3_references:
        references.update(stock_p3_references)
    compile_map = dict(_COMPILE_TIME_MODELS)
    if compile_time_models:
        compile_map.update(compile_time_models)

    reasons: list[str] = []

    def observed(key: str) -> Any:
        if key not in observations:
            reasons.append(f"probe result missing: {key} (fail-closed)")
            return None
        return observations[key]

    # 1. Platform identity. S22-14 note: the gate requires an INT — the
    #    probe leg's natural stdout is the STRING grep -c emits ("4"), and a
    #    future device leg MUST int()-convert before passing it here (or
    #    extend this gate to accept a canonical digit-string). Until then a
    #    string observation refuses with the "no cv183x" reason — the wrong
    #    text but the fail-closed direction; no unit is ever admitted on it.
    cpu = observed("cpuinfo")
    if cpu is not None and not (isinstance(cpu, int) and cpu > 0):
        reasons.append("cpuinfo: no cv183x — not a CV1835 platform")
    kernel = observed("kernel_release")
    if kernel is not None and kernel != STOCK_KERNEL_RELEASE:
        reasons.append(
            f"kernel {kernel!r} != stock {STOCK_KERNEL_RELEASE!r} — the "
            "boot-law assumptions expire on a different stock kernel"
        )

    # 2. The §1.2 GPT law: every partition at its compiled-in LBA.
    gpt = observed("gpt_first_lbas")
    if isinstance(gpt, Mapping):
        for label, expected_lba in STOCK_GPT_FIRST_LBAS.items():
            actual = gpt.get(label)
            if actual != expected_lba:
                reasons.append(
                    f"GPT {label} first LBA {actual!r} != stock law "
                    f"0x{expected_lba:x} — geometry drift is never writable"
                )
    elif gpt is not None:
        reasons.append("GPT probe returned an unreadable shape — refusing")

    # 3. p3 window size (type-guarded: junk shapes fail closed, never crash).
    sectors = observed("minerfs_sectors")
    if sectors is not None:
        try:
            if int(sectors) != MINERFS_SECTORS:
                reasons.append(
                    f"minerfs p3 {sectors} sectors != stock {MINERFS_SECTORS}"
                )
        except (TypeError, ValueError):
            reasons.append("minerfs p3 probe returned a non-integer shape — refusing")

    # 4. Marker p2 must be virgin (first 4 KiB all zero; nonzero = refuse,
    #    §4.1.5 bounded negative — no writer is known, so none is trusted).
    #    The observation is a nonzero-byte COUNT (ADV-S19-02/03): 0 = virgin,
    #    >0 = written; absent, empty, or non-integer REFUSES — an unreadable
    #    marker is never virgin (the fail-open hole closed).
    marker = observed("marker_head_counts")
    total = nonzero = None
    if isinstance(marker, str):
        parts = marker.split()
        # S22-14: canonical spelling only — the applets' wc output never
        # carries a leading zero, so "04096 0" (value-equal 4096) is an
        # unparseable observation, never a total. The digits-only + no-
        # leading-zero pair is the exact shape both stock and host wc emit.
        if (len(parts) == 2
                and all(
                    part.isascii() and part.isdigit()
                    and (part == "0" or not part.startswith("0"))
                    for part in parts
                )):
            total, nonzero = int(parts[0]), int(parts[1])
    if marker is not None and total is None:
        reasons.append(
            "marker p2 probe returned an unparseable two-count — an "
            "unreadable marker is never virgin (fail-closed)"
        )
    if total is not None:
        if total != 4096:
            reasons.append(
                f"marker p2 read {total} of 4096 bytes — unreadable or "
                "truncated is never virgin (ADV-S20-01)"
            )
        elif nonzero > 0:
            reasons.append(
                f"marker p2 head has {nonzero} nonzero bytes — unknown writer state"
            )

    # 5. p3 first-member attribution against the model's pinned reference.
    p3_sha = observed("p3_first_member_sha256")
    reference = references.get(target)
    if reference is None:
        reasons.append(
            f"no pinned stock p3 reference for {target} — the cell refuses "
            "until the held stock first-member sha is recorded (never a "
            "cross-model reference)"
        )
    elif p3_sha is not None and str(p3_sha).strip() != reference:
        observed_sha = str(p3_sha).strip()[:16]
        reasons.append(
            f"p3 first member {observed_sha}… does not match the pinned "
            f"stock reference — either a non-stock p3 (not writable) or a "
            "different BUILD ERA than the one pinned (the held alternates "
            "are tabulated in CV-STOCK-P3-REFERENCES.md §5)"
        )

    # 5b. The compile_time line-2 model discriminator (the seam the
    #     reference registration closed: the map was built but never
    #     consulted). miner_type_hash is board-not-model — S19 XP and
    #     S19k Pro share CVCtrl_BHB56XXX — so line 2, from the SAME build
    #     as the pinned sha, is what attributes the unit to a model row.
    #     An empty or unregistered string refuses: never a guess.
    line2 = observed("compile_time_line2")
    if not isinstance(line2, str) or not line2.strip():
        reasons.append(
            "compile_time line 2 is absent or empty — the model "
            "discriminator cannot attribute this unit (fail-closed)"
        )
    else:
        mapped = compile_map.get(line2.strip())
        if mapped is None:
            reasons.append(
                f"compile_time line 2 {line2.strip()!r} is not a registered "
                "model string — an unattributable unit is not writable"
            )
        elif mapped != target:
            reasons.append(
                f"compile_time line 2 {line2.strip()!r} attributes "
                f"{mapped}, not {target} — the model discriminator refuses"
            )

    # 6. Incumbent classification (migration vs refusal). Observations are
    #    normalized (strip) — a device leg echoing "present\n" classifies
    #    the same as "present"; the classification may never depend on the
    #    probe's trailing-newline shape.
    def _word(value: Any) -> str:
        return value.strip() if isinstance(value, str) else ""

    vnish = _word(observed("incumbent_vnish"))
    bos = _word(observed("incumbent_bos_ram"))
    if vnish == "present":
        return Cv1835AdmissionVerdict(
            "migrate_vnish_first",
            target,
            (
                "a VNish overlay unit: run their remove_firmware, verify the "
                "p3 suffix is erased (0xff from the stock member end), then "
                "re-probe — migration target, not a same-boot install",
                *reasons,  # ADV-S17-13: accumulated drift is carried, never dropped
            ),
        )
    if bos == "present":
        return Cv1835AdmissionVerdict(
            "refused",
            target,
            (
                "a Braiins RAM-mode incumbent is present — treat as "
                "migration (their runtime is volatile; power-cycle then "
                "re-probe) and NEVER install over a persistent (efuse-"
                "burned) Braiins unit: no first-party path may coexist "
                "with their boot0 hook",
            ),
        )
    efuse = observed("efuse_shadow")
    if efuse is not None and not isinstance(efuse, str):
        reasons.append("efuse shadow probe returned a non-string shape — refusing")
    elif efuse == "":
        # ADV-S20-02: cat on an unreadable sysfs node yields "" — an
        # unreadable shadow is NOT an all-zero shadow; it refuses.
        reasons.append("efuse shadow probe observed empty — unreadable refuses")
    elif isinstance(efuse, str) and efuse.strip("0: \n\t"):
        # A nonzero shadow needs per-field classification before any admit;
        # the read-only oracle is the 6822c0fb1 verdict's bench input.
        reasons.append(
            "efuse shadow is nonzero — the trust-anchor classification "
            "(6822c0fb1) must read it before any overlay-route admission"
        )

    if reasons:
        return Cv1835AdmissionVerdict("refused", target, tuple(reasons))
    return Cv1835AdmissionVerdict("admit", target, ())


def parse_parted_m_output(text: str) -> dict[str, int]:
    """The gpt_first_lbas consumer: parted -m output → {GPT name: start LBA}.

    ADV-S20-04: the probe leg names this consumer — it must exist. The
    machine format (verified byte-identical between the stock parted 3.2 —
    a static aarch64 binary — and host 3.6 by the S20 red-team) is
    colon-separated ``minor:start:end:size:type:fs/name:flags`` with a
    two-line header (``BYT;`` + the device line); on GPT disks the sixth
    field carries the GPT partition NAME. Only GPT-named rows surface;
    start values keep parted's ``s`` suffix stripped. Anything unparsable
    is skipped — the evaluator's missing-label comparison refuses.

    S22-11 (ADVERSARIAL-S22 LOW, re-verified S21-10, recorded): a GPT name
    containing a COLON mis-splits (``miner:evil`` parses as name ``miner``)
    and duplicate names keep the FIRST row (``setdefault``). No admission
    bypass exists: the misparse never fabricates an LBA — a row can only
    "impersonate" a stock label while physically sitting at that stock
    LBA, which is the gate's actual question — and /dev/mmcblk0p3 binding
    is by partition index, not GPT name. Kept as recorded, per S21-10.
    """
    mapping: dict[str, int] = {}
    for line in text.splitlines():
        if not line or line.startswith("BYT;") or ":" not in line:
            continue
        fields = line.split(":")
        if len(fields) < 7 or not fields[0].strip().isdigit():
            continue
        start_field, name = fields[1].strip(), fields[5].strip()
        if not name or not start_field.endswith("s"):
            continue
        try:
            start = int(start_field[:-1])
        except ValueError:
            continue
        if start >= 0:
            mapping.setdefault(name, start)
    return mapping
