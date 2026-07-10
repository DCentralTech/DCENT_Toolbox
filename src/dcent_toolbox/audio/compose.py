# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""OMEGA v2 — 32-bar keygen score, ported verbatim from the HTML mockup.

This module is the single source of truth for the OMEGA v2 composition. It
exposes the constants used by :mod:`dcent_toolbox.audio.synth` (live playback)
and an :func:`write_it_module` writer that emits a real Impulse Tracker
``.it`` file (the canonical scene file format). Running this module as
``python -m dcent_toolbox.audio.compose`` regenerates the bundled
``assets/omega.it`` deterministically.

The score is sectioned A (intro) -> B (variation) -> C (Dm bridge) -> D (climax)
at 180 BPM, 16 steps per bar, 32 bars total = 512 steps.
"""
from __future__ import annotations

import io
import struct
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

# ---------------------------------------------------------------------------
# Score (verbatim port from dcent_toolbox.html OMEGA v2 — DO NOT edit unless
# you mean to change the music; this is the canonical mockup composition).
# ---------------------------------------------------------------------------

BPM: int = 180
STEPS_PER_BAR: int = 16
BARS: int = 32
TOTAL_STEPS: int = BARS * STEPS_PER_BAR  # 512
STEP_SECONDS: float = (60.0 / BPM) / 4.0  # 1/16 note

CHORDS: Dict[str, Tuple[int, int, int]] = {
    "Am": (69, 72, 76),
    "G":  (67, 71, 74),
    "F":  (65, 69, 72),
    "E":  (64, 68, 71),
    "Dm": (62, 65, 69),
    "C":  (60, 64, 67),
}
BASSN: Dict[str, int] = {"Am": 33, "G": 31, "F": 29, "E": 28, "Dm": 26, "C": 24}

# 32-bar progression: A intro -> B variation -> C bridge (Dm) -> D climax
PROG: List[str] = [
    "Am", "G", "F", "E", "Am", "G", "F", "E",   # A
    "Am", "G", "F", "E", "Am", "G", "F", "E",   # B
    "Dm", "G", "F", "E", "Dm", "G", "F", "E",   # C
    "Am", "G", "F", "E", "Am", "G", "F", "E",   # D
]

# 512-step melody = 32 bars * 16 steps. 0 = rest.
MELODY: List[int] = [
    # ===== SECTION A (bars 0-7) - main theme =====
    69, 0, 72, 0, 76, 0, 81, 0,  84, 76, 81, 76,  72, 0, 76, 81,
    67, 0, 71, 0, 74, 0, 79, 0,  83, 74, 79, 74,  71, 0, 74, 79,
    65, 0, 69, 0, 72, 0, 77, 0,  81, 72, 77, 72,  69, 0, 72, 77,
    64, 0, 68, 0, 71, 0, 76, 0,  80, 71, 76, 71,  68, 0, 71, 76,
    88, 84, 81, 76,  81, 84, 88, 84,  81, 76, 72, 76,  81, 84, 88, 89,
    86, 83, 79, 74,  79, 83, 86, 83,  79, 74, 71, 74,  79, 83, 86, 87,
    84, 81, 77, 72,  77, 81, 84, 81,  77, 72, 69, 72,  77, 81, 84, 85,
    83, 80, 76, 71,  76, 80, 83, 80,  76, 71, 68, 71,  76, 80, 84, 83,

    # ===== SECTION B (bars 8-15) - syncopated variation =====
    0, 76, 0, 79, 76, 0, 81, 79,   0, 84, 81, 79, 76, 79, 72, 76,
    0, 74, 77, 74,  0, 71, 74, 77,  0, 79, 77, 74, 71, 74, 67, 71,
    0, 72, 0, 76, 72, 0, 77, 76,   0, 81, 77, 76, 72, 76, 69, 72,
    0, 71, 0, 74, 71, 0, 76, 74,   0, 80, 76, 74, 71, 74, 68, 71,
    0, 88, 0, 84, 88, 0, 91, 88,   0, 93, 91, 88, 84, 88, 81, 84,
    0, 86, 0, 89, 86, 0, 91, 89,   0, 93, 91, 89, 86, 89, 83, 86,
    0, 84, 0, 88, 84, 0, 89, 88,   0, 93, 89, 88, 84, 88, 81, 84,
    0, 83, 0, 86, 83, 0, 88, 86,   0, 92, 88, 86, 83, 80, 76, 80,

    # ===== SECTION C (bars 16-23) - bridge in Dm =====
    62, 0, 0, 65,  0, 69, 0, 0,  72, 0, 69, 65,   0, 62, 0, 0,
    67, 0, 0, 71,  0, 74, 0, 0,  71, 0, 67, 0,   65, 0, 67, 0,
    65, 0, 0, 69,  0, 72, 0, 76,  0, 72, 0, 69,   0, 65, 0, 0,
    64, 0, 68, 0, 71, 0, 68, 0,  64, 0, 68, 71,   0, 74, 0, 71,
    74, 77, 81, 77, 74, 77, 81, 84,  81, 77, 74, 77,  81, 84, 86, 84,
    86, 83, 79, 83, 86, 89, 86, 83,  79, 83, 86, 89,  86, 83, 79, 83,
    84, 81, 77, 81, 84, 88, 84, 81,  77, 81, 84, 88,  89, 88, 84, 81,
    76, 78, 80, 81, 83, 84, 86, 87,  88, 89, 90, 91,  92, 91, 92, 95,

    # ===== SECTION D (bars 24-31) - climax with octave jumps =====
    88, 81, 84, 88, 76, 81, 84, 88,  81, 84, 88, 93,  88, 84, 81, 76,
    86, 79, 83, 86, 79, 83, 86, 91,  86, 83, 79, 83,  86, 79, 75, 79,
    89, 84, 81, 77, 81, 84, 89, 84,  81, 84, 89, 84,  81, 77, 81, 84,
    88, 80, 83, 76, 80, 83, 88, 83,  80, 83, 88, 80,  76, 80, 83, 88,
    93, 88, 84, 81, 93, 88, 84, 81,  93, 88, 96, 88,  93, 84, 88, 93,
    91, 86, 83, 79, 91, 86, 83, 91,  95, 91, 86, 83,  91, 86, 79, 86,
    96, 89, 84, 81, 96, 89, 84, 96, 100, 96, 89, 84,  96, 89, 81, 89,
    100, 96, 92, 88, 96, 92, 88, 83,  92, 88, 83, 80,  88, 83, 76, 81,
]
assert len(MELODY) == TOTAL_STEPS, f"MELODY must be {TOTAL_STEPS} steps, got {len(MELODY)}"
assert len(PROG) == BARS, f"PROG must be {BARS} bars, got {len(PROG)}"


def _build_counter() -> List[int]:
    """Bar-held pad notes for sections B (chord 5th + 12) and D (root + 24)."""
    arr = [0] * TOTAL_STEPS
    # Section B: chord 5th held across each bar (subtle harmonic pad)
    for b in range(8, 16):
        arr[b * STEPS_PER_BAR] = CHORDS[PROG[b]][2] + 12
    # Section D: root + 2 octaves held (anthemic power chord pad)
    for b in range(24, 32):
        arr[b * STEPS_PER_BAR] = CHORDS[PROG[b]][0] + 24
    return arr


COUNTER: List[int] = _build_counter()

# Bass step pattern (16 steps per bar). 0 = root, 12 = root+octave, 7 = +5th.
BASS_PAT: Tuple[int, ...] = (0, 0, 0, 0, 0, 0, 12, 0,  0, 0, 0, 0, 0, 0, 12, 7)
assert len(BASS_PAT) == STEPS_PER_BAR


# ---------------------------------------------------------------------------
# Impulse Tracker (.it) writer
# ---------------------------------------------------------------------------
#
# We emit a minimal but valid IT v2.14 module that opens in OpenMPT / XMPlay /
# libopenmpt. This is purely a "scene token" asset; the live synth player
# never loads it. Layout:
#
#   - IT header (192 bytes) + 32 orders + 4 instrument-offset pointers
#     + 5 sample-offset pointers + 32 pattern-offset pointers
#   - 4 IT instruments (lead, bass, counter, drums) — pointing at samples
#   - 5 IT samples (short square wave + short sawtooth + 3 noise hits)
#   - 32 patterns, each 32 rows x 5 channels (lead/arp/bass/counter/drum)
#
# Reference: ITTECH.TXT v2.15 (Schism Tracker docs).

_IT_MAGIC = b"IMPM"
_INSTRUMENT_NAME_LEAD = "OMEGA_LEAD"
_INSTRUMENT_NAME_BASS = "OMEGA_BASS"
_INSTRUMENT_NAME_PAD  = "OMEGA_PAD"
_INSTRUMENT_NAME_DRUM = "OMEGA_DRUM"

# OpenMPT note encoding: 1..119 = C-0..B-9, 0 = no note, 254 = note cut, 255 = no note.
# IT note value 60 == C-5 == MIDI 60. Mapping is direct.


def _make_square_sample(length: int = 256) -> bytes:
    """Generate an 8-bit signed mono square wave loop sample."""
    half = length // 2
    samples = bytearray(length)
    for i in range(half):
        samples[i] = 0x60  # +96
    for i in range(half, length):
        samples[i] = 256 - 0x60  # -96 as unsigned byte
    return bytes(samples)


def _make_saw_sample(length: int = 256) -> bytes:
    """Generate an 8-bit signed mono sawtooth loop sample."""
    samples = bytearray(length)
    for i in range(length):
        # ramp from -96 to +96
        v = int(-96 + (192 * i) / (length - 1))
        samples[i] = v if v >= 0 else 256 + v
    return bytes(samples)


def _make_noise_sample(length: int, peak: int = 96) -> bytes:
    """Deterministic pseudo-random noise (LCG, seeded). 8-bit signed mono."""
    state = 0xC0FFEE
    samples = bytearray(length)
    for i in range(length):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        v = ((state >> 7) % (peak * 2 + 1)) - peak
        samples[i] = v if v >= 0 else 256 + v
    return bytes(samples)


def _pad_name(name: str, size: int) -> bytes:
    b = name.encode("ascii", "replace")[: size - 1]
    return b + b"\x00" * (size - len(b))


def _write_it_instrument_header(name: str, sample_idx: int) -> bytes:
    """Build an IT 2.14 instrument header (554 bytes)."""
    buf = bytearray(554)
    buf[0:4] = b"IMPI"
    # 4..16 dosfname (12 bytes)
    buf[4:16] = b"\x00" * 12
    # 16..20 NNA / DCT / DCA / fadeout_lo
    buf[16] = 0  # NNA cut
    buf[17] = 0  # DCT off
    buf[18] = 0  # DCA cut
    # 20..22 fadeout (LE word, 0..1024)
    struct.pack_into("<H", buf, 20, 256)
    # 22..23 PPS / PPC
    # 24..25 GbV (global volume 0..128), DfP (default pan 0..64 + 128 if enabled)
    buf[24] = 64
    buf[25] = 0x20 | 0x80  # center pan, enabled
    # 26..27 RV / RP
    # 28..30 TrkVers (word)
    struct.pack_into("<H", buf, 28, 0x0214)
    # 30 NoS (number of samples)
    buf[30] = 1
    # 32..58 Instrument name (26 bytes)
    buf[32:58] = _pad_name(name, 26)
    # 58..60 IFC / IFR (filter cutoff / resonance)
    # 60..63 MCh / MPr / MIDIBnk
    # Note-Sample/Keyboard table: 120 entries of (note, sample). 64..304
    for i in range(120):
        buf[64 + i * 2 + 0] = i
        buf[64 + i * 2 + 1] = sample_idx + 1  # IT sample slots are 1-indexed
    # 304..504 volume envelope (200 bytes) — leave zeroed (disabled)
    # 504..554 pan + pitch envelope (50 bytes) — leave zeroed
    return bytes(buf)


def _write_it_sample_header(name: str, sample_data_offset: int, sample_length: int, c5speed: int, loop: bool) -> bytes:
    """Build an IT sample header (80 bytes)."""
    buf = bytearray(80)
    buf[0:4] = b"IMPS"
    # 4..16 dosfname
    buf[4:16] = b"\x00" * 12
    # 16 GvL (global volume 0..64)
    buf[16] = 0
    buf[17] = 64
    # 18 Flag bits: bit0=1 (sample associated), bit4=1 (loop)
    flags = 0x01
    if loop:
        flags |= 0x10
    buf[18] = flags
    # 19 Vol (default 0..64)
    buf[19] = 64
    # 20..46 Sample name (26 bytes)
    buf[20:46] = _pad_name(name, 26)
    # 46 Cvt (1 = signed samples; 0 = unsigned). We're emitting unsigned 8-bit.
    buf[46] = 0
    # 47 DfP (default pan)
    buf[47] = 0x20 | 0x80
    # 48..52 sample length (frames)
    struct.pack_into("<I", buf, 48, sample_length)
    # 52..56 loop start
    struct.pack_into("<I", buf, 52, 0)
    # 56..60 loop end
    struct.pack_into("<I", buf, 56, sample_length if loop else 0)
    # 60..64 C5Speed
    struct.pack_into("<I", buf, 60, c5speed)
    # 64..68 SusLoopBeg
    # 68..72 SusLoopEnd
    # 72..76 SamplePointer (will be patched in once we know the offset)
    struct.pack_into("<I", buf, 72, sample_data_offset)
    # 76 ViS / ViD / ViR / ViT (vibrato params)
    return bytes(buf)


def _encode_pattern(rows: int, channels: int, notes: Sequence[Sequence[Tuple[int, int]]]) -> bytes:
    """Encode a packed IT pattern. ``notes[row][channel] = (note, instrument)``.

    note == 0 means empty cell; otherwise note is the IT note number (60 = C-5).
    """
    body = bytearray()
    for r in range(rows):
        for c in range(channels):
            note, instr = notes[r][c]
            if note == 0:
                continue
            chan_byte = (c + 1) | 0x80  # bit 7 = use mask byte
            mask = 0x01 | 0x02  # note + instrument fields present
            body.append(chan_byte)
            body.append(mask)
            body.append(note)
            body.append(instr)
        body.append(0)  # end-of-row marker
    return bytes(body)


def _midi_to_it_note(midi: int) -> int:
    """Convert MIDI note number to IT note byte. MIDI 60 (C4) -> IT 60 (C-5).

    IT note 60 maps to its built-in C-5; in IT-land "C-5" is treated as the
    reference pitch for the C5Speed sample-rate field. We keep the mapping
    1:1 with MIDI so the IT file plays in the same octave OpenMPT uses.
    """
    return max(1, min(119, midi))


def build_omega_it() -> bytes:
    """Return the OMEGA v2 score as a complete IT v2.14 module byte-string."""
    rows_per_pattern = STEPS_PER_BAR  # 16 rows/pattern, one pattern per bar (32 total)
    channels = 5  # LEAD, ARP, BASS, COUNTER, DRUM

    # Build patterns: one pattern per bar, 16 rows each.
    pattern_blobs: List[bytes] = []
    for bar in range(BARS):
        rows: List[List[Tuple[int, int]]] = [[(0, 0)] * channels for _ in range(rows_per_pattern)]
        chord = CHORDS[PROG[bar]]
        bn = BASSN[PROG[bar]]
        for sib in range(STEPS_PER_BAR):
            step_idx = bar * STEPS_PER_BAR + sib
            # Lead
            mel = MELODY[step_idx]
            if mel > 0:
                rows[sib][0] = (_midi_to_it_note(mel), 1)
            # Triple-arp condensed to one note per row (just the lowest chord tone)
            rows[sib][1] = (_midi_to_it_note(chord[sib % 3] + 12), 1)
            # Counter pad on row 0 of bar (sections B+D)
            cn = COUNTER[step_idx]
            if cn > 0:
                rows[sib][3] = (_midi_to_it_note(cn), 3)
            # Bass on even steps
            if sib % 2 == 0:
                rows[sib][2] = (_midi_to_it_note(bn + BASS_PAT[sib] + 12), 2)
            # Drums
            if sib == 0 or sib == 8 or sib == 6:
                rows[sib][4] = (36, 4)  # kick
            elif sib == 4 or sib == 12:
                rows[sib][4] = (38, 4)  # snare
            elif sib % 2 == 1:
                rows[sib][4] = (42, 4)  # hat
        pattern_blobs.append(_encode_pattern(rows_per_pattern, channels, rows))

    # Sample data
    lead_sample = _make_square_sample(256)
    bass_sample = _make_saw_sample(256)
    pad_sample  = _make_square_sample(512)
    kick_sample = _make_noise_sample(2048, peak=110)
    hat_sample  = _make_noise_sample(1024, peak=80)

    samples_data: List[Tuple[str, bytes, int, bool]] = [
        # (name, raw bytes, C5Speed, loop?)
        ("square_lead", lead_sample, 8363, True),
        ("saw_bass",    bass_sample, 8363, True),
        ("pad",         pad_sample,  8363, True),
        ("noise_kick",  kick_sample, 8363, False),
        ("noise_hat",   hat_sample,  8363, False),
    ]
    num_samples = len(samples_data)
    num_instruments = 4
    num_patterns = BARS
    num_orders = BARS

    # ---- Build the file in two passes: first compute offsets, then fill them.
    # IT header is 192 bytes + 32 orders + 4*instr ptrs + 5*sample ptrs + 32*pattern ptrs.
    header_end = 192
    orders_end = header_end + num_orders
    instr_ptrs_end = orders_end + num_instruments * 4
    sample_ptrs_end = instr_ptrs_end + num_samples * 4
    pattern_ptrs_end = sample_ptrs_end + num_patterns * 4

    # Layout order after that:
    #   instrument headers (554 each)
    #   sample headers (80 each) — sample-data offsets patched once we know
    #   pattern blobs
    #   sample data
    instr_block_start = pattern_ptrs_end
    sample_hdr_start = instr_block_start + num_instruments * 554
    pattern_block_start = sample_hdr_start + num_samples * 80

    # Compute pattern offsets
    pattern_offsets: List[int] = []
    cursor = pattern_block_start
    pattern_chunks: List[bytes] = []
    for blob in pattern_blobs:
        pattern_offsets.append(cursor)
        # Each pattern starts with: length (word) + rows (word) + 4 reserved + data
        plen = len(blob)
        chunk = struct.pack("<HH", plen, rows_per_pattern) + b"\x00" * 4 + blob
        pattern_chunks.append(chunk)
        cursor += len(chunk)

    sample_data_start = cursor
    sample_data_offsets: List[int] = []
    dcursor = sample_data_start
    for (_name, raw, _c5, _loop) in samples_data:
        sample_data_offsets.append(dcursor)
        dcursor += len(raw)

    # ---- Build pieces ----
    header = bytearray(192)
    header[0:4] = _IT_MAGIC
    header[4:30] = _pad_name("OMEGA v2 - DCENT", 26)
    # 30..31 PHiligt (highlight) — leave zero
    # 32..34 OrdNum, 34..36 InsNum, 36..38 SmpNum, 38..40 PatNum
    struct.pack_into("<HHHH", header, 32, num_orders, num_instruments, num_samples, num_patterns)
    # 40..42 Cwt / 42..44 Cmwt
    struct.pack_into("<HH", header, 40, 0x0214, 0x0214)
    # 44..46 Flags: bit0=stereo, bit2=use_instruments
    struct.pack_into("<H", header, 44, 0x0001 | 0x0004)
    # 46..48 Special
    # 48 GV (global volume 0..128), 49 MV (mix volume), 50 IS (initial speed), 51 IT (initial tempo)
    header[48] = 128
    header[49] = 48
    header[50] = 6  # IS (initial speed) — ticks per row
    # IT timing: rows/min = 24 * Tempo / Speed. The OMEGA v2 score is
    # BPM=180 with STEPS_PER_BAR=16 (1/16-note rows), so it plays at
    # 180/4 = 45 bars/min = 45 * 16 = 720 rows/min. Solving
    # 24 * Tempo / 6 = 720 gives Tempo = 180. The old hard-coded 120
    # made OpenMPT/XMPlay play the bundled token ~33% too slow.
    # NOTE: this field ONLY affects the bundled .it scene token; the
    # live in-app synth is driven by STEP_SECONDS = (60/BPM)/4 (see
    # module top), which is independent of this byte — fixing it here
    # does not desync the live mix.
    header[51] = (24 * BPM) // (4 * header[50])  # = 180 for BPM=180, IS=6
    # 52 Sep (panning sep), 53 PWD (pitch wheel depth)
    header[52] = 128
    # 54..56 MsgLgth, 56..60 MsgOffset, 60..64 Reserved
    # 64..128 ChnlPan (64 bytes)
    for i in range(64):
        header[64 + i] = 32  # center
    # 128..192 ChnlVol (64 bytes)
    for i in range(64):
        header[128 + i] = 64 if i < channels else 0

    parts = bytearray()
    parts.extend(header)

    # Orders: 0..31 then 0xFF stop marker
    orders = bytearray(num_orders)
    for i in range(num_orders):
        orders[i] = i
    parts.extend(orders)

    # Instrument pointers
    instr_ptrs = bytearray()
    for i in range(num_instruments):
        instr_ptrs.extend(struct.pack("<I", instr_block_start + i * 554))
    parts.extend(instr_ptrs)

    # Sample pointers
    sample_ptrs = bytearray()
    for i in range(num_samples):
        sample_ptrs.extend(struct.pack("<I", sample_hdr_start + i * 80))
    parts.extend(sample_ptrs)

    # Pattern pointers
    pattern_ptrs = bytearray()
    for off in pattern_offsets:
        pattern_ptrs.extend(struct.pack("<I", off))
    parts.extend(pattern_ptrs)

    # Instrument headers — instr 1->sample1 (square lead), 2->sample2 (saw bass),
    # 3->sample3 (pad), 4->sample4 (noise kick)
    parts.extend(_write_it_instrument_header(_INSTRUMENT_NAME_LEAD, 0))
    parts.extend(_write_it_instrument_header(_INSTRUMENT_NAME_BASS, 1))
    parts.extend(_write_it_instrument_header(_INSTRUMENT_NAME_PAD,  2))
    parts.extend(_write_it_instrument_header(_INSTRUMENT_NAME_DRUM, 3))

    # Sample headers
    for i, (name, raw, c5, loop) in enumerate(samples_data):
        parts.extend(_write_it_sample_header(name, sample_data_offsets[i], len(raw), c5, loop))

    # Patterns
    for chunk in pattern_chunks:
        parts.extend(chunk)

    # Sample data
    for _name, raw, _c5, _loop in samples_data:
        parts.extend(raw)

    return bytes(parts)


def write_it_module(target: Path) -> int:
    """Write the deterministic OMEGA v2 .it module to ``target``.

    Returns the number of bytes written. Used by the package build to refresh
    ``assets/omega.it`` and by tests to confirm the module is valid.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    data = build_omega_it()
    target.write_bytes(data)
    return len(data)


def asset_path() -> Path:
    """Return the path of the bundled OMEGA v2 .it asset."""
    return Path(__file__).resolve().parent / "assets" / "omega.it"


def main() -> None:  # pragma: no cover - CLI helper
    path = asset_path()
    n = write_it_module(path)
    print(f"wrote {n} bytes -> {path}")


if __name__ == "__main__":  # pragma: no cover
    main()
