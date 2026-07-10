# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Live numpy synth for the OMEGA v2 score.

This is a direct port of the Web Audio scheduler from ``dcent_toolbox.html``.
Voices are rendered offline into a small buffer pool and mixed by an
``OmegaSynth`` instance, which exposes a ``render(num_frames)`` method that
the :class:`ChiptunePlayer` calls from the sounddevice output callback.

Design notes:
  * Sample rate defaults to 44100 Hz to match keygen-era expectations.
  * The Web Audio scheduler is event-driven (events are flushed into a
    rolling list, then mixed by time-stamp). We mirror that here so the
    timing characteristic matches the mockup exactly.
  * Soft-clip limiter + dotted-1/16 echo are applied to the master bus
    inside ``render``.
  * No external state is touched. Safe to run inside any audio thread.
"""
from __future__ import annotations

import math
import random
import threading
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

import numpy as np

from .compose import (
    BASS_PAT,
    BASSN,
    BPM,
    CHORDS,
    COUNTER,
    MELODY,
    PROG,
    STEP_SECONDS,
    STEPS_PER_BAR,
    TOTAL_STEPS,
)

DEFAULT_SAMPLE_RATE: int = 44100


def midi_to_hz(note: float) -> float:
    return 440.0 * (2.0 ** ((note - 69.0) / 12.0))


# ---------------------------------------------------------------------------
# Voice rendering — each helper produces a float32 numpy buffer for one event.
# ---------------------------------------------------------------------------

def _square(freq: float, n_frames: int, sr: int, phase: float = 0.0) -> np.ndarray:
    t = (np.arange(n_frames, dtype=np.float64) + phase) / sr
    return np.sign(np.sin(2.0 * np.pi * freq * t)).astype(np.float32)


def _saw(freq: float, n_frames: int, sr: int, phase: float = 0.0) -> np.ndarray:
    t = (np.arange(n_frames, dtype=np.float64) + phase) / sr
    return (2.0 * ((t * freq) - np.floor(0.5 + t * freq))).astype(np.float32)


def _tri(freq: float, n_frames: int, sr: int, phase: float = 0.0) -> np.ndarray:
    t = (np.arange(n_frames, dtype=np.float64) + phase) / sr
    s = 2.0 * (t * freq - np.floor(0.5 + t * freq))
    return (2.0 * np.abs(s) - 1.0).astype(np.float32)


def _ar_env(n_frames: int, attack_frames: int, vol: float) -> np.ndarray:
    """Linear attack then exponential decay to ~0.0001."""
    env = np.empty(n_frames, dtype=np.float32)
    a = max(1, min(attack_frames, n_frames - 1))
    env[:a] = np.linspace(0.0, vol, a, endpoint=False)
    decay_len = n_frames - a
    if decay_len > 0:
        end = max(1e-4, vol * 1e-4)
        ratio = (end / max(vol, 1e-6)) ** (1.0 / decay_len)
        env[a:] = vol * (ratio ** np.arange(decay_len, dtype=np.float32))
    return env


def _onepole_lp(x: np.ndarray, cutoff_hz: float, sr: int, state: float = 0.0) -> Tuple[np.ndarray, float]:
    """Single-pole IIR lowpass. Returns (output, new_state).

    Uses a Python for-loop because the IIR recurrence (y[n] = y[n-1] + a*(x[n] - y[n-1]))
    is inherently sequential — each output depends on the previous one, so NumPy vectorisation
    is not straightforward. Performance is acceptable for the keygen TUI (short render blocks
    at 44100 Hz on desktop hardware). If this becomes a bottleneck, replace with
    scipy.signal.lfilter([a], [1, -(1-a)], x) — not a current dependency.
    """
    if cutoff_hz <= 0:
        return np.zeros_like(x), state
    dt = 1.0 / sr
    rc = 1.0 / (2.0 * math.pi * cutoff_hz)
    a = dt / (rc + dt)
    y = np.empty_like(x)
    s = state
    for i in range(x.shape[0]):
        s = s + a * (x[i] - s)
        y[i] = s
    return y, s


def _sweep_lp(x: np.ndarray, cutoff_start: float, cutoff_end: float, sr: int) -> np.ndarray:
    """Time-varying single-pole lowpass — exponential sweep from start to end.

    The per-sample varying coefficient a[i] prevents closed-form vectorisation
    (each step depends on the prior output). See _onepole_lp for the fixed-cutoff
    alternative and the scipy upgrade path.
    """
    n = x.shape[0]
    if n == 0:
        return x
    log_start = math.log(max(1.0, cutoff_start))
    log_end = math.log(max(1.0, cutoff_end))
    cutoffs = np.exp(np.linspace(log_start, log_end, n))
    dt = 1.0 / sr
    rc = 1.0 / (2.0 * math.pi * cutoffs)
    a = dt / (rc + dt)
    y = np.empty_like(x)
    s = 0.0
    for i in range(n):
        s = s + a[i] * (x[i] - s)
        y[i] = s
    return y


def lead_voice(note: int, dur_s: float, vol: float, sr: int) -> np.ndarray:
    """Detuned square pair with linear attack + exp decay envelope."""
    n = int(dur_s * sr)
    if n <= 0:
        return np.zeros(0, dtype=np.float32)
    f = midi_to_hz(note)
    a_frames = max(1, int(0.004 * sr))
    env = _ar_env(n, a_frames, vol)
    out = np.zeros(n, dtype=np.float32)
    for det_cents in (-7.0, 7.0):
        det = 2.0 ** (det_cents / 1200.0)
        out += _square(f * det, n, sr) * env
    return out * 0.5


def arp_step(chord: Tuple[int, int, int], dur_s: float, vol: float, sr: int) -> np.ndarray:
    """Triple-arp: cycle the 3 chord tones across the 1/16 step."""
    n = int(dur_s * sr)
    if n <= 0:
        return np.zeros(0, dtype=np.float32)
    out = np.zeros(n, dtype=np.float32)
    sub = n // 3
    for i in range(3):
        a_frames = max(1, int(0.0015 * sr))
        if sub <= 0:
            break
        env = _ar_env(sub, a_frames, vol)
        seg = _square(midi_to_hz(chord[i] + 24), sub, sr) * env
        start = i * sub
        out[start : start + sub] += seg
    return out


def bass_voice(note: int, dur_s: float, vol: float, sr: int, open_filter: bool = False) -> np.ndarray:
    """Detuned saw pair through a sweeping lowpass."""
    n = int(dur_s * sr)
    if n <= 0:
        return np.zeros(0, dtype=np.float32)
    f = midi_to_hz(note)
    a_frames = max(1, int(0.004 * sr))
    env = _ar_env(n, a_frames, vol)
    cutoff_start = 3500.0 if open_filter else 2200.0
    cutoff_end = 600.0 if open_filter else 380.0
    out = np.zeros(n, dtype=np.float32)
    for det_cents in (-8.0, 8.0):
        det = 2.0 ** (det_cents / 1200.0)
        raw = _saw(f * det, n, sr)
        filtered = _sweep_lp(raw, cutoff_start, cutoff_end, sr)
        out += filtered * env
    return out * 0.5


def counter_voice(note: int, dur_s: float, vol: float, sr: int) -> np.ndarray:
    """Triangle pad with slow attack, hold, soft decay."""
    n = int(dur_s * sr)
    if n <= 0:
        return np.zeros(0, dtype=np.float32)
    a_frames = max(1, int(0.06 * sr))
    sustain_frames = max(1, int(dur_s * 0.7 * sr))
    env = np.zeros(n, dtype=np.float32)
    a = min(a_frames, n)
    env[:a] = np.linspace(0.0, vol, a)
    if sustain_frames > a:
        s_end = min(sustain_frames, n)
        env[a:s_end] = np.linspace(vol, vol * 0.65, s_end - a)
        if n > s_end:
            decay_len = n - s_end
            end = max(1e-4, vol * 0.65 * 1e-4)
            ratio = (end / max(vol * 0.65, 1e-6)) ** (1.0 / decay_len)
            env[s_end:] = vol * 0.65 * (ratio ** np.arange(decay_len, dtype=np.float32))
    return _tri(midi_to_hz(note), n, sr) * env


def kick(sr: int) -> np.ndarray:
    n = int(0.22 * sr)
    t = np.arange(n, dtype=np.float64) / sr
    freq = 195.0 * np.exp(np.log(34.0 / 195.0) * np.minimum(t / 0.11, 1.0))
    phase = 2.0 * np.pi * np.cumsum(freq) / sr
    body = np.sin(phase) * 0.95
    env = np.exp(np.log(1e-3 / 0.95) * t / 0.2)
    body = (body * env).astype(np.float32)
    # Bright click
    click_n = int(0.012 * sr)
    click = _square(1700.0, click_n, sr) * 0.22
    click *= np.exp(np.log(1e-3 / 0.22) * np.arange(click_n) / max(1, click_n))
    out = body.copy()
    out[:click_n] += click.astype(np.float32)
    return out


def _noise(n: int, hp_hz: float, vol: float, sr: int, decay_s: float) -> np.ndarray:
    rng = np.random.default_rng(0xDCEC0DE)  # deterministic for testability
    raw = rng.uniform(-1.0, 1.0, n).astype(np.float32)
    # Simple highpass approximation via subtracting onepole lowpass
    lp, _ = _onepole_lp(raw, hp_hz, sr)
    hp = raw - lp
    env = np.exp(np.log(1e-3 / max(vol, 1e-6)) * np.arange(n) / max(1, int(decay_s * sr)))
    return (hp * vol * env).astype(np.float32)


def snare(sr: int) -> np.ndarray:
    n_noise = int(0.12 * sr)
    body = _noise(n_noise, 1600.0, 0.34, sr, 0.12)
    n_tone = int(0.1 * sr)
    t = np.arange(n_tone, dtype=np.float64) / sr
    freq = 220.0 * np.exp(np.log(140.0 / 220.0) * np.minimum(t / 0.06, 1.0))
    phase = 2.0 * np.pi * np.cumsum(freq) / sr
    tone = np.sin(phase) * 0.22 * np.exp(np.log(1e-3 / 0.22) * t / 0.09)
    out = body.copy()
    out[:n_tone] += tone.astype(np.float32)
    return out


def hat(sr: int, accent: bool) -> np.ndarray:
    dur = 0.05 if accent else 0.022
    vol = 0.13 if accent else 0.055
    return _noise(int(dur * sr), 8800.0, vol, sr, dur)


def open_hat(sr: int) -> np.ndarray:
    return _noise(int(0.18 * sr), 7200.0, 0.10, sr, 0.18)


def crash(sr: int, vol: float = 0.16) -> np.ndarray:
    return _noise(int(0.65 * sr), 4200.0, vol, sr, 0.65)


# ---------------------------------------------------------------------------
# One-shot stings — short pre-rendered cues mixed additively onto the master
# bus. These are bounded one-shots (NOT always-on effects): the accepted-share
# "drop" sting is the signature mining+demoscene moment per the design
# contract. Reuse the existing
# voice helpers so the sting timbre matches the looping score.
# ---------------------------------------------------------------------------

# Canonical sting names. The module-level ``trigger_sting`` accepts these;
# unknown names are a safe no-op (never raise).
STING_NAMES: Tuple[str, ...] = (
    "accepted_share",
    "boot_fanfare",
    "chain_dead",
    "disconnect",
)


def _concat(*bufs: np.ndarray) -> np.ndarray:
    parts = [b for b in bufs if b.size]
    if not parts:
        return np.zeros(0, dtype=np.float32)
    return np.concatenate(parts).astype(np.float32)


def _mix_at(dst: np.ndarray, src: np.ndarray, start_frame: int) -> None:
    """In-place additive mix of ``src`` into ``dst`` at ``start_frame``."""
    if src.size == 0 or start_frame >= dst.shape[0]:
        return
    end = min(dst.shape[0], start_frame + src.shape[0])
    dst[start_frame:end] += src[: end - start_frame]


def build_sting(name: str, sr: int = DEFAULT_SAMPLE_RATE) -> np.ndarray:
    """Render a short one-shot sting buffer for ``name``.

    Returns an empty buffer for unknown names (caller treats that as a
    no-op). All stings are short — the accepted-share / boot fanfare are
    the longest at well under one second — so injecting one never
    meaningfully perturbs the looping score, just layers over it.
    """
    if name == "accepted_share":
        # The DROP: a bright rising two-note lead arpeggio (~220 ms) with
        # a soft crash tail. Mining-authentic = the pool just took it.
        a = lead_voice(81, 0.11, 0.34, sr)            # A5
        b = lead_voice(88, 0.16, 0.40, sr)            # E6
        body = _concat(a, b)
        out = np.zeros(body.shape[0], dtype=np.float32)
        _mix_at(out, body, 0)
        _mix_at(out, crash(sr, 0.07), int(0.06 * sr))
        return out
    if name == "boot_fanfare":
        # Cracktro chip-stab: a 3-note power-chord climb + crash, ~360 ms.
        n1 = lead_voice(69, 0.10, 0.34, sr)           # A4
        n2 = lead_voice(76, 0.10, 0.36, sr)           # E5
        n3 = lead_voice(81, 0.20, 0.42, sr)           # A5
        body = _concat(n1, n2, n3)
        out = np.zeros(body.shape[0], dtype=np.float32)
        _mix_at(out, body, 0)
        _mix_at(out, crash(sr, 0.10), 0)
        return out
    if name == "chain_dead":
        # Alarm: a low detuned minor-2nd buzz (~260 ms). Bounded one-shot;
        # the *caller* is responsible for re-firing while the condition
        # holds — this is NOT a continuous siren.
        lo = bass_voice(33, 0.13, 0.30, sr)           # A1
        hi = bass_voice(34, 0.13, 0.30, sr)           # A#1 (minor 2nd)
        return _concat(lo, hi)
    if name == "disconnect":
        # Single short descending blip (~140 ms).
        return lead_voice(64, 0.14, 0.26, sr)         # E4
    return np.zeros(0, dtype=np.float32)


# ---------------------------------------------------------------------------
# Event-driven mixer
# ---------------------------------------------------------------------------

@dataclass
class _Event:
    """A single voice event scheduled in absolute sample-time."""
    start_frame: int
    samples: np.ndarray


@dataclass
class OmegaSynth:
    """Stateful score mixer. Call :meth:`render` to pull frames."""

    sample_rate: int = DEFAULT_SAMPLE_RATE
    volume: float = 0.85

    _events: List[_Event] = field(default_factory=list)
    _step_idx: int = 0
    _frame_clock: int = 0          # frames produced so far
    _next_step_frame: int = 0       # when to schedule the next 1/16 event
    _delay_buf: np.ndarray = field(default_factory=lambda: np.zeros(0, dtype=np.float32))
    _delay_pos: int = 0
    # One-shot sting layer. ``trigger_sting`` enqueues a pre-rendered
    # buffer here under a lock; ``render`` drains it into a live event
    # so the looping score is never disturbed (additive only).
    _sting_lock: threading.Lock = field(default_factory=threading.Lock)
    _pending_stings: List[np.ndarray] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Dotted-1/16 delay = STEP_SECONDS * 1.5
        delay_frames = max(1, int(STEP_SECONDS * 1.5 * self.sample_rate))
        self._delay_buf = np.zeros(delay_frames, dtype=np.float32)

    # -- scheduling -----------------------------------------------------
    def _push(self, start_frame: int, buf: np.ndarray) -> None:
        if buf.size == 0:
            return
        self._events.append(_Event(start_frame=start_frame, samples=buf))

    def _step_seconds_to_frames(self, secs: float) -> int:
        return int(secs * self.sample_rate)

    # -- one-shot stings -----------------------------------------------
    def trigger_sting(self, name: str) -> None:
        """Queue a one-shot sting to mix over the score on the next block.

        Thread-safe and non-blocking — pre-renders the (short) buffer on
        the caller's thread, then hands it to the audio thread under a
        lock. Unknown names are a silent no-op. Never raises.
        """
        try:
            buf = build_sting(name, self.sample_rate)
        except Exception:  # noqa: BLE001 — stings must never raise
            return
        if buf.size == 0:
            return
        with self._sting_lock:
            self._pending_stings.append(buf)

    def _schedule_one_step(self) -> None:
        sr = self.sample_rate
        step = self._step_idx % TOTAL_STEPS
        bar = step // STEPS_PER_BAR
        sib = step % STEPS_PER_BAR
        section = bar // 8
        bar_in_sec = bar % 8
        cn = PROG[bar]
        ch = CHORDS[cn]
        bn = BASSN[cn]
        t_frame = self._next_step_frame

        # LEAD — calculate held duration as in the Web Audio mockup
        mel = MELODY[step]
        if mel > 0:
            dur_steps = 1
            la = step + 1
            # Extend up to 5 more steps if they are rests
            while la < step + 6 and MELODY[la % TOTAL_STEPS] == 0:
                dur_steps += 1
                la += 1
            dur_s = min(dur_steps * STEP_SECONDS * 0.92, STEP_SECONDS * 4)
            self._push(t_frame, lead_voice(mel, dur_s, 0.09, sr))

        # COUNTER pad (sections B + D, on bar 0)
        ctn = COUNTER[step]
        if ctn > 0:
            self._push(t_frame, counter_voice(ctn, STEP_SECONDS * 16, 0.038, sr))

        # TRIPLE-ARP
        arp_vol = 0.05
        if section == 2 and bar_in_sec < 4:
            arp_vol = 0.035
        if section == 3:
            arp_vol = 0.058
        self._push(t_frame, arp_step(ch, STEP_SECONDS, arp_vol, sr))

        # BASS — section-aware
        sparse_c = section == 2 and bar_in_sec < 4
        if sparse_c:
            if sib == 0:
                self._push(t_frame, bass_voice(bn + 12, STEP_SECONDS * 8, 0.13, sr))
        elif section == 3:
            if sib % 2 == 0:
                self._push(t_frame, bass_voice(bn + BASS_PAT[sib] + 12, STEP_SECONDS * 1.85, 0.14, sr, True))
            if sib in (14, 15):
                self._push(t_frame, bass_voice(bn + 12, STEP_SECONDS * 0.9, 0.08, sr, True))
        else:
            if sib % 2 == 0:
                self._push(t_frame, bass_voice(bn + BASS_PAT[sib] + 12, STEP_SECONDS * 1.85, 0.13, sr))

        # DRUMS — section-aware
        if sparse_c:
            if sib == 0 or sib == 8:
                self._push(t_frame, kick(sr))
            if sib in (4, 12):
                self._push(t_frame, hat(sr, False))
        else:
            if sib in (0, 8, 6):
                self._push(t_frame, kick(sr))
            if sib in (4, 12):
                self._push(t_frame, snare(sr))
            if sib % 2 == 1:
                self._push(t_frame, hat(sr, sib in (7, 15)))
            if sib == 7:
                self._push(t_frame, open_hat(sr))

        # FILLS
        if bar == 7 and sib in (14, 15):
            self._push(t_frame, snare(sr))
            self._push(t_frame + self._step_seconds_to_frames(STEP_SECONDS * 0.5), snare(sr))
        if bar == 15 and sib >= 12:
            self._push(t_frame, snare(sr))
            if sib >= 13:
                self._push(t_frame + self._step_seconds_to_frames(STEP_SECONDS * 0.5), snare(sr))
        if bar == 23 and sib >= 8:
            self._push(t_frame, snare(sr))
            if sib >= 12:
                self._push(t_frame + self._step_seconds_to_frames(STEP_SECONDS * 0.5), snare(sr))
        if bar == 31 and sib >= 12:
            self._push(t_frame, snare(sr))
            self._push(t_frame + self._step_seconds_to_frames(STEP_SECONDS * 0.5), snare(sr))
        if bar == 31 and sib == 15:
            self._push(t_frame, crash(sr, 0.22))

        # SECTION-START CRASHES
        if sib == 0:
            if bar == 0:
                self._push(t_frame, crash(sr, 0.16))
            elif bar == 8:
                self._push(t_frame, crash(sr, 0.14))
            elif bar == 16:
                self._push(t_frame, crash(sr, 0.10))
            elif bar == 24:
                self._push(t_frame, crash(sr, 0.22))

        self._next_step_frame += self._step_seconds_to_frames(STEP_SECONDS)
        self._step_idx += 1

    # -- master ---------------------------------------------------------
    def _apply_delay(self, buf: np.ndarray) -> np.ndarray:
        """Dotted-1/16 echo with feedback 0.26, wet mix 0.18.

        The circular-buffer read-modify-write is sequential by necessity: each
        sample both reads and writes the same delay-line position, so NumPy
        slicing cannot safely replace the loop without restructuring the buffer
        management. Acceptable for desktop render-block sizes.
        """
        if self._delay_buf.size == 0:
            return buf
        out = np.empty_like(buf)
        dbuf = self._delay_buf
        dlen = dbuf.shape[0]
        pos = self._delay_pos
        for i in range(buf.shape[0]):
            wet = dbuf[pos]
            out[i] = buf[i] + 0.18 * wet
            dbuf[pos] = buf[i] + 0.26 * wet
            pos += 1
            if pos >= dlen:
                pos = 0
        self._delay_pos = pos
        return out

    @staticmethod
    def _soft_clip(buf: np.ndarray) -> np.ndarray:
        return np.tanh(buf * 2.2) * 0.8

    def render(self, n_frames: int) -> np.ndarray:
        """Pull ``n_frames`` of float32 mono PCM from the score."""
        # Schedule until our event window covers the render block plus headroom
        horizon = self._frame_clock + n_frames + int(0.25 * self.sample_rate)
        while self._next_step_frame < horizon:
            self._schedule_one_step()

        out = np.zeros(n_frames, dtype=np.float32)
        block_start = self._frame_clock
        block_end = block_start + n_frames

        # Mix every event whose buffer overlaps [block_start, block_end)
        remaining: List[_Event] = []
        for ev in self._events:
            ev_start = ev.start_frame
            ev_end = ev_start + ev.samples.shape[0]
            if ev_end <= block_start:
                continue  # already past
            if ev_start >= block_end:
                remaining.append(ev)  # still in the future
                continue
            # Overlap region
            src_start = max(0, block_start - ev_start)
            src_end = min(ev.samples.shape[0], block_end - ev_start)
            dst_start = max(0, ev_start - block_start)
            dst_end = dst_start + (src_end - src_start)
            out[dst_start:dst_end] += ev.samples[src_start:src_end]
            if ev_end > block_end:
                remaining.append(ev)
        self._events = remaining

        # Drain any one-shot stings queued since the last block. A sting
        # may be longer than one render block, so re-queue the tail as a
        # future-anchored event (offset 0 → it continues from the next
        # block's start). Additive only; the loop is untouched.
        with self._sting_lock:
            pending = self._pending_stings
            self._pending_stings = []
        for sbuf in pending:
            head = sbuf[:n_frames]
            out[: head.shape[0]] += head
            if sbuf.shape[0] > n_frames:
                self._events.append(
                    _Event(start_frame=block_end, samples=sbuf[n_frames:])
                )

        # Master bus: delay → soft clip (volume applied before saturation) → fixed post-lim gain.
        # Volume enters via soft_clip(echoed * self.volume); the 0.22 here is the fixed
        # post-limiter attenuation from the Web Audio mockup (postLim gain stage).
        echoed = self._apply_delay(out)
        clipped = self._soft_clip(echoed * self.volume)
        clipped *= 0.22
        self._frame_clock = block_end
        return clipped.astype(np.float32)
