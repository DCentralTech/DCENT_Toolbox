#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""
Stratum V1 Transparent Proxy

Sits between a miner and a pool, forwarding all messages bidirectionally
while logging, decoding, and analyzing the traffic in real time.

Features:
  - Transparent pass-through: miner connects to proxy, proxy connects to pool
  - Full JSON-RPC decode and pretty-print of every Stratum message
  - Bidirectional logging with timestamps and direction indicators
  - Share tracking: submitted, accepted, rejected with per-job stats
  - Difficulty change tracking with timeline
  - Local hashrate estimation from accepted shares
  - Version rolling detection and mask tracking
  - Session summary on disconnect

Architecture:
  Miner <--TCP--> [Proxy :listen_port] <--TCP--> Pool :pool_port

  The proxy uses select() for non-blocking bidirectional forwarding.
  No threading required. Each message is decoded, logged, and forwarded
  unchanged (fully transparent to both sides).

Usage:
  stratum_proxy.py --listen 3333 --pool stratum+tcp://pool.example.com:3333
  stratum_proxy.py --listen 4444 --pool stratum+tcp://solo.ckpool.org:3333 --log proxy.log
  stratum_proxy.py --test

Python stdlib only.
"""

import argparse
import hashlib
import json
import math
import os
import select
import socket
import struct
import sys
import time
import traceback
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BUFFER_SIZE = 8192
DEFAULT_LISTEN_PORT = 3333
DIRECTION_MINER = "MINER->POOL"
DIRECTION_POOL = "POOL->MINER"
BENCH_CAPTURE_SCHEMA = "dcentos-stratum-v1-bench-events/v1"
JOB_DIFFICULTY_LIMIT = 4096


# ---------------------------------------------------------------------------
# URL parsing
# ---------------------------------------------------------------------------

def parse_pool_url(url):
    """Parse a stratum pool URL into (host, port)."""
    original = url
    if url.startswith('stratum+tcp://'):
        url = 'tcp://' + url[len('stratum+tcp://'):]
    elif url.startswith('stratum+ssl://'):
        raise ValueError("SSL/TLS not supported (use stratum+tcp://)")
    elif '://' not in url:
        url = 'tcp://' + url

    parsed = urlparse(url)
    host = parsed.hostname
    port = parsed.port or 3333
    if not host:
        raise ValueError(f"Could not parse host from URL: {original}")
    return host, port


# ---------------------------------------------------------------------------
# Stratum message decoder
# ---------------------------------------------------------------------------

class StratumDecoder:
    """Decode and pretty-print Stratum V1 JSON-RPC messages."""

    # Known method descriptions
    METHOD_INFO = {
        'mining.subscribe': 'Register miner with pool',
        'mining.authorize': 'Authenticate worker',
        'mining.configure': 'Negotiate extensions (version rolling)',
        'mining.notify': 'New mining job from pool',
        'mining.set_difficulty': 'Pool sets share difficulty',
        'mining.set_version_mask': 'Pool sets version rolling mask',
        'mining.submit': 'Miner submits share',
        'mining.set_extranonce': 'Pool updates extranonce',
        'mining.ping': 'Keepalive ping',
        'mining.pong': 'Keepalive pong',
        'client.get_version': 'Pool requests miner version',
        'client.reconnect': 'Pool requests reconnect',
        'client.show_message': 'Pool sends display message',
    }

    @staticmethod
    def decode(raw_json, direction):
        """Decode a JSON-RPC message and return a formatted description.

        Returns (summary_line, detail_lines, parsed_msg).
        """
        try:
            msg = json.loads(raw_json)
        except json.JSONDecodeError:
            return f"[INVALID JSON] {raw_json[:200]}", [], None

        msg_id = msg.get('id')
        method = msg.get('method')
        params = msg.get('params')
        result = msg.get('result')
        error = msg.get('error')

        lines = []

        # ---- Server notification or client request (has 'method') ----
        if method:
            info = StratumDecoder.METHOD_INFO.get(method, '')
            summary = f"{method}"
            if info:
                summary += f" - {info}"

            if method == 'mining.notify' and params and len(params) >= 9:
                lines.append(f"  Job ID:       {params[0]}")
                lines.append(f"  Prev hash:    {params[1][:32]}...{params[1][-8:]}")
                lines.append(f"  Coinb1:       {params[2][:40]}...({len(params[2])//2} bytes)")
                lines.append(f"  Coinb2:       {params[3][:40]}...({len(params[3])//2} bytes)")
                lines.append(f"  Branches:     {len(params[4])} entries")
                # Guard hex parsing of pool-supplied fields: a malformed
                # version/nbits/ntime from a buggy or hostile pool must
                # degrade to a raw display, not fail the whole message decode.
                def _hx(v):
                    try:
                        return int(v, 16)
                    except (TypeError, ValueError):
                        return None
                version_int, nbits_int, ntime_int = _hx(params[5]), _hx(params[6]), _hx(params[7])
                lines.append(
                    f"  Version:      0x{params[5]}"
                    + (f" ({version_int})" if version_int is not None else "  (invalid hex)")
                )
                lines.append(
                    f"  nBits:        0x{params[6]}"
                    + (f" (0x{nbits_int:08x})" if nbits_int is not None else "  (invalid hex)")
                )
                lines.append(
                    f"  nTime:        0x{params[7]}"
                    + (f" (epoch: {ntime_int})" if ntime_int is not None else "  (invalid hex)")
                )
                lines.append(f"  Clean jobs:   {params[8]}")

            elif method == 'mining.set_difficulty' and params:
                lines.append(f"  Difficulty:   {params[0]}")

            elif method == 'mining.subscribe' and params:
                lines.append(f"  User agent:   {params[0] if params else 'N/A'}")

            elif method == 'mining.authorize' and params:
                lines.append(f"  Worker:       {params[0] if len(params) > 0 else 'N/A'}")
                lines.append(f"  Password:     {params[1] if len(params) > 1 else 'N/A'}")

            elif method == 'mining.submit' and params:
                lines.append(f"  Worker:       {params[0] if len(params) > 0 else 'N/A'}")
                lines.append(f"  Job ID:       {params[1] if len(params) > 1 else 'N/A'}")
                lines.append(f"  Extranonce2:  {params[2] if len(params) > 2 else 'N/A'}")
                lines.append(f"  nTime:        {params[3] if len(params) > 3 else 'N/A'}")
                lines.append(f"  Nonce:        {params[4] if len(params) > 4 else 'N/A'}")
                if len(params) > 5:
                    lines.append(f"  Version bits: {params[5]}")

            elif method == 'mining.configure' and params:
                lines.append(f"  Extensions:   {params[0] if len(params) > 0 else 'N/A'}")
                if len(params) > 1 and isinstance(params[1], dict):
                    for k, v in params[1].items():
                        lines.append(f"  {k}: {v}")

            elif method == 'mining.set_version_mask' and params:
                lines.append(f"  Mask:         0x{params[0]}")

            elif method == 'mining.set_extranonce' and params:
                lines.append(f"  Extranonce1:  {params[0] if len(params) > 0 else 'N/A'}")
                lines.append(f"  EN2 size:     {params[1] if len(params) > 1 else 'N/A'}")

            elif method == 'client.show_message' and params:
                lines.append(f"  Message:      {params[0] if params else 'N/A'}")

            elif method == 'client.reconnect' and params:
                lines.append(f"  Host:         {params[0] if len(params) > 0 else 'N/A'}")
                lines.append(f"  Port:         {params[1] if len(params) > 1 else 'N/A'}")
                lines.append(f"  Wait:         {params[2] if len(params) > 2 else 0}s")

            elif params:
                lines.append(f"  Params:       {json.dumps(params)[:200]}")

            return summary, lines, msg

        # ---- Response (has 'result' or 'error', no 'method') ----
        if msg_id is not None:
            if error:
                err_code = error[0] if isinstance(error, list) and len(error) > 0 else '?'
                err_msg = error[1] if isinstance(error, list) and len(error) > 1 else str(error)
                summary = f"Response id={msg_id} ERROR [{err_code}] {err_msg}"
            elif result is True:
                summary = f"Response id={msg_id} result=true (success)"
            elif result is False:
                summary = f"Response id={msg_id} result=false (failure)"
            elif isinstance(result, list) and len(result) >= 3:
                # Likely subscribe response
                summary = f"Response id={msg_id} (subscribe result)"
                subs = result[0]
                en1 = result[1] if len(result) > 1 else '?'
                en2_size = result[2] if len(result) > 2 else '?'
                lines.append(f"  Subscriptions: {subs}")
                lines.append(f"  Extranonce1:   {en1}")
                lines.append(f"  EN2 size:      {en2_size}")
            elif isinstance(result, dict):
                # Likely configure response
                summary = f"Response id={msg_id} (configure result)"
                for k, v in result.items():
                    lines.append(f"  {k}: {v}")
            else:
                summary = f"Response id={msg_id} result={json.dumps(result)[:100]}"

            return summary, lines, msg

        summary = f"Unknown message: {json.dumps(msg)[:200]}"
        return summary, lines, msg


# ---------------------------------------------------------------------------
# Statistics tracker
# ---------------------------------------------------------------------------

class BenchCapture:
    """Write a local share-outcome stream without Stratum credentials or payloads."""

    def __init__(self, path):
        self.file = open(path, "x", encoding="utf-8", buffering=1, opener=self._open_private)
        self.sequence = 0
        self.valid = True

    @staticmethod
    def _open_private(path, flags):
        return os.open(path, flags, 0o600)

    def record(self, event, **fields):
        if not self.valid:
            return
        self.sequence += 1
        row = dict(event=event, sequence=self.sequence, unix_ms=time.time_ns() // 1_000_000)
        try:
            self.file.write(json.dumps(row | fields, allow_nan=False) + "\n")
        except OSError as error:
            self.valid = False
            print(f"[PROXY] Benchmark capture write failed: {error}", file=sys.stderr)

    def close(self, complete):
        seal = complete and self.sequence > 0
        if seal:
            self.record("end")
        try:
            self.file.close()
        except OSError as error:
            self.valid = False
            print(f"[PROXY] Benchmark capture close failed: {error}", file=sys.stderr)
        return seal and self.valid


class ProxyStats:
    """Track mining statistics from proxied traffic."""

    def __init__(self, capture=None):
        self.start_time = time.time()
        self.capture = capture

        # Connection info
        self.worker_name = None
        self.extranonce1 = None
        self.extranonce2_size = None
        self.version_rolling_mask = None
        self.user_agent = None

        # Shares
        self.shares_submitted = 0
        self.shares_accepted = 0
        self.shares_rejected = 0
        self.share_times = []           # timestamps of accepted shares
        self.share_difficulties = []    # accepted shares with known assigned difficulty

        # Difficulty
        self.current_difficulty = 1.0
        self._assigned_difficulty = None
        self._job_difficulties = {}
        self.difficulty_history = []    # (timestamp, difficulty)

        # Jobs
        self.jobs_received = 0
        self.clean_jobs_count = 0
        self.last_job_time = None
        self.job_ids = set()

        # Messages
        self.miner_messages = 0
        self.pool_messages = 0
        self.total_bytes_miner = 0
        self.total_bytes_pool = 0

        # Pending request tracking (to match submit responses)
        self._pending_submits = {}  # msg_id -> (local share number, assigned difficulty)
        self._pending_methods = {}  # msg_id -> method name
        self._capture_requests = {}  # retain RPC IDs that could collide with a share

    def on_miner_message(self, msg, raw_bytes):
        """Process a message from the miner."""
        self.miner_messages += 1
        self.total_bytes_miner += len(raw_bytes)

        if not msg:
            if self.capture:
                self.capture.valid = False
            return

        method = msg.get('method')
        params = msg.get('params')
        msg_id = msg.get('id')
        valid_id = type(msg_id) in (int, str)
        collision = valid_id and msg_id in self._pending_methods
        if self.capture and self.capture.valid and method and valid_id:
            prior_method = self._capture_requests.get(msg_id)
            if prior_method and 'mining.submit' in (prior_method, method):
                self.capture.valid = False
            self._capture_requests[msg_id] = method

        if collision and (method == 'mining.submit' or msg_id in self._pending_submits):
            # A reply cannot be assigned to either of two concurrent requests with this ID.
            self._pending_submits.pop(msg_id, None)
            if self.capture:
                self.capture.valid = False
        if method and valid_id:
            self._pending_methods[msg_id] = method

        if method == 'mining.subscribe' and params:
            self.user_agent = params[0] if params else None

        elif method == 'mining.authorize' and params:
            self.worker_name = params[0] if params else None

        elif method == 'mining.submit':
            self.shares_submitted += 1
            if self.capture:
                self.capture.record("submit", share=self.shares_submitted)
            if valid_id and not collision:
                job_id = params[1] if isinstance(params, list) and len(params) >= 2 else None
                difficulty = self._job_difficulties.get(job_id) if isinstance(job_id, str) else None
                self._pending_submits[msg_id] = (self.shares_submitted, difficulty)

        elif method == 'mining.configure' and params:
            pass  # Tracked from pool response

    def on_pool_message(self, msg, raw_bytes):
        """Process a message from the pool."""
        self.pool_messages += 1
        self.total_bytes_pool += len(raw_bytes)

        if not msg:
            if self.capture:
                self.capture.valid = False
            return

        method = msg.get('method')
        params = msg.get('params')
        result = msg.get('result')
        error = msg.get('error')
        msg_id = msg.get('id')

        # Server notifications
        if method == 'mining.notify' and params and len(params) >= 9:
            self.jobs_received += 1
            self.last_job_time = time.time()
            if params[8]:  # clean_jobs
                self.clean_jobs_count += 1
                self._job_difficulties.clear()
            if isinstance(params[0], str):
                self.job_ids.add(params[0])
                self._job_difficulties.pop(params[0], None)
                self._job_difficulties[params[0]] = self._assigned_difficulty
                if len(self._job_difficulties) > JOB_DIFFICULTY_LIMIT:
                    del self._job_difficulties[next(iter(self._job_difficulties))]

        elif method == 'mining.set_difficulty':
            try:
                new_diff = float(params[0]) if params and type(params[0]) is not bool else 0
            except (OverflowError, TypeError, ValueError):
                new_diff = 0
            self._assigned_difficulty = new_diff if 0 < new_diff < math.inf else None
            if self._assigned_difficulty is not None:
                self.difficulty_history.append((time.time(), new_diff))
                self.current_difficulty = new_diff

        elif method == 'mining.set_version_mask' and params:
            self.version_rolling_mask = int(params[0], 16)

        # Responses to our (miner's) requests
        if not method and type(msg_id) in (int, str):
            req_method = self._pending_methods.pop(msg_id, None)

            if msg_id in self._pending_submits:
                share, difficulty = self._pending_submits.pop(msg_id)

                if result is True and error is None:
                    self.shares_accepted += 1
                    self.share_times.append(time.time())
                    if difficulty is not None:
                        self.share_difficulties.append(difficulty)
                    if self.capture:
                        self.capture.record("outcome", share=share, kind="accepted", credit=difficulty)
                elif result is True:
                    # A success accompanied by an error is not a settled outcome.
                    if self.capture:
                        self.capture.valid = False
                elif error is not None or result is False:
                    self.shares_rejected += 1
                    if self.capture:
                        code = (error[0] if isinstance(error, list) and error else
                                error.get("code") if isinstance(error, dict) else None)
                        kind = "stale" if type(code) is int and code == 21 else "rejected"
                        self.capture.record("outcome", share=share, kind=kind, credit=None)

            elif req_method == 'mining.subscribe':
                if isinstance(result, list) and len(result) >= 3:
                    self.extranonce1 = result[1]
                    self.extranonce2_size = result[2]

            elif req_method == 'mining.configure':
                if isinstance(result, dict):
                    mask_str = result.get('version-rolling.mask')
                    if mask_str:
                        self.version_rolling_mask = int(mask_str, 16)

    def estimate_hashrate(self):
        """Estimate hashrate from accepted shares and difficulty.

        hashrate = (shares * difficulty * 2^32) / time_seconds
        """
        elapsed = time.time() - self.start_time
        if (len(self.share_times) < 2 or len(self.share_times) != len(self.share_difficulties)
                or self.share_times[-1] <= self.share_times[0] or elapsed <= 0):
            return 0.0

        return sum(self.share_difficulties) * (2**32) / elapsed

    def format_hashrate(self, hr):
        """Format hashrate with SI prefix."""
        units = [
            (1e18, 'EH/s'), (1e15, 'PH/s'), (1e12, 'TH/s'),
            (1e9, 'GH/s'), (1e6, 'MH/s'), (1e3, 'KH/s'), (1, 'H/s'),
        ]
        for thresh, unit in units:
            if hr >= thresh:
                return f"{hr/thresh:.2f} {unit}"
        return f"{hr:.2f} H/s"

    def summary(self):
        """Generate session summary string."""
        elapsed = time.time() - self.start_time
        hr = self.estimate_hashrate()

        lines = [
            "",
            "=" * 72,
            "Proxy Session Summary",
            "=" * 72,
            f"  Worker:          {self.worker_name or 'N/A'}",
            f"  User agent:      {self.user_agent or 'N/A'}",
            f"  Duration:        {elapsed:.1f}s ({self._fmt_duration(elapsed)})",
            f"  Extranonce1:     {self.extranonce1 or 'N/A'}",
            f"  EN2 size:        {self.extranonce2_size or 'N/A'}",
            "",
            f"  Jobs received:   {self.jobs_received}",
            f"  Clean jobs:      {self.clean_jobs_count}",
            f"  Unique job IDs:  {len(self.job_ids)}",
            "",
            f"  Shares submitted: {self.shares_submitted}",
            f"  Shares accepted:  {self.shares_accepted}",
            f"  Shares rejected:  {self.shares_rejected}",
        ]

        if self.shares_submitted > 0:
            accept_rate = self.shares_accepted / self.shares_submitted * 100
            lines.append(f"  Accept rate:      {accept_rate:.1f}%")

        lines.extend([
            "",
            f"  Current difficulty: {self.current_difficulty}",
        ])

        if self.difficulty_history:
            lines.append(f"  Difficulty changes: {len(self.difficulty_history)}")
            for ts, diff in self.difficulty_history:
                t = time.strftime('%H:%M:%S', time.localtime(ts))
                lines.append(f"    [{t}] -> {diff}")

        unknown = self.shares_accepted - len(self.share_difficulties)
        if unknown:
            lines.append(f"\n  Accepted shares with unknown assigned difficulty: {unknown}")
        elif hr > 0:
            lines.append(f"\n  Est. hashrate:   {self.format_hashrate(hr)}")

        if self.version_rolling_mask:
            lines.append(f"  Version mask:    0x{self.version_rolling_mask:08x}")

        lines.extend([
            "",
            f"  Messages (miner): {self.miner_messages} ({self.total_bytes_miner:,} bytes)",
            f"  Messages (pool):  {self.pool_messages} ({self.total_bytes_pool:,} bytes)",
            "=" * 72,
        ])

        return '\n'.join(lines)

    @staticmethod
    def _fmt_duration(secs):
        """Format seconds as human-readable."""
        if secs < 60:
            return f"{secs:.0f}s"
        elif secs < 3600:
            return f"{secs/60:.1f}m"
        else:
            return f"{secs/3600:.1f}h"


# ---------------------------------------------------------------------------
# Logger
# ---------------------------------------------------------------------------

class ProxyLogger:
    """Log proxy messages to stdout and optionally to a file."""

    def __init__(self, log_file=None, quiet=False):
        self.log_file = None
        self.quiet = quiet
        if log_file:
            self.log_file = open(log_file, 'a', encoding='utf-8')

    def log(self, direction, summary, details=None, raw=None):
        """Log a decoded message."""
        ts = time.strftime('%H:%M:%S', time.localtime())
        ms = f"{time.time() % 1:.3f}"[1:]  # .xxx

        arrow = ">>" if "MINER" in direction else "<<"
        color_dir = direction

        line = f"[{ts}{ms}] {arrow} {color_dir} | {summary}"

        if not self.quiet:
            print(line)
            if details:
                for d in details:
                    print(f"  {d}")

        if self.log_file:
            self.log_file.write(line + '\n')
            if details:
                for d in details:
                    self.log_file.write(f"  {d}\n")
            if raw:
                self.log_file.write(f"  RAW: {raw}\n")
            self.log_file.flush()

    def close(self):
        if self.log_file:
            self.log_file.close()


# ---------------------------------------------------------------------------
# Proxy server
# ---------------------------------------------------------------------------

class StratumProxy:
    """Transparent Stratum V1 proxy between miner and pool.

    Listens for a single miner connection, connects to the pool,
    and forwards all messages bidirectionally while logging them.
    """

    def __init__(self, listen_port, pool_host, pool_port,
                 log_file=None, quiet=False, debug=False, bench_capture=None):
        self.listen_port = listen_port
        self.pool_host = pool_host
        self.pool_port = pool_port
        self.debug = debug

        self.logger = ProxyLogger(log_file=log_file, quiet=quiet)
        self.stats = ProxyStats()
        self.bench_capture = bench_capture
        self.capture_complete = False
        self.capture_sealed = False
        self.decoder = StratumDecoder()

        self.server_sock = None
        self.miner_sock = None
        self.pool_sock = None
        self.running = False

        # Partial message buffers
        self.miner_buffer = b''
        self.pool_buffer = b''

    def start(self):
        """Start the proxy: listen for miner, connect to pool, relay."""
        try:
            if self.bench_capture is not None:
                self.stats.capture = BenchCapture(self.bench_capture)
            self._listen()
            self._accept_miner()
            self._connect_pool()
            if self.stats.capture:
                self.stats.capture.record("start", schema=BENCH_CAPTURE_SCHEMA)
            self._relay_loop()
        except KeyboardInterrupt:
            self.capture_complete = False
            print("\n[PROXY] Interrupted by user")
        except Exception as e:
            self.capture_complete = False
            print(f"\n[PROXY] Error: {e}")
            if self.debug:
                traceback.print_exc()
        finally:
            self._shutdown()
        if self.bench_capture is not None:
            if not self.capture_sealed:
                print("[PROXY] Benchmark capture is incomplete", file=sys.stderr)
            return self.capture_sealed

    def _listen(self):
        """Create listening socket for miner connections."""
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind(('0.0.0.0', self.listen_port))
        self.server_sock.listen(1)
        print(f"[PROXY] Listening on port {self.listen_port}")
        print(f"[PROXY] Pool target: {self.pool_host}:{self.pool_port}")
        print("[PROXY] Waiting for miner connection...")

    def _accept_miner(self):
        """Accept a single miner connection."""
        self.miner_sock, addr = self.server_sock.accept()
        self.miner_sock.setblocking(False)
        print(f"[PROXY] Miner connected from {addr[0]}:{addr[1]}")
        self.logger.log("SYSTEM", f"Miner connected from {addr[0]}:{addr[1]}")

    def _connect_pool(self):
        """Connect to the upstream pool."""
        print(f"[PROXY] Connecting to pool {self.pool_host}:{self.pool_port}...")
        self.pool_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.pool_sock.settimeout(30)
        self.pool_sock.connect((self.pool_host, self.pool_port))
        self.pool_sock.setblocking(False)
        print("[PROXY] Connected to pool")
        self.logger.log("SYSTEM", f"Connected to pool {self.pool_host}:{self.pool_port}")

    def _relay_loop(self):
        """Main relay loop using select() for non-blocking IO."""
        self.running = True
        sockets = [self.miner_sock, self.pool_sock]

        while self.running:
            try:
                readable, _, exceptional = select.select(sockets, [], sockets, 1.0)
            except KeyboardInterrupt:
                # Only seal an operator stop at a relay boundary.
                self.capture_complete = True
                print("\n[PROXY] Interrupted by user")
                break
            except (ValueError, OSError):
                break

            for sock in readable:
                if sock is self.miner_sock:
                    self._read_from_miner()
                elif sock is self.pool_sock:
                    self._read_from_pool()

            if exceptional:
                self.capture_complete = False
                print("[PROXY] Socket exception, shutting down")
                self.running = False

    def _read_from_miner(self):
        """Read data from miner, decode messages, forward to pool."""
        try:
            data = self.miner_sock.recv(BUFFER_SIZE)
        except (ConnectionError, OSError):
            print("[PROXY] Miner disconnected")
            self.running = False
            return

        if not data:
            print("[PROXY] Miner closed connection")
            if self.running:
                self.capture_complete = True
            self.running = False
            return

        self.miner_buffer += data

        # Process complete lines
        while b'\n' in self.miner_buffer:
            line, self.miner_buffer = self.miner_buffer.split(b'\n', 1)
            line = line.strip()
            if not line:
                continue

            raw = line.decode('utf-8', errors='replace')
            summary, details, msg = self.decoder.decode(raw, DIRECTION_MINER)
            self.logger.log(DIRECTION_MINER, summary, details,
                            raw=raw if self.debug else None)

            # Forward to pool (preserve original bytes + newline)
            try:
                self.pool_sock.sendall(line + b'\n')
            except (ConnectionError, OSError):
                print("[PROXY] Pool connection lost while forwarding")
                self.capture_complete = False
                self.running = False
                return
            self.stats.on_miner_message(msg, line)

    def _read_from_pool(self):
        """Read data from pool, decode messages, forward to miner."""
        try:
            data = self.pool_sock.recv(BUFFER_SIZE)
        except (ConnectionError, OSError):
            print("[PROXY] Pool disconnected")
            self.capture_complete = False
            self.running = False
            return

        if not data:
            print("[PROXY] Pool closed connection")
            if self.running:
                self.capture_complete = True
            self.running = False
            return

        self.pool_buffer += data

        # Process complete lines
        while b'\n' in self.pool_buffer:
            line, self.pool_buffer = self.pool_buffer.split(b'\n', 1)
            line = line.strip()
            if not line:
                continue

            raw = line.decode('utf-8', errors='replace')
            summary, details, msg = self.decoder.decode(raw, DIRECTION_POOL)
            self.logger.log(DIRECTION_POOL, summary, details,
                            raw=raw if self.debug else None)
            self.stats.on_pool_message(msg, line)

            # Forward to miner
            try:
                self.miner_sock.sendall(line + b'\n')
            except (ConnectionError, OSError):
                print("[PROXY] Miner connection lost while forwarding")
                self.capture_complete = False
                self.running = False
                return

    def _shutdown(self):
        """Clean shutdown: print summary, close all sockets."""
        self.running = False

        # Print summary
        print(self.stats.summary())

        for s in [self.miner_sock, self.pool_sock, self.server_sock]:
            if s:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass

        self.logger.close()
        if self.stats.capture:
            self.capture_sealed = self.stats.capture.close(
                self.capture_complete and not self.miner_buffer and not self.pool_buffer
            )
        print("[PROXY] Shutdown complete")


# ---------------------------------------------------------------------------
# Unit tests (offline, no network)
# ---------------------------------------------------------------------------

def run_tests():
    """Comprehensive offline tests."""
    print("=" * 72)
    print("Stratum Proxy - Test Suite")
    print("=" * 72)
    all_pass = True

    # -----------------------------------------------------------------------
    # Test 1: URL parsing
    # -----------------------------------------------------------------------
    print("\n[Test 1] Pool URL parsing:")
    url_tests = [
        ("stratum+tcp://pool.example.com:3333", "pool.example.com", 3333),
        ("pool.example.com:4444", "pool.example.com", 4444),
        ("tcp://pool.example.com:3333", "pool.example.com", 3333),
        ("stratum+tcp://us-east.stratum.slushpool.com:3333",
         "us-east.stratum.slushpool.com", 3333),
    ]
    for url, exp_host, exp_port in url_tests:
        host, port = parse_pool_url(url)
        if host == exp_host and port == exp_port:
            print(f"  PASS: {url} -> {host}:{port}")
        else:
            print(f"  FAIL: {url} -> {host}:{port}, expected {exp_host}:{exp_port}")
            all_pass = False

    # -----------------------------------------------------------------------
    # Test 2: Stratum decoder - mining.subscribe
    # -----------------------------------------------------------------------
    print("\n[Test 2] Decode mining.subscribe:")
    msg = json.dumps({"id": 1, "method": "mining.subscribe", "params": ["test/1.0"]})
    summary, details, parsed = StratumDecoder.decode(msg, DIRECTION_MINER)
    if "mining.subscribe" in summary:
        print(f"  PASS: '{summary}'")
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 3: Decode mining.authorize
    # -----------------------------------------------------------------------
    print("\n[Test 3] Decode mining.authorize:")
    msg = json.dumps({"id": 2, "method": "mining.authorize", "params": ["worker.1", "x"]})
    summary, details, parsed = StratumDecoder.decode(msg, DIRECTION_MINER)
    if "mining.authorize" in summary:
        print(f"  PASS: '{summary}'")
        worker_found = any("worker.1" in d for d in details)
        if worker_found:
            print("  PASS: worker name in details")
        else:
            print("  FAIL: worker name not in details")
            all_pass = False
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 4: Decode mining.notify
    # -----------------------------------------------------------------------
    print("\n[Test 4] Decode mining.notify:")
    notify_params = [
        "job_42",
        "00000000000000000007a42e058d95ee09f0f97f9c0d03dcbc7b9d0b0008e67e",
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff20",
        "ffffffff0100f2052a0100000043410496b538eeac00000000",
        ["abcd" * 16, "1234" * 16],
        "20000000",
        "171007ea",
        "5f5e1003",
        True,
    ]
    msg = json.dumps({"id": None, "method": "mining.notify", "params": notify_params})
    summary, details, parsed = StratumDecoder.decode(msg, DIRECTION_POOL)
    if "mining.notify" in summary:
        print(f"  PASS: '{summary}'")
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    job_found = any("job_42" in d for d in details)
    branch_found = any("2 entries" in d for d in details)
    clean_found = any("True" in d for d in details)
    if job_found and branch_found and clean_found:
        print("  PASS: job_id, branches, clean_jobs decoded")
    else:
        print("  FAIL: missing decoded fields")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 5: Decode mining.set_difficulty
    # -----------------------------------------------------------------------
    print("\n[Test 5] Decode mining.set_difficulty:")
    msg = json.dumps({"id": None, "method": "mining.set_difficulty", "params": [65536]})
    summary, details, parsed = StratumDecoder.decode(msg, DIRECTION_POOL)
    if "mining.set_difficulty" in summary:
        print(f"  PASS: '{summary}'")
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    diff_found = any("65536" in d for d in details)
    if diff_found:
        print("  PASS: difficulty value decoded")
    else:
        print("  FAIL: difficulty value not in details")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 6: Decode mining.submit
    # -----------------------------------------------------------------------
    print("\n[Test 6] Decode mining.submit:")
    submit_params = ["worker.1", "job_42", "00000000", "5f5e1003", "deadbeef"]
    msg = json.dumps({"id": 5, "method": "mining.submit", "params": submit_params})
    summary, details, parsed = StratumDecoder.decode(msg, DIRECTION_MINER)
    if "mining.submit" in summary:
        print(f"  PASS: '{summary}'")
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    nonce_found = any("deadbeef" in d for d in details)
    if nonce_found:
        print("  PASS: nonce value decoded")
    else:
        print("  FAIL: nonce not in details")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 7: Decode mining.submit with version bits
    # -----------------------------------------------------------------------
    print("\n[Test 7] Decode mining.submit with version rolling:")
    submit_params_vr = ["worker.1", "job_42", "00000000", "5f5e1003", "deadbeef", "00002000"]
    msg = json.dumps({"id": 6, "method": "mining.submit", "params": submit_params_vr})
    summary, details, parsed = StratumDecoder.decode(msg, DIRECTION_MINER)
    vbits_found = any("00002000" in d for d in details)
    if vbits_found:
        print("  PASS: version bits decoded")
    else:
        print("  FAIL: version bits not in details")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 8: Decode subscribe response
    # -----------------------------------------------------------------------
    print("\n[Test 8] Decode subscribe response:")
    resp = json.dumps({
        "id": 1,
        "result": [
            [["mining.set_difficulty", "sub1"], ["mining.notify", "sub2"]],
            "08000002",
            4,
        ],
        "error": None,
    })
    summary, details, parsed = StratumDecoder.decode(resp, DIRECTION_POOL)
    if "subscribe" in summary.lower() or "Response id=1" in summary:
        print(f"  PASS: '{summary}'")
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    en1_found = any("08000002" in d for d in details)
    if en1_found:
        print("  PASS: extranonce1 decoded")
    else:
        print("  FAIL: extranonce1 not in details")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 9: Decode error response
    # -----------------------------------------------------------------------
    print("\n[Test 9] Decode error response:")
    resp = json.dumps({"id": 5, "result": None, "error": [21, "Job not found", None]})
    summary, details, parsed = StratumDecoder.decode(resp, DIRECTION_POOL)
    if "ERROR" in summary and "21" in summary:
        print(f"  PASS: '{summary}'")
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 10: Decode mining.configure
    # -----------------------------------------------------------------------
    print("\n[Test 10] Decode mining.configure request:")
    configure_msg = json.dumps({
        "id": 1,
        "method": "mining.configure",
        "params": [
            ["version-rolling"],
            {"version-rolling.mask": "1fffe000", "version-rolling.min-bit-count": 2}
        ]
    })
    summary, details, parsed = StratumDecoder.decode(configure_msg, DIRECTION_MINER)
    if "mining.configure" in summary:
        print(f"  PASS: '{summary}'")
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    mask_found = any("1fffe000" in d for d in details)
    if mask_found:
        print("  PASS: version rolling mask decoded")
    else:
        print("  FAIL: mask not in details")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 11: Decode mining.configure response
    # -----------------------------------------------------------------------
    print("\n[Test 11] Decode mining.configure response:")
    configure_resp = json.dumps({
        "id": 1,
        "result": {"version-rolling": True, "version-rolling.mask": "1fffe000"},
        "error": None,
    })
    summary, details, parsed = StratumDecoder.decode(configure_resp, DIRECTION_POOL)
    if "configure" in summary.lower() or "Response id=1" in summary:
        print(f"  PASS: '{summary}'")
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 12: Statistics tracking
    # -----------------------------------------------------------------------
    print("\n[Test 12] Statistics tracking:")
    stats = ProxyStats()

    # Simulate subscribe
    sub_req = {"id": 1, "method": "mining.subscribe", "params": ["test/1.0"]}
    stats.on_miner_message(sub_req, b'{"id":1}')

    sub_resp = {
        "id": 1, "result": [
            [["mining.notify", "sub1"]],
            "08000002", 4
        ], "error": None
    }
    stats._pending_methods[1] = 'mining.subscribe'
    stats.on_pool_message(sub_resp, b'{"id":1}')

    if stats.extranonce1 == "08000002" and stats.extranonce2_size == 4:
        print(f"  PASS: subscribe tracked (en1={stats.extranonce1}, en2_size={stats.extranonce2_size})")
    else:
        print("  FAIL: subscribe tracking")
        all_pass = False

    # Simulate authorize
    auth_req = {"id": 2, "method": "mining.authorize", "params": ["worker.1", "x"]}
    stats.on_miner_message(auth_req, b'{"id":2}')
    if stats.worker_name == "worker.1":
        print("  PASS: worker name tracked")
    else:
        print(f"  FAIL: worker name = {stats.worker_name}")
        all_pass = False

    # Simulate difficulty change
    diff_msg = {"id": None, "method": "mining.set_difficulty", "params": [65536]}
    stats.on_pool_message(diff_msg, b'{}')
    if stats.current_difficulty == 65536:
        print(f"  PASS: difficulty tracked ({stats.current_difficulty})")
    else:
        print(f"  FAIL: difficulty = {stats.current_difficulty}")
        all_pass = False

    # Simulate jobs
    for i in range(3):
        notify = {
            "id": None,
            "method": "mining.notify",
            "params": [
                f"job_{i}", "0" * 64, "01", "ff", [], "20000000", "171007ea",
                "5f5e1003", i == 0,  # first is clean
            ]
        }
        stats.on_pool_message(notify, b'{}')

    if stats.jobs_received == 3 and stats.clean_jobs_count == 1:
        print(f"  PASS: jobs tracked ({stats.jobs_received} jobs, "
              f"{stats.clean_jobs_count} clean)")
    else:
        print(f"  FAIL: jobs_received={stats.jobs_received}, "
              f"clean={stats.clean_jobs_count}")
        all_pass = False

    # Simulate share submit + accept
    submit_req = {"id": 10, "method": "mining.submit",
                  "params": ["worker.1", "job_0", "00000000", "5f5e1003", "aabbccdd"]}
    stats.on_miner_message(submit_req, b'{}')

    if stats.shares_submitted == 1:
        print("  PASS: share submitted tracked")
    else:
        print(f"  FAIL: shares_submitted = {stats.shares_submitted}")
        all_pass = False

    accept_resp = {"id": 10, "result": True, "error": None}
    stats.on_pool_message(accept_resp, b'{}')

    if stats.shares_accepted == 1:
        print("  PASS: share accepted tracked")
    else:
        print(f"  FAIL: shares_accepted = {stats.shares_accepted}")
        all_pass = False

    # Simulate share reject
    submit_req2 = {"id": 11, "method": "mining.submit",
                   "params": ["worker.1", "job_1", "00000001", "5f5e1003", "11223344"]}
    stats.on_miner_message(submit_req2, b'{}')
    reject_resp = {"id": 11, "result": False, "error": [21, "Job not found", None]}
    stats.on_pool_message(reject_resp, b'{}')

    if stats.shares_rejected == 1:
        print("  PASS: share rejected tracked")
    else:
        print(f"  FAIL: shares_rejected = {stats.shares_rejected}")
        all_pass = False

    # A forwarded difficulty applies to the next job, and a clean job
    # must not rewrite the target of an already submitted share.
    print("\n[Job difficulty] Vardiff with out-of-order results:")
    affinity = ProxyStats()
    affinity.on_pool_message({"method": "mining.set_difficulty", "params": [256]}, b'{}')
    affinity.on_pool_message(notify, b'{}')
    affinity.on_pool_message({"method": "mining.set_difficulty", "params": [1024]}, b'{}')
    old_job = {"id": 0, "method": "mining.submit", "params": ["worker", "job_2"]}
    affinity.on_miner_message(old_job, b'{}')
    new_job_params = ["new", *notify["params"][1:8], True]
    affinity.on_pool_message({"method": "mining.notify", "params": new_job_params}, b'{}')
    affinity.on_miner_message(old_job | {"id": "0", "params": ["worker", "new"]}, b'{}')
    affinity.on_pool_message({"id": "0", "result": True}, b'{}')
    affinity.on_pool_message({"id": 0, "result": True}, b'{}')
    affinity.on_pool_message({"id": 0, "result": True}, b'{}')
    if affinity.share_difficulties == [1024, 256] and affinity.shares_accepted == 2:
        print("  PASS: both job targets survive the change and duplicate ACK")
    else:
        print(f"  FAIL: accepted targets = {affinity.share_difficulties}")
        all_pass = False
    affinity.on_miner_message(old_job, b'{}')
    affinity.on_pool_message({"id": 0, "result": True}, b'{}')
    if affinity.shares_accepted == 3 and affinity.estimate_hashrate() == 0:
        print("  PASS: accepted work for a cleared job remains unknown")
    else:
        print("  FAIL: accepted work for a cleared job was given a difficulty")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 13: Difficulty history
    # -----------------------------------------------------------------------
    print("\n[Test 13] Difficulty history tracking:")
    stats2 = ProxyStats()
    diffs = [1, 512, 65536, 131072]
    for d in diffs:
        stats2.on_pool_message(
            {"id": None, "method": "mining.set_difficulty", "params": [d]}, b'{}')

    if len(stats2.difficulty_history) == len(diffs):
        print(f"  PASS: {len(stats2.difficulty_history)} difficulty changes recorded")
    else:
        print(f"  FAIL: {len(stats2.difficulty_history)} changes, expected {len(diffs)}")
        all_pass = False

    if stats2.current_difficulty == 131072:
        print(f"  PASS: current difficulty = {stats2.current_difficulty}")
    else:
        print(f"  FAIL: current difficulty = {stats2.current_difficulty}")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 14: Version rolling mask tracking
    # -----------------------------------------------------------------------
    print("\n[Test 14] Version rolling mask tracking:")
    stats3 = ProxyStats()

    # Via mining.configure response
    stats3._pending_methods[1] = 'mining.configure'
    stats3.on_pool_message({
        "id": 1,
        "result": {"version-rolling": True, "version-rolling.mask": "1fffe000"},
        "error": None,
    }, b'{}')

    if stats3.version_rolling_mask == 0x1fffe000:
        print(f"  PASS: mask via configure = 0x{stats3.version_rolling_mask:08x}")
    else:
        print(f"  FAIL: mask = {stats3.version_rolling_mask}")
        all_pass = False

    # Via mining.set_version_mask
    stats4 = ProxyStats()
    stats4.on_pool_message({
        "id": None,
        "method": "mining.set_version_mask",
        "params": ["1fffe000"],
    }, b'{}')

    if stats4.version_rolling_mask == 0x1fffe000:
        print(f"  PASS: mask via set_version_mask = 0x{stats4.version_rolling_mask:08x}")
    else:
        print(f"  FAIL: mask = {stats4.version_rolling_mask}")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 15: Hashrate estimation
    # -----------------------------------------------------------------------
    print("\n[Test 15] Hashrate estimation:")
    stats5 = ProxyStats()
    stats5.current_difficulty = 65536
    stats5.start_time = time.time() - 600  # 10 minutes ago

    # Simulate 100 accepted shares over 10 minutes
    for i in range(100):
        t = stats5.start_time + (i * 6)  # one every 6 seconds
        stats5.share_times.append(t)
        stats5.share_difficulties.append(65536)

    hr = stats5.estimate_hashrate()
    # Expected: 100 * 65536 * 2^32 / 600 = ~46.9 TH/s
    # But we use elapsed from start_time which is 600s
    expected_approx = 100 * 65536 * (2**32) / 600
    ratio = hr / expected_approx if expected_approx > 0 else 0

    if 0.8 < ratio < 1.2:
        print(f"  PASS: estimated {stats5.format_hashrate(hr)} "
              f"(expected ~{stats5.format_hashrate(expected_approx)})")
    else:
        print(f"  FAIL: estimated {stats5.format_hashrate(hr)} "
              f"(expected ~{stats5.format_hashrate(expected_approx)}, ratio={ratio:.2f})")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 16: Message counting
    # -----------------------------------------------------------------------
    print("\n[Test 16] Message counting:")
    stats6 = ProxyStats()
    for _ in range(5):
        stats6.on_miner_message({"method": "mining.subscribe", "params": []},
                                 b'x' * 100)
    for _ in range(10):
        stats6.on_pool_message({"method": "mining.notify", "params": [
            "j", "0"*64, "01", "ff", [], "20000000", "17", "5f", False
        ]}, b'y' * 200)

    if stats6.miner_messages == 5 and stats6.pool_messages == 10:
        print(f"  PASS: miner={stats6.miner_messages}, pool={stats6.pool_messages}")
    else:
        print(f"  FAIL: miner={stats6.miner_messages}, pool={stats6.pool_messages}")
        all_pass = False

    if stats6.total_bytes_miner == 500 and stats6.total_bytes_pool == 2000:
        print(f"  PASS: bytes miner={stats6.total_bytes_miner}, pool={stats6.total_bytes_pool}")
    else:
        print(f"  FAIL: bytes miner={stats6.total_bytes_miner}, pool={stats6.total_bytes_pool}")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 17: Session summary generation
    # -----------------------------------------------------------------------
    print("\n[Test 17] Session summary generation:")
    summary_text = stats.summary()
    checks = ["worker.1", "Shares submitted", "Shares accepted", "Shares rejected",
              "Jobs received", "difficulty", "Duration"]
    missing = [c for c in checks if c.lower() not in summary_text.lower()]
    if not missing:
        print("  PASS: summary contains all expected fields")
    else:
        print(f"  FAIL: summary missing: {missing}")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 18: Invalid JSON handling
    # -----------------------------------------------------------------------
    print("\n[Test 18] Invalid JSON handling:")
    summary, details, parsed = StratumDecoder.decode("not valid json{{{", DIRECTION_POOL)
    if "INVALID JSON" in summary:
        print("  PASS: invalid JSON detected")
    else:
        print("  FAIL: should detect invalid JSON")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 19: Decode client.show_message
    # -----------------------------------------------------------------------
    print("\n[Test 19] Decode client.show_message:")
    msg = json.dumps({"id": None, "method": "client.show_message",
                      "params": ["Welcome to the pool!"]})
    summary, details, parsed = StratumDecoder.decode(msg, DIRECTION_POOL)
    if "client.show_message" in summary:
        print(f"  PASS: '{summary}'")
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    msg_found = any("Welcome" in d for d in details)
    if msg_found:
        print("  PASS: message content decoded")
    else:
        print("  FAIL: message not in details")
        all_pass = False

    # -----------------------------------------------------------------------
    # Test 20: Decode mining.set_extranonce
    # -----------------------------------------------------------------------
    print("\n[Test 20] Decode mining.set_extranonce:")
    msg = json.dumps({"id": None, "method": "mining.set_extranonce",
                      "params": ["deadbeef", 4]})
    summary, details, parsed = StratumDecoder.decode(msg, DIRECTION_POOL)
    if "mining.set_extranonce" in summary:
        print(f"  PASS: '{summary}'")
    else:
        print(f"  FAIL: summary = '{summary}'")
        all_pass = False

    # -----------------------------------------------------------------------
    # Summary
    # -----------------------------------------------------------------------
    print("\n" + "=" * 72)
    if all_pass:
        print("ALL TESTS PASSED")
    else:
        print("SOME TESTS FAILED")
    print("=" * 72)
    return all_pass


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Stratum V1 Transparent Mining Proxy",
        epilog="""
Examples:
  %(prog)s --test
    Run offline test suite (no network required).

  %(prog)s --listen 3333 --pool stratum+tcp://pool.example.com:3333
    Start proxy on port 3333, forwarding to pool.

  %(prog)s --listen 4444 --pool stratum+tcp://solo.ckpool.org:3333 --log proxy.log
    Start proxy on port 4444 with file logging.

  %(prog)s --listen 3333 --pool stratum+tcp://pool.example.com:3333 --debug
    Start proxy with raw JSON message logging.

Architecture:
  Miner connects to proxy on --listen port.
  Proxy connects to pool specified by --pool.
  All messages forwarded transparently in both directions.
  Messages decoded, pretty-printed, and statistics tracked.

Configure your miner to point at:
  stratum+tcp://127.0.0.1:<listen_port>
  with the same worker/password credentials as usual.

Tracked statistics:
  - Share submission/acceptance/rejection counts
  - Difficulty changes with timestamps
  - Estimated local hashrate from accepted shares
  - Version rolling mask negotiation
  - Job count and clean job events
  - Byte counts in each direction
""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument('--listen', type=int, default=DEFAULT_LISTEN_PORT,
                        help=f'Port to listen for miner connections (default: {DEFAULT_LISTEN_PORT})')
    parser.add_argument('--pool', type=str,
                        help='Upstream pool URL: stratum+tcp://host:port')
    parser.add_argument('--log', type=str, default=None,
                        help='Log file path (append mode)')
    parser.add_argument('--bench-capture', help='Create a private benchmark share-outcome JSONL file')
    parser.add_argument('--quiet', action='store_true',
                        help='Suppress stdout output (log to file only)')
    parser.add_argument('--debug', action='store_true',
                        help='Log raw JSON messages')
    parser.add_argument('--test', action='store_true',
                        help='Run offline test suite')

    args = parser.parse_args()

    if args.test:
        success = run_tests()
        sys.exit(0 if success else 1)

    if not args.pool:
        parser.print_help()
        print("\nError: --pool is required (or use --test for offline tests)",
              file=sys.stderr)
        sys.exit(1)

    try:
        pool_host, pool_port = parse_pool_url(args.pool)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    proxy = StratumProxy(
        listen_port=args.listen,
        pool_host=pool_host,
        pool_port=pool_port,
        log_file=args.log,
        quiet=args.quiet,
        debug=args.debug,
        bench_capture=args.bench_capture,
    )
    if proxy.start() is False:
        sys.exit(1)


if __name__ == '__main__':
    if len(sys.argv) == 1:
        run_tests()
    else:
        main()
