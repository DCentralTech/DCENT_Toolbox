# SPDX-License-Identifier: GPL-3.0-only
"""Production SSH transport for the retained stock restore transaction.

Construction is inert. Opening requires known_hosts and an independent server
key pin. NAND capture streams to a private host file; writes use one erase
block at a time, after transfer readback, with no raw environment write path.
Only exact, detached, bad-block-free family windows are accepted by this
adapter. A transport interruption leaves the transaction journal resumable.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import hashlib
import ipaddress
from pathlib import Path
import re
import shlex
import tempfile
import time
import uuid

from dcent_toolbox.core.am2_first_install_executor import ParamikoAm2TargetTransport
from dcent_toolbox.core.stock_revert_transaction import (
    RevertTransactionError, SparseImage, resolve_family,
)


@dataclass(frozen=True)
class StockRevertSshConfig:
    host: str
    known_hosts: Path
    host_key_sha256: str
    password: str | None = field(default=None, repr=False)
    key_filename: str | None = None
    expected_identity: dict | None = None
    s9_stock_environment: dict | None = None
    allow_s9_stock_environment: bool = False

    def __post_init__(self):
        ipaddress.ip_address(self.host)
        if not re.fullmatch(r"[0-9a-f]{64}", self.host_key_sha256):
            raise RevertTransactionError("exact SSH host-key SHA-256 is required")


def parse_proc_mtd(source: str) -> tuple:
    lines = source.splitlines()
    if not lines or lines[0].split() != ["dev:", "size", "erasesize", "name"]:
        raise RevertTransactionError("malformed /proc/mtd header")
    rows = []
    for index, line in enumerate(lines[1:]):
        match = re.fullmatch(r'mtd([0-9]+): ([0-9a-fA-F]{8}) ([0-9a-fA-F]{8}) "([^"\n]+)"', line)
        if not match or int(match[1]) != index or int(match[3], 16) != 0x20000:
            raise RevertTransactionError("nonsequential or unsupported MTD geometry")
        rows.append((match[4], int(match[2], 16)))
    return tuple(rows)


def parse_environment(source: str) -> dict:
    result = {}
    for line in source.splitlines():
        if "=" not in line:
            raise RevertTransactionError("fw_printenv is not a complete CRC-valid environment")
        key, value = line.split("=", 1)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", key) or key in result or "\x00" in value:
            raise RevertTransactionError("ambiguous environment record")
        result[key] = value
    if not result:
        raise RevertTransactionError("empty environment is not selector authority")
    return result


class ParamikoStockRevertAdapter:
    """Actual adapter; the optional transport seam is exercised by offline tests."""

    def __init__(self, config: StockRevertSshConfig, *, transport=None):
        self.config = config
        self.transport = transport or ParamikoAm2TargetTransport(
            target_host=config.host, known_hosts=config.known_hosts,
            password=config.password, key_filename=config.key_filename,
        )
        self._opened = False
        self._write_owner = False
        self._owner_channel = None
        self._owner_output = bytearray()
        self._scope = uuid.uuid4().hex
        self._directory = f"/tmp/dcent-stock-revert-{self._scope}"
        self._environment_paths = {}
        self._prepared = None
        self._repair_environment_format = None

    def open(self):
        if self._opened:
            raise RevertTransactionError("restore SSH session is already open")
        self.transport.open()
        self._opened = True
        try:
            self.observed_host_key()
            if self._run("id -u", 15).strip() != "0":
                raise RevertTransactionError("stock restore requires authenticated root")
        except BaseException:
            self.close()
            raise
        return self

    def __enter__(self):
        return self.open()

    def __exit__(self, *_exc):
        self.close()

    def _run(self, command: str, timeout: int = 120) -> str:
        if not self._opened:
            raise RevertTransactionError("restore SSH session is not open")
        code, output = self.transport.run(command, timeout)
        if code:
            raise RevertTransactionError(f"target command failed with exit {code}")
        return output

    def observed_host_key(self) -> str:
        if not self._opened:
            raise RevertTransactionError("restore SSH session is not open")
        client = self.transport._client
        session = client.get_transport() if client is not None else None
        if session is None or not session.is_active():
            raise ConnectionError("restore SSH session was lost; resume from the retained workspace")
        key = session.get_remote_server_key()
        digest = hashlib.sha256(key.asbytes()).hexdigest()
        if digest != self.config.host_key_sha256:
            raise RevertTransactionError("restore SSH server key changed")
        return f"{key.get_name()} {key.get_base64()}"

    def _read(self, path: str) -> str:
        return self.transport.read_file(path, limit=65536).decode("utf-8", "strict").rstrip("\n\x00")

    def identity(self) -> dict:
        self.observed_host_key()
        target = self._run("if test -f /etc/dcentos/board_target; then cat /etc/dcentos/board_target; fi", 15).strip()
        model = self._read("/proc/device-tree/model")
        compatible = self._read("/proc/device-tree/compatible").split("\x00")
        mac = self._read("/sys/class/net/eth0/address").lower()
        # Stock/recovery boots may omit DCENT's marker. The retained exact unit
        # supplies its target only after every physical field is re-observed.
        # This is not release-channel or energization permission.
        expected = self.config.expected_identity
        if expected is not None:
            physical = {"model": model, "compatible": compatible, "mac": mac}
            s9_transition = False
            if expected.get("board_target") == "am1-s9" and self.config.s9_stock_environment is not None:
                from dcent_toolbox.core.s9_stock_restore import s9_boot_identity_matches
                s9_transition = (s9_boot_identity_matches(expected)
                    and s9_boot_identity_matches({**physical, "board_target": "am1-s9"})
                    and expected.get("mac") == mac)
            if not s9_transition and any(expected.get(key) != value for key, value in physical.items()):
                raise RevertTransactionError("controller physical identity differs from retained unit")
            if target and target != expected.get("board_target"):
                raise RevertTransactionError("controller target marker conflicts with retained unit")
            target = expected.get("board_target", "")
        if (not re.fullmatch(r"am[123]-[a-z0-9-]+", target) or not model
                or not all(compatible) or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
                or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1):
            raise RevertTransactionError("incomplete exact controller/unit identity")
        return {"board_target": target, "model": model, "compatible": compatible, "mac": mac}

    def proc_mtd_rows(self) -> tuple:
        return parse_proc_mtd(self._read("/proc/mtd"))

    def capture_stock_source(self):
        """Read-only typed capture; caller retains its existing install owner."""
        from dcent_toolbox.core.stock_revert_transaction import capture_stock_restore_source
        return capture_stock_restore_source(self)

    def _partition(self, part: int):
        rows = self.proc_mtd_rows()
        if type(part) is not int or not 0 <= part < len(rows):
            raise RevertTransactionError("invalid exact MTD partition")
        family = resolve_family(rows)
        self._run(f"set -eu; test -c /dev/mtd{part}; test ! -L /dev/mtd{part}", 15)
        return family, rows[part][1]

    def capture(self, part: int) -> SparseImage:
        _, size = self._partition(part)
        with tempfile.TemporaryDirectory(prefix="dcent-revert-capture-") as directory:
            path = Path(directory) / "nand.bin"
            self.transport.download_file(f"/dev/mtd{part}", path, size)
            blocks = {}
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                for index in range(size // 0x20000):
                    block = handle.read(0x20000)
                    if len(block) != 0x20000:
                        raise RevertTransactionError("short NAND capture")
                    digest.update(block)
                    if block != b"\xff" * 0x20000:
                        blocks[index] = block
                if handle.read(1):
                    raise RevertTransactionError("NAND capture exceeded partition")
            # A separate target read must agree before these bytes become a
            # retained backup. A mounted/modified partition cannot pass by size.
            observed = self._run(f"sha256sum /dev/mtd{part}", 600).split()
            if not observed or observed[0] != digest.hexdigest():
                raise RevertTransactionError("independent NAND capture readback differs")
            return SparseImage(size, 0x20000, blocks)

    def _s9_environment_path(self, environment_format: str, *, stock_kernel: bool = False):
        if environment_format not in ("s9-stock-single", "s9-redundant"):
            raise RevertTransactionError("unknown S9 environment profile")
        key = (environment_format, stock_kernel)
        if key not in self._environment_paths:
            device, offset = ("/dev/mtd0", 0x700000) if stock_kernel else ("/dev/mtd4", 0)
            content = f"{device} 0x{offset:x} 0x20000 0x20000 1\n"
            if environment_format == "s9-redundant":
                content += f"{device} 0x{offset + 0x20000:x} 0x20000 0x20000 1\n"
            directory = f"{self._directory}-{environment_format}-{int(stock_kernel)}"
            self.transport.stage(directory, {"fw_env.config": content.encode()})
            self._environment_paths[key] = directory + "/fw_env.config"
        return self._environment_paths[key]

    def _environment_config(self, *, for_write=False):
        rows = self.proc_mtd_rows()
        from dcent_toolbox.core.s9_stock_restore import ORIGINAL_ROWS, decode_environment_record
        if rows == ORIGINAL_ROWS:
            # Read-only post-stock observation: the vendor kernel exposes the
            # original three rows. No write API accepts this layout.
            if (not self.config.allow_s9_stock_environment
                    or self.config.expected_identity is None
                    or self.config.expected_identity.get("board_target") != "am1-s9"):
                raise RevertTransactionError("original S9 stock observation requires its retained transaction")
            self.identity()
            return self._s9_environment_path("s9-stock-single", stock_kernel=True)
        family = resolve_family(rows)
        if family.key == "am2-dual-ubi-10mtd":
            from dcent_toolbox.core.am2_first_install_executor import validate_fw_env_config
            try:
                validate_fw_env_config(self._read("/etc/fw_env.config").encode())
            except ValueError as error:
                raise RevertTransactionError("AM2 redundant environment configuration differs") from error
            self._run("set -eu; test -c /dev/mtd4; test ! -L /dev/mtd4", 15)
            return "/etc/fw_env.config"
        if family.key == "am1-s9-original-stock":
            if for_write and self._repair_environment_format is not None:
                # Recovery chooses the recorded destination format, not a
                # guessed/default selector after a torn environment write.
                self._require_backup()
                return self._s9_environment_path(self._repair_environment_format)
            # A single-format stock record may coexist with the old redundant
            # second copy during conversion. Only an admitted pending stock
            # transaction and exact source values can select that record.
            raw = self.capture(4).read()
            try:
                stock = decode_environment_record(raw[:0x20000], 4)
            except RevertTransactionError:
                stock = None
            if stock is not None:
                if (not self.config.allow_s9_stock_environment
                        or stock != self.config.s9_stock_environment):
                    raise RevertTransactionError("unexpected S9 single-record environment outside its stock transaction")
                return self._s9_environment_path("s9-stock-single")
            valid = False
            for offset in (0, 0x20000):
                try:
                    decode_environment_record(raw[offset:offset + 0x20000], 5)
                    valid = True
                except RevertTransactionError:
                    pass
            if not valid:
                raise RevertTransactionError("S9 has no CRC-valid redundant source environment")
            return self._s9_environment_path("s9-redundant")
        device = "/dev/nand_env" if family.env_row_index is None else f"/dev/mtd{family.env_row_index}"
        lines = [line.split() for line in self._read("/etc/fw_env.config").splitlines()
                 if line.strip() and not line.lstrip().startswith("#")]
        if len(lines) != 1:
            raise RevertTransactionError("missing or ambiguous fw_env.config")
        for row in lines:
            if len(row) not in (3, 4, 5) or row[0] != device:
                raise RevertTransactionError("environment device differs from exact family")
            try:
                numbers = [int(value, 0) for value in row[1:]]
            except ValueError as error:
                raise RevertTransactionError("malformed environment geometry") from error
            record_size = 0x10000 if family.env_row_index is None else 0x20000
            if (numbers[:2] != [0, record_size]
                    or (len(numbers) >= 3 and numbers[2] not in (record_size, 0x20000))
                    or (len(numbers) == 4 and numbers[3] != 1)):
                raise RevertTransactionError("unsupported environment record geometry")
        self._run(f"set -eu; test -c {device}; test ! -L {device}", 15)
        return "/etc/fw_env.config"

    def fw_printenv(self) -> dict:
        path = self._environment_config()
        return parse_environment(self._run(f"fw_printenv -c {shlex.quote(path)}"))

    def _claim_write_owner(self):
        if self._write_owner:
            self._owner_run("true", 15)
            return
        # The installed owner performs checked cut-before-fan shutdown. No
        # process kill, raw GPIO guess or fan-only fallback substitutes for it.
        # The one SSH channel retains flock while executing every mutation.
        # Children inherit its lock descriptor, including on transport loss.
        marker = f"DCENT_REVERT_{self._scope}"
        family = resolve_family(self.proc_mtd_rows())
        # These are the crate's stable file identities, not new lock names.
        # Cover the complete admitted AML/BB bus topology while the daemon is
        # stopped. S9 additionally has the stock FPGA-IIC alias.
        fabrics = ["linux-adapter-0", "linux-adapter-1", "linux-adapter-2"]
        if family.key in ("classic-aml-7mtd", "s19k-aml-6mtd"):
            fabrics.append("topology-3")
        if family.key.startswith("am1-s9"):
            fabrics = ["linux-adapter-0", "topology-2"]
        lock_dir = "/run/dcentos/hardware-locks"
        validation = (
            "test -d /run/dcentos; test ! -L /run/dcentos; "
            "test \"$(stat -c '%u:%a' /run/dcentos)\" = 0:700; "
            f"test -d {lock_dir}; test ! -L {lock_dir}; "
            f"test \"$(stat -c '%u:%a' {lock_dir})\" = 0:700; "
        )
        lock_prefix = ""
        for fabric in fabrics:
            path = f"{lock_dir}/i2c-fabric-{fabric}.lock"
            validation += (
                f"test ! -L {path}; if [ ! -e {path} ]; then : > {path}; fi; "
                f"test -f {path}; test \"$(stat -c '%u:%a:%h' {path})\" = 0:600:1; "
            )
            lock_prefix += f"flock -n {path} "
        loop = (
            f"printf '\\n{marker} 0\\n'; "
            "while IFS= read -r request; do "
            "if sh -c \"$request\"; then status=0; else status=$?; fi; "
            f"printf '\\n{marker} %s\\n' \"$status\"; done; "
            "rm /run/dcentos-sysupgrade.lock/stock-revert-owner; "
            "rmdir /run/dcentos-sysupgrade.lock"
        )
        command = (
            "set -eu; test -x /etc/init.d/S82dcentrald; umask 077; "
            "test ! -L /run/dcent-stock-revert.lock; "
            "if [ -e /run/dcent-stock-revert.lock ]; then test -f /run/dcent-stock-revert.lock; "
            "test \"$(stat -c '%u:%a:%h' /run/dcent-stock-revert.lock)\" = 0:600:1; fi; "
            "exec 9>>/run/dcent-stock-revert.lock; flock -n 9; "
            # No EXIT/HUP cleanup in a parent while its NAND-writing child
            # still holds FD9. A killed owner leaves an identifiable lock;
            # only a new owner holding FD9 may reclaim this exact directory.
            "if ! mkdir /run/dcentos-sysupgrade.lock; then "
            "test ! -L /run/dcentos-sysupgrade.lock; "
            "test \"$(stat -c '%u:%a' /run/dcentos-sysupgrade.lock)\" = 0:700; "
            "test ! -L /run/dcentos-sysupgrade.lock/stock-revert-owner; "
            "test \"$(stat -c '%u:%a:%h' /run/dcentos-sysupgrade.lock/stock-revert-owner)\" = 0:600:1; "
            "test \"$(cat /run/dcentos-sysupgrade.lock/stock-revert-owner)\" = dcent-stock-revert/v1; "
            "rm /run/dcentos-sysupgrade.lock/stock-revert-owner; "
            "rmdir /run/dcentos-sysupgrade.lock; mkdir /run/dcentos-sysupgrade.lock; fi; "
            "printf '%s\\n' dcent-stock-revert/v1 > /run/dcentos-sysupgrade.lock/stock-revert-owner; "
            "/etc/init.d/S82dcentrald stop; /etc/init.d/S82dcentrald safety; "
            "test -z \"$(pidof dcentrald bosminer cgminer bmminer 2>/dev/null || true)\"; "
            + validation + lock_prefix + "sh -c " + shlex.quote(loop)
        )
        session = self.transport._client.get_transport()
        self._owner_channel = session.open_session(timeout=120)
        self._owner_channel.exec_command(command)
        self._owner_result(120)
        self._write_owner = True

    def quiesce(self):
        """Explicitly stop mining through its retained owner before backup."""
        self._claim_write_owner()

    def _owner_result(self, timeout: int) -> str:
        channel = self._owner_channel
        if channel is None:
            raise RevertTransactionError("restore mutation owner is absent")
        deadline = time.monotonic() + timeout
        marker = f"\nDCENT_REVERT_{self._scope} ".encode()
        diagnostics = bytearray()
        while True:
            while channel.recv_ready():
                self._owner_output.extend(channel.recv(65536))
            while channel.recv_stderr_ready():
                diagnostics.extend(channel.recv_stderr(4096))
            if len(self._owner_output) > 1024 * 1024 or len(diagnostics) > 65536:
                raise ConnectionError("restore owner output exceeded bound; resume required")
            start = self._owner_output.find(marker)
            if start >= 0:
                end = self._owner_output.find(b"\n", start + len(marker))
                if end >= 0:
                    raw_status = self._owner_output[start + len(marker):end]
                    output = bytes(self._owner_output[:start]).decode("utf-8", "replace")
                    del self._owner_output[:end + 1]
                    if not raw_status.isdigit() or int(raw_status) != 0:
                        raise RevertTransactionError("restore owner command failed; retained transaction requires inspection")
                    return output
            if channel.exit_status_ready() or channel.closed:
                raise ConnectionError("restore owner disconnected; retained transaction requires resume")
            if time.monotonic() >= deadline:
                raise ConnectionError("restore owner deadline expired; retained transaction requires resume")
            time.sleep(0.01)

    def _owner_run(self, command: str, timeout: int = 120) -> str:
        if self._owner_channel is None or any(char in command for char in "\r\n\x00"):
            raise RevertTransactionError("invalid request to retained restore owner")
        self.observed_host_key()
        self._owner_channel.sendall((command + "\n").encode())
        return self._owner_result(timeout)

    def _window_ready(self, part: int, image: SparseImage):
        family, size = self._partition(part)
        if part not in {index for index, _ in family.windows} or part == family.env_row_index:
            raise RevertTransactionError("raw writes are confined to exact non-environment restore windows")
        if image.size != size or image.erase_block != 0x20000:
            raise RevertTransactionError("restore image geometry differs")
        self.observed_host_key()
        self._claim_write_owner()
        # Raw block mapping is only valid with no bad blocks. Do not silently
        # shift bytes across bad blocks or write through an attached UBI owner.
        self._owner_run(
            f"set -eu; test \"$(cat /sys/class/mtd/mtd{part}/bad_blocks)\" = 0; "
            f"for p in /sys/class/ubi/ubi[0-9]*/mtd_num; do [ ! -f \"$p\" ] || "
            f"[ \"$(cat \"$p\")\" != {part} ] || exit 81; done; "
            f"! grep -Eq '(^|[ /])mtd(block)?{part}([ :/]|$)' /proc/mounts",
            15,
        )

    def validate_write_plan(self, parts: tuple, *, environment_started: bool = False):
        family = resolve_family(self.proc_mtd_rows())
        if set(parts) != {part for part, _ in family.windows}:
            raise RevertTransactionError("write plan differs from exact family")
        if family.key in ("am1-s9-original-stock", "am2-dual-ubi-10mtd"):
            from dcent_toolbox.core.s9_stock_restore import validate_running_selector
            if environment_started:
                # Original selectors were captured before any mutation. A
                # half-written environment cannot become new boot authority.
                environment = self._require_backup()["env_before"]
            else:
                environment = self.fw_printenv()
            validate_running_selector(environment, self._read("/proc/cmdline"))
        for part in parts:
            self._window_ready(part, SparseImage(family.rows[part].size, 0x20000, {}))

    def bind_transaction(self, workspace: Path):
        """Require the complete durable backup before exposing mutation APIs."""
        from dcent_toolbox.core import stock_revert_transaction as tx
        prepared = tx._load_prepared(workspace)
        family = resolve_family(tuple(tuple(row) for row in prepared["rows"]))
        tx._identity_gate(prepared["identity"], self, None, family)
        tx._check_reboot_boundary_host_key(prepared, self, tx.Journal(workspace))
        if self.proc_mtd_rows() != tuple(tuple(row) for row in prepared["rows"]):
            raise RevertTransactionError("bound backup layout differs from observed controller")
        self._prepared = prepared
        started = [state for state in tx.Journal(workspace).states() if state.endswith("env_flip_started")]
        if family.key == "am1-s9-original-stock" and started:
            self._repair_environment_format = "s9-redundant" if started[-1].startswith("restore_") else "s9-stock-single"

    def _require_backup(self):
        if self._prepared is None:
            raise RevertTransactionError("mutation requires a verified full backup transaction")
        return self._prepared

    def replace_window(self, part: int, image: SparseImage) -> None:
        prepared = self._require_backup()
        if image.logical_sha256() not in (prepared["windows"].get(str(part)), prepared["before"].get(str(part))):
            raise RevertTransactionError("write image is not a bound source or before-image")
        self._window_ready(part, image)
        erased = b"\xff" * 0x20000
        for index in range(image.size // image.erase_block):
            block = image.blocks.get(index, erased)
            directory = f"{self._directory}-{part}-{index}-{uuid.uuid4().hex}"
            self.transport.stage(directory, {"block.bin": block})
            path = shlex.quote(directory + "/block.bin")
            offset = index * image.erase_block
            # stage() independently checks the remote digest before any erase.
            self._owner_run(
                "set -eu; "
                f"flash_erase /dev/mtd{part} {offset} 1; "
                f"nandwrite --noskipbad -s {offset} /dev/mtd{part} {path}; "
                f"rm {path}; rmdir {shlex.quote(directory)}",
                120,
            )

    def fw_setenv_script(self, entries, *, environment_format: str | None = None) -> dict:
        prepared = self._require_backup()
        entries = tuple(entries)
        desired = {key: value for key, value in entries if value is not None}
        if desired not in (dict(prepared["stock_env"]), prepared["env_before"]):
            raise RevertTransactionError("environment is not the complete bound source or before-image")
        current_path = self._environment_config(for_write=True)
        self._claim_write_owner()
        normalized = []
        for key, value in entries:
            if (not isinstance(key, str) or (value is not None and not isinstance(value, str))
                    or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", key)
                    or (value is not None and any(character in value for character in "\r\n\x00"))
                    or key in {name for name, _ in normalized}):
                raise RevertTransactionError("unsafe or duplicate environment entry")
            normalized.append((key, value))
        if not normalized:
            raise RevertTransactionError("empty environment transaction")
        path_config = current_path
        if environment_format is not None:
            if resolve_family(self.proc_mtd_rows()).key != "am1-s9-original-stock":
                raise RevertTransactionError("environment format conversion is restricted to exact S9")
            path_config = self._s9_environment_path(environment_format)
            if environment_format == "s9-stock-single":
                desired = {key: value for key, value in normalized if value is not None}
                if desired != self.config.s9_stock_environment:
                    raise RevertTransactionError("S9 stock environment differs from retained CRC proof")
            if path_config != current_path or self._repair_environment_format is not None:
                # A deliberate CRC-layout conversion uses fw_setenv itself.
                # Its compiled defaults are read only to DELETE unwanted keys;
                # they are never selector/identity authority. The complete
                # original values and current format were verified separately.
                code, output = self.transport.run(
                    f"fw_printenv -c {shlex.quote(path_config)} 2>/dev/null", 120)
                if code not in (0, 1):
                    raise RevertTransactionError("S9 destination environment profile could not be read")
                defaults = parse_environment(output)
                names = {key for key, _ in normalized}
                normalized += [(key, None) for key in defaults if key not in names]
        script = "".join(f"{key}\n" if value is None else f"{key} {value}\n"
                         for key, value in normalized).encode()
        directory = f"{self._directory}-env-{uuid.uuid4().hex}"
        self.transport.stage(directory, {"environment.txt": script})
        path = shlex.quote(directory + "/environment.txt")
        self._owner_run(f"fw_setenv -c {shlex.quote(path_config)} --script {path}")
        if environment_format == "s9-stock-single":
            # The immutable source-bound config already authorizes this read
            # profile; this field only records the completed local conversion.
            self.config = replace(self.config, allow_s9_stock_environment=True)
        observed = self.fw_printenv()
        if any(observed.get(key) != value for key, value in normalized):
            raise RevertTransactionError("fw_setenv post-write values differ")
        self._run(f"rm {path}; rmdir {shlex.quote(directory)}", 15)
        return {"committed": True}

    def observe_running_firmware(self) -> str:
        return self._read("/etc/os-release")

    def observed_boot_id(self) -> str:
        value = self._read("/proc/sys/kernel/random/boot_id")
        try:
            if str(uuid.UUID(value)) != value:
                raise ValueError("noncanonical UUID")
        except ValueError as error:
            raise RevertTransactionError("missing kernel boot identity") from error
        return value

    def close(self):
        if self._opened:
            if self._owner_channel is not None:
                self._owner_channel.shutdown_write()
                self._owner_channel.close()
                self._owner_channel = None
            self.transport.close()
            self._opened = False
            self._write_owner = False
