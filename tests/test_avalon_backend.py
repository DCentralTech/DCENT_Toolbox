"""Offline tests for the Canaan / Avalon CGMiner-API backend.

Everything here is mocked — no live miner is contacted. Reads patch the
``transport.cgminer_api`` verb functions; writes patch
``asyncio.open_connection`` so we exercise the real pipe-line encoder +
STATUS-envelope parser end to end without a socket.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json

import httpx
import pytest

from dcent_toolbox.backends import avalon, avalon_web
from dcent_toolbox.backends.avalon_web import AvalonWebResult
from dcent_toolbox.backends.avalon import (
    OP_API_NOT_ALLOWED,
    OP_SUCCESS,
    OP_UNREACHABLE,
    OP_UNSUPPORTED,
    AvalonBackend,
    OpOutcome,
    encode_led,
    encode_reboot,
    encode_setpool,
    encode_workmode,
)
from dcent_toolbox.core.miner import (
    FirmwareType,
    Miner,
    MinerMake,
    PoolConfig,
)
from dcent_toolbox.core import detector


def _miner() -> Miner:
    return Miner(
        ip="192.168.1.200",
        make=MinerMake.CANAAN,
        firmware=FirmwareType.STOCK_CANAAN,
        ports_open=[4028],
    )


# ---------------------------------------------------------------------------
# Fake socket plumbing for the write path (asyncio.open_connection).
# ---------------------------------------------------------------------------
class _FakeReader:
    def __init__(self, payload: bytes):
        self._payload = payload
        self._sent = False

    async def read(self, _n: int) -> bytes:
        if self._sent:
            return b""
        self._sent = True
        return self._payload


class _FakeWriter:
    def __init__(self, sink: list[bytes]):
        self._sink = sink

    def write(self, data: bytes) -> None:
        self._sink.append(data)

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


def _patch_open_connection(monkeypatch, *, reply: bytes | None, refuse: bool = False):
    """Install a fake ``asyncio.open_connection`` and return the write-sink."""
    sink: list[bytes] = []

    async def fake_open_connection(ip, port):
        if refuse:
            raise OSError("connection refused")
        return _FakeReader(reply if reply is not None else b""), _FakeWriter(sink)

    monkeypatch.setattr(avalon.asyncio, "open_connection", fake_open_connection)
    return sink


def _status_json(code: int, msg: str = "", letter: str = "S") -> bytes:
    return json.dumps({"STATUS": [{"STATUS": letter, "Code": code, "Msg": msg}], "id": 1}).encode()


# ---------------------------------------------------------------------------
# Encoders mirror the Rust ascset.rs reference vocabulary.
# ---------------------------------------------------------------------------
def test_encoders_match_ascset_rs_reference():
    assert encode_reboot() == "ascset|0,reboot,0"
    assert encode_led(True) == "ascset|0,led,1-1"
    assert encode_led(False) == "ascset|0,led,1-0"
    assert encode_workmode(1) == "ascset|0,workmode,1"
    assert (
        encode_setpool(
            "root",
            "root",
            "stratum+tcp://solo.ckpool.org:3333",
            "bc1q.test",
            "x",
        )
        == "ascset|0,setpool,root,root,stratum+tcp://solo.ckpool.org:3333,bc1q.test,x"
    )


def test_backend_registered_for_stock_canaan():
    # Import triggers registration; verify the backend resolves for Canaan.
    from dcent_toolbox.backends import _BACKENDS  # noqa: PLC0415

    assert _BACKENDS.get(FirmwareType.STOCK_CANAAN) is AvalonBackend


# ---------------------------------------------------------------------------
# OpOutcome semantics.
# ---------------------------------------------------------------------------
def test_op_outcome_bool_and_ok():
    good = OpOutcome(status=OP_SUCCESS)
    bad = OpOutcome(status=OP_UNREACHABLE)
    assert good.ok is True and bool(good) is True
    assert bad.ok is False and bool(bad) is False
    assert good.to_dict()["status"] == OP_SUCCESS


def test_op_status_vocabulary_is_the_task_named_set():
    assert set(avalon.OP_STATUSES) == {
        "success",
        "auth-denied",
        "api-not-allowed",
        "unreachable",
        "unsupported",
    }


# ---------------------------------------------------------------------------
# Reads.
# ---------------------------------------------------------------------------
def test_get_info_parses_prod_model_mac(monkeypatch):
    async def fake_version(ip, port=4028, timeout=5.0):
        return {
            "VERSION": [
                {
                    "PROD": "AvalonMiner 1066",
                    "MODEL": "1066",
                    "VERSION": "20121401_aef7d21",
                    "MAC": "aa:bb:cc:dd:ee:ff",
                }
            ]
        }

    monkeypatch.setattr(avalon, "get_version", fake_version)

    miner = _miner()
    out = asyncio.run(AvalonBackend().get_info(miner))
    assert out.make == MinerMake.CANAAN
    assert out.model == "AvalonMiner 1066"
    assert out.firmware_version == "20121401_aef7d21"
    assert out.mac == "aa:bb:cc:dd:ee:ff"


@pytest.mark.asyncio
async def test_stock_avalon_q_inventory_and_estats(monkeypatch):
    # Abridged public Canaan Avalon Q API sample, using the JSON record keys
    # from Canaan's Avalon_mm implementation. Hardware identifiers are omitted.
    version = {"VERSION": [{
        "CGMiner": "4.11.1", "API": "3.7", "PROD": "Avalon Q", "MODEL": "Q",
        "HWTYPE": "Q_MM1v1_X1", "SWTYPE": "MM319", "CGVERSION": "25052801_14a19a2",
        "LVERSION": "25052801_14a19a2", "BVERSION": "25052801_14a19a2",
    }]}
    responses = [
        version,
        version,
        {"SUMMARY": [{
            "MHS av": 50_391_540.54, "MHS 5s": 45_851_037.27, "Accepted": 168,
            "Rejected": 2, "Hardware Errors": 0, "Elapsed": 1272,
        }]},
        {"STATS": [{"MM ID0:Summary": (
            "'STATS':{Ver[Q-25052801_14a19a2] CPU[K230] ITemp[36] HBITemp[62] "
            "HBOTemp[65] TMax[70] Fan1[1340] Fan2[1359] Fan3[1331] Fan4[1360] "
            "PS[0 1215 2241 32 735 2242 791] MGHS[50034.14] TA[160] Core[A3197S]}"
        )}]},
    ]
    requests = []

    async def fake_open_connection(ip, port):
        assert (ip, port) == ("192.0.2.1", 4028)
        body = json.dumps(responses[len(requests)]).encode()
        return _FakeReader(body + b"\0"), _FakeWriter(requests)

    monkeypatch.setattr(avalon.asyncio, "open_connection", fake_open_connection)
    miner = Miner(ip="192.0.2.1", ports_open=[4028])
    await detector._detect_via_api(miner)
    assert (miner.make, miner.firmware, miner.model) == (
        MinerMake.CANAAN, FirmwareType.STOCK_CANAAN, "Avalon Q",
    )
    assert miner.firmware_version == "25052801_14a19a2"
    backend = AvalonBackend()
    await backend.get_info(miner)
    assert miner.firmware_version == "25052801_14a19a2"
    assert (miner.avalon_hwtype, miner.avalon_swtype) == ("Q_MM1v1_X1", "MM319")
    status = await backend.get_status(miner)
    assert [json.loads(request)["command"] for request in requests] == [
        "version", "version", "summary", "estats",
    ]
    assert status.hashrate_ghs == pytest.approx(50_391.54054)
    assert (status.accepted, status.rejected, status.uptime) == (168, 2, 1272)
    assert (status.temps, status.fan_speeds, status.power_w) == (
        [70.0], [1340, 1359, 1331, 1360], 735.0,
    )
    assert status.boards == [{"id": "MM ID0", "hashrate_ghs": 50_034.14, "temp": 70.0}]


@pytest.mark.asyncio
async def test_stock_avalon_q_falls_back_to_stats_and_skips_bad_fields(monkeypatch):
    async def fake_summary(*args, **kwargs):
        return None

    async def fake_estats(ip, command, *, port):
        assert command == "estats"
        return {"STATUS": [{"STATUS": "E", "Code": 14}]}

    async def fake_stats(*args, **kwargs):
        return {"STATS": [{"MM ID0:Summary": (
            "TMax[] Fan1[?] Fan2[1200] Fan3[inf] Fan4[0] PS[0 0 0 0 nan] MGHS[NaN]"
        )}]}

    monkeypatch.setattr(avalon, "get_summary", fake_summary)
    monkeypatch.setattr(avalon, "cgminer_command", fake_estats)
    monkeypatch.setattr(avalon, "get_stats", fake_stats)
    miner = _miner()
    miner.model = "Avalon Q"
    status = await AvalonBackend().get_status(miner)
    assert (status.temps, status.fan_speeds, status.power_w) == ([], [1200], 0.0)
    assert status.boards == [{"id": "MM ID0"}]


@pytest.mark.asyncio
async def test_stock_avalon_mini3_keeps_its_own_inventory_and_estats(monkeypatch):
    # Canaan's Mini 3 sample shares SWTYPE with the Q and Nano 3S.
    async def fake_version(*args, **kwargs):
        return {"VERSION": [{
            "CGMiner": "4.11.1", "PROD": "Avalon Mini3", "MODEL": "Mini3",
            "HWTYPE": "M_MM1v1_X1", "SWTYPE": "MM319", "CGVERSION": "25061801_6cfb09a",
        }]}

    async def fake_summary(*args, **kwargs):
        return None

    async def fake_estats(ip, command, *, port):
        assert (ip, command, port) == ("192.0.2.1", "estats", 4028)
        return {"STATS": [{"MM ID0": (
            "TMax[97] Fan1[1476] PS[0 1215 2034 37 756 2032 808] MGHS[34554.73]"
        )}]}

    monkeypatch.setattr(detector, "get_version", fake_version)
    monkeypatch.setattr(avalon, "get_version", fake_version)
    monkeypatch.setattr(avalon, "get_summary", fake_summary)
    monkeypatch.setattr(avalon, "cgminer_command", fake_estats)
    miner = Miner(ip="192.0.2.1", ports_open=[4028])
    await detector._detect_via_api(miner)
    assert (miner.firmware, miner.model, miner.firmware_version) == (
        FirmwareType.STOCK_CANAAN, "Avalon Mini3", "25061801_6cfb09a",
    )
    backend = AvalonBackend()
    await backend.get_info(miner)
    assert (miner.avalon_hwtype, miner.avalon_swtype) == ("M_MM1v1_X1", "MM319")
    assert not backend._uses_sdk(miner)
    status = await backend.get_status(miner)
    assert (status.temps, status.fan_speeds, status.power_w) == ([97.0], [1476], 756.0)
    assert status.boards == [{"id": "MM ID0", "hashrate_ghs": 34_554.73, "temp": 97.0}]


@pytest.mark.asyncio
async def test_sdk_inventory_and_management_select_https(monkeypatch):
    version = {"VERSION": [{
        "PROD": "Avalon Nano3s", "MODEL": "Nano3s", "AvalonMiner": "1.1.2",
        "HWTYPE": "N_MM1v1_X1", "SWTYPE": "MM319", "UPAPI": "2",
        "FWVERSION": "26111401_1425_07fe73fa",
    }]}

    async def fake_version(*args, **kwargs):
        return version

    async def unexpected(*args, **kwargs):
        pytest.fail("SDK management called a legacy transport")

    requests = []

    async def sdk_write(host, path, credentials, fields, *, form):
        requests.append((path, credentials, fields, form))
        return AvalonWebResult(True, True, "acknowledged")

    async def sdk_workmode_read(ip, command, parameter):
        assert (ip, command, parameter) == ("192.168.1.200", "ascset", "0,workmode,get")
        return {"STATUS": [{"STATUS": "I", "Code": 118, "Msg": "ASC 0 set info: workmode 2"}]}

    monkeypatch.setattr(detector, "get_version", fake_version)
    monkeypatch.setattr(avalon, "get_version", fake_version)
    monkeypatch.setattr(avalon, "probe_luci", unexpected)
    monkeypatch.setattr(avalon, "_send_ascset_pipe", unexpected)
    monkeypatch.setattr(avalon, "sdk_post", sdk_write)
    monkeypatch.setattr(avalon, "cgminer_command", sdk_workmode_read)

    miner = _miner()
    miner.ports_open.append(80)
    miner.owner_password = "fixture-password"
    await detector._detect_via_api(miner)
    assert miner.avalon_management_backend == "sdk-nano3s"
    backend = AvalonBackend()
    await backend.get_info(miner)
    assert miner.firmware_version == "26111401_1425_07fe73fa"
    assert await backend.set_pools_op(miner, [PoolConfig("stratum+tcp://example:3333", "worker", "x")])
    assert await backend.set_workmode_op(miner, 2)
    assert await backend.get_config(miner, "workmode") == "2"
    assert await backend.reboot_op(miner)
    assert not await backend.set_workmode_op(miner, 3)
    assert not await backend.firmware_upgrade_op(miner, b"fixture", "version", confirm=True)
    assert requests == [
        ("pools", ("admin", "fixture-password"), {
            "pool1": "stratum+tcp://example:3333", "worker1": "worker", "passwd1": "x",
            "pool2": "", "worker2": "", "passwd2": "",
            "pool3": "", "worker3": "", "passwd3": "",
        }, True),
        ("mode", ("admin", "fixture-password"), {"command": "workmode", "parameter": "2"}, False),
        ("system/reboot", ("admin", "fixture-password"), {
            "command": "reboot", "parameter": "0",
        }, False),
    ]


@pytest.mark.asyncio
async def test_sdk_stats_uses_nested_json_and_filters_missing_temperature(monkeypatch):
    async def fake_summary(*args, **kwargs):
        return {"SUMMARY": [{"MHS av": 6_000_000, "Accepted": 17}]}

    async def fake_stats(*args, **kwargs):
        return {"STATS": [{"MMID0Summary": {
            "Sysinfo": {"Fan1": 1830, "PS": [0, 0, 0, 0, 132, 0, 0]},
            "Hashinfo": {"TMax": 74, "MGHS": [5970.25], "MTmax": [-273]},
            "HBinfo": {"HB_0_Info": {"PVT_T0": [74]}},
        }}]}

    monkeypatch.setattr(avalon, "get_summary", fake_summary)
    monkeypatch.setattr(avalon, "get_stats", fake_stats)
    status = await AvalonBackend().get_status(_miner())
    assert (status.hashrate_ghs, status.accepted) == (6000, 17)
    assert (status.temps, status.fan_speeds, status.power_w) == ([74], [1830], 132)
    assert status.boards == [{"id": "HB_0_Info", "hashrate_ghs": 5970.25}]


@pytest.mark.asyncio
async def test_sdk_web_authenticates_to_pinned_https_before_mutating(monkeypatch, tmp_path):
    x509 = pytest.importorskip("cryptography.x509")
    hashes = pytest.importorskip("cryptography.hazmat.primitives.hashes")
    pem = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    ec = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ec")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "nano3s-fixture")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_file = tmp_path / "miner.pem"
    cert_file.write_bytes(cert.public_bytes(pem.Encoding.PEM))
    monkeypatch.setenv("DCENT_AVALON_SDK_CERT", str(cert_file))

    requests = []
    denied = False

    def reply(request):
        requests.append(request)
        assert (request.url.scheme, request.url.port) == ("https", 8443)
        if request.url.path.endswith("/token"):
            assert json.loads(request.content) == {
                "command": "token", "user": "admin", "password": "test-password",
            }
            if denied:
                return httpx.Response(401, json={"STATUS": [{"STATUS": "E", "Code": 601}]})
            return httpx.Response(200, json={"Token": [{"Token": "fixture-token"}]})
        assert request.url.path == "/api/v1/pools"
        assert request.headers["Token"] == "fixture-token"
        assert request.content == b"pool1=stratum%2Btcp%3A%2F%2Fexample%3A3333"
        return httpx.Response(200, json={"result": "ok"})

    original_client = httpx.AsyncClient

    def client(**kwargs):
        assert kwargs["verify"].verify_mode.name == "CERT_REQUIRED"
        assert not kwargs["trust_env"] and not kwargs["follow_redirects"]
        return original_client(transport=httpx.MockTransport(reply), **kwargs)

    monkeypatch.setattr(avalon_web.httpx, "AsyncClient", client)
    fields = {"pool1": "stratum+tcp://example:3333"}
    credentials = ("admin", "test-password")
    result = await avalon_web.sdk_post("192.0.2.1", "pools", credentials, fields, form=True)
    assert result.ok and result.contacted
    denied = True
    result = await avalon_web.sdk_post("192.0.2.1", "pools", credentials, fields, form=True)
    assert not result.ok and result.auth_denied and len(requests) == 3
    monkeypatch.delenv("DCENT_AVALON_SDK_CERT")
    result = await avalon_web.sdk_post("192.0.2.1", "pools", credentials, fields, form=True)
    assert not result.ok and not result.contacted and len(requests) == 3


def test_get_status_parses_summary_and_stats_telemetry(monkeypatch):
    async def fake_summary(ip, port=4028, timeout=5.0):
        return {
            "SUMMARY": [
                {
                    "MHS av": 31000000,  # 31 PH/s-ish in MHS → 31000 GH/s
                    "Accepted": 1200,
                    "Rejected": 3,
                    "Hardware Errors": 7,
                    "Elapsed": 86400,
                }
            ]
        }

    async def fake_stats(ip, port=4028, timeout=5.0):
        return {
            "STATS": [
                {
                    "STATS": 0,
                    "ID": "AVA100",
                    "MM ID0": (
                        "Ver[8311] DNA[01] Elapsed[86400] TMax[78] Temp[42] "
                        "Fan1[3120] Fan2[3180] PS[0 1220 1210 50 3450 1230] "
                        "MGHS[15500.5]"
                    ),
                }
            ]
        }

    monkeypatch.setattr(avalon, "get_summary", fake_summary)
    monkeypatch.setattr(avalon, "get_stats", fake_stats)

    status = asyncio.run(AvalonBackend().get_status(_miner()))
    assert status.hashrate_ghs == pytest.approx(31000.0)
    assert status.accepted == 1200
    assert status.rejected == 3
    assert status.hw_errors == 7
    assert status.uptime == 86400
    assert status.temps == [78.0]
    assert status.fan_speeds == [3120, 3180]
    assert status.power_w == pytest.approx(3450.0)


def test_parse_bracketed_handles_multi_token_and_adjacent_keys():
    parsed = AvalonBackend._parse_bracketed("TMax[78] PS[0 1 2 3 4 5] Fan1[3120]")
    assert parsed["TMax"] == ["78"]
    assert parsed["PS"] == ["0", "1", "2", "3", "4", "5"]
    assert parsed["Fan1"] == ["3120"]


def test_get_pools_parses_cgminer_pools(monkeypatch):
    async def fake_pools(ip, port=4028, timeout=5.0):
        return {
            "POOLS": [
                {"URL": "stratum+tcp://a:3333", "User": "w.a", "Pass": "x"},
                {"URL": "stratum+tcp://b:3333", "User": "w.b", "Pass": "y"},
            ]
        }

    monkeypatch.setattr(avalon, "api_get_pools", fake_pools)

    pools = asyncio.run(AvalonBackend().get_pools(_miner()))
    assert pools == [
        PoolConfig(url="stratum+tcp://a:3333", worker="w.a", password="x"),
        PoolConfig(url="stratum+tcp://b:3333", worker="w.b", password="y"),
    ]


def test_get_pools_empty_on_no_reply(monkeypatch):
    async def fake_pools(ip, port=4028, timeout=5.0):
        return None

    monkeypatch.setattr(avalon, "api_get_pools", fake_pools)
    assert asyncio.run(AvalonBackend().get_pools(_miner())) == []


def test_get_logs_raises_not_implemented():
    with pytest.raises(NotImplementedError):
        asyncio.run(AvalonBackend().get_logs(_miner()))


def test_get_config_workmode_reads_back(monkeypatch):
    _patch_open_connection(
        monkeypatch,
        reply=_status_json(119, msg="ASC 0 set info: workmode[1]"),
    )
    value = asyncio.run(AvalonBackend().get_config(_miner(), "workmode"))
    assert value == "1"


def test_get_config_unknown_key_returns_none(monkeypatch):
    assert asyncio.run(AvalonBackend().get_config(_miner(), "no_such_key")) is None


# ---------------------------------------------------------------------------
# Writes — each op + each structured-outcome variant.
# ---------------------------------------------------------------------------
def test_set_pools_op_success_sends_setpool_pipe(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "ASC set OK"))
    pools = [PoolConfig(url="stratum+tcp://pool:3333", worker="worker.1", password="pw")]

    outcome = asyncio.run(AvalonBackend().set_pools_op(_miner(), pools))

    assert outcome.status == OP_SUCCESS
    assert outcome.device_contact is True
    assert outcome.op == "set_pools"
    # The exact pipe line was written, mirroring ascset.rs.
    assert sink and sink[0] == (b"ascset|0,setpool,root,root,stratum+tcp://pool:3333,worker.1,pw\n")


def test_set_pools_op_empty_pools_is_unsupported(monkeypatch):
    # No socket should be opened.
    def boom(*a, **k):  # pragma: no cover - must not be called
        raise AssertionError("open_connection should not be called")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_pools_op(_miner(), []))
    assert outcome.status == OP_UNSUPPORTED


def test_set_pools_op_unreachable(monkeypatch):
    _patch_open_connection(monkeypatch, reply=None, refuse=True)
    pools = [PoolConfig(url="u", worker="w", password="p")]
    outcome = asyncio.run(AvalonBackend().set_pools_op(_miner(), pools))
    assert outcome.status == OP_UNREACHABLE
    assert outcome.device_contact is False


def test_set_pools_op_ascset_error_is_api_not_allowed(monkeypatch):
    _patch_open_connection(monkeypatch, reply=_status_json(120, "Ascset error", letter="E"))
    pools = [PoolConfig(url="u", worker="w", password="p")]
    outcome = asyncio.run(AvalonBackend().set_pools_op(_miner(), pools))
    assert outcome.status == OP_API_NOT_ALLOWED
    assert outcome.device_contact is True


def test_reboot_op_success_on_dropped_connection(monkeypatch):
    # Reboot drops the connection — no reply bytes — but is still a success.
    sink = _patch_open_connection(monkeypatch, reply=b"")
    outcome = asyncio.run(AvalonBackend().reboot_op(_miner()))
    assert outcome.status == OP_SUCCESS
    assert outcome.device_contact is True
    assert sink and sink[0] == b"ascset|0,reboot,0\n"


def test_reboot_op_unreachable(monkeypatch):
    _patch_open_connection(monkeypatch, reply=None, refuse=True)
    outcome = asyncio.run(AvalonBackend().reboot_op(_miner()))
    assert outcome.status == OP_UNREACHABLE


def test_set_led_op_success(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "LED[1]"))
    outcome = asyncio.run(AvalonBackend().set_led_op(_miner(), True))
    assert outcome.status == OP_SUCCESS
    assert sink[0] == b"ascset|0,led,1-1\n"


def test_set_workmode_op_success(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "workmode[1]"))
    outcome = asyncio.run(AvalonBackend().set_workmode_op(_miner(), 1))
    assert outcome.status == OP_SUCCESS
    assert sink[0] == b"ascset|0,workmode,1\n"


def test_set_frequency_op_is_unsupported_not_raw_worklevel(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("per-MHz frequency must not contact the miner")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_frequency_op(_miner(), 600))
    assert outcome.status == OP_UNSUPPORTED
    assert outcome.device_contact is False
    assert "per-MHz frequency" in outcome.message


def test_set_hashpower_op_success(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "PS off"))
    outcome = asyncio.run(AvalonBackend().set_hashpower_op(_miner(), 0))
    assert outcome.status == OP_SUCCESS
    assert sink[0] == b"ascset|0,hashpower,0\n"


def test_set_voltage_op_is_unsupported(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("voltage must not contact the miner")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_voltage_op(_miner(), 1250))
    assert outcome.status == OP_UNSUPPORTED
    assert outcome.device_contact is False


def test_set_fan_op_is_unsupported(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("fan must not contact the miner")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_fan_op(_miner(), 80))
    assert outcome.status == OP_UNSUPPORTED


# ---------------------------------------------------------------------------
# set_config_op dispatch + plain-envelope fallback.
# ---------------------------------------------------------------------------
def test_set_config_op_dispatches_workmode(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "workmode[0]"))
    outcome = asyncio.run(AvalonBackend().set_config_op(_miner(), "workmode", "0"))
    assert outcome.status == OP_SUCCESS
    assert sink[0] == b"ascset|0,workmode,0\n"


def test_set_config_op_dispatches_explicit_worklevel_index(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "worklevel[3]"))
    outcome = asyncio.run(AvalonBackend().set_config_op(_miner(), "worklevel", "3"))
    assert outcome.status == OP_SUCCESS
    assert sink[0] == b"ascset|0,worklevel,3\n"


def test_set_config_op_frequency_is_unsupported_not_raw_worklevel(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("frequency config must not contact the miner")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_config_op(_miner(), "frequency_mhz", "600"))
    assert outcome.status == OP_UNSUPPORTED
    assert outcome.device_contact is False


def test_set_config_op_unknown_key_is_unsupported(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("unknown key must not contact the miner")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_config_op(_miner(), "bogus", "1"))
    assert outcome.status == OP_UNSUPPORTED


def test_plain_status_envelope_parses_to_success(monkeypatch):
    plain = b"STATUS=S,When=1,Code=119,Msg=ASC 0 set OK,Description=cgminer|"
    _patch_open_connection(monkeypatch, reply=plain)
    outcome = asyncio.run(AvalonBackend().set_led_op(_miner(), False))
    assert outcome.status == OP_SUCCESS
    assert outcome.device_contact is True


def test_reachable_but_garbage_reply_is_api_not_allowed(monkeypatch):
    _patch_open_connection(monkeypatch, reply=b"not a status envelope at all")
    pools = [PoolConfig(url="u", worker="w", password="p")]
    outcome = asyncio.run(AvalonBackend().set_pools_op(_miner(), pools))
    assert outcome.status == OP_API_NOT_ALLOWED
    assert outcome.device_contact is True


# ---------------------------------------------------------------------------
# Protocol bool shims keep working for existing bool call sites.
# ---------------------------------------------------------------------------
def test_protocol_bool_shims(monkeypatch):
    _patch_open_connection(monkeypatch, reply=_status_json(119, "OK"))
    backend = AvalonBackend()
    miner = _miner()
    pools = [PoolConfig(url="u", worker="w", password="p")]
    assert asyncio.run(backend.set_pools(miner, pools)) is True
    assert asyncio.run(backend.set_config(miner, "workmode", "1")) is True


def test_protocol_bool_shim_false_on_unreachable(monkeypatch):
    _patch_open_connection(monkeypatch, reply=None, refuse=True)
    backend = AvalonBackend()
    pools = [PoolConfig(url="u", worker="w", password="p")]
    assert asyncio.run(backend.set_pools(_miner(), pools)) is False
