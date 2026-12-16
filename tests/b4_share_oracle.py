"""Pool-side reconstruction for B4 offline vectors. All hashes use wire bytes."""
from binascii import crc_hqx
from fractions import Fraction
from hashlib import sha256
from struct import pack


def sha256d(payload):
    return sha256(sha256(payload).digest()).digest()


def wire_bytes(value, size):
    if not isinstance(value, str) or len(value) != 2 * size:
        raise ValueError("incorrect wire width")
    data = bytes.fromhex(value)
    if len(data) != size:
        raise ValueError("invalid hex")
    return data


def xp_header(tx, rx):
    if len(tx) != 88 or tx[:4] != bytes.fromhex("55aa2136") or crc_hqx(tx[2:], 0xffff):
        raise ValueError("invalid XP work frame")
    if len(rx) != 11 or rx[:2] != b"\xaa\x55" or rx[-1] >> 5 != 4:
        raise ValueError("invalid XP nonce envelope")
    remainder = 31
    for octet in rx[2:]:
        for bit in range(7, -1, -1):
            carry = ((octet >> bit) ^ (remainder >> 4)) & 1
            remainder = ((remainder << 1) & 31) ^ (5 * carry)
    if remainder or tx[4] != (rx[7] & 0xf8):
        raise ValueError("invalid nonce CRC or job")
    base = int.from_bytes(tx[82:86], "little")
    version = (base & ~0x1fffe000) | (int.from_bytes(rx[8:10], "big") << 13)
    # TX packs the last 32-bit word first within each hash.
    hashes = b"".join(tx[i:i + 4] for start in (50, 18) for i in range(start + 28, start - 1, -4))
    return pack("<I", version) + hashes + tx[14:18] + tx[10:14] + rx[2:6]


def rebuild_share(job, message, *, difficulty=None, mask=None):
    """Return a reproduced payable header, or identify the exact rejection."""
    jid, prev, left, right, siblings, base, bits, time, _clean = job["notify"]["params"]
    _, extra1, width = job["subscribe_result"]
    if mask is None:
        mask = job["configure_result"]["version-rolling.mask"]
    mask = int.from_bytes(wire_bytes(mask, 4), "big")
    params = message["params"]
    if message["method"] != "mining.submit" or len(params) != (6 if mask else 5):
        raise ValueError("invalid V1 submit shape")
    worker, submitted_id, extra2, submitted_time, nonce = params[:5]
    if worker != "b4.sim" or submitted_id != jid or submitted_time != time:
        raise ValueError("wrong worker, job or ntime")
    field = int.from_bytes(wire_bytes(params[5], 4), "big") if mask else 0
    if field & ~mask:
        raise ValueError("outside negotiated mask")
    version = (int(base, 16) & ~mask) | field
    root = sha256d(bytes.fromhex(left + extra1) + wire_bytes(extra2, width) + bytes.fromhex(right))
    for sibling in siblings:
        root = sha256d(root + wire_bytes(sibling, 32))
    prev = wire_bytes(prev, 32)
    previous = b"".join(prev[i:i + 4][::-1] for i in range(0, 32, 4))
    tail = b"".join(wire_bytes(value, 4)[::-1] for value in (submitted_time, bits, nonce))
    header = pack("<I", version) + previous + root + tail
    pdiff = Fraction(str(job["set_difficulty"] if difficulty is None else difficulty))
    if pdiff <= 0 or int.from_bytes(sha256d(header), "little") > ((1 << 224) - 1) // pdiff:
        raise ValueError("share target missed")
    return header


def credited_headers(job, exchange):
    """Rebuild one job's actually acknowledged submissions from redacted peer records."""
    pending = {}
    seen_ids = set()
    credited = set()
    for item in exchange:
        side, message = item["side"], item["message"]
        identifier = message["id"]
        if type(identifier) is not int:
            raise ValueError("invalid request ID")
        if side == "miner":
            if identifier in seen_ids or message.get("method") != "mining.submit":
                raise ValueError("reused request ID or unexpected method")
            seen_ids.add(identifier)
            try:
                header = rebuild_share(job, message)
            except ValueError as error:
                if str(error) == "outside negotiated mask":
                    raise ValueError("out-of-mask submission reached the peer") from error
                header = None
            pending[identifier] = header
        elif side == "pool":
            if identifier not in pending or "method" in message or type(message.get("result")) is not bool:
                raise ValueError("uncorrelated pool reply")
            header = pending.pop(identifier)
            if message["result"]:
                if message.get("error") is not None or header is None or header in credited:
                    raise ValueError("unpayable or duplicate pool credit")
                credited.add(header)
        else:
            raise ValueError("unknown peer direction")
    if pending:
        raise ValueError("submit without a pool reply")
    return credited
