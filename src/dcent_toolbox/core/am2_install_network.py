# SPDX-License-Identifier: GPL-3.0-only
"""Strict data-only network custody for an AM2 firmware transition."""
from __future__ import annotations

import ipaddress
import re

from dcent_toolbox.core.am2_first_install_executor import Am2FirstInstallError, _parse_kv


def static_network(raw: bytes) -> tuple[bytes, dict[str, str]]:
    """Empty input preserves DHCP; static input uses the S40network contract."""
    if not raw:
        return b"", {}
    try:
        fields = _parse_kv(raw.decode("ascii"))
        if not {"IP", "MASK"} <= fields.keys() or fields.keys() - {"IP", "MASK", "GW", "DNS"}:
            raise ValueError("network keys differ")
        fields.setdefault("GW", "")
        fields.setdefault("DNS", "")
        address = ipaddress.IPv4Address(fields["IP"])
        network = ipaddress.IPv4Network(f"{address}/{fields['MASK']}", strict=False)
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            raise ValueError("invalid interface address")
        if fields["GW"]:
            ipaddress.IPv4Address(fields["GW"])
        dns = fields["DNS"].split()
        if len(dns) > 3:
            raise ValueError("at most three IPv4 DNS servers are supported")
        for server in dns:
            ipaddress.IPv4Address(server)
        if fields["GW"] and ipaddress.IPv4Address(fields["GW"]) not in network:
            raise ValueError("gateway is outside the configured subnet")
    except (UnicodeError, ValueError) as error:
        raise Am2FirstInstallError("invalid explicit static network configuration") from error
    normalized = {"IP": str(address), "MASK": str(network.netmask),
                  "GW": fields["GW"], "DNS": " ".join(dns)}
    encoded = "".join(f"{key}={value}\n" for key, value in normalized.items()).encode()
    return encoded, {"recovery_net_ip": normalized["IP"],
                     "recovery_net_mask": normalized["MASK"],
                     "recovery_net_gateway": normalized["GW"],
                     "recovery_net_dns_servers": normalized["DNS"]}


def stock_network(raw: bytes) -> tuple[bytes, dict[str, str]]:
    """Read the stock network.conf data without sourcing shell expressions."""
    try:
        text = raw.decode("ascii")
        values = _parse_kv("\n".join(line.strip() for line in text.splitlines()
                                    if line.strip() and not line.lstrip().startswith("#")))
        for key in ("dhcp", "ipaddress", "netmask", "gateway", "dnsservers"):
            value = values.get(key, "").strip()
            if value.startswith(("'", '"')):
                if len(value) < 2 or value[-1] != value[0]:
                    raise ValueError("unmatched stock scalar quote")
                value = value[1:-1]
            if not re.fullmatch(r"[A-Za-z0-9. /-]*", value):
                raise ValueError("stock network field is not a plain scalar")
            values[key] = value
    except (UnicodeError, ValueError) as error:
        raise Am2FirstInstallError("stock network configuration contains unsupported syntax") from error
    kind = values.get("dhcp", "").lower()
    if kind == "true":
        return b"", {}
    if kind != "false":
        raise Am2FirstInstallError("stock network dialect needs an explicit DHCP/static configuration")
    return static_network("".join(f"{key}={values.get(source, '')}\n" for key, source in
                                 (("IP", "ipaddress"), ("MASK", "netmask"),
                                  ("GW", "gateway"), ("DNS", "dnsservers"))).encode())
