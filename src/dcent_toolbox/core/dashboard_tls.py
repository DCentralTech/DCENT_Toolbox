"""Read-only DCENT_OS certificate inspection and explicit SHA-256 pinning.

No password or token is sent. An unpinned first observation is not trust;
compare its fingerprint with the miner's local console before reusing it.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import re
import ssl


def normalize_pin(value: str) -> str:
    pin = value.replace(":", "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("TLS pin must be a SHA-256 certificate fingerprint (64 hex digits)")
    return pin


def inspect_dashboard_tls(host: str, *, port: int = 443,
                          expected_pin: str | None = None,
                          timeout: float = 5.0) -> dict:
    """Check the actual TLS peer before sending even the public info request."""
    expected = normalize_pin(expected_pin) if expected_pin is not None else None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    # Device certificates are self-signed. The explicit DER fingerprint is the
    # authentication mechanism; without one this is an untrusted observation.
    context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    try:
        connection.connect()
        actual = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
        if expected is not None and not hmac.compare_digest(actual, expected):
            raise ValueError("Dashboard TLS certificate does not match the supplied pin")
        connection.request("GET", "/api/tls/info", headers={"Accept": "application/json"})
        response = connection.getresponse()
        body = response.read(16385)
        if response.status != 200 or len(body) > 16384:
            raise ValueError("Dashboard TLS info endpoint returned an invalid response")
        info = json.loads(body)
        if (not isinstance(info, dict) or info.get("enabled") is not True
                or info.get("algorithm") != "sha256"
                or info.get("certificate_sha256") != actual):
            raise ValueError("Dashboard API fingerprint does not match its TLS certificate")
        return {"certificate_sha256": actual, "pin_verified": expected is not None,
                "api_matches_certificate": True, "port": port}
    finally:
        connection.close()
