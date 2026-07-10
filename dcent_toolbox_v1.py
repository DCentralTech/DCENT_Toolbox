#!/usr/bin/env python3
"""
========================================================================
  ⚠  LEGACY v1 — DO NOT RUN. SUPERSEDED by the `dcent` console script.  ⚠
========================================================================
This single-file module is the ORIGINAL v1 monolith. It has been fully
superseded by the modular `dcent_toolbox` package and its `dcent` CLI
entry point (`pip install -e .` → run `dcent --help`). It is retained
ONLY as a regression / reference fixture that a handful of tests import;
it is NOT a supported or maintained entry point.

Do NOT run this file, do NOT copy code out of it, and do NOT extend it.
New work belongs in `src/dcent_toolbox/`. A first-time reader should
ignore this file entirely — the real tool is the `dcent` command.
========================================================================

DCENTos Toolbox — PC-side tool for managing Antminer S9 miners
D-Central Technologies, 2026

Scan, unlock, flash, restore, and diagnose Bitcoin miners from your PC.

Usage:
    python dcent_toolbox.py scan [--range 192.168.1.0/24]
    python dcent_toolbox.py detect <ip>
    python dcent_toolbox.py unlock <ip> [--password root]
    python dcent_toolbox.py ssh-enable <ip> [--password root]
    python dcent_toolbox.py api-enable <ip> [--password root]
    python dcent_toolbox.py flash <ip> [--firmware dcentos]
    python dcent_toolbox.py diagnose <ip>
    python dcent_toolbox.py reboot <ip>
    python dcent_toolbox.py info <ip>
"""

import argparse
import base64
import io
import json
import os
import socket
import struct
import subprocess
import sys
import tarfile
import time
import concurrent.futures
from pathlib import Path

# Optional imports — graceful degradation
try:
    import requests
    from requests.auth import HTTPDigestAuth
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    import paramiko
    HAS_PARAMIKO = True
except ImportError:
    HAS_PARAMIKO = False

# =============================================================================
# Constants
# =============================================================================

VERSION = "0.1.0"
SCRIPT_DIR = Path(__file__).parent
PACKAGES_DIR = SCRIPT_DIR / "packages"

# Default credentials by firmware type
CREDENTIALS = {
    "stock":    [("root", "root"), ("root", "admin")],
    "vnish":    [("root", "admin"), ("root", "root")],
    "braiinsos": [("root", ""), ("root", "root")],
    "dcentos":  [("root", "dcentral"), ("root", "")],
}
ALL_CREDS = [
    ("root", ""),        # BraiinsOS
    ("root", "dcentral"),# DCENTos
    ("root", "admin"),   # VNish / Stock (old)
    ("root", "root"),    # Stock
    ("miner", "miner"),  # Stock (user account)
]

# CGMiner API port
API_PORT = 4028

# Colors
class C:
    RED    = "\033[1;31m"
    GREEN  = "\033[1;32m"
    YELLOW = "\033[1;33m"
    CYAN   = "\033[1;36m"
    BOLD   = "\033[1m"
    NC     = "\033[0m"

def info(msg):  print(f"{C.GREEN}[INFO]{C.NC} {msg}")
def warn(msg):  print(f"{C.YELLOW}[WARN]{C.NC} {msg}")
def error(msg): print(f"{C.RED}[ERROR]{C.NC} {msg}")
def header(msg): print(f"\n{C.CYAN}{C.BOLD}=== {msg} ==={C.NC}")


# =============================================================================
# Network Scanner
# =============================================================================

def check_port(ip, port, timeout=1.0):
    """Check if a TCP port is open on an IP."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except (socket.error, OSError):
        return False


def scan_network(network, ports=None, timeout=1.0, max_workers=50):
    """Scan a network range for miners (check HTTP/SSH/API ports)."""
    if ports is None:
        ports = [80, 22, 4028]

    # Parse network range
    ips = _parse_network(network)

    header(f"Scanning {len(ips)} addresses")
    info(f"Ports: {', '.join(str(p) for p in ports)}")
    info(f"Timeout: {timeout}s per port")
    print()

    found = []

    def check_ip(ip):
        open_ports = []
        for port in ports:
            if check_port(ip, port, timeout):
                open_ports.append(port)
        return ip, open_ports

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(check_ip, ip): ip for ip in ips}
        for future in concurrent.futures.as_completed(futures):
            ip, open_ports = future.result()
            if open_ports:
                # Try to identify the miner
                miner_type = "unknown"
                if 80 in open_ports:
                    miner_type = _identify_via_http(ip)
                port_str = ", ".join(str(p) for p in open_ports)
                print(f"  {C.GREEN}{ip:18s}{C.NC} ports: {port_str:20s}  [{miner_type}]")
                found.append({"ip": ip, "ports": open_ports, "type": miner_type})

    print()
    info(f"Found {len(found)} miners")
    return found


def _parse_network(network):
    """Parse network range: CIDR, range (1.1.1.1-1.1.1.50), or single IP."""
    if "/" in network:
        # CIDR notation
        base, prefix_len = network.rsplit("/", 1)
        prefix_len = int(prefix_len)
        parts = [int(x) for x in base.split(".")]
        base_int = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
        mask = (0xFFFFFFFF << (32 - prefix_len)) & 0xFFFFFFFF
        network_addr = base_int & mask
        broadcast = network_addr | (~mask & 0xFFFFFFFF)
        ips = []
        for i in range(network_addr + 1, broadcast):
            ip = f"{(i >> 24) & 0xFF}.{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{i & 0xFF}"
            ips.append(ip)
        return ips
    elif "-" in network:
        # Range: 192.168.1.1-192.168.1.50 or 192.168.1.1-50
        parts = network.split("-")
        start = parts[0].strip()
        end = parts[1].strip()
        if "." not in end:
            # Short form: 192.168.1.1-50
            base = start.rsplit(".", 1)[0]
            end = f"{base}.{end}"
        start_parts = [int(x) for x in start.split(".")]
        end_parts = [int(x) for x in end.split(".")]
        start_int = (start_parts[0] << 24) | (start_parts[1] << 16) | (start_parts[2] << 8) | start_parts[3]
        end_int = (end_parts[0] << 24) | (end_parts[1] << 16) | (end_parts[2] << 8) | end_parts[3]
        ips = []
        for i in range(start_int, end_int + 1):
            ip = f"{(i >> 24) & 0xFF}.{(i >> 16) & 0xFF}.{(i >> 8) & 0xFF}.{i & 0xFF}"
            ips.append(ip)
        return ips
    else:
        return [network]


def _identify_via_http(ip, timeout=3):
    """Try to identify miner type via HTTP."""
    if not HAS_REQUESTS:
        return "unknown (install requests)"
    try:
        # Try stock Bitmain CGI
        r = requests.get(
            f"http://{ip}/cgi-bin/get_system_info.cgi",
            auth=HTTPDigestAuth("root", "root"),
            timeout=timeout
        )
        if r.status_code == 200:
            try:
                data = r.json()
                mtype = data.get("minertype", "unknown")
                fw = data.get("system_filesystem_version", "")
                return f"{mtype} ({fw[:20]})"
            except (json.JSONDecodeError, ValueError):
                pass

        # Try BraiinsOS
        r = requests.get(f"http://{ip}/cgi-bin/luci/", timeout=timeout)
        if r.status_code == 200 and "braiins" in r.text.lower():
            return "BraiinsOS"

        # Try VNish
        r = requests.get(f"http://{ip}/", timeout=timeout)
        if r.status_code == 200:
            if "vnish" in r.text.lower():
                return "VNish"
            elif "antminer" in r.text.lower():
                return "Stock Bitmain"
            elif "dcentos" in r.text.lower() or "dcentral" in r.text.lower():
                return "DCENTos"

        return "HTTP open"
    except requests.exceptions.RequestException:
        return "HTTP timeout"


# =============================================================================
# Miner Detection
# =============================================================================

def detect_firmware(ip, password=None):
    """Detect what firmware a miner is running."""
    header(f"Detecting firmware on {ip}")

    result = {
        "ip": ip,
        "firmware": None,
        "version": None,
        "model": None,
        "ssh": False,
        "http": False,
        "api": False,
        "credentials": None,
    }

    # Check ports
    info("Checking ports...")
    result["http"] = check_port(ip, 80)
    result["ssh"]  = check_port(ip, 22)
    result["api"]  = check_port(ip, 4028)

    print(f"  HTTP (80):  {'OPEN' if result['http'] else 'closed'}")
    print(f"  SSH  (22):  {'OPEN' if result['ssh'] else 'closed'}")
    print(f"  API (4028): {'OPEN' if result['api'] else 'closed'}")

    # Try HTTP identification
    if result["http"] and HAS_REQUESTS:
        info("Trying HTTP identification...")
        http_info = _get_system_info_http(ip, password)
        if http_info:
            result["model"] = http_info.get("minertype")
            result["version"] = http_info.get("system_filesystem_version")
            result["firmware"] = "stock"
            info(f"Model: {result['model']}")
            info(f"Firmware date: {result['version']}")

    # Try CGMiner API
    if result["api"]:
        info("Trying CGMiner API...")
        api_data = cgminer_api(ip, "version")
        if api_data:
            ver = api_data.get("VERSION", [{}])
            if ver:
                v = ver[0] if isinstance(ver, list) else ver
                info(f"API version: {v.get('CGMiner', v.get('BMMiner', 'unknown'))}")

    # Try SSH identification
    if result["ssh"]:
        info("Trying SSH identification...")
        creds_to_try = ALL_CREDS[:]
        if password:
            creds_to_try.insert(0, ("root", password))

        for user, passwd in creds_to_try:
            ssh_result = _ssh_detect(ip, user, passwd)
            if ssh_result:
                result["firmware"] = ssh_result["firmware"]
                result["version"] = ssh_result.get("version", result["version"])
                result["credentials"] = (user, passwd)
                info(f"SSH: {user}:{passwd or '(empty)'} -> {result['firmware']}")
                break

    # Summary
    print()
    if result["firmware"]:
        info(f"Detected: {C.BOLD}{result['firmware']}{C.NC}")
    else:
        fw_guess = _guess_firmware(result)
        result["firmware"] = fw_guess
        warn(f"Best guess: {fw_guess}")

    return result


def _get_system_info_http(ip, password=None, timeout=5):
    """Get system info via HTTP CGI (stock Bitmain)."""
    if not HAS_REQUESTS:
        return None
    passwords = [password] if password else ["root", "admin"]
    for pwd in passwords:
        try:
            r = requests.get(
                f"http://{ip}/cgi-bin/get_system_info.cgi",
                auth=HTTPDigestAuth("root", pwd),
                timeout=timeout
            )
            if r.status_code == 200:
                return r.json()
        except (requests.exceptions.RequestException, json.JSONDecodeError):
            continue
    return None


def _ssh_detect(ip, user, password, timeout=5):
    """Detect firmware via SSH command."""
    cmd = (
        'if [ -f /etc/bos_version ]; then echo "FW=braiinsos"; cat /etc/bos_version | head -1; '
        'elif [ -f /etc/dcentos-version ]; then echo "FW=dcentos"; cat /etc/dcentos-version; '
        'elif pidof dashd >/dev/null 2>&1; then echo "FW=vnish"; '
        'elif pidof bmminer >/dev/null 2>&1; then echo "FW=stock"; '
        'else echo "FW=unknown"; fi'
    )
    output = ssh_command(ip, user, password, cmd, timeout=timeout)
    if output and "FW=" in output:
        fw = None
        for line in output.strip().split("\n"):
            if line.startswith("FW="):
                fw = line.split("=", 1)[1].strip()
        if fw:
            return {"firmware": fw}
    return None


def _guess_firmware(result):
    """Guess firmware based on open ports."""
    if result["http"] and not result["ssh"] and not result["api"]:
        return "stock-locked (no SSH, no API)"
    elif result["http"] and result["ssh"]:
        return "stock or vnish (SSH open)"
    elif result["http"] and result["api"]:
        return "stock or vnish (API open)"
    elif not result["http"] and not result["ssh"]:
        return "offline or unreachable"
    return "unknown"


# =============================================================================
# SSH Helpers
# =============================================================================

def ssh_command(ip, user, password, cmd, timeout=10):
    """Execute SSH command on a miner. Tries paramiko, then node ssh_cmd.js."""
    # Method 1: paramiko
    if HAS_PARAMIKO:
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                ip, username=user, password=password,
                timeout=timeout, look_for_keys=False, allow_agent=False,
                disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]}
            )
            stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
            output = stdout.read().decode("utf-8", errors="replace")
            client.close()
            return output
        except Exception:
            pass

    # Method 2: node ssh_cmd.js (handles legacy crypto)
    node_ssh = SCRIPT_DIR.parent / "ssh_cmd.js"
    if node_ssh.exists():
        try:
            result = subprocess.run(
                ["node", str(node_ssh), ip, user, password, cmd],
                capture_output=True, text=True, timeout=timeout + 5
            )
            if result.returncode == 0:
                return result.stdout
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

    # Method 3: sshpass + native ssh
    try:
        ssh_opts = "-o StrictHostKeyChecking=no -o ConnectTimeout=5"
        if password:
            result = subprocess.run(
                f'sshpass -p "{password}" ssh {ssh_opts} {user}@{ip} "{cmd}"',
                shell=True, capture_output=True, text=True, timeout=timeout + 5
            )
        else:
            result = subprocess.run(
                f'ssh {ssh_opts} {user}@{ip} "{cmd}"',
                shell=True, capture_output=True, text=True, timeout=timeout + 5
            )
        if result.returncode == 0:
            return result.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    return None


def ssh_upload(ip, user, password, local_path, remote_path, timeout=30):
    """Upload a file to a miner via SCP/SFTP."""
    if HAS_PARAMIKO:
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                ip, username=user, password=password,
                timeout=timeout, look_for_keys=False, allow_agent=False,
                disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]}
            )
            sftp = client.open_sftp()
            sftp.put(str(local_path), remote_path)
            sftp.close()
            client.close()
            return True
        except Exception as e:
            warn(f"SFTP upload failed: {e}")

    # Fallback: scp
    try:
        ssh_opts = "-o StrictHostKeyChecking=no -o ConnectTimeout=5"
        cmd = f'sshpass -p "{password}" scp -O {ssh_opts} "{local_path}" {user}@{ip}:{remote_path}'
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


# =============================================================================
# CGMiner API
# =============================================================================

def cgminer_api(ip, command, param=None, port=API_PORT, timeout=5):
    """Send a CGMiner API command and return parsed JSON response."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))

        if param:
            msg = json.dumps({"command": command, "parameter": param})
        else:
            msg = json.dumps({"command": command})

        sock.sendall(msg.encode())

        # Read response
        data = b""
        while True:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            except socket.timeout:
                break

        sock.close()

        # Parse — CGMiner API sometimes has trailing NUL bytes
        text = data.decode("utf-8", errors="replace").rstrip("\x00")
        return json.loads(text)
    except (socket.error, json.JSONDecodeError, OSError):
        return None


# =============================================================================
# Web Upload (HTTP Digest Auth + Multipart)
# =============================================================================

def web_upload(ip, tar_path, password="root", username="root", timeout=30):
    """Upload a tar.gz file to a miner's web firmware upgrade page."""
    if not HAS_REQUESTS:
        error("Python 'requests' module required for web upload. Install: pip install requests")
        return False

    url = f"http://{ip}/cgi-bin/upgrade.cgi"
    info(f"Uploading {Path(tar_path).name} to {url}")

    try:
        with open(tar_path, "rb") as f:
            files = {"datafile": (Path(tar_path).name, f, "application/octet-stream")}
            r = requests.post(
                url,
                files=files,
                auth=HTTPDigestAuth(username, password),
                timeout=timeout
            )

        if r.status_code == 200:
            # Check response for known messages
            text = r.text
            if "System Upgrade Succes" in text:
                info(f"{C.GREEN}Upload accepted by web UI; reboot/install not verified{C.NC}")
                return True
            elif "Incorrect firmware" in text:
                # Expected for signature bypass (no ubi_info)
                info("Got 'Incorrect firmware' — this is normal for CGI replacement packages")
                return True
            elif "Cannot Find Signature" in text:
                warn("Firmware signature verification is active — bypass needed first")
                return False
            elif "FileList Check Failed" in text:
                warn("Firmware version/downgrade check failed")
                return False
            else:
                info(f"Upload response was generic HTTP {r.status_code}; effect not verified")
                return True
        else:
            error(f"Upload failed: HTTP {r.status_code}")
            return False

    except requests.exceptions.ConnectionError:
        error(f"Cannot connect to {ip}:80")
        return False
    except requests.exceptions.Timeout:
        # Timeout after upload is ambiguous; fail closed in this legacy bool API.
        warn("Upload/reboot state unknown; not treating as success")
        warn("Connection timed out after upload attempt")
        return False
    except Exception as e:
        error(f"Upload failed: {e}")
        return False


# =============================================================================
# Package Builders (in-memory tar.gz creation)
# =============================================================================

def _build_signature_bypass_tar():
    """Build the signature bypass tar.gz in memory."""
    upgrade_cgi = _make_upgrade_cgi()
    upgrade_clear_cgi = upgrade_cgi.replace("/cgi-bin/reboot.cgi", "/cgi-bin/reset_conf.cgi")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        _add_string_to_tar(tar, "cgi-bin/upgrade.cgi", upgrade_cgi, mode=0o755)
        _add_string_to_tar(tar, "cgi-bin/upgrade_clear.cgi", upgrade_clear_cgi, mode=0o755)
    buf.seek(0)
    return buf


def _build_ssh_enabler_tar():
    """Build the SSH enabler tar.gz in memory."""
    runme = '''#!/bin/sh
# DCENTos SSH Enabler — enables SSH on locked Bitmain S9
# D-Central Technologies, 2026
{
    echo "DCENTos SSH Enabler v1.0"
    echo ""
    if [ -f /etc/default/dropbear ]; then
        sed -i 's/NO_START=1/NO_START=0/' /etc/default/dropbear
        echo "Dropbear auto-start enabled"
    fi
    mkdir -p /etc/dropbear
    if [ ! -f /etc/dropbear/dropbear_rsa_host_key ]; then
        dropbearkey -t rsa -f /etc/dropbear/dropbear_rsa_host_key 2>/dev/null
        echo "RSA host key generated"
    fi
    if ! pidof dropbear >/dev/null 2>&1; then
        /usr/sbin/dropbear -p 22 2>/dev/null
        sleep 1
    fi
    if pidof dropbear >/dev/null 2>&1; then
        echo ""
        echo "SUCCESS: SSH is now enabled on port 22"
        echo "Connect with: ssh root@$(hostname -i 2>/dev/null || echo '<miner_ip>')"
        echo "Password: admin (default Bitmain)"
    else
        echo "WARNING: Could not start SSH daemon"
    fi
} > /tmp/upgrade_result 2>&1
'''
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        _add_string_to_tar(tar, "ubi_info", "dcentos-ssh-enabler\n")
        _add_string_to_tar(tar, "runme.sh", runme, mode=0o755)
    buf.seek(0)
    return buf


def _build_api_enabler_tar():
    """Build the API enabler tar.gz in memory."""
    runme = '''#!/bin/sh
# DCENTos API Enabler — enables CGMiner API on port 4028
# D-Central Technologies, 2026
{
    echo "DCENTos API Enabler v1.0"
    for conf in /config/bmminer.conf /config/cgminer.conf; do
        if [ -f "$conf" ]; then
            if grep -q "api-listen" "$conf"; then
                sed -i 's/"api-listen".*:.*false/"api-listen" : true/' "$conf"
            fi
            if grep -q "api-allow" "$conf"; then
                sed -i 's/"api-allow".*:.*"[^"]*"/"api-allow" : "W:0\\/0"/' "$conf"
            fi
            echo "Updated $conf"
        fi
    done
    echo "API will be available after bmminer restart"
    echo "Port 4028 should be accessible for pyasic/hass-miner"
} > /tmp/upgrade_result 2>&1
'''
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        _add_string_to_tar(tar, "ubi_info", "dcentos-api-enabler\n")
        _add_string_to_tar(tar, "runme.sh", runme, mode=0o755)
    buf.seek(0)
    return buf


def _build_custom_payload_tar(script_content, name="dcentos-custom"):
    """Build a custom payload tar.gz with arbitrary runme.sh content."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        _add_string_to_tar(tar, "ubi_info", f"{name}\n")
        _add_string_to_tar(tar, "runme.sh", script_content, mode=0o755)
    buf.seek(0)
    return buf


def _make_upgrade_cgi():
    """Generate the signature-free upgrade.cgi."""
    return r'''#!/bin/sh -e
# DCENTos upgrade.cgi — signature-free firmware upgrade handler
# Replaces Bitmain's RSA-verified upgrade.cgi
# D-Central Technologies, 2026

file=/tmp/$$

trap atexit 0

atexit() {
	rm -rf $file
	umount $file.boot 2>/dev/null || true
	rmdir $file.boot 2>/dev/null || true
	sync
	if [ ! $ok ]; then
	    print "<h1>System upgrade failed</h1>"
	fi
}

CR=`printf '\r'`

exec 2>/tmp/upgrade_result

IFS="$CR"
read -r delim_line
IFS=""

while read -r line; do
    test x"$line" = x"" && break
    test x"$line" = x"$CR" && break
done

mkdir $file
cd $file
tar zxf -

if [ ! -f ubi_info ]; then
    echo "Incorrect firmware!!!" >> /tmp/upgrade_result
else
    if [ ! -d /mnt/config ];then
        mkdir /mnt/config
    fi

    ubiattach /dev/ubi_ctrl -m 2 2>/dev/null || true
    mount -t ubifs ubi1:rootfs /mnt/config 2>/dev/null || true

    if [ ! -d /mnt/config/home/usr_config ];then
        mkdir -p /mnt/config/home/usr_config
    fi
    cp -r /config/* /mnt/config/home/usr_config/ 2>/dev/null || true
    umount /mnt/config 2>/dev/null || true
    ubidetach -d 1 /dev/ubi_ctrl 2>/dev/null || true

    if [ -f runme.sh ]; then
        sh runme.sh
    else
        echo "Incorrect firmware!!!!" >> /tmp/upgrade_result
    fi
fi

ant_result=`cat /tmp/upgrade_result`

printf "Content-type: text/html\r\n\r\n"

cat <<-EOH
<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta http-equiv="cache-control" content="no-cache" />
<link rel="stylesheet" type="text/css" media="screen" href="/css/cascade.css" />
<script type="text/javascript" src="/js/jquery-1.10.2.js"></script>
<script>
function f_submit_reboot() {
	setTimeout(function(){
		window.location.href="/index.html";
	}, 120000);
	jQuery.ajax({
		url: '/cgi-bin/reboot.cgi',
		type: 'GET',
		timeout: 30000,
		cache: false,
		data: {},
		success: function(data) {},
		error: function() {}
	});
}
function f_submit_goback() {
	window.location.href="/upgrade.html";
}
</script>
<title>DCENTos Installer</title>
</head>
EOH

if [ "${ant_result}" == "" ]; then
	echo "<body class=\"lang_en\" onload=\"f_submit_reboot();\">"
else
	echo "<body class=\"lang_en\">"
fi

cat <<-EOB
<div id="maincontainer">
<div id="maincontent">
EOB

if [ "${ant_result}" == "" ]; then
	echo "<h2>System Upgrade Succeeded</h2>"
	echo "<fieldset class=\"cbi-section\">"
	echo "<img src=\"/resources/icons/loading.gif\" alt=\"Loading\" style=\"vertical-align:middle\" />"
	echo "<span>Rebooting System ...<br />&nbsp;<br />(please wait for 120 seconds)</span>"
	echo "</fieldset>"
else
	echo "<h2>System Upgrade Status</h2>"
	echo "<fieldset class=\"cbi-section\">"
	echo "<p>"
	cat /tmp/upgrade_result
	echo "</p>"
	echo "<input class=\"cbi-button\" type=\"button\" onclick=\"f_submit_goback();\" value=\"Go Back\" />"
	echo "</fieldset>"
fi

cat <<EOT
</div></div>
</body></html>
EOT

ok=1
'''


def _add_string_to_tar(tar, name, content, mode=0o644):
    """Add a string as a file to a tar archive."""
    data = content.encode("utf-8")
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mode = mode
    ti.mtime = int(time.time())
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    tar.addfile(ti, io.BytesIO(data))


# =============================================================================
# Unlock Command — Automated Signature Bypass + SSH Enable
# =============================================================================

def unlock_miner(ip, password="root"):
    """Full automated unlock: signature bypass + SSH enable.

    This replaces VNish's 56MB signature.exe with a simple Python script.
    Works on pre-July 2019 stock Bitmain firmware.
    """
    if not HAS_REQUESTS:
        error("Python 'requests' module required. Install: pip install requests")
        return False

    header("DCENTos Miner Unlock")
    info(f"Target: {ip}")
    print()

    # Step 0: Check connectivity
    info("Checking connectivity...")
    if not check_port(ip, 80):
        error(f"Cannot reach {ip}:80 — miner offline or HTTP not available")
        return False
    info(f"{C.GREEN}HTTP port 80 is open{C.NC}")

    ssh_already = check_port(ip, 22)
    if ssh_already:
        info(f"{C.GREEN}SSH port 22 is already open — no unlock needed!{C.NC}")
        return True

    # Step 1: Check if signature bypass is needed
    info("Checking current firmware status...")
    sys_info = _get_system_info_http(ip, password)
    if sys_info:
        info(f"Model: {sys_info.get('minertype', 'unknown')}")
        info(f"Firmware: {sys_info.get('system_filesystem_version', 'unknown')}")
    else:
        warn("Could not read system info (may still work)")

    # Step 2: Upload signature bypass
    header("Step 1: Signature Bypass")
    info("Building signature bypass package...")
    bypass_tar = _build_signature_bypass_tar()

    # Save to temp file for upload
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as f:
        f.write(bypass_tar.read())
        bypass_path = f.name

    try:
        info("Uploading signature bypass to web upgrade page...")
        result = web_upload(ip, bypass_path, password=password)
        if not result:
            error("Signature bypass upload failed")
            return False
        info(f"{C.GREEN}Signature bypass applied{C.NC}")
    finally:
        os.unlink(bypass_path)

    # Brief pause for CGI to be replaced
    info("Waiting for CGI replacement to take effect...")
    time.sleep(3)

    # Step 3: Upload SSH enabler
    header("Step 2: SSH Enabler")
    info("Building SSH enabler package...")
    ssh_tar = _build_ssh_enabler_tar()

    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as f:
        f.write(ssh_tar.read())
        ssh_path = f.name

    try:
        info("Uploading SSH enabler...")
        result = web_upload(ip, ssh_path, password=password)
        if not result:
            error("SSH enabler upload failed")
            return False
        info(f"{C.GREEN}SSH enabler uploaded{C.NC}")
    finally:
        os.unlink(ssh_path)

    # Step 4: Verify SSH is now open
    header("Step 3: Verify")
    info("Waiting for SSH to start...")
    time.sleep(5)

    for attempt in range(1, 6):
        if check_port(ip, 22):
            print()
            print(f"  {C.GREEN}{C.BOLD}UNLOCK SUCCESSFUL{C.NC}")
            print()
            print(f"  SSH is now enabled on {ip}:22")
            print(f"  Connect with: ssh root@{ip}")
            print(f"  Password: admin (stock Bitmain default)")
            print()
            return True
        print(f"  Attempt {attempt}/5... waiting 3s")
        time.sleep(3)

    warn("SSH port not detected after unlock — may need a reboot")
    warn(f"Try: http://{ip} → reboot, then ssh root@{ip}")
    return False


# =============================================================================
# SSH Enable (via web upload, requires signature bypass already applied)
# =============================================================================

def ssh_enable(ip, password="root"):
    """Enable SSH on a miner via web upload. Requires bypass already applied."""
    if not HAS_REQUESTS:
        error("Python 'requests' module required. Install: pip install requests")
        return False

    header("DCENTos SSH Enabler")
    info(f"Target: {ip}")

    if check_port(ip, 22):
        info(f"{C.GREEN}SSH is already enabled!{C.NC}")
        return True

    ssh_tar = _build_ssh_enabler_tar()

    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as f:
        f.write(ssh_tar.read())
        ssh_path = f.name

    try:
        result = web_upload(ip, ssh_path, password=password)
        if result:
            time.sleep(5)
            if check_port(ip, 22):
                info(f"{C.GREEN}SSH enabled successfully!{C.NC}")
                print(f"  Connect: ssh root@{ip} (password: admin)")
                return True
            else:
                warn("Upload succeeded but SSH port not yet open")
                return False
    finally:
        os.unlink(ssh_path)

    return False


# =============================================================================
# API Enable (via web upload)
# =============================================================================

def api_enable(ip, password="root"):
    """Enable CGMiner API on a miner via web upload."""
    if not HAS_REQUESTS:
        error("Python 'requests' module required. Install: pip install requests")
        return False

    header("DCENTos API Enabler")
    info(f"Target: {ip}")

    if check_port(ip, 4028):
        info("API port 4028 is already open — checking if responsive...")
        result = cgminer_api(ip, "version")
        if result:
            info(f"{C.GREEN}API is already working!{C.NC}")
            return True

    api_tar = _build_api_enabler_tar()

    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as f:
        f.write(api_tar.read())
        api_path = f.name

    try:
        result = web_upload(ip, api_path, password=password)
        if result:
            info("API enabler uploaded. Restart bmminer for changes to take effect.")
            return True
    finally:
        os.unlink(api_path)

    return False


# =============================================================================
# Execute Custom Script (via web upload)
# =============================================================================

def execute_remote(ip, script, password="root"):
    """Execute an arbitrary script on a miner via web upload.

    Requires signature bypass already applied (or pre-July 2019 firmware).
    """
    if not HAS_REQUESTS:
        error("Python 'requests' module required. Install: pip install requests")
        return False

    header("DCENTos Remote Execute")
    info(f"Target: {ip}")
    info(f"Script length: {len(script)} bytes")

    payload_tar = _build_custom_payload_tar(script)

    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as f:
        f.write(payload_tar.read())
        payload_path = f.name

    try:
        return web_upload(ip, payload_path, password=password)
    finally:
        os.unlink(payload_path)


# =============================================================================
# Reboot
# =============================================================================

def reboot_miner(ip, password="root"):
    """Reboot a miner via HTTP or SSH."""
    header(f"Rebooting {ip}")

    # Try HTTP reboot
    if HAS_REQUESTS and check_port(ip, 80):
        try:
            r = requests.get(
                f"http://{ip}/cgi-bin/reboot.cgi",
                auth=HTTPDigestAuth("root", password),
                timeout=10
            )
            if r.status_code == 200:
                info("Reboot command sent via HTTP")
                return True
        except requests.exceptions.RequestException:
            pass

    # Try SSH reboot
    if check_port(ip, 22):
        for user, pwd in ALL_CREDS:
            result = ssh_command(ip, user, pwd, "reboot", timeout=5)
            if result is not None:
                info("Reboot command sent via SSH")
                return True

    error("Could not send reboot command")
    return False


# =============================================================================
# Info / Status
# =============================================================================

def miner_info(ip, password=None):
    """Get comprehensive miner info from all available sources."""
    header(f"Miner Info: {ip}")
    print()

    # Port scan
    ports = {80: "HTTP", 22: "SSH", 4028: "API", 8080: "Alt HTTP"}
    for port, name in ports.items():
        status = "OPEN" if check_port(ip, port) else "closed"
        color = C.GREEN if status == "OPEN" else ""
        nc = C.NC if color else ""
        print(f"  {name:10s} (:{port}):  {color}{status}{nc}")

    # HTTP system info
    if check_port(ip, 80) and HAS_REQUESTS:
        print()
        sys_info = _get_system_info_http(ip, password)
        if sys_info:
            print(f"  {C.BOLD}System Info (HTTP):{C.NC}")
            for k, v in sys_info.items():
                print(f"    {k}: {v}")

    # CGMiner API
    if check_port(ip, 4028):
        print()
        # Summary
        summary = cgminer_api(ip, "summary")
        if summary:
            s = summary.get("SUMMARY", [{}])
            s = s[0] if isinstance(s, list) and s else s
            if isinstance(s, dict):
                print(f"  {C.BOLD}Mining Summary (API):{C.NC}")
                ghs = s.get("GHS 5s", s.get("GHS av", "?"))
                print(f"    Hash Rate: {ghs} GH/s")
                print(f"    Accepted: {s.get('Accepted', '?')}")
                print(f"    Rejected: {s.get('Rejected', '?')}")
                print(f"    HW Errors: {s.get('Hardware Errors', '?')}")
                temp = s.get("Temperature", "?")
                if temp and temp != "?":
                    print(f"    Temperature: {temp}C")

        # Pools
        pools = cgminer_api(ip, "pools")
        if pools:
            pool_list = pools.get("POOLS", [])
            if pool_list:
                print(f"  {C.BOLD}Pools:{C.NC}")
                for p in pool_list[:3]:
                    url = p.get("URL", "?")
                    status = p.get("Status", "?")
                    print(f"    [{p.get('POOL', '?')}] {url} ({status})")

        # Devs (hash boards)
        devs = cgminer_api(ip, "devs")
        if devs:
            dev_list = devs.get("DEVS", [])
            if dev_list:
                print(f"  {C.BOLD}Hash Boards:{C.NC}")
                for d in dev_list[:3]:
                    idx = d.get("ASC", d.get("ID", "?"))
                    ghs = d.get("MHS 5s", 0) / 1000 if d.get("MHS 5s") else "?"
                    temp = d.get("Temperature", "?")
                    print(f"    Board {idx}: {ghs} GH/s, {temp}C")

    print()


# =============================================================================
# Diagnose
# =============================================================================

def diagnose_miner(ip, password=None):
    """Run hardware diagnostics on a miner via SSH."""
    header(f"Diagnosing {ip}")

    if not check_port(ip, 22):
        error("SSH port 22 not available — cannot run diagnostics")
        info("Unlock the miner first: dcent_toolbox.py unlock <ip>")
        return False

    # Find working credentials
    creds = ALL_CREDS[:]
    if password:
        creds.insert(0, ("root", password))

    user, pwd = None, None
    for u, p in creds:
        result = ssh_command(ip, u, p, "echo OK", timeout=5)
        if result and "OK" in result:
            user, pwd = u, p
            break

    if not user:
        error("Could not authenticate via SSH")
        return False

    info(f"Connected as {user}")
    print()

    # Run diagnostic commands
    diag_commands = {
        "System": "uname -a",
        "Uptime": "uptime",
        "Memory": "free -m 2>/dev/null || cat /proc/meminfo | head -3",
        "NAND": "cat /proc/mtd",
        "Mounts": "mount | head -8",
        "Processes": "ps w | grep -i 'miner\\|bm\\|cg\\|dash\\|bosm' | grep -v grep",
        "Network": "ifconfig eth0 2>/dev/null | head -3",
        "I2C Devices": "ls /dev/i2c-* 2>/dev/null",
        "Kernel Modules": "lsmod 2>/dev/null || cat /proc/modules 2>/dev/null | head -10",
        "Temperatures": "cat /sys/class/hwmon/*/temp*_input 2>/dev/null || echo 'N/A'",
        "Fan Speed": "cat /sys/class/hwmon/*/fan*_input 2>/dev/null || echo 'N/A'",
        "Listening Ports": "netstat -tlnp 2>/dev/null | grep LISTEN || ss -tlnp 2>/dev/null | grep LISTEN",
    }

    for name, cmd in diag_commands.items():
        output = ssh_command(ip, user, pwd, cmd, timeout=10)
        print(f"  {C.BOLD}{name}:{C.NC}")
        if output:
            for line in output.strip().split("\n")[:5]:
                print(f"    {line}")
        else:
            print(f"    {C.YELLOW}(no output){C.NC}")
        print()

    return True


# =============================================================================
# Build and Export Packages
# =============================================================================

def build_packages(output_dir=None):
    """Build all web-uploadable packages to disk."""
    if output_dir is None:
        output_dir = PACKAGES_DIR

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    header("Building DCENTos Web Packages")

    packages = [
        ("dcentos-signature-bypass.tar.gz", _build_signature_bypass_tar),
        ("dcentos-ssh-enabler.tar.gz", _build_ssh_enabler_tar),
        ("dcentos-api-enabler.tar.gz", _build_api_enabler_tar),
    ]

    for name, builder in packages:
        buf = builder()
        path = output_dir / name
        with open(path, "wb") as f:
            f.write(buf.read())
        size = path.stat().st_size
        info(f"Built: {name} ({size} bytes)")

    print()
    info(f"Packages saved to: {output_dir}")


# =============================================================================
# CLI
# =============================================================================

def main():
    print(f"""
{C.CYAN}{C.BOLD}╔══════════════════════════════════════╗
║       DCENTos Toolbox v{VERSION}        ║
║     D-Central Technologies, 2026     ║
╚══════════════════════════════════════╝{C.NC}
""")

    parser = argparse.ArgumentParser(
        description="DCENTos Toolbox — Manage Antminer miners from your PC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Commands:
  scan          Scan network for miners
  detect        Detect firmware on a miner
  unlock        Full unlock: signature bypass + SSH enable
  ssh-enable    Enable SSH only (requires bypass already applied)
  api-enable    Enable CGMiner API (port 4028)
  flash         Flash DCENTos firmware
  diagnose      Run hardware diagnostics via SSH
  reboot        Reboot a miner
  info          Get miner status from all sources
  build         Build web-uploadable packages
  execute       Execute custom script via web upload

Examples:
  %(prog)s scan --range 192.168.1.0/24
  %(prog)s unlock 192.168.1.100
  %(prog)s detect 192.168.1.100
  %(prog)s info 192.168.1.100
  %(prog)s diagnose 192.168.1.100 --password admin
        """
    )

    sub = parser.add_subparsers(dest="command", help="Command to run")

    # scan
    p_scan = sub.add_parser("scan", help="Scan network for miners")
    p_scan.add_argument("--range", "-r", default="192.168.1.0/24", help="Network range (CIDR, range, or single IP)")
    p_scan.add_argument("--timeout", "-t", type=float, default=1.0, help="Timeout per port (seconds)")

    # detect
    p_detect = sub.add_parser("detect", help="Detect firmware on a miner")
    p_detect.add_argument("ip", help="Miner IP address")
    p_detect.add_argument("--password", "-p", default=None, help="Web/SSH password")

    # unlock
    p_unlock = sub.add_parser("unlock", help="Full unlock: signature bypass + SSH enable")
    p_unlock.add_argument("ip", help="Miner IP address")
    p_unlock.add_argument("--password", "-p", default="root", help="Web password (default: root)")

    # ssh-enable
    p_ssh = sub.add_parser("ssh-enable", help="Enable SSH via web upload")
    p_ssh.add_argument("ip", help="Miner IP address")
    p_ssh.add_argument("--password", "-p", default="root", help="Web password")

    # api-enable
    p_api = sub.add_parser("api-enable", help="Enable CGMiner API via web upload")
    p_api.add_argument("ip", help="Miner IP address")
    p_api.add_argument("--password", "-p", default="root", help="Web password")

    # flash
    p_flash = sub.add_parser("flash", help="Flash DCENTos firmware")
    p_flash.add_argument("ip", help="Miner IP address")
    p_flash.add_argument("--firmware", "-f", help="Firmware file to flash")
    p_flash.add_argument("--password", "-p", default=None, help="SSH password")

    # diagnose
    p_diag = sub.add_parser("diagnose", help="Run hardware diagnostics via SSH")
    p_diag.add_argument("ip", help="Miner IP address")
    p_diag.add_argument("--password", "-p", default=None, help="SSH password")

    # reboot
    p_reboot = sub.add_parser("reboot", help="Reboot a miner")
    p_reboot.add_argument("ip", help="Miner IP address")
    p_reboot.add_argument("--password", "-p", default="root", help="Password")

    # info
    p_info = sub.add_parser("info", help="Get miner status and info")
    p_info.add_argument("ip", help="Miner IP address")
    p_info.add_argument("--password", "-p", default=None, help="Password")

    # build
    p_build = sub.add_parser("build", help="Build web-uploadable packages")
    p_build.add_argument("--output-dir", "-o", default=None, help="Output directory")

    # execute
    p_exec = sub.add_parser("execute", help="Execute custom script via web upload")
    p_exec.add_argument("ip", help="Miner IP address")
    p_exec.add_argument("--script", "-s", required=True, help="Script file to execute")
    p_exec.add_argument("--password", "-p", default="root", help="Web password")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        print()
        # Check dependencies
        header("Dependency Check")
        print(f"  requests:  {'installed' if HAS_REQUESTS else 'MISSING (pip install requests)'}")
        print(f"  paramiko:  {'installed' if HAS_PARAMIKO else 'MISSING (pip install paramiko)'}")
        print()
        if not HAS_REQUESTS:
            warn("Install requests for web upload features: pip install requests")
        if not HAS_PARAMIKO:
            warn("Install paramiko for SSH features: pip install paramiko")
        return

    # Dispatch
    if args.command == "scan":
        scan_network(args.range, timeout=args.timeout)
    elif args.command == "detect":
        detect_firmware(args.ip, password=args.password)
    elif args.command == "unlock":
        unlock_miner(args.ip, password=args.password)
    elif args.command == "ssh-enable":
        ssh_enable(args.ip, password=args.password)
    elif args.command == "api-enable":
        api_enable(args.ip, password=args.password)
    elif args.command == "flash":
        header("Flash DCENTos")
        if args.firmware:
            # Web upload of firmware file
            if check_port(args.ip, 80):
                web_upload(args.ip, args.firmware, password=args.password or "root")
            elif check_port(args.ip, 22):
                info("SSH flash not yet implemented in toolbox — use flash_universal.sh")
        else:
            error("Specify firmware file: --firmware <path>")
            info("Build firmware first, then: dcent_toolbox.py flash <ip> --firmware <file>")
    elif args.command == "diagnose":
        diagnose_miner(args.ip, password=args.password)
    elif args.command == "reboot":
        reboot_miner(args.ip, password=args.password)
    elif args.command == "info":
        miner_info(args.ip, password=args.password)
    elif args.command == "build":
        build_packages(output_dir=args.output_dir)
    elif args.command == "execute":
        script_path = Path(args.script)
        if not script_path.exists():
            error(f"Script not found: {args.script}")
            return
        script_content = script_path.read_text()
        execute_remote(args.ip, script_content, password=args.password)


if __name__ == "__main__":
    main()
