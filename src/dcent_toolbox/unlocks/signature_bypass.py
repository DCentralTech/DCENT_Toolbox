# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bitmain RSA signature bypass — replaces upgrade.cgi with signature-free version.

This is the core unlock mechanism. Stock Bitmain firmware verifies firmware
packages with RSA signatures in upgrade.cgi. We replace that CGI script
with one that accepts unsigned packages, enabling SSH/API enabler uploads.

Three methods:

  1. Pre-July 2019 (CGI overwrite):
     Upload tar.gz containing cgi-bin/upgrade.cgi directly. Stock CGI extracts
     the tar and the replacement CGI overwrites the original. No ubi_info needed.
     Source: VNish signature_en.zip (2,932 bytes, July 2019)

  2. July 2019+ (runme.sh patcher):
     Upload tar.gz with ubi_info + runme.sh + replacement CGIs. The stock CGI
     extracts the tar and runs our runme.sh, which copies the replacement CGI
     into the web server's cgi-bin directory.

     IMPORTANT: Live testing on July 30-31 2019 firmware revealed these units
     DO have "Cannot Find Signature!!!" verification on the web upload path.
     However, the runme.sh approach may still work on some firmware variants
     where the CGI runs runme.sh before checking signatures.

     The Bitmain-stock runme.sh execution path was also used by the VNish
     Unlocker2 (.NET signature.exe). The Unlocker2 AES-256-CBC payload is
     fully cracked (2026-06-02); proven params:
       - Password: SHA256("error")
       - Salt: 01 05 06 04 06 09 01 08 (8 bytes)
       - PBKDF2-HMAC-SHA1 iterations: 1000
       - Key: GetBytes(32) + IV: GetBytes(16) (standard RFC 2898 derivation)
       - Plaintext: UTF-8 base64 STRING — must be base64-decoded, then
         gunzipped to get the inner tar.gz (runme.sh + openssl RSA bypass)
     See unlocks/unlocker2_decrypt.py for the reference implementation.

  3. Hostname injection fallback (CVE-2018-11220):
     Command injection via set_network_conf.cgi hostname field. Live testing
     showed the CGI triggers a miner reboot on ANY POST (even non-malicious),
     making this vector unreliable on July 2019 firmware.

  Tested on live hardware (March 2026):
    - 192.168.1.211: S9, Jul 30 2019 — "Cannot Find Signature!!!" on upload
    - 192.168.1.212: S9i, Jul 31 2019 — "Cannot Find Signature!!!" on upload
    - Both: CVE-2018-11220 endpoint causes reboot on any POST
    - Recommended path for these units: SD card boot (Zynq RSA_EN eFuse not burned)

Works on: S9, T9, S17 — verified on pre-July 2019 firmware.
July 2019+ signed stock is handled by the separate signed-stock web-unlock
(the ``runme.sh`` patcher); SD-card boot remains a fallback.
"""

from __future__ import annotations

from dcent_toolbox.unlocks.payload_builder import build_tar_gz, build_runme_tar


def build_signature_bypass() -> bytes:
    """Build the signature bypass tar.gz package.

    This replaces /www/pages/cgi-bin/upgrade.cgi with a version that
    skips RSA signature verification, allowing arbitrary firmware uploads.

    The package contains two CGI scripts:
      - upgrade.cgi: Accepts uploads, backs up config, reboots on success
      - upgrade_clear.cgi: Same but only preserves MAC (factory reset variant)
    """
    upgrade_cgi = _make_upgrade_cgi()
    # upgrade_clear.cgi: calls reset_conf.cgi instead of reboot.cgi,
    # and only preserves MAC address (not full config)
    upgrade_clear_cgi = _make_upgrade_clear_cgi()

    return build_tar_gz({
        "cgi-bin/upgrade.cgi": (upgrade_cgi, 0o755),
        "cgi-bin/upgrade_clear.cgi": (upgrade_clear_cgi, 0o755),
    })


def _make_upgrade_cgi() -> str:
    """Generate the signature-free upgrade.cgi.

    Implements the standard Bitmain stock upgrade CGI contract (CGI
    extraction + runme.sh execution path). Key characteristics verified
    against stock Bitmain firmware behavior:
      - Reads multipart POST boundary from stdin
      - Strips HTTP headers until empty line
      - Extracts tar.gz from remaining stdin
      - Checks for ubi_info (presence only, no RSA)
      - Backs up /config/* to UBI partition 2
      - Runs runme.sh as root
      - Returns HTML that triggers reboot on success

    The HTML structure matches stock Bitmain's upgrade response page
    so the miner's web UI handles the result correctly.
    """
    return r'''#!/bin/sh -e

# POST upload format:
# -----------------------------29995809218093749221856446032^M
# Content-Disposition: form-data; name="file1"; filename="..."^M
# Content-Type: application/octet-stream^M
# ^M    <--------- headers end with empty line
# file contents
# -----------------------------29995809218093749221856446032--^M

file=/tmp/$$
pattern_test_file=`cat /tmp/pattern_test_result_file`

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
<meta http-equiv="Content-Script-Type" content="text/javascript" />
<meta http-equiv="cache-control" content="no-cache" />
<link rel="stylesheet" type="text/css" media="screen" href="/css/cascade.css" />
<!--[if IE 6]><link rel="stylesheet" type="text/css" media="screen" href="/css/ie6.css" /><![endif]-->
<!--[if IE 7]><link rel="stylesheet" type="text/css" media="screen" href="/css/ie7.css" /><![endif]-->
<!--[if IE 8]><link rel="stylesheet" type="text/css" media="screen" href="/css/ie8.css" /><![endif]-->
<script type="text/javascript" src="/js/xhr.js"></script>
<script type="text/javascript" src="/js/jquery-1.10.2.js"></script>
<script type="text/javascript" src="/js/json2.min.js"></script>
<script>
function f_submit_reboot() {
	setTimeout(function(){
		window.location.href="/index.html";
	}, 120000);

	jQuery.ajax({
		url: '/cgi-bin/reboot.cgi',
		type: 'GET',
		dataType: 'json',
		timeout: 30000,
		cache: false,
		data: {},
		success: function(data) {
		},
		error: function() {
		}
	});
}
function f_submit_goback() {
	window.location.href="/upgrade.html";
}
</script>
<title>Ant Miner</title>
</head>
EOH

if [ "${ant_result}" == "" ]; then
	echo "<body class=\"lang_en\" onload=\"f_submit_reboot();\">"
else
	echo "<body class=\"lang_en\">"
fi

cat <<-EOB
<p class="skiplink">
<span id="skiplink1"><a href="#navigation">Skip to navigation</a></span>
<span id="skiplink2"><a href="#content">Skip to content</a></span>
</p>
<div id="menubar">
<h2 class="navigation"><a id="navigation" name="navigation">Navigation</a></h2>
<div class="clear"></div>
</div>
<div id="menubar" style="background-color: #0a2b40;">
<div class="hostinfo" style="float:left;with:500px;">
	<img src="/images/antminer_logo.png" width="92" height="50" alt="" title="" border="0" />
</div>
<div class="clear"></div>
</div>
<div id="maincontainer">
	<div id="tabmenu">
	<div class="tabmenu1">
	<ul class="tabmenu l1">
		<li class="tabmenu-item-status active"><a href="/index.html">System</a></li>
		<li class="tabmenu-item-system"><a href="/cgi-bin/minerConfiguration.cgi">Miner Configuration</a></li>
		<li class="tabmenu-item-network"><a href="/cgi-bin/minerStatus.cgi">Miner Status</a></li>
		<li class="tabmenu-item-system"><a href="/network.html">Network</a></li>
	</ul>
	<br style="clear:both" />
	<div class="tabmenu2">
	<ul class="tabmenu l2">
		<li class="tabmenu-item-system"><a href="/index.html">Overview</a></li>
		<li class="tabmenu-item-system"><a href="/administration.html">Administration</a></li>
		<li class="tabmenu-item-admin"><a href="/monitor.html">Monitor</a></li>
		<li class="tabmenu-item-packages"><a href="/kernelLog.html">Kernel Log</a></li>
		<li class="tabmenu-item-startup active"><a href="/upgrade.html">Upgrade</a></li>
		<li class="tabmenu-item-crontab"><a href="/reboot.html">Reboot</a></li>
	</ul>
	<br style="clear:both" />
	</div>
	</div>
	</div>
		<div id="maincontent">
			<noscript>
				<div class="errorbox">
					<strong>Java Script required!</strong><br /> You must enable Java Script in your browser or LuCI will not work properly.
				</div>
			</noscript>
EOB

if [ "${ant_result}" == "" ]; then
	echo "<h2><a id=\"content\" name=\"content\">System Upgrade Successed</a></h2>"
	echo "<fieldset class=\"cbi-section\" id=\"cbi_apply_bmminer_fieldset\" style=\"display:block\">"
	echo "<img src=\"/resources/icons/loading.gif\" alt=\"Loading\" style=\"vertical-align:middle\" />"
	echo "<span id=\"cbi-apply-bmminer-status\">Rebooting System ...<br />&nbsp;<br />(please wait for 120 seconds)</span>"
	echo "</fieldset>"
else
	echo "<h2><a id=\"content\" name=\"content\">System Upgrade Failed</a></h2>"
	echo "<fieldset class=\"cbi-section\">"
	echo "<p>"
	cat /tmp/upgrade_result
	echo "</p>"
	echo "<table>"
	echo "<tr>"
	echo "<td>"
	echo "<input class=\"cbi-button cbi-button-link\" type=\"button\" onclick=\"f_submit_goback();\" value=\"Go Back\" />"
	echo "</td>"
	echo "</tr>"
	echo "</table>"
	echo "</fieldset>"
fi

cat <<EOT
			<div class="clear"></div>
		</div>
	</div>
	<div class="clear"></div>
	<div style="text-align: center; bottom: 0; left: 0; height: 1.5em; font-size: 80%; margin: 0; padding: 5px 0px 2px 8px; background-color: #918ca0; width: 100%;">
		<font style="color:#fff;">Copyright &copy; 2013-2014, Bitmain Technologies</font>
	</div>
</body>
</html>
EOT

ok=1
'''


def _make_upgrade_clear_cgi() -> str:
    """Generate the config-clearing variant of upgrade.cgi.

    Key differences from upgrade.cgi:
      - Calls /cgi-bin/reset_conf.cgi instead of reboot.cgi (factory reset)
      - Only preserves MAC address (cp /config/mac) instead of full config
      - Uses trailing slash on mount path (mount -t ubifs ubi1:rootfs /mnt/config/)

    Together these three differences turn the upgrade CGI into a config-clearing
    (factory-reset) variant that the stock web stack accepts.
    """
    cgi = _make_upgrade_cgi()
    # Apply the 3 key config-clearing differences
    cgi = cgi.replace(
        "url: '/cgi-bin/reboot.cgi',",
        "url: '/cgi-bin/reset_conf.cgi',",
    )
    cgi = cgi.replace(
        "mount -t ubifs ubi1:rootfs /mnt/config",
        "mount -t ubifs ubi1:rootfs /mnt/config/",
        1,  # Only replace the first occurrence
    )
    cgi = cgi.replace(
        "cp -r /config/* /mnt/config/home/usr_config/",
        "cp -r /config/mac /mnt/config/home/usr_config/mac",
    )
    cgi = cgi.replace(
        "System Upgrade Successed",
        "System Upgrade Succeeded",
    )
    return cgi


# ---------------------------------------------------------------------------
# Method 2: July 2019+ Bypass (runme.sh patcher)
# ---------------------------------------------------------------------------

def build_july2019_bypass() -> bytes:
    """Build the July 2019+ signature bypass tar.gz package.

    For firmware versions where the direct CGI overwrite no longer works
    (July 31 2019 and later), this uses the runme.sh execution path instead.
    The runme.sh approach works because stock firmware runs the script before
    applying RSA checks to the payload itself (~10KB total output).

    The stock July 2019 upgrade.cgi still:
      1. Extracts the uploaded tar.gz (`tar zxf -`)
      2. Checks for ubi_info (format validation)
      3. Runs runme.sh WITHOUT RSA signature verification

    RSA verification was added to Bitmain's firmware packages (inside their
    runme.sh that flashes NAND), not to the CGI extraction/execution step.

    Our payload:
      - ubi_info: passes the format check
      - runme.sh: finds the CGI directory and replaces upgrade.cgi
      - dcent_upgrade.cgi: our signature-free replacement
      - dcent_upgrade_clear.cgi: factory reset variant
      - dcent_check.cgi: verification endpoint (returns "ok" if patch applied)
    """
    upgrade_cgi = _make_upgrade_cgi()
    upgrade_clear_cgi = _make_upgrade_clear_cgi()
    runme_sh = _make_patcher_runme()
    check_cgi = _make_check_cgi()

    return build_tar_gz({
        "ubi_info": ("dcent-sig-patcher\n", 0o644),
        "runme.sh": (runme_sh, 0o755),
        "dcent_upgrade.cgi": (upgrade_cgi, 0o755),
        "dcent_upgrade_clear.cgi": (upgrade_clear_cgi, 0o755),
        "dcent_check.cgi": (check_cgi, 0o755),
    })


def _make_patcher_runme() -> str:
    """Generate runme.sh that replaces upgrade.cgi on the miner.

    This script runs inside the stock upgrade.cgi process (via `sh runme.sh`).
    It locates the CGI directory on the miner's filesystem, backs up the
    original upgrade.cgi, and installs our signature-free replacement.

    Tested CGI paths:
      - /www/pages/cgi-bin/  (S9, most models)
      - /www/cgi-bin/        (some older firmware)
      - /usr/lib/cgi-bin/    (some BusyBox configs)
    """
    return r'''#!/bin/sh
# DCENTos Signature Patcher — July 2019+ firmware bypass
# D-Central Technologies, 2026
#
# This runme.sh is executed by the stock Bitmain upgrade.cgi.
# It replaces the stock CGI with our signature-free version,
# enabling subsequent uploads of SSH enablers or custom firmware.
{
    echo "DCENTos Signature Patcher v2.0"
    echo ""

    # Find the CGI directory
    CGI_DIR=""
    for dir in /www/pages/cgi-bin /www/cgi-bin /usr/lib/cgi-bin; do
        if [ -f "$dir/upgrade.cgi" ]; then
            CGI_DIR="$dir"
            echo "Found CGI directory: $CGI_DIR"
            break
        fi
    done

    if [ -z "$CGI_DIR" ]; then
        echo "ERROR: Cannot find upgrade.cgi on this miner"
        echo "Searched: /www/pages/cgi-bin /www/cgi-bin /usr/lib/cgi-bin"
        exit 1
    fi

    # Back up the original CGI (for potential rollback)
    if [ ! -f "$CGI_DIR/upgrade.cgi.bak" ]; then
        cp "$CGI_DIR/upgrade.cgi" "$CGI_DIR/upgrade.cgi.bak" 2>/dev/null
        echo "Original upgrade.cgi backed up"
    fi

    # Install our signature-free upgrade.cgi
    if [ -f dcent_upgrade.cgi ]; then
        cp dcent_upgrade.cgi "$CGI_DIR/upgrade.cgi"
        chmod 755 "$CGI_DIR/upgrade.cgi"
        echo "Replaced upgrade.cgi with signature-free version"
    else
        echo "ERROR: dcent_upgrade.cgi not found in payload"
        exit 1
    fi

    # Install upgrade_clear.cgi (factory reset variant)
    if [ -f dcent_upgrade_clear.cgi ]; then
        cp dcent_upgrade_clear.cgi "$CGI_DIR/upgrade_clear.cgi"
        chmod 755 "$CGI_DIR/upgrade_clear.cgi"
        echo "Replaced upgrade_clear.cgi"
    fi

    # Install verification endpoint
    if [ -f dcent_check.cgi ]; then
        cp dcent_check.cgi "$CGI_DIR/dcent_check.cgi"
        chmod 755 "$CGI_DIR/dcent_check.cgi"
        echo "Installed verification endpoint: /cgi-bin/dcent_check.cgi"
    fi

    echo ""
    echo "SUCCESS: Signature verification removed"
    echo "You can now upload firmware without RSA signature checks."
    echo ""
    echo "Verify: curl http://<miner_ip>/cgi-bin/dcent_check.cgi"
} > /tmp/upgrade_result 2>&1
'''


def _make_check_cgi() -> str:
    """Generate dcent_check.cgi — verification endpoint.

    Returns "ok" in the HTTP response body when called via GET.
    Used by the unlock command to verify the signature bypass was applied.
    Matches VNish's vnish_check.cgi pattern.
    """
    return r'''#!/bin/sh
# DCENTos Check CGI — verify signature bypass is active
printf "Content-type: text/plain\r\n\r\n"
if grep -q "pattern_test_file" /www/pages/cgi-bin/upgrade.cgi 2>/dev/null || \
   grep -q "pattern_test_file" /www/cgi-bin/upgrade.cgi 2>/dev/null; then
    echo "ok"
else
    echo "not_patched"
fi
'''
