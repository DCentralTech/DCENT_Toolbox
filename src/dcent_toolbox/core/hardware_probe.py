# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Target-side passive topology selection and bounded EEPROM observation."""

PASSIVE_PROBE_IDENTITY = r'''
# --- DCENT_OS on-disk authoritative identity (2026-05-17) ---
# Read-only. Only meaningful on a genuine DCENT_OS rootfs (gated on
# /etc/dcentos-version, the exact same marker that sets FW_TYPE=dcentos
# above). dcentrald serves this identity over its API in normal
# operation, but if the daemon is down (first-boot crash-loop) the API
# is unreachable while these files remain intact and TRUE. Surfacing
# them here lets a daemon-down DCENT_OS unit stay re-deployable instead
# of falling to board_target=unknown. cat only — no exec, no writes.
DISK_TARGET=""
DISK_FAMILY=""
DISK_PLATFORM=""
if [ -f /etc/dcentos-version ]; then
    DISK_TARGET=$(cat /etc/dcentos/board_target 2>/dev/null | head -1 | tr -d '[:space:]')
    DISK_FAMILY=$(cat /etc/dcentos/board_family 2>/dev/null | head -1 | tr -d '[:space:]')
    echo "DCENTOS_DISK_BOARD_TARGET=$DISK_TARGET"
    echo "DCENTOS_DISK_BOARD_FAMILY=$DISK_FAMILY"
    DISK_PLATFORM=$(cat /etc/dcentos/platform 2>/dev/null | head -1 | tr -d '[:space:]')
    echo "DCENTOS_DISK_PLATFORM=$DISK_PLATFORM"
    echo "DCENTOS_DISK_PSU_CONFIG=$(cat /etc/dcentos/psu_config 2>/dev/null | head -1 | tr -d '[:space:]')"
    if ! grep -q '[^[:space:]]' /etc/dcentos-version; then
        DISK_TARGET=""
        DISK_FAMILY=""
        DISK_PLATFORM=""
    fi
fi

# SoC
COMPAT=""
if [ -f /proc/device-tree/compatible ]; then
    COMPAT=$(tr '\000' '\n' < /proc/device-tree/compatible)
fi
DT_MODEL=""
if [ -f /proc/device-tree/model ]; then
    DT_MODEL=$(tr '\000' '\n' < /proc/device-tree/model)
fi
if [ -f /sys/devices/soc0/soc_id ]; then
    SOC=$(cat /sys/devices/soc0/soc_id)
elif printf '%s\n' "$COMPAT" | grep -qi amlogic; then
    SOC=amlogic
elif printf '%s\n' "$DT_MODEL" | grep -qi amlogic; then
    SOC=amlogic
elif grep -q zynq /proc/cpuinfo 2>/dev/null; then
    SOC=zynq
else
    SOC=unknown
fi
echo "SOC=$SOC"
# Hardware ID
ALT_HWID=""
if [ -f /etc/miner_hwid ]; then
    ALT_HWID=$(cat /etc/miner_hwid 2>/dev/null)
fi
if [ -f /config/CONF_HARDWARE_ID ]; then
    HWID=$(cat /config/CONF_HARDWARE_ID 2>/dev/null)
else
    HWID=$ALT_HWID
fi
echo "HWID=$HWID"

# Model
MODEL=""
if [ -f /config/CONF_MINER_TYPE ]; then
    MODEL=$(cat /config/CONF_MINER_TYPE 2>/dev/null)
fi
echo "MODEL=$MODEL"

# The configured model is passive evidence even when bosminer is absent.
TOML_MODEL=""
if [ -f /etc/bosminer.toml ]; then
    TOML_MODEL=$(sed -n 's/^[[:space:]]*model[[:space:]]*=[[:space:]]*//p' /etc/bosminer.toml |
        head -1 | sed 's/[[:space:]]*#.*$//' | tr -d "\"'")
    [ -n "$TOML_MODEL" ] && echo "BOSMINER_TOML_MODEL=$TOML_MODEL"
fi

# Any am1 observation vetoes the built-in dsPIC and EEPROM probes, even if
# another source identifies an am2. These addresses have different roles.
identity_token() {
    [ -n "$1" ] || return 0
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]_-' |
        sed -e 's/^bitmain//' -e 's/^antminer//' -e '/^unknown$/d' -e '/^none$/d'
}
has_am1_marker() {
    for token in "$@"; do
        case "$token" in
            am1|zynqam1|am1s*|am1t*|am1r4|s9*|t9*|s11|s15|t15|r4) return 0 ;;
        esac
    done
    return 1
}

PROFILE=""
SKIP=""
CONTROLLER=""
PRODUCT=""
A113D=""
BB_CARRIER=""
observe_controller() {
    if [ -n "$CONTROLLER" ] && [ "$CONTROLLER" != "$1" ]; then SKIP=conflict; fi
    CONTROLLER=$1
}
observe_product() {
    [ -n "$1" ] || return 0
    case "$1" in
        s19jpro|am2s19j|am2s19jpro|am2s19jprozynq|am3bbs19jpro) value=s19jpro ;;
        s19kpro|s19kpronopic|amlogics19kpronopic|am3s19kpro|am3s19kpronopic|am3amls19k|am3amls19kpro) value=s19kpronopic ;;
        *) value=$1 ;;
    esac
    if [ -n "$PRODUCT" ] && [ "$PRODUCT" != "$value" ]; then SKIP=conflict; fi
    PRODUCT=$value
}
SOC_ID=$(identity_token "$SOC")
case "$SOC_ID" in
    zynq|0x2|0x3) observe_controller zynq ;;
    a113d|amlogica113d) observe_controller amlogic; A113D=yes ;;
    amlogic) observe_controller amlogic ;;
    am335x|am3358) observe_controller am335x ;;
    "") ;;
    *) observe_controller other ;;
esac
# Device-tree compatible is a NUL-separated list, matched one token at a time.
if printf '%s\n' "$COMPAT" | grep -Eq '^xlnx,zynq(-7000)?$'; then observe_controller zynq; fi
if printf '%s\n' "$COMPAT" | grep -q '^amlogic,'; then observe_controller amlogic; fi
if printf '%s\n' "$COMPAT" | grep -Eq '^amlogic,(a113d|meson-a113d)$'; then A113D=yes; fi
if printf '%s\n' "$COMPAT" | grep -q '^ti,am335'; then observe_controller am335x; fi
if printf '%s\n' "$COMPAT" | grep -Eq '^(cvitek,|brcm,|rockchip,)'; then observe_controller other; fi
if [ "$DT_MODEL" = "BeagleBone_Black_v2.1 on S19J_IO_BOARD_V2_0" ] &&
   printf '%s\n' "$COMPAT" | grep -Fxq 'ti,am335x-bone-black'; then
    BB_CARRIER=yes
    observe_product s19jpro
fi
# The held CV1835 root is linux,dummy-virt and supplies no model. These exact
# passive child bindings also appear in the HAL controller identity check.
# Check both DT filesystem views before any allowed legacy bus profile.
cv1835_child_identity() {
    for dtroot in /sys/firmware/devicetree/base /proc/device-tree; do
        for binding in clock-controller:cvitek,cv1835-clk \
                       pinctrl@3001000:cvitek,pinctrl-cv1835 \
                       cv-emmc@4300000:cvitek,cv1835-emmc; do
            property="$dtroot/${binding%%:*}/compatible"
            [ -e "$property" ] || [ -L "$property" ] || continue
            [ -f "$property" ] && [ -r "$property" ] || return 2
            values=$(tr '\000' '\n' < "$property") || return 2
            if printf '%s\n' "$values" | grep -Fxq "${binding#*:}"; then return 0; fi
        done
    done
    return 1
}
if cv1835_child_identity; then
    echo "CV1835_CHILD_IDENTITY=yes"
    observe_controller other
else
    case "$?" in 2) SKIP=incomplete ;; esac
fi
MODEL_ID=$(identity_token "$MODEL")
TOML_ID=$(identity_token "$TOML_MODEL")
DT_ID=$(identity_token "$DT_MODEL")
DISK_ID=$(identity_token "$DISK_TARGET")
FAMILY_ID=$(identity_token "$DISK_FAMILY")
PLATFORM_ID=$(identity_token "$DISK_PLATFORM")
HWID_ID=$(identity_token "$HWID")
ALT_ID=$(identity_token "$ALT_HWID")
observe_product "$MODEL_ID"
observe_product "$TOML_ID"
case "$DT_ID" in
    a113d|amlogica113d) A113D=yes; observe_controller amlogic ;;
    [st][0-9]*) observe_product "$DT_ID" ;;
esac
# Firmware family, disk platform and HWID can veto a live controller match.
# They cannot qualify a controller by themselves.
for hint in "$DISK_ID" "$FAMILY_ID" "$PLATFORM_ID" "$HWID_ID" "$ALT_ID" "$DT_ID" "$MODEL_ID" "$TOML_ID"; do
    case "$hint" in
        am2*|zynq*|xilinx*) expected=zynq ;;
        amlogic*|am3aml*|am3s19kpro*|a113d*) expected=amlogic ;;
        am3bb*|beaglebone*|am335*) expected=am335x ;;
        cv1835*|cvitek*|bcb100*) expected=other ;;
        *) continue ;;
    esac
    if [ -n "$CONTROLLER" ] && [ "$CONTROLLER" != "$expected" ]; then SKIP=conflict; fi
done
observe_product "$DISK_ID"
for hint in "$HWID_ID" "$ALT_ID" "$FAMILY_ID" "$PLATFORM_ID"; do
    case "$hint" in
        [st][0-9]*|am2s*|am2t*|am3bbs*|am3amls*|amlogics*) observe_product "$hint" ;;
    esac
done
if has_am1_marker "$MODEL_ID" "$TOML_ID" "$HWID_ID" "$ALT_ID" "$DT_ID" "$DISK_ID" "$FAMILY_ID" "$PLATFORM_ID"; then
    case "$PRODUCT" in
        ""|s9*|t9*|r4|s11|s15|t15|am1*) [ "$SKIP" = conflict ] || SKIP=am1 ;;
        *) SKIP=conflict ;;
    esac
    for hint in "$HWID_ID" "$ALT_ID" "$DISK_ID" "$FAMILY_ID" "$PLATFORM_ID"; do
        case "$hint" in am2*|amlogic*|am3*|cv1835*) SKIP=conflict ;; esac
    done
elif [ -z "$SKIP" ]; then
    case "$CONTROLLER:$PRODUCT" in
        :*|*:) SKIP=incomplete ;;
        zynq:s19jpro) PROFILE=s19j-zynq ;;
        amlogic:s19kpronopic) if [ "$A113D" = yes ]; then PROFILE=s19k-aml; else SKIP=incomplete; fi ;;
        am335x:s19jpro) if [ "$BB_CARRIER" = yes ]; then PROFILE=s19j-bb; else SKIP=unmapped; fi ;;
        *) SKIP=unmapped ;;
    esac
fi
if [ -n "$PROFILE" ]; then
    echo "HARDWARE_PROFILE=$PROFILE"
else
    echo "HARDWARE_PROBE_SKIP=$SKIP"
fi
'''

# No raw fallback. Opening an at24 attribute puts a word address on the wire.
READ_AT24_HEADERS = r'''
case "$PROFILE" in
    s19j-zynq|s19j-bb) EEPROM_BUS=0 ;;
    s19k-aml) EEPROM_BUS=1 ;;
    *) EEPROM_BUS="" ;;
esac
if [ -n "$EEPROM_BUS" ]; then
    for slot in 50 51 52; do
        device=/sys/bus/i2c/devices/$EEPROM_BUS-00$slot
        status="reader unavailable"
        if [ -L "$device/driver" ] &&
           [ "$(readlink -f "$device/driver")" = /sys/bus/i2c/drivers/at24 ] &&
           [ -r "$device/eeprom" ] && command -v dd >/dev/null 2>&1 &&
           command -v od >/dev/null 2>&1; then
            # dd limits the actual sysfs read. The trailing status byte
            # preserves its exit status across the POSIX shell pipeline.
            status="read failed"
            if hex=$({
                if dd if="$device/eeprom" bs=32 count=1 2>/dev/null; then
                    printf '\000'
                else
                    printf '\001'
                fi
            } | od -An -v -tx1); then
                set -- $hex
                case "$*" in
                    00) status="partial read (0/32 bytes)" ;;
                    *" 00")
                        bytes=$*
                        header=${bytes% 00}
                        set -- $header
                        status="partial read ($#/32 bytes)"
                        if [ "$#" -eq 32 ]; then
                            echo "EEPROM_PROBE=0x$slot=$header"
                            echo "EEPROM_BUS=0x$slot=$EEPROM_BUS"
                            status=complete
                        fi ;;
                esac
            fi
        fi
        echo "EEPROM_STATUS=0x$slot=$status"
    done
fi
'''


def eeprom_header_command(bus: int | None = None) -> str:
    """An explicit bus may narrow the fixed profile, never add an endpoint."""
    action = READ_AT24_HEADERS
    if bus is not None:
        allowed = {0: "s19j-zynq|s19j-bb", 1: "s19k-aml"}.get(bus)
        if allowed is None:
            return "echo HARDWARE_PROBE_SKIP=bus-mismatch\necho HEADER_DONE"
        action = (f'\ncase "$PROFILE" in {allowed})\n' + action +
                  '\n;; "") ;; *) echo HARDWARE_PROBE_SKIP=bus-mismatch ;; esac\n')
    return PASSIVE_PROBE_IDENTITY + action + "\necho HEADER_DONE\n"


# Directory names are kernel registrations. Listing them sends no bus traffic.
I2C_INVENTORY = (
    'for entry in /sys/bus/i2c/devices/*; do '
    '[ -e "$entry" ] && printf "%s\\n" "${entry##*/}"; done'
)


def registered_i2c_clients(listing: str) -> dict[int, list[int]]:
    import re

    buses: dict[int, list[int]] = {}
    for line in listing.splitlines():
        adapter = re.fullmatch(r"i2c-([0-9]+)", line)
        if adapter:
            buses.setdefault(int(adapter[1]), [])
        client = re.fullmatch(r"([0-9]+)-00([0-7][0-9a-f])", line)
        if client:
            buses.setdefault(int(client[1]), []).append(int(client[2], 16))
    return buses
