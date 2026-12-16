# SPDX-License-Identifier: GPL-3.0-only
"""Private RAM staging for the authenticated S9 first-install carrier only.

The held carrier mounts its SquashFS at /rom, with a RAM overlay at / and
tmpfs at /tmp. It has no /data. This profile does not apply to phase1 stock
or to a running DCENT_OS slot. The actual phase2 MTD map/env checks remain
separate and mandatory; a workspace never authorizes a flash operation.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from dcent_toolbox.core.uboot_env import BRAIINS_MTDPARTS

HEADROOM_BYTES = 1024 * 1024
MEMORY_RESERVE_BYTES = 32 * 1024 * 1024
_PREFIX = "/tmp/dcent-install."
LOCK_PATH = "/tmp/dcent-s9-phase2.lock"


def workspace_root(nonce: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise ValueError("carrier staging nonce must be 32 lowercase hexadecimal characters")
    return _PREFIX + nonce


def _bound(value: int) -> int:
    if type(value) is not int or not 0 <= value <= 128 * 1024 * 1024:
        raise ValueError("carrier staging byte requirement outside bounded profile")
    return value


@dataclass(frozen=True)
class CarrierWorkspace:
    nonce: str
    device: int
    root_inode: int
    payload_inode: int
    evidence_inode: int
    lock_inode: int
    boot_id: str

    def __post_init__(self):
        workspace_root(self.nonce)
        for number in (self.device, self.root_inode, self.payload_inode, self.evidence_inode, self.lock_inode):
            if type(number) is not int or not 0 < number < 2**64:
                raise ValueError("carrier staging identity is not a positive bounded integer")
        if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", self.boot_id):
            raise ValueError("carrier custody requires a canonical kernel boot UUID")
        if len({self.root_inode, self.payload_inode, self.evidence_inode, self.lock_inode}) != 4:
            raise ValueError("carrier staging directories must have distinct identities")

    @property
    def root(self) -> str:
        return workspace_root(self.nonce)

    @property
    def payload(self) -> str:
        return self.root + "/payload"

    @property
    def evidence(self) -> str:
        return self.root + "/evidence"

    @property
    def log(self) -> str:
        return self.evidence + "/stage1.log"


def parse_prepared(output: str, nonce: str) -> CarrierWorkspace:
    root = workspace_root(nonce)
    pattern = (r"DCENT_CARRIER_WORKSPACE_V2 " + re.escape(root)
               + r" ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9a-f-]+)\n?")
    match = re.fullmatch(pattern, output)
    if match is None:
        raise ValueError("carrier workspace creation did not return one exact identity record")
    return CarrierWorkspace(nonce, *(int(part) for part in match.groups()[:5]), match[6])



_TOPOLOGY = r'''
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
carrier_error() { echo "DCENT_CARRIER_ERROR:$1" >&2; exit 1; }
[ "$(id -u)" = 0 ] || carrier_error "requires root"
for directory in /tmp /tmp/root /rom; do
    [ -d "$directory" ] && [ ! -L "$directory" ] && \
        [ "$(readlink -f "$directory")" = "$directory" ] || carrier_error "carrier path redirected"
done
[ "$(stat -c '%u:%g:%a' /tmp)" = 0:0:1777 ] || carrier_error "carrier tmp metadata differs"
awk '
function has(options, value, n, pieces, i) {
    n=split(options,pieces,","); for(i=1;i<=n;i++) if(pieces[i]==value) return 1; return 0
}
$2=="/tmp" { tmp++; if($1!="tmpfs" || $3!="tmpfs" || !has($4,"rw")) bad=1 }
$2=="/tmp/root" { ram++; if($1!="tmpfs" || $3!="tmpfs" || !has($4,"rw")) bad=1 }
$2=="/rom" { rom++; if($1!="/dev/root" || $3!="squashfs" || !has($4,"ro")) bad=1 }
$2=="/" { root++; if($1!="overlayfs:/tmp/root" || $3!="overlay" || !has($4,"rw") ||
    !has($4,"upperdir=/tmp/root/upper") || !has($4,"workdir=/tmp/root/work")) bad=1 }
END { exit (bad || tmp!=1 || ram!=1 || rom!=1 || root!=1) }
' /proc/self/mounts || carrier_error "not the qualified RAM carrier mount topology"
awk -v expected='@CARRIER_MTDPARTS@' '{ for(i=1;i<=NF;i++) {
    if($i ~ /^root=/) { roots++; if($i!="root=/dev/ram0") bad=1 }
    if($i ~ /^rootfstype=/) { types++; if($i!="rootfstype=squashfs") bad=1 }
    if($i ~ /^mtdparts=/) { maps++; if($i!=expected) bad=1 }
    if($i ~ /^ubi[.]mtd=/ || $i=="noinitrd") bad=1
} } END { exit (bad || roots!=1 || types!=1 || maps!=1) }' /proc/cmdline || \
    carrier_error "not an unambiguous RAM carrier command line"
carrier_capacity() {
    carrier_need=$1
    carrier_free=$(df -Pk /tmp 2>/dev/null | awk '$NF=="/tmp" && $(NF-2) ~ /^[0-9]+$/ { n++; v=$(NF-2) } END { if(n==1) print v }')
    carrier_memory=$(awk '$1=="MemAvailable:" && $2 ~ /^[0-9]+$/ && $3=="kB" { n++; v=$2 } END { if(n==1) print v }' /proc/meminfo)
    case "$carrier_free:$carrier_memory" in *[!0-9:]*|:*|*:) carrier_error "unreadable RAM staging capacity";; esac
    [ "$((carrier_free * 1024))" -ge "$carrier_need" ] || carrier_error "staging preflight refused at /tmp: need $carrier_need bytes, have $((carrier_free * 1024)) bytes free"
    [ "$((carrier_memory * 1024))" -ge "$((carrier_need + 33554432))" ] || carrier_error "RAM staging preflight: need $((carrier_need + 33554432)) bytes including 32MiB reserve, have $((carrier_memory * 1024)) bytes available"
}
'''.replace("@CARRIER_MTDPARTS@", BRAIINS_MTDPARTS)


def render_preparation(nonce: str, payload_bytes: int, scratch_bytes: int = 0) -> str:
    """Admit/measure before upload; reserve one nonreclaiming mutation epoch."""
    root = workspace_root(nonce)
    need = _bound(payload_bytes) + _bound(scratch_bytes) + HEADROOM_BYTES
    return "set -eu\numask 077\n" + _TOPOLOGY + f'''
carrier_capacity {need}
CARRIER_LOCK='{LOCK_PATH}'
mkdir "$CARRIER_LOCK" || carrier_error "phase2 custody already exists; inspect {LOCK_PATH}/owner and retained workspace before retry"
CARRIER_PREP_LOCK_INODE=$(stat -c %i "$CARRIER_LOCK")
CARRIER_PREP_COMPLETE=0
carrier_abort_prepare() {{
    [ "$CARRIER_PREP_COMPLETE" = 0 ] || return 0
    [ ! -L "$CARRIER_LOCK" ] && [ -d "$CARRIER_LOCK" ] &&
        [ "$(stat -c %i "$CARRIER_LOCK")" = "$CARRIER_PREP_LOCK_INODE" ] || return 0
    [ ! -e "$CARRIER_LOCK/child" ] || return 0
    rm -f "$CARRIER_LOCK/owner"
    rmdir "$CARRIER_LOCK" 2>/dev/null || :
}}
trap carrier_abort_prepare EXIT
[ "$(stat -c '%u:%g:%a' "$CARRIER_LOCK")" = 0:0:700 ] || carrier_error "custody directory metadata differs"
CARRIER_BOOT=$(cat /proc/sys/kernel/random/boot_id)
printf '%s\\n' "$CARRIER_BOOT" | grep -Eq '^[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}$' || carrier_error "invalid kernel boot identity"
cat > "$CARRIER_LOCK/owner" <<DCENT_CARRIER_OWNER
schema=dcentos-s9-carrier-custody-v1
boot_id=$CARRIER_BOOT
nonce={nonce}
workspace={root}
phase=staging
DCENT_CARRIER_OWNER
ROOT='{root}'
mkdir "$ROOT" || carrier_error "transaction already exists"
mkdir "$ROOT/payload" "$ROOT/evidence" || carrier_error "transaction children unavailable"
for directory in "$CARRIER_LOCK" "$ROOT" "$ROOT/payload" "$ROOT/evidence"; do
    [ "$(stat -c '%u:%g:%a' "$directory")" = 0:0:700 ] || carrier_error "private transaction metadata differs"
    [ "$(stat -c %d "$directory")" = "$(stat -c %d /tmp)" ] || carrier_error "transaction left carrier tmp filesystem"
done
CARRIER_PREP_COMPLETE=1
printf 'DCENT_CARRIER_WORKSPACE_V2 %s %s %s %s %s %s %s\\n' "$ROOT" \
    "$(stat -c %d "$ROOT")" "$(stat -c %i "$ROOT")" \
    "$(stat -c %i "$ROOT/payload")" "$(stat -c %i "$ROOT/evidence")" "$CARRIER_PREP_LOCK_INODE" "$CARRIER_BOOT"
'''


def render_guard(workspace: CarrierWorkspace, scratch_bytes: int = 0, phase: str = "staging") -> str:
    """Repeat the fixed source and inode proof before reading staged payloads."""
    need = _bound(scratch_bytes) + HEADROOM_BYTES
    checks = [f'''[ "$(stat -c %d /tmp)" = '{workspace.device}' ] || carrier_error "carrier tmp device changed"''']
    for path, inode in ((workspace.root, workspace.root_inode), (workspace.payload, workspace.payload_inode),
                        (workspace.evidence, workspace.evidence_inode)):
        checks.append(f'''[ -d '{path}' ] && [ ! -L '{path}' ] &&
    [ "$(readlink -f '{path}')" = '{path}' ] &&
    [ "$(stat -c '%u:%g:%a:%d:%i' '{path}')" = '0:0:700:{workspace.device}:{inode}' ] ||
    carrier_error "private transaction identity changed"''')
    return _TOPOLOGY + _lock_guard(workspace, phase) + "\n".join(checks) + f"\ncarrier_capacity {need}\nSTAGING='{workspace.payload}'\n"


def render_launch(workspace: CarrierWorkspace) -> str:
    """Hold output in evidence while the payload directory cleans itself.

    The held carrier has neither nohup nor setsid. Ignoring HUP before exec
    preserves the child across SSH HUP; stdin is detached and both outputs
    use the admitted evidence path. The script independently repeats its
    own workspace proof before reading any payload.
    """
    return "set -u\numask 077\n" + render_guard(workspace) + f'''
[ ! -e '{workspace.log}' ] && [ ! -L '{workspace.log}' ] || carrier_error "launch log already exists"
set -C
''' + _publish_phase(workspace, "armed") + f'''
(trap '' HUP; exec sh '{workspace.payload}/stage1.sh') < /dev/null > '{workspace.log}' 2>&1 &
STAGE1_PID=$!
echo DCENT_LAUNCHED_PID=$STAGE1_PID
while kill -0 "$STAGE1_PID" 2>/dev/null; do sleep 1; done
wait "$STAGE1_PID" 2>/dev/null
printf 'DCENT_EXIT=%s\\n' "$?"
cat '{workspace.log}'
'''


def render_source_probe() -> str:
    """Read source with a fixed two-copy config FD; create no staging file."""
    return "set -eu\n" + _TOPOLOGY + f'''
[ ! -e '{LOCK_PATH}' ] && [ ! -L '{LOCK_PATH}' ] || carrier_error "phase2 custody already exists; inspect retained owner/workspace before resume"
''' + r'''
export LC_ALL=C
fw_printenv -c /proc/self/fd/3 3<<'DCENT_CARRIER_CONFIG'
/dev/mtd4 0x0 0x20000 0x20000
/dev/mtd4 0x20000 0x20000 0x20000
DCENT_CARRIER_CONFIG
'''


def _owner_record(workspace: CarrierWorkspace, phase: str) -> str:
    if phase not in {"staging", "armed", "nand-armed", "refused-prewrite"}:
        raise ValueError("unknown carrier custody phase")
    return ("schema=dcentos-s9-carrier-custody-v1\n"
            f"boot_id={workspace.boot_id}\nnonce={workspace.nonce}\n"
            f"workspace={workspace.root}\nphase={phase}\n")


def _lock_guard(workspace: CarrierWorkspace, phase: str) -> str:
    return f'''
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{workspace.boot_id}' ] || carrier_error "carrier custody crossed boot"
[ -d '{LOCK_PATH}' ] && [ ! -L '{LOCK_PATH}' ] &&
    [ "$(stat -c '%u:%g:%a:%d:%i' '{LOCK_PATH}')" = '0:0:700:{workspace.device}:{workspace.lock_inode}' ] ||
    carrier_error "global carrier custody identity changed"
[ -f '{LOCK_PATH}/owner' ] && [ ! -L '{LOCK_PATH}/owner' ] &&
    [ "$(stat -c '%u:%g:%a:%h' '{LOCK_PATH}/owner')" = 0:0:600:1 ] || carrier_error "unsafe carrier custody receipt"
cmp -s '{LOCK_PATH}/owner' /proc/self/fd/3 3<<'DCENT_EXPECTED_CARRIER_OWNER' || carrier_error "carrier custody phase/nonce differs"
{_owner_record(workspace, phase)}DCENT_EXPECTED_CARRIER_OWNER
'''


def _publish_phase(workspace: CarrierWorkspace, phase: str) -> str:
    return f'''
(umask 077; set -C; cat > '{LOCK_PATH}/.owner-next-'"$$" <<'DCENT_NEXT_CARRIER_OWNER'
{_owner_record(workspace, phase)}DCENT_NEXT_CARRIER_OWNER
) || carrier_error "custody phase publication failed"
mv '{LOCK_PATH}/.owner-next-'"$$" '{LOCK_PATH}/owner' || carrier_error "custody phase rename failed"
'''


def render_child_admission(workspace: CarrierWorkspace, scratch_bytes: int = 0) -> str:
    """Exact child claim survives parent death; no armed epoch is reclaimed."""
    return "umask 077\n" + render_guard(workspace, scratch_bytes, "armed") + f'''
mkdir '{LOCK_PATH}/child' || carrier_error "carrier mutation child already claimed"
CARRIER_CHILD_INODE=$(stat -c %i '{LOCK_PATH}/child')
CARRIER_CHILD_START=$(awk '{{ sub(/^.*[)] /, ""); print $20 }}' /proc/$$/stat)
case "$CARRIER_CHILD_START" in ''|*[!0-9]*) carrier_error "child start identity unreadable";; esac
printf '%s:%s\\n' "$$" "$CARRIER_CHILD_START" > '{LOCK_PATH}/child/owner'
CARRIER_NAND_ARMED=0
carrier_refuse_prewrite() {{
    [ "$CARRIER_NAND_ARMED" = 0 ] || return 0
    {_lock_guard(workspace, "armed")}
    {_publish_phase(workspace, "refused-prewrite")}
}}
trap 'CARRIER_EXIT_CODE=$?; if [ "$CARRIER_EXIT_CODE" -ne 0 ]; then carrier_refuse_prewrite || :; fi; exit "$CARRIER_EXIT_CODE"' EXIT
carrier_arm_nand() {{
    {_lock_guard(workspace, "armed")}
    {_publish_phase(workspace, "nand-armed")}
    CARRIER_NAND_ARMED=1
}}
carrier_release_success() {{
    {_lock_guard(workspace, "nand-armed")}
    [ ! -L '{LOCK_PATH}/child' ] && [ "$(stat -c '%u:%g:%a:%d:%i' '{LOCK_PATH}/child')" = "0:0:700:{workspace.device}:$CARRIER_CHILD_INODE" ] || carrier_error "successful child claim changed"
    [ -f '{LOCK_PATH}/child/owner' ] && [ ! -L '{LOCK_PATH}/child/owner' ] && [ "$(stat -c '%u:%g:%a:%h' '{LOCK_PATH}/child/owner')" = 0:0:600:1 ] || carrier_error "unsafe successful child receipt"
    [ "$(cat '{LOCK_PATH}/child/owner')" = "$$:$CARRIER_CHILD_START" ] || carrier_error "wrong successful mutation child"
    rm '{LOCK_PATH}/child/owner' || carrier_error "cannot remove successful child receipt"
    rmdir '{LOCK_PATH}/child' || carrier_error "cannot release child claim"
    rm '{LOCK_PATH}/owner' || carrier_error "cannot remove successful custody receipt"
    rmdir '{LOCK_PATH}' || carrier_error "cannot release completed carrier custody"
}}
'''


def render_abort_staging(workspace: CarrierWorkspace, refused_child: bool = False) -> str:
    """Release only a proven unstarted/readonly refusal, never an armed store."""
    phase = "refused-prewrite" if refused_child else "staging"
    child = f'''
[ -d '{LOCK_PATH}/child' ] && [ ! -L '{LOCK_PATH}/child' ] &&
    [ "$(stat -c '%u:%g:%a:%d' '{LOCK_PATH}/child')" = '0:0:700:{workspace.device}' ] || carrier_error "child refusal claim missing"
[ -f '{LOCK_PATH}/child/owner' ] && [ ! -L '{LOCK_PATH}/child/owner' ] &&
    [ "$(stat -c '%u:%g:%a:%h' '{LOCK_PATH}/child/owner')" = 0:0:600:1 ] || carrier_error "unsafe refused child receipt"
CARRIER_OLD_CHILD=$(cat '{LOCK_PATH}/child/owner')
printf '%s\\n' "$CARRIER_OLD_CHILD" | grep -Eq '^[1-9][0-9]*:[1-9][0-9]*$' || carrier_error "child refusal identity invalid"
CARRIER_OLD_PID=${{CARRIER_OLD_CHILD%:*}}
CARRIER_OLD_START=${{CARRIER_OLD_CHILD#*:}}
if [ -e "/proc/$CARRIER_OLD_PID/stat" ]; then
    CARRIER_CURRENT_START=$(awk '{{ sub(/^.*[)] /, ""); print $20 }}' "/proc/$CARRIER_OLD_PID/stat")
    [ "$CARRIER_CURRENT_START" != "$CARRIER_OLD_START" ] || carrier_error "refused child is still live"
fi
rm '{LOCK_PATH}/child/owner' && rmdir '{LOCK_PATH}/child' || carrier_error "cannot release refused child"
''' if refused_child else f"[ ! -e '{LOCK_PATH}/child' ] || carrier_error \"staging already has a child claim\"\n"
    return "set -eu\n" + _TOPOLOGY + _lock_guard(workspace, phase) + child + f'''
rm '{LOCK_PATH}/owner' && rmdir '{LOCK_PATH}' || carrier_error "cannot release clean carrier refusal"
'''
