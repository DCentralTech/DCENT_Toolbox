# SPDX-License-Identifier: GPL-3.0-only
"""Author the held BOSP fw_setenv batch ABI without evaluating env values."""
from __future__ import annotations
import re

BATCH_LINE_BYTES = 1023  # Held fw_setenv fgets(1024), including terminating LF.

def _records(values: dict[str, str]) -> str:
    for key,value in values.items():
        if not isinstance(key,str) or not re.fullmatch(r"[A-Za-z0-9_.-][A-Za-z0-9_.#-]*",key):
            raise ValueError("S9 environment key is not a single safe name")
        if (not isinstance(value,str) or not value or value[0] in " \t"
                or any(c in value for c in "\0\r\n")):
            raise ValueError("S9 environment values must be nonempty single-line strings")
        if len((key + " " + value + "\n").encode()) > BATCH_LINE_BYTES:
            raise ValueError("S9 environment batch record exceeds the held writer's 1023-byte newline-inclusive limit")
    return "\n".join(f"{key}={values[key]}" for key in sorted(values))+"\n"

def build_preflight(source: dict[str,str], desired: dict[str,str]) -> str:
    """Snapshot/admit BEFORE UBI mutation; retain every unknown source key."""
    if not source or not desired:
        raise ValueError("S9 phase2 requires exact authored source and final environment records")
    return _PREFLIGHT.replace("@SOURCE@",_records(source)).replace("@DESIRED@",_records(desired))

_PREFLIGHT = r'''
# Prove the env reader/writer/config and exact phase-1 source before formatting.
stage "preflight_final_env"
command -v fw_printenv >/dev/null 2>&1 || error "fw_printenv unavailable before phase2"
command -v fw_setenv >/dev/null 2>&1 || error "fw_setenv unavailable before phase2"
export LC_ALL=C
ENV_TXN="$STAGING/env-transaction"
mkdir "$ENV_TXN" || error "Environment transaction already exists; inspect retained evidence"
chmod 700 "$ENV_TXN" || error "Environment transaction permissions"
cat > "$ENV_TXN/fw_env.config" <<'DCENT_ENV_CONFIG'
/dev/mtd4 0x0 0x20000 0x20000
/dev/mtd4 0x20000 0x20000 0x20000
DCENT_ENV_CONFIG
cat > "$ENV_TXN/source.txt" <<'DCENT_ENV_SOURCE'
@SOURCE@DCENT_ENV_SOURCE
cat > "$ENV_TXN/desired.txt" <<'DCENT_ENV_DESIRED'
@DESIRED@DCENT_ENV_DESIRED
env_valid_records() {
    [ "$(wc -c < "$1")" -le 131072 ] || return 1
    awk 'BEGIN { ok=1 } {
        p=index($0,"="); key=substr($0,1,p-1);
        value=substr($0,p+1);
        if (!p || key !~ /^[A-Za-z0-9_.-][A-Za-z0-9_.#-]*$/ || seen[key]++ || index($0,"\r") ||
            value=="" || value ~ /^[ \t]/) ok=0;
    } END { exit (!ok || NR==0) }' "$1"
}
env_read_snapshot() {
    fw_printenv -c "$ENV_TXN/fw_env.config" > "$1.unsorted" 2> "$1.stderr" || return 1
    # Old fwtools can fall back to a default env while warning on invalid CRC.
    # Success is admissible only with no diagnostics and a complete inventory.
    [ ! -s "$1.stderr" ] && env_valid_records "$1.unsorted" || return 1
    sort "$1.unsorted" > "$1"
}
env_writer_records() {
    # Old fwtools reject an overlong batch line and can still change flags.
    # A complete prior inventory must fit this ABI before any NAND mutation.
    awk 'length($0)+1>1023 { bad=1 } END { exit bad }' "$1"
}
env_decode_pair_snapshot() {
    # Config names the inherited raw snapshot FD, not a long mutable path.
    # Duplicate offsets select each physical copy independently; the real
    # C reader has already verified CRC32(data[5:]) and retained its flag.
    fw_printenv -c /proc/self/fd/3 3<<DCENT_PAIR_CONFIG 4< "$1" > "$4.unsorted" 2> "$4.stderr" || return 1
/proc/self/fd/4 $2 0x20000 0x20000
/proc/self/fd/4 $3 0x20000 0x20000
DCENT_PAIR_CONFIG
    [ ! -s "$4.stderr" ] && env_valid_records "$4.unsorted" || return 1
    sort "$4.unsorted" > "$4"
}
env_pair_snapshot() {
    "$S9_NAND_TOOL" carrier-env-read "$ENV_TXN/$1.raw" \
        > "$ENV_TXN/$1.metadata" 2> "$ENV_TXN/$1.crc.stderr" || return 1
    [ ! -s "$ENV_TXN/$1.crc.stderr" ] || return 1
    awk '
        NR==1 && $0!="state=carrier_env_pair_read" { bad=1 }
        NR==2 && $0!="bytes=262144" { bad=1 }
        NR==3 && $0!="header_bytes=5" { bad=1 }
        NR==4 && $0!="copy0_offset=0" { bad=1 }
        NR==5 && ($0 !~ /^copy0_flags=[0-9]+$/ || substr($0,13)+0>255) { bad=1 }
        NR==6 && $0!="copy1_offset=131072" { bad=1 }
        NR==7 && ($0 !~ /^copy1_flags=[0-9]+$/ || substr($0,13)+0>255) { bad=1 }
        END { exit (bad || NR!=7) }' "$ENV_TXN/$1.metadata" || return 1
    env_decode_pair_snapshot "$ENV_TXN/$1.raw" 0x0 0x0 "$ENV_TXN/$1.a.txt" &&
        env_decode_pair_snapshot "$ENV_TXN/$1.raw" 0x20000 0x20000 "$ENV_TXN/$1.b.txt" &&
        env_decode_pair_snapshot "$ENV_TXN/$1.raw" 0x0 0x20000 "$ENV_TXN/$1.selected.txt"
}
env_pair_known_final() {
    cmp -s "$ENV_TXN/$1.selected.txt" "$ENV_TXN/expected.txt" || return 1
    env_final_copies=0
    for env_copy in a b; do
        if cmp -s "$ENV_TXN/$1.$env_copy.txt" "$ENV_TXN/expected.txt"; then
            env_final_copies=$((env_final_copies+1))
        else
            cmp -s "$ENV_TXN/$1.$env_copy.txt" "$ENV_TXN/source.$env_copy.txt" || return 1
        fi
    done
    [ "$env_final_copies" -ge 1 ]
}
env_read_snapshot "$ENV_TXN/before.txt" || error "Environment source read/CRC failed before phase2"
env_writer_records "$ENV_TXN/before.txt" || error "Source environment cannot be completely restored by the held 1023-byte batch ABI; no NAND mutation started"
env_pair_snapshot source && cmp -s "$ENV_TXN/source.selected.txt" "$ENV_TXN/before.txt" || \
    error "Independent physical source environment copies/flags differ or are unreadable"
if grep -Eq '^(stage2_off|stage2_size|stage2_mtd|dcent_s9_recovery_location)=' "$ENV_TXN/before.txt"; then
    error "Vendor stage2 metadata remains armed before phase2"
fi
awk 'NR==FNR { required[$0]=1; next } { delete required[$0] }
     END { for (r in required) exit 1 }' "$ENV_TXN/source.txt" "$ENV_TXN/before.txt" || \
    error "Environment differs from the authored phase1 source before phase2"
for env_copy in a b; do
    if grep -Eq '^(stage2_off|stage2_size|stage2_mtd|dcent_s9_recovery_location)=' "$ENV_TXN/source.$env_copy.txt"; then
        error "A physical environment copy retains armed vendor stage2 metadata"
    fi
    awk 'NR==FNR { required[$0]=1; next } { delete required[$0] }
         END { for (r in required) exit 1 }' "$ENV_TXN/source.txt" "$ENV_TXN/source.$env_copy.txt" || \
        error "A physical environment copy is not the authored raw carrier source"
done
# Replace desired keys and delete only the known optional stock SD override.
awk 'NR==FNR { p=index($0,"="); wanted[substr($0,1,p-1)]=1; next }
     { p=index($0,"="); k=substr($0,1,p-1); if (!(k in wanted) && k!="sd_boot") print }' \
    "$ENV_TXN/desired.txt" "$ENV_TXN/before.txt" > "$ENV_TXN/retained.txt" || error "Environment merge failed"
cat "$ENV_TXN/retained.txt" "$ENV_TXN/desired.txt" | sort > "$ENV_TXN/expected.txt"
env_valid_records "$ENV_TXN/expected.txt" || error "Invalid final environment inventory"
[ "$(wc -c < "$ENV_TXN/expected.txt")" -le 131066 ] || \
    error "Merged final environment exceeds the 128KiB five-byte-header capacity; no NAND mutation started"
# Qualified old BOSP ABI uses key SPACE value, and a bare key for deletion.
sed 's/=/ /' "$ENV_TXN/desired.txt" > "$ENV_TXN/apply.script"
printf '%s\n' sd_boot >> "$ENV_TXN/apply.script"
env_writer_records "$ENV_TXN/apply.script" || error "Final environment batch exceeds the held writer ABI"
'''

COMMIT = r'''
# Commit through the held redundant writer; never erase both records ourselves.
stage "flash_final_env"
progress 87 "Committing final redundant U-Boot environment"
recovery_source_proof
recovery_destination_proof
env_pair_snapshot commit_before && cmp -s "$ENV_TXN/commit_before.raw" "$ENV_TXN/source.raw" || \
    error "A physical environment copy/flag changed before final commit"
env_read_snapshot "$ENV_TXN/recheck.txt" && cmp -s "$ENV_TXN/recheck.txt" "$ENV_TXN/before.txt" || \
    error "Environment changed during phase2; refusing final commit"
ENV_STORE_OK=0
if fw_setenv -c "$ENV_TXN/fw_env.config" -s "$ENV_TXN/apply.script" \
    > "$ENV_TXN/apply.stdout" 2> "$ENV_TXN/apply.stderr"; then
    [ ! -s "$ENV_TXN/apply.stderr" ] && ENV_STORE_OK=1
fi
if [ "$ENV_STORE_OK" = 1 ] && env_read_snapshot "$ENV_TXN/after.txt" && \
    cmp -s "$ENV_TXN/after.txt" "$ENV_TXN/expected.txt" && \
    env_pair_snapshot after && env_pair_known_final after; then
    echo "DCENT_STOCK_PHASE2_READBACK_OK label=uboot-env inventory=complete writer=redundant-fw_setenv"
else
    # A partial/failed store may have changed any key. Snapshot what is readable
    # and atomically restore the complete prior inventory, deleting added keys.
    env_read_snapshot "$ENV_TXN/failed.txt" || \
        error "Final environment unreadable; transaction evidence retained; DO NOT reboot"
    awk 'NR==FNR { p=index($0,"="); old[substr($0,1,p-1)]=1; next }
         { p=index($0,"="); k=substr($0,1,p-1); if (!(k in old)) print k }' \
        "$ENV_TXN/before.txt" "$ENV_TXN/failed.txt" > "$ENV_TXN/rollback.script"
    sed 's/=/ /' "$ENV_TXN/before.txt" >> "$ENV_TXN/rollback.script"
    env_writer_records "$ENV_TXN/rollback.script" || \
        error "Environment rollback has an unrepresentable record; evidence retained; DO NOT reboot"
    fw_setenv -c "$ENV_TXN/fw_env.config" -s "$ENV_TXN/rollback.script" \
        > "$ENV_TXN/rollback.stdout" 2> "$ENV_TXN/rollback.stderr" || \
        error "Environment rollback writer failed; evidence retained; DO NOT reboot"
    [ ! -s "$ENV_TXN/rollback.stderr" ] && env_read_snapshot "$ENV_TXN/restored.txt" && \
        cmp -s "$ENV_TXN/restored.txt" "$ENV_TXN/before.txt" || \
        error "Environment rollback readback failed; evidence retained; DO NOT reboot"
    env_pair_snapshot restored && cmp -s "$ENV_TXN/restored.selected.txt" "$ENV_TXN/before.txt" || \
        error "Environment rollback physical CRC/flag proof failed; evidence retained; DO NOT reboot"
    for env_copy in a b; do
        cmp -s "$ENV_TXN/restored.$env_copy.txt" "$ENV_TXN/before.txt" ||
            cmp -s "$ENV_TXN/restored.$env_copy.txt" "$ENV_TXN/source.$env_copy.txt" ||
            cmp -s "$ENV_TXN/restored.$env_copy.txt" "$ENV_TXN/expected.txt" ||
            error "Environment rollback retained an unknown physical inventory; DO NOT reboot"
    done
    error "Final environment commit failed; full previous environment restored; evidence retained"
fi
progress 90 "Final environment committed and full inventory verified"
'''
