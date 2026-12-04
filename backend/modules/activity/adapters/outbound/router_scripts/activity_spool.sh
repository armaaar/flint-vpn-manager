#!/bin/sh
# fvpn-activity spool loop — deployed by Flint VPN Manager (modules/activity).
# Every INTERVAL seconds: copytruncate the dnsmasq query logs and the
# conntrack event log, add device snapshots, gzip into one spool chunk.
# The app pulls and deletes chunks; the spool is capped (oldest dropped).
# busybox ash only: no stat, no grep -P, whole-second sleep.

BASE=/tmp/fvpn_activity
SPOOL=$BASE/spool
CONN=$BASE/conn.log
DNSLOGS="/tmp/fvpn_dnslog_*.log"
CAP_KB=${FVPN_ACTIVITY_CAP_KB:-51200}
INTERVAL=${FVPN_ACTIVITY_INTERVAL:-60}

mkdir -p "$SPOOL"
rm -f "$SPOOL"/.*.tmp
BOOT=$(cat /proc/sys/kernel/random/boot_id)
SEQ=$(cat "$BASE/seq" 2>/dev/null || echo 0)
DROPS=$(cat "$BASE/drops" 2>/dev/null || echo 0)

# copytruncate: emit the file, then empty it in place. Writers keep their
# O_APPEND fd (dnsmasq, `conntrack >>`), so no signal/reopen is needed and it
# works inside dnsmasq's jail bind mount. Lines written between cat and
# truncate (microseconds) are lost — accepted.
cut_log() {
    [ -s "$1" ] || return 0
    cat "$1"
    : > "$1"
}

while :; do
    sleep "$INTERVAL"
    SEQ=$((SEQ + 1))
    echo "$SEQ" > "$BASE/seq"
    T="$SPOOL/.$BOOT-$SEQ.tmp"
    {
        echo "#FVPN-ACTIVITY 1"
        echo "#boot=$BOOT seq=$SEQ time=$(date +%s) tz=$(date +%z) drops=$DROPS"
        echo "#section neigh"
        ip neigh show 2>/dev/null
        echo "#section leases"
        cat /tmp/dhcp.leases 2>/dev/null
        echo "#section clients"
        ubus call gl-clients list 2>/dev/null
        echo "#section addr"
        ip -o addr show 2>/dev/null
        for f in $DNSLOGS; do
            [ -f "$f" ] || continue
            n=${f#/tmp/fvpn_dnslog_}
            echo "#section dns ${n%.log}"
            cut_log "$f"
        done
        echo "#section conn"
        cut_log "$CONN"
        echo "#end"
    } | gzip -c > "$T" && mv "$T" "$SPOOL/$BOOT-$SEQ.gz"
    rm -f "$T"

    # size cap: drop oldest chunks first
    while [ "$(du -sk "$SPOOL" | cut -f1)" -gt "$CAP_KB" ]; do
        oldest=$(ls -1tr "$SPOOL"/*.gz 2>/dev/null | head -n 1)
        [ -n "$oldest" ] || break
        rm -f "$oldest"
        DROPS=$((DROPS + 1))
        echo "$DROPS" > "$BASE/drops"
    done
done
