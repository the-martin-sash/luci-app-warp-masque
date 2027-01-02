#!/bin/sh
# The account of the second interface (masque2): one of its own, so that the
# first one is never disturbed. Registered through the first tunnel, where the
# API is reachable whenever the tunnel is; straight only if that fails.
# Launched detached by luci.warpmasque; the output is the registration log.

BIN=/usr/bin/warp-masque
ACCOUNT=/etc/warp-masque2.json
VIA=masque
IFACE=masque2
MARK=/tmp/warp-masque-state/registering2

trap 'rm -f "$MARK"' EXIT

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') masque2  $*"; }
ok() { [ -s "$ACCOUNT" ] && grep -q '"masque"' "$ACCOUNT"; }

run_engine() {
	"$BIN" register -no-outer -relay none "$@" -a "$ACCOUNT" &
	epid=$!
	i=0
	while [ "$i" -lt 120 ] && kill -0 "$epid" 2>/dev/null; do
		sleep 1
		i=$((i + 1))
	done
	kill "$epid" 2>/dev/null && log "engine still running after ${i}s, killing"
	wait "$epid" 2>/dev/null
}

if ! ok; then
	log "registering an account through $VIA"
	run_engine -I "$VIA"
fi
if ! ok; then
	log "that failed, registering without the tunnel"
	run_engine
fi
if ! ok; then
	log "registration failed"
	exit 1
fi
log "account ready, starting $IFACE"
# Switched off or deleted in the meantime: then it stays down.
[ "$(uci -q get "network.$IFACE.via")" = "$VIA" ] && [ "$(uci -q get "network.$IFACE.auto")" != 0 ] && ifup "$IFACE" >/dev/null 2>&1
exit 0
