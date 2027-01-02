#!/bin/sh
# netifd protocol handler "masque": a WARP MASQUE tunnel as a router interface.
# Part of luci-app-warp-masque.
#
#   config interface 'masque'
#           option proto 'masque'
#           option endpoint '162.159.198.1:443'   # ip:port, several allowed
#           option transport 'h3'                 # h3 (QUIC) or h2 (TCP)
#           option sni ''                         # empty: the engine default
#           option mtu '1280'
#           option ipv6 '0'                       # also assign the IPv6 address
#           option defaultroute '0'               # 1: route everything through it
#           option pq '0'                         # 1: post-quantum key exchange
#           option fallback '1'                   # 0: only the endpoints above
#
# The second interface, with its way out in another country. It connects from
# inside the first one; endpoint, transport and sni are not used then:
#
#   config interface 'masque2'
#           option proto 'masque'
#           option via 'masque'                   # the first interface
#           option account '/etc/warp-masque2.json'
#           option exit_country 'auto'            # or FI, GB, NL, DE, US
#           option exit_mode 'auto'               # or quick, slow
#
# The engine (/usr/bin/warp-masque tunnel) creates the TUN device, connects and
# reports the interface up through /lib/netifd/warp-masque-up. netifd keeps it
# running and restarts it when it exits.

[ -n "$INCLUDE_ONLY" ] || {
	. /lib/functions.sh
	. ../netifd-proto.sh
	init_proto "$@"
}

WM_BIN=/usr/bin/warp-masque
WM_ACCOUNT=/etc/warp-masque.json
WM_ACCOUNT2=/etc/warp-masque2.json
WM_HOOK=/lib/netifd/warp-masque-up
WM_RUNDIR=/tmp/warp-masque-state
# What the engine's -fallback tries, for the host routes below.
WM_SPARE="162.159.198.1:443 162.159.198.2:443 162.159.199.1:443 162.159.199.2:443"

proto_masque_init_config() {
	no_device=1
	available=1
	proto_config_add_string "account"
	proto_config_add_string "endpoint"
	proto_config_add_string "transport"
	proto_config_add_string "sni"
	proto_config_add_int "mtu"
	proto_config_add_boolean "ipv6"
	proto_config_add_boolean "defaultroute"
	proto_config_add_boolean "pq"
	proto_config_add_boolean "fallback"
	proto_config_add_string "via"
	proto_config_add_string "exit_country"
	proto_config_add_string "exit_mode"
}

proto_masque_setup() {
	local config="$1"
	local account endpoint transport sni mtu ipv6 defaultroute pq fallback via exit_country exit_mode
	json_get_vars account endpoint transport sni mtu ipv6 defaultroute pq fallback

	# Read here and not from netifd: it learns the option names of a protocol when
	# it starts, so after an upgrade it would pass the old ones only.
	via="$(uci -q get "network.$config.via")"
	if [ -n "$via" ]; then
		exit_country="$(uci -q get "network.$config.exit_country")"
		exit_mode="$(uci -q get "network.$config.exit_mode")"
		[ -n "$account" ] || account="$WM_ACCOUNT2"
		endpoint= transport=h3 sni= mtu=1280 ipv6=0 pq=0 fallback=1
	fi
	[ -n "$account" ] || account="$WM_ACCOUNT"
	# Over HTTP/2 the .1 addresses do not take MASQUE, the .2 ones do.
	if [ -z "$endpoint" ]; then
		if [ "$transport" = "h2" ]; then endpoint="162.159.198.2:443,162.159.199.2:443"
		else endpoint="162.159.198.1:443"; fi
	fi
	[ -n "$mtu" ] || mtu=1280

	if [ ! -x "$WM_BIN" ]; then
		echo "masque: $WM_BIN is missing"
		proto_notify_error "$config" "NO_ENGINE"
		proto_block_restart "$config"
		return 1
	fi
	if [ ! -s "$account" ]; then
		if [ -n "$via" ]; then echo "masque: the account of $config is not registered yet"
		else echo "masque: no WARP account at $account - register one on the WARP MASQUE page first"; fi
		proto_notify_error "$config" "NO_ACCOUNT"
		proto_block_restart "$config"
		return 1
	fi

	local proto=masque
	[ "$transport" = "h2" ] && proto=masque-h2

	# The device name is the interface name, like WireGuard's: podkop and the
	# firewall see "warp", not some engine-chosen name.
	local dev
	dev="$(echo "$config" | cut -c1-15)"

	# With a default route through the tunnel the endpoint itself must still be
	# reached the old way.
	if [ "$defaultroute" = 1 ]; then
		local ep host spare=
		[ "$fallback" = 0 ] || spare="$WM_SPARE"
		for ep in $(echo "$endpoint" | tr ',' ' ') $spare; do
			host="${ep%:*}"
			host="${host#[}"
			host="${host%]}"
			proto_add_host_dependency "$config" "$host"
		done
	fi

	proto_export "INTERFACE=$config"
	proto_export "USE_IPV6=${ipv6:-0}"
	proto_export "DEFAULTROUTE=${defaultroute:-0}"

	mkdir -p "$WM_RUNDIR"
	set -- "$WM_BIN" tunnel -a "$account" -e "$endpoint" -p "$proto" \
		-dev "$dev" -mtu "$mtu" -hook "$WM_HOOK" \
		-state "$WM_RUNDIR/tunnel-$config.json"
	if [ -n "$via" ]; then
		proto_run_command "$config" "$@" \
			-via "$WM_RUNDIR/link-$via.sock" -via-state "$WM_RUNDIR/tunnel-$via.json" \
			-gateway "${exit_country:-auto}" -exit-mode "${exit_mode:-auto}"
		return
	fi
	set -- "$@" -link "$WM_RUNDIR/link-$config.sock"
	[ -n "$sni" ] && set -- "$@" -masque-sni "$sni"
	[ "$pq" = 1 ] && set -- "$@" -masque-pq
	[ "$fallback" = 0 ] || set -- "$@" -fallback
	proto_run_command "$config" "$@"
}

proto_masque_teardown() {
	local config="$1"
	proto_kill_command "$config"
}

[ -n "$INCLUDE_ONLY" ] || {
	add_protocol masque
}
