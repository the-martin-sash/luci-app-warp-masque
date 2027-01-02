#!/bin/sh
# Runs inside an OpenWrt rootfs container (openwrt/rootfs:armsr-armv8-*) on an
# arm64 runner. Installs luci-app-warp-masque - next to Routerich's own
# luci-app-rrws when /rr holds it - registers a WARP account through the LuCI
# backend, scans MASQUE, brings the "masque" interface up through netifd and
# checks that traffic bound to it comes out of WARP.
#
#   router-test.sh /pkgs [/rr [/old]]
#
# /old holds a published older build: the test goes back to it and upgrades again.
set -u
PKGS="${1:-/pkgs}"
RR="${2:-}"
OLD="${3:-}"
FAILED=0
fail() { echo "FAIL: $*"; FAILED=1; }
step() { echo; echo "=== $*"; }
OBJ=luci.warpmasque

dump_logs() {
	step "netifd log"
	tail -n 80 /tmp/netifd.log 2>/dev/null
	step "registration and scan logs"
	tail -n 30 /tmp/warp-masque-state/register.log 2>/dev/null
	tail -n 30 /tmp/warp-masque-state/scan.log 2>/dev/null
}

mkdir -p /var/lock /var/run/ubus /tmp/run
if command -v apk >/dev/null 2>&1; then PM=apk; else PM=opkg; fi

step "a router of another architecture refuses the package"
# The container is aarch64_generic, the package aarch64_cortex-a53.
if [ "$PM" = apk ]; then
	apk update >/dev/null
	apk add --allow-untrusted "$PKGS"/luci-app-warp-masque-*.apk 2>&1 | tail -n 5
else
	opkg update >/dev/null
	opkg install "$PKGS"/luci-app-warp-masque_*.ipk 2>&1 | tail -n 5
fi
[ -e /usr/bin/warp-masque ] && fail "the package installed on a foreign architecture"

# For the checks below; the package itself does not need it.
if ! command -v curl >/dev/null; then
	if [ "$PM" = apk ]; then apk add curl; else opkg install curl; fi 2>&1 | tail -n 2
	command -v curl >/dev/null || { echo "no curl for the checks"; exit 1; }
fi

# From here on the container passes for a Routerich router: its CPU runs
# cortex-a53 code. Once opkg.conf names any arch, only the named ones count, so
# all of them are listed.
if [ "$PM" = apk ]; then
	echo aarch64_cortex-a53 >> /etc/apk/arch
	cat /etc/apk/arch
else
	cat >> /etc/opkg.conf <<'EOF'
arch all 1
arch noarch 1
arch aarch64_generic 10
arch aarch64_cortex-a53 20
EOF
fi

RR_SUM=""
if [ -n "$RR" ] && ls "$RR"/luci-app-rrws_*.ipk >/dev/null 2>&1 && [ "$PM" = opkg ]; then
	step "RR WARP Scanner from the Routerich feed, installed first"
	opkg install "$RR"/luci-app-rrws_*.ipk 2>&1 | tail -n 5
	[ -x /usr/bin/rrws ] || fail "luci-app-rrws did not install"
	RR_SUM=$(md5sum /usr/bin/rrws /usr/share/rpcd/ucode/luci.rrws /usr/share/luci/menu.d/rrws.json 2>/dev/null)
fi

step "install luci-app-warp-masque"
if [ "$PM" = apk ]; then
	# kmod-tun's own postinst cannot load a module in a container; the host
	# kernel already has TUN, so its failure is expected and ignored.
	apk add --allow-untrusted "$PKGS"/luci-app-warp-masque-*.apk curl 2>&1 | tail -n 5
else
	opkg install "$PKGS"/luci-app-warp-masque_*.ipk curl 2>&1 | tail -n 5
fi
for f in /usr/bin/warp-masque /usr/bin/warp-masque-register.sh /usr/bin/warp-masque-exit.sh /usr/share/rpcd/ucode/luci.warpmasque \
	/lib/netifd/proto/masque.sh /lib/netifd/warp-masque-up /usr/share/luci/menu.d/warp-masque.json \
	/www/luci-static/resources/view/warp-masque/main.js /www/luci-static/resources/protocol/masque.js /usr/share/licenses/luci-app-warp-masque/NOTICE; do
	[ -e "$f" ] || fail "not installed: $f"
done
[ -x /lib/netifd/proto/masque.sh ] || fail "masque.sh is not executable"
/usr/bin/warp-masque version || fail "engine does not run"
if [ -n "$RR_SUM" ]; then
	[ "$(md5sum /usr/bin/rrws /usr/share/rpcd/ucode/luci.rrws /usr/share/luci/menu.d/rrws.json 2>/dev/null)" = "$RR_SUM" ] \
		|| fail "installing luci-app-warp-masque changed RR WARP Scanner's files"
	opkg files luci-app-rrws | sed 1d | sort > /tmp/rr.files
	opkg files luci-app-warp-masque | sed 1d | sort > /tmp/wm.files
	both=$(grep -Fxf /tmp/rr.files /tmp/wm.files)
	[ -z "$both" ] || fail "files owned by both packages: $both"
	opkg list-installed | grep -E 'luci-app-(rrws|warp-masque)'
fi
[ "$FAILED" = 0 ] || exit 1

step "services (ubusd, netifd, rpcd)"
# Only loopback: netifd must leave the container's own eth0 alone.
cat > /etc/config/network <<'EOF'
config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'
EOF
touch /etc/config/firewall
/sbin/ubusd &
sleep 1
/sbin/netifd -S > /tmp/netifd.log 2>&1 &
/sbin/rpcd &
sleep 3
ubus list | grep -q "^$OBJ\$" || { ubus list; fail "rpcd did not load $OBJ"; exit 1; }
if [ -n "$RR_SUM" ]; then
	ubus list | grep -q '^luci.rrws$' || fail "RR WARP Scanner's backend did not load next to ours"
fi
ubus call network get_proto_handlers | grep -q '"masque"' || fail "netifd does not know proto masque"
ubus call $OBJ version

step "register through the backend (the RR WARP Scanner ladder)"
ubus call $OBJ register
i=0
while [ $i -lt 150 ]; do
	st=$(ubus call $OBJ accountStatus)
	echo "$st" | grep -q '"registering": false' && break
	sleep 2
	i=$((i + 2))
done
echo "$st"
echo "$st" | grep -q '"registered": true' || { dump_logs; fail "no account with a MASQUE device after ${i}s"; exit 1; }
grep -q '"outer"' /etc/warp-masque.json && fail "the outer device was registered despite -no-outer"
[ -e /etc/rrws-account.json ] && [ -z "$RR_SUM" ] && fail "the package wrote RR WARP Scanner's account file"

scan() {
	label="$1"; opts="$2"
	ubus call $OBJ saveOpts "$opts" >/dev/null || fail "$label: saveOpts failed"
	ubus call $OBJ scanStart | grep -q '"started": true' || { fail "$label: scan did not start"; return; }
	i=0
	while [ $i -lt 300 ]; do
		ubus call $OBJ scanStatus | grep -q '"running": false' && break
		sleep 3
		i=$((i + 3))
	done
	ubus call $OBJ scanResult > /tmp/result.json
	working=$(grep -c '"endpoint":' /tmp/result.json)
	echo "$label: $working working endpoint(s) after ${i}s"
	[ "$working" -gt 0 ] || { tail -n 20 /tmp/warp-masque-state/scan.log; fail "$label: the scan found nothing"; }
}

step "scan over HTTP/3 through the backend"
scan h3 '{"proto":"masque","sni":"","pq":false,"ipv6":false,"ipv6_pool":false,"timeout":5,"jobs":8,"sample":2,"port":0,"tg":false,"tun_ping":true,"yt":true,"sites":"example.com,no-such-name.invalid","sni_auto":true}'
grep -q '"proto": "masque"' /tmp/result.json || fail "h3: the result does not name the protocol"
sed -n '/"youtube": {/,/^\t*}/p' /tmp/result.json | head -n 40
# YouTube may turn a datacenter's WARP exit away, so only an answer is required.
grep -A 5 '"host": "www.youtube.com"' /tmp/result.json | grep -qE '"code": [1-9]' || fail "h3: no answer from YouTube through any endpoint"
grep -A 5 '"host": "redirector.googlevideo.com"' /tmp/result.json | grep -qE '"code": [1-9]' || fail "h3: no answer from googlevideo through any endpoint"
grep -A 5 '"host": "example.com"' /tmp/result.json | grep -q '"code": 200' || fail "h3: example.com did not open through any endpoint"
grep -A 5 '"host": "no-such-name.invalid"' /tmp/result.json | grep -q '"ok": true' && fail "h3: a name that does not exist passed the check"
ubus call $OBJ saveOpts '{"sites":"a.com;reboot"}' | grep -q '"error"' || fail "a bad site name was saved"
ubus call $OBJ saveOpts '{"sites":"a.ru,b.ru,c.ru,d.ru"}' | grep -q '"error"' || fail "four sites were saved"
best=$(sed -n 's/^ *"endpoint": "\(.*\)",*/\1/p' /tmp/result.json | head -n 1)
[ -n "$best" ] || best=162.159.198.1:443
echo "best: $best"

grep -E 'endpoints work|scanning with' /tmp/warp-masque-state/scan.log
sni=$(sed -n 's/^\t"sni": "\(.*\)",*/\1/p' /tmp/result.json | head -n 1)
grep -q "scanning with SNI $sni\$" /tmp/warp-masque-state/scan.log && [ -n "$sni" ] || fail "sni-auto: the result names SNI '$sni'"

step "scan over HTTP/2 through the backend (2 addresses per /24, port 443)"
scan h2 '{"proto":"masque-h2","sni":"","pq":false,"ipv6":false,"ipv6_pool":false,"timeout":5,"jobs":8,"sample":2,"port":443,"tg":false,"tun_ping":true,"yt":false,"sites":"","sni_auto":false}'
grep -q '"youtube"' /tmp/result.json && fail "h2: YouTube was checked though it is off"
grep -q '"proto": "masque-h2"' /tmp/result.json || fail "h2: the result does not name the protocol"
grep -q '"sni": "consumer-masque.cloudflareclient.com"' /tmp/result.json || fail "h2: the scan did not use the default SNI"

wait_log() {
	pat="$1"; from="$2"; limit="${3:-60}"
	i=0
	while [ $i -lt "$limit" ]; do
		tail -n +"$((from + 1))" /tmp/netifd.log | grep -q -- "$pat" && return 0
		sleep 2
		i=$((i + 2))
	done
	return 1
}
mark() { wc -l < /tmp/netifd.log; }

check_iface() {
	label="$1"
	i=0
	while [ $i -lt 60 ]; do
		ubus call network.interface.masque status 2>/dev/null | grep -q '"up": true' && break
		sleep 2
		i=$((i + 2))
	done
	ubus call network.interface.masque status | grep -E '"up"|"l3_device"|"address"' | head -n 6
	ubus call network.interface.masque status | grep -q '"up": true' || { fail "$label: masque did not come up"; return; }
	ubus call network.interface.masque status | grep -q '"address": "172\.16\.' || fail "$label: no WARP address"
	[ -d /sys/class/net/masque ] || fail "$label: no masque device"
	trace=$(curl -s --interface masque --max-time 25 https://www.cloudflare.com/cdn-cgi/trace)
	echo "$trace" | grep -E '^(ip|colo|warp)='
	echo "$trace" | grep -q '^warp=on' || fail "$label: traffic through masque does not come out of WARP"
	ubus call $OBJ ifaceStatus > /tmp/ifstatus.json
	grep -E '"up"|"endpoint"|"transport"|"pq"|"link"|"current"|"spare"' /tmp/ifstatus.json
	grep -q '"link": "\(re\)*connecting"' /tmp/ifstatus.json && fail "$label: the status says there is no connection"
}

step "interface over HTTP/3 ($best)"
m=$(mark)
ubus call $OBJ ifaceApply "{\"endpoint\":\"$best\",\"transport\":\"h3\",\"sni\":\"\",\"pq\":false,\"ipv6\":false}"
uci show network.masque
uci show firewall | grep -E "name='masque'|network='masque'|dest='masque'" || fail "no firewall zone for masque"
wait_log 'Connected to MASQUE server' "$m" 60 || fail "h3: no connection"
check_iface h3
grep -q '"link": "connected"' /tmp/ifstatus.json || fail "h3: the engine does not report its state"
i=0
until ubus call $OBJ ifaceStatus | grep -q '"exit_ip": "[0-9]'; do
	i=$((i + 2))
	[ $i -gt 40 ] && { fail "h3: the exit address is not known"; break; }
	sleep 2
done
ubus call $OBJ ifaceStatus | grep -E '"(exit_ip|country|node)"'
ubus call $OBJ ifaceStatus | grep -q '"country": "[A-Z][A-Z]"' || fail "h3: the exit country is not known"
uci show firewall | grep -q "masq6='1'" || fail "no IPv6 masquerading in the zone"

# Each default address on its own: a dead one would hide behind its spare.
for ep in 162.159.199.2:443 162.159.198.2:443; do
	step "interface over HTTP/2 ($ep)"
	m=$(mark)
	ubus call $OBJ ifaceApply "{\"endpoint\":\"$ep\",\"transport\":\"h2\",\"sni\":\"\",\"pq\":false,\"ipv6\":false,\"fallback\":false}"
	wait_log 'over HTTP/2' "$m" 30 && wait_log "Connected to MASQUE server $ep" "$m" 120 || fail "h2: no connection to $ep"
	check_iface "h2 $ep"
done

step "HTTP/2 without an endpoint: the defaults"
m=$(mark)
uci -q delete network.masque.endpoint
uci commit network
ubus call network reload
wait_log 'Connected to MASQUE server 162.159.19[89].2:443' "$m" 60 || fail "h2: no connection with an empty endpoint"
check_iface "h2 default"
ubus call $OBJ ifaceApply '{"endpoint":"","transport":"h2","sni":"","pq":false,"ipv6":false}' >/dev/null
[ "$(uci -q get network.masque.endpoint)" = "162.159.198.2:443,162.159.199.2:443" ] || fail "h2: wrong default endpoints from the backend"

# Not counted, printed in case Cloudflare changes it.
for ep in 162.159.198.1:443 162.159.199.1:443; do
	step "for the record: HTTP/2 to $ep"
	m=$(mark)
	ubus call $OBJ ifaceApply "{\"endpoint\":\"$ep\",\"transport\":\"h2\",\"sni\":\"\",\"pq\":false,\"ipv6\":false,\"fallback\":false}" >/dev/null
	if wait_log "Connected to MASQUE server $ep" "$m" 40; then echo "$ep takes MASQUE over HTTP/2"
	else echo "$ep does not take MASQUE over HTTP/2:"; tail -n +"$((m + 1))" /tmp/netifd.log | tail -n 6; fi
done

step "post-quantum key exchange and IPv6"
m=$(mark)
ubus call $OBJ ifaceApply "{\"endpoint\":\"$best\",\"transport\":\"h3\",\"sni\":\"\",\"pq\":true,\"ipv6\":true}"
wait_log 'post-quantum key exchange)' "$m" 60 || fail "pq: did not connect with the post-quantum key exchange"
check_iface pq
ubus call network.interface.masque status | grep -q '"address": "2606:' || fail "pq: no IPv6 address with ipv6=1"

step "fall back from post-quantum to P-256 (two dead endpoints first)"
m=$(mark)
uci set network.masque.endpoint='192.0.2.1:443,192.0.2.2:443,162.159.198.1:443'
uci set network.masque.pq=1
uci set network.masque.ipv6=0
uci commit network
ubus call network reload
wait_log '(P-256 key exchange)' "$m" 150 || fail "fallback: no P-256 connection"
tail -n +"$((m + 1))" /tmp/netifd.log | grep -q 'falling back to P-256 for this session' \
	|| fail "fallback: no switch to P-256 in the log"
check_iface fallback

step "a dead endpoint: the tunnel moves on to the spare"
m=$(mark)
ubus call $OBJ ifaceApply "{\"endpoint\":\"192.0.2.1:443,$best\",\"transport\":\"h3\",\"sni\":\"\",\"pq\":false,\"ipv6\":false}"
[ "$(uci -q get network.masque.endpoint)" = "192.0.2.1:443,$best" ] || fail "spare: the list was not saved"
wait_log "Connected to MASQUE server $best" "$m" 90 || fail "spare: no connection through the second endpoint"
check_iface spare

link() { ubus call $OBJ ifaceStatus | sed -n 's/^\t"link": "\(.*\)",*/\1/p'; }
wait_link() {
	i=0
	while [ $i -lt "$2" ]; do
		[ "$(link)" = "$1" ] && { echo "$1 after ${i}s"; return 0; }
		sleep 2
		i=$((i + 2))
	done
	return 1
}
# The answers vanish, like on a filtering network. Not the outgoing packets: for
# those the kernel tells the sender at once.
block() { nft add rule inet wmtest in ip saddr 162.159.198.0/23 meta l4proto "$1" drop; }

step "QUIC gets blocked while the tunnel is up: over to HTTP/2 by itself"
nft add table inet wmtest && nft add chain inet wmtest in '{ type filter hook input priority 0; }' || fail "nft does not work here"
ubus call $OBJ ifaceApply '{"endpoint":"162.159.198.1:443","transport":"h3","sni":"","pq":false,"ipv6":false,"fallback":true}' >/dev/null
sleep 2
wait_link connected 60 || fail "block: no connection to begin with"
m=$(mark)
block udp
wait_log 'no answer through the tunnel' "$m" 50 || fail "block: the dead connection was not noticed"
wait_log 'this is a spare way' "$m" 90 || fail "block: the tunnel did not move to a spare way"
check_iface "spare way"
grep -q '"spare": true' /tmp/ifstatus.json && grep -q '"current_transport": "h2"' /tmp/ifstatus.json || fail "block: the status does not name the spare way"

step "everything gets blocked: a dead HTTP/2 connection is noticed, the status says so"
m=$(mark)
block tcp
wait_link reconnecting 60 || fail "block: the status still says connected"
tail -n +"$((m + 1))" /tmp/netifd.log | head -n 4
ubus call network.interface.masque status | grep -q '"up": true' || fail "block: netifd dropped the interface"

step "the block is lifted: connected again"
nft delete table inet wmtest
wait_link connected 120 || fail "block: no connection after the block"
check_iface unblocked

step "the report: complete and without keys"
ubus call $OBJ saveOpts '{"sites":"my-own-site.example"}' >/dev/null
ubus call $OBJ report | sed 's/\\n/\n/g' > /tmp/report.txt
ubus call $OBJ saveOpts '{"sites":""}' >/dev/null
head -n 60 /tmp/report.txt
for x in '== packages' '== interface' '== last scan' '== registration' 'Connected to MASQUE' 'registered' 'exit_ip'; do
	grep -q "$x" /tmp/report.txt || [ "$x" = 'Connected to MASQUE' ] || fail "report: no '$x'"
done
grep -q my-own-site /tmp/report.txt && fail "report: the user's sites are in it"
grep -oE '"[A-Za-z0-9+/=_-]{24,}"' /etc/warp-masque.json | tr -d '"' | while read -r x; do
	grep -qF "$x" /tmp/report.txt && echo leak
done | grep -q leak && fail "report: a secret of the account is in it"

step "a new account: the interface moves to it"
old_id=$(ubus call $OBJ accountStatus | sed -n 's/.*"id": "\(.*\)".*/\1/p')
m=$(mark)
ubus call $OBJ renewAccount >/dev/null
i=0
while [ $i -lt 150 ]; do
	ubus call $OBJ accountStatus | grep -q '"registering": false' && break
	sleep 2
	i=$((i + 2))
done
new_id=$(ubus call $OBJ accountStatus | sed -n 's/.*"id": "\(.*\)".*/\1/p')
[ -n "$new_id" ] && [ "$new_id" != "$old_id" ] || fail "renew: the account is the same"
grep 'restarting interface' /tmp/warp-masque-state/register.log || fail "renew: the interface was not restarted"
wait_log 'Connected to MASQUE server' "$m" 60 || fail "renew: no connection with the new account"
check_iface renewed

if [ -n "$OLD" ]; then
	step "upgrade from $(ls "$OLD" | head -n 1) with the interface up"
	put() {
		if [ "$PM" = apk ]; then apk add --allow-untrusted "$1"/luci-app-warp-masque-*.apk
		else opkg install --force-downgrade "$1"/luci-app-warp-masque_*.ipk; fi 2>&1 | tail -n 4
	}
	put "$OLD"
	/usr/bin/warp-masque version | grep -q '0\.1\.0' || fail "upgrade: the old build did not install"
	sleep 5
	ifup masque
	check_iface "old build"
	before=$(pidof warp-masque)
	put "$PKGS"
	/usr/bin/warp-masque version | grep -q '0\.1\.0' && fail "upgrade: the old engine is still installed"
	sleep 5
	check_iface upgraded
	after=$(pidof warp-masque)
	echo "engine pid: $before -> $after"
	[ -n "$after" ] && [ "$before" != "$after" ] || fail "upgrade: the old engine still runs the tunnel"
fi

# ---- the second interface: another country, and the first one left in peace
xs() { ubus call $OBJ exitStatus > /tmp/exit.json; }
xval() { sed -n "s/^\t\"$1\": \"\(.*\)\",*/\1/p" /tmp/exit.json; }
wait_exit() {
	i=0
	while [ $i -lt "$2" ]; do
		xs
		[ "$(xval link)" = "$1" ] && { echo "masque2 $1 after ${i}s"; return 0; }
		sleep 2
		i=$((i + 2))
	done
	grep -vE '"log"' /tmp/exit.json
	tail -n 30 /tmp/netifd.log | grep masque2
	return 1
}
# The engine of one interface, by its device.
engine_of() { pgrep -f "dev $1 -mtu" | head -n 1; }
see() { curl -s --interface "$1" --max-time 25 https://www.cloudflare.com/cdn-cgi/trace; }
check_exit() {
	label="$1"
	t1=$(see masque); t2=$(see masque2)
	c1=$(echo "$t1" | sed -n 's/^loc=//p'); c2=$(echo "$t2" | sed -n 's/^loc=//p')
	echo "$label: masque sees $c1, masque2 $c2 ($(echo "$t2" | grep -E '^(ip|colo|warp)=' | tr '\n' ' '))"
	echo "$t2" | grep -q '^warp=on' || fail "$label: masque2 does not come out of WARP"
	echo "$t1" | grep -q '^warp=on' || fail "$label: masque stopped working"
	[ -n "$c2" ] && [ "$c1" != "$c2" ] || fail "$label: masque2 comes out in the same country"
	# The speed test turns busy addresses away, hence a second source.
	size=0
	for url in https://proof.ovh.net/files/10Mb.dat 'https://speed.cloudflare.com/__down?bytes=5000000' http://speedtest.tele2.net/10MB.zip; do
		got=$(curl -s -o /dev/null -w '%{size_download} bytes, HTTP %{http_code}, %{speed_download} bytes/s, connected at %{time_connect}, TLS at %{time_appconnect}, curl says %{exitcode} %{errormsg}' --interface masque2 --max-time 40 "$url")
		echo "$label: $got"
		size=${got%% *}
		[ "$size" -ge 1000000 ] && break
	done
	[ "$size" -ge 1000000 ] || fail "$label: no large download through masque2"
}

step "the second interface: not there until asked for"
ubus call $OBJ exitStatus
uci -q get network.masque2 && fail "masque2 exists by itself"
ubus call $OBJ exitApply '{"country":"XX"}' | grep -q '"error"' || fail "masque2: an unknown country was taken"
ubus call $OBJ ifaceApply '{"endpoint":"162.159.198.1:443","transport":"h3","sni":"","pq":false,"ipv6":false,"fallback":true}' >/dev/null
sleep 2
wait_link connected 60 || fail "masque2: no first tunnel to begin with"
one=$(engine_of masque)
ls -l /tmp/warp-masque-state/link-masque.sock || fail "masque2: the first tunnel offers no link"

step "masque2: country chosen by itself"
m=$(mark)
ubus call $OBJ exitApply '{"country":"auto"}'
uci show network.masque2
wait_exit connected 240 || fail "masque2: no connection"
cat /tmp/warp-masque-state/register2.log
tail -n +"$((m + 1))" /tmp/netifd.log | grep masque2 | tail -n 20
grep -E '"(mode|gateway|exit_ip|country|node|up)"' /tmp/exit.json
check_exit "masque2 auto"
uci show firewall | grep -q "network='masque' 'masque2'" || { uci show firewall; fail "masque2 is not in the zone"; }
cmp -s /etc/warp-masque.json /etc/warp-masque2.json && fail "masque2 shares the account"

for mode in quick slow; do
	step "masque2: only the $mode way"
	uci set network.masque2.exit_mode=$mode
	uci commit network
	ubus call network reload
	ifup masque2
	sleep 3
	if wait_exit connected 150; then
		[ "$(xval mode)" = $mode ] || fail "masque2 $mode: it says $(xval mode)"
		ip link show masque2 | head -n 1
		check_exit "masque2 $mode"
		for n in 1 2 3; do
			curl -s -o /dev/null -w "$mode, file $n: %{size_download} bytes, TLS at %{time_appconnect}, curl says %{exitcode} %{errormsg}\n" \
				--interface masque2 --max-time 30 https://proof.ovh.net/files/1Mb.dat
		done
	else fail "masque2 $mode: no connection"; fi
done
[ "$(engine_of masque)" = "$one" ] || fail "masque2 made the first tunnel restart"

step "masque2: a country of our choice stays chosen"
uci set network.masque2.exit_mode=auto
uci commit network
ubus call $OBJ exitApply '{"country":"GB"}' >/dev/null
sleep 3
wait_exit connected 150 || fail "masque2 GB: no connection"
[ "$(xval gateway)" = GB ] || fail "masque2 GB: it took $(xval gateway)"
check_exit "masque2 GB"

# Public gateways come and go: printed, not counted.
for c in NL DE US; do
	step "for the record: $c"
	ubus call $OBJ exitApply "{\"country\":\"$c\"}" >/dev/null
	sleep 3
	if wait_exit connected 60; then echo "$c: $(xval mode), sites see $(see masque2 | sed -n 's/^loc=//p')"
	else echo "$c: no way out now"; fi
done
ubus call $OBJ exitApply '{"country":"GB"}' >/dev/null
sleep 3
wait_exit connected 150 || fail "masque2 GB again: no connection"

step "the first tunnel goes: masque2 waits and comes back"
ifdown masque
# The quick way has left the first tunnel and lives on without it.
if [ "$(xval mode)" = quick ]; then
	sleep 30
	xs
	[ "$(xval link)" = connected ] && see masque2 | grep -q '^warp=on' || fail "quick masque2 broke together with masque"
	ifup masque2
fi
wait_exit waiting 150 || fail "masque2 does not wait for the first tunnel"
see masque2 | grep '^ip=' && fail "masque2 lets traffic out without a tunnel"
ifup masque
wait_exit connected 240 || fail "masque2 did not come back"
check_exit "masque2 back"

step "the report names both, without keys"
ubus call $OBJ report | sed 's/\\n/\n/g' > /tmp/report.txt
sed -n '/== second interface/,/== last scan/p' /tmp/report.txt
grep -q '== second interface' /tmp/report.txt && grep -q 'account registered' /tmp/report.txt || fail "report: nothing about masque2"
grep -oE '"[A-Za-z0-9+/=_-]{24,}"' /etc/warp-masque2.json | tr -d '"' | while read -r x; do
	grep -qF "$x" /tmp/report.txt && echo leak
done | grep -q leak && fail "report: a secret of the second account is in it"

step "masque2: off, on, deleted; the first one runs on"
one=$(engine_of masque)
ubus call $OBJ exitDown >/dev/null
sleep 3
[ -z "$(engine_of masque2)" ] || fail "masque2 still runs after exitDown"
[ "$(uci -q get network.masque2.auto)" = 0 ] || fail "masque2 would start again after a reboot"
ubus call $OBJ exitApply '{"country":"auto"}' >/dev/null
sleep 3
wait_exit connected 150 || fail "masque2 did not come back on"
ubus call $OBJ exitDelete
sleep 3
ubus call $OBJ exitStatus
[ -z "$(engine_of masque2)" ] && [ ! -e /etc/warp-masque2.json ] && ! uci -q get network.masque2 || fail "masque2 is not gone"
uci show firewall | grep -q masque2 && fail "masque2 is still in the zone"
[ -n "$one" ] && [ "$(engine_of masque)" = "$one" ] || fail "switching masque2 made the first tunnel restart"
check_iface "after masque2"

step "switch it off"
ubus call $OBJ ifaceDown
sleep 3
ubus call network.interface.masque status | grep -q '"up": false' || fail "masque is still up after ifaceDown"
[ "$(uci -q get network.masque.auto)" = 0 ] || fail "auto is not 0 after ifaceDown"

step "delete the account: the interface goes down"
uci set network.masque.auto=1
uci commit network
ifup masque
check_iface "before deleting"
ubus call $OBJ deleteAccount
sleep 3
ubus call network.interface.masque status | grep -q '"up": false' || fail "the tunnel outlives its account"
[ -e /tmp/warp-masque-state/tunnel-masque.json ] && fail "the state file outlives the tunnel"

if [ -n "$RR_SUM" ]; then
	step "remove luci-app-warp-masque; RR WARP Scanner stays intact"
	opkg remove luci-app-warp-masque 2>&1 | tail -n 3
	[ ! -e /usr/bin/warp-masque ] || fail "the engine is still there after removal"
	[ "$(md5sum /usr/bin/rrws /usr/share/rpcd/ucode/luci.rrws /usr/share/luci/menu.d/rrws.json 2>/dev/null)" = "$RR_SUM" ] \
		|| fail "removing luci-app-warp-masque changed RR WARP Scanner's files"
fi

dump_logs
[ "$FAILED" = 0 ] && echo "ALL OK"
exit "$FAILED"
