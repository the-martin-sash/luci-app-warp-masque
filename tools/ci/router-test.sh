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

best=162.159.198.1:443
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


hit() { # interface label
	for u in https://www.cloudflare.com/cdn-cgi/trace https://proof.ovh.net/files/1Mb.dat https://github.com/robots.txt http://speedtest.tele2.net/1MB.zip https://www.debian.org/ https://ash-speed.hetzner.com/; do
		curl -4 -s -o /dev/null -w "$2 $1 $u dns %{time_namelookup} tcp %{time_connect} total %{time_total} %{size_download}b exit %{exitcode}\n" --interface "$1" --max-time 30 "$u"
	done
}
for mode in quick slow quick slow; do
	step "diag $mode"
	uci set network.masque2.exit_mode=$mode; uci commit network; ubus call network reload; ifup masque2; sleep 3
	wait_exit connected 150
	xs; grep -E '"(mode|gateway|exit_ip)"' /tmp/exit.json
	hit masque2 "$mode-before"
	curl -s -o /dev/null -w 'big %{size_download} %{speed_download}\n' --interface masque2 --max-time 60 https://proof.ovh.net/files/10Mb.dat
	for n in 1 2 3; do hit masque2 "$mode-after$n"; hit masque "$mode-control$n"; done
done
dump_logs
[ "$FAILED" = 0 ] && echo "ALL OK"
exit "$FAILED"
