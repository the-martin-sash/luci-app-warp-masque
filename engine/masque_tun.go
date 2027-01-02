package main

// MASQUE fork: the "tunnel" command keeps one WARP MASQUE connection up behind a
// kernel TUN device, so the router gets a real interface (netifd's proto
// masque, see /lib/netifd/proto/masque.sh) that podkop or a route can use.
// The scanner's own tunnels run on a userspace stack instead and never touch
// the router's network.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/Diniboy1123/usque/api"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	defaultTunDev      = "warp"
	defaultTunEndpoint = "162.159.198.1:443"
	// Over HTTP/2 the .1 addresses do not take MASQUE, the .2 ones do.
	defaultTunEndpointH2 = "162.159.198.2:443,162.159.199.2:443"
	// Daily use, not a probe: a longer idle window than the scanner's 5 s, so a
	// quiet link is not torn down between keepalives.
	tunKeepalive     = 25 * time.Second
	tunIdleTimeout   = 60 * time.Second
	tunDialTimeout   = 10 * time.Second
	tunBackoffMin    = time.Second
	tunBackoffMax    = 30 * time.Second
	tunReadBuf       = 65536
	tunHookTimeout   = 20 * time.Second
	tunMaxIfNameSize = 15
	// After this many failed dials in a row with the post-quantum key
	// exchange, the session falls back to P-256 (the Trames rule): on some
	// mobile networks the two-packet ClientHello never completes.
	tunPQFallbackAfter = 2
	// A connection that keeps ending within tunShortLife is as good as a dead
	// one: after this many the tunnel moves on.
	tunShortLife    = time.Minute
	tunShortLivesOK = 2
	tunCloseTimeout = 3 * time.Second
)

func runTunnelCmd(ctx context.Context, opts options) error {
	if opts.proto != protoMASQUE && opts.proto != protoMASQUEH2 {
		return fmt.Errorf("-proto must be %s or %s, not %q", protoMASQUE, protoMASQUEH2, opts.proto)
	}
	h2 := opts.proto == protoMASQUEH2
	endpoints, err := tunEndpoints(opts.endpoint, h2)
	if err != nil {
		return err
	}
	if opts.tunDev == "" || len(opts.tunDev) > tunMaxIfNameSize || strings.ContainsAny(opts.tunDev, "/ \t") {
		return fmt.Errorf("-dev %q is not a valid interface name (1-%d characters)", opts.tunDev, tunMaxIfNameSize)
	}
	if opts.viaLink != "" {
		if err := checkSecondOpts(opts); err != nil {
			return err
		}
	}
	mtu := opts.mtu
	if mtu == 0 {
		mtu = tunnelMTU
	}
	if mtu < 1280 || mtu > mtuMax {
		return fmt.Errorf("-mtu %d is out of range (1280-%d)", mtu, mtuMax)
	}

	a, err := loadAccount(opts.accountPath)
	if err != nil {
		return fmt.Errorf("no WARP account at %s: register one first", opts.accountPath)
	}
	applyAccount(a)
	if masqueAcct == nil {
		return fmt.Errorf("%s holds no MASQUE device: register the account again", opts.accountPath)
	}
	src, err := netip.ParseAddr(masqueAcct.IPv4)
	if err != nil || !src.Is4() {
		return fmt.Errorf("%s holds no IPv4 address: register the account again", opts.accountPath)
	}
	ways := tunWays(endpoints, h2, masqueSNI, opts.fallback)

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	dev, err := openTUN(opts.tunDev, mtu)
	if err != nil {
		return fmt.Errorf("create TUN %s: %w", opts.tunDev, err)
	}
	defer dev.Close()
	tunLog("TUN %s created, MTU %d", opts.tunDev, mtu)

	t := &kernelTunnel{dev: dev}
	go t.pumpOut()

	state := &tunState{path: opts.stateFile}
	defer state.clear()
	if opts.viaLink != "" {
		muteLibLog.Do(func() { log.SetOutput(io.Discard) })
		runSecond(ctx, opts, src, t, state)
		tunLog("Closing MASQUE session")
		return nil
	}
	if opts.linkPath != "" {
		v6, _ := netip.ParseAddr(masqueAcct.IPv6)
		if t.link, err = newLinkServer(opts.linkPath, v6, t.inject); err != nil {
			tunLog("no second tunnel possible: %v", err)
		} else {
			defer t.link.Close()
		}
	}
	hooked := false
	backoff := tunBackoffMin
	// A failed dial moves on to the next way; a connection that worked and then
	// dropped is retried the same way first, because most drops are a blip on
	// the path rather than a dead endpoint.
	idx := 0
	failsInRow, shortLives := 0, 0
	for ctx.Err() == nil {
		w := ways[idx]
		if hooked {
			state.set("reconnecting", w, "")
		} else {
			state.set("connecting", w, "")
		}
		tunLog("connecting to %s", w)
		err := t.connect(ctx, w, src)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			tunLog("connect to %s failed: %v", w.endpoint, err)
			failsInRow++
			if masquePQ && failsInRow >= tunPQFallbackAfter {
				masquePQ = false
				tunLog("post-quantum key exchange did not connect %d times - falling back to P-256 for this session", failsInRow)
				// The same endpoint gets the first P-256 try: it may well be
				// alive and only the key exchange stalled.
				if !sleepCtx(ctx, tunBackoffMin) {
					break
				}
				continue
			}
			// The pause grows with every full round, not with every way: a
			// network that blocks QUIC should get to HTTP/2 without waiting.
			idx++
			pause := tunBackoffMin
			if idx == len(ways) {
				idx = 0
				pause = backoff
				backoff = min(backoff*2, tunBackoffMax)
			}
			if !sleepCtx(ctx, pause) {
				break
			}
			continue
		}
		kex := "P-256"
		if masquePQ {
			kex = "post-quantum"
		}
		tunLog("Connected to MASQUE server %s (%s key exchange)", w.endpoint, kex)
		if w.spare {
			tunLog("none of the configured endpoints worked: this is a spare way, %s", w)
		}
		state.set("connected", w, kex)
		backoff = tunBackoffMin
		failsInRow = 0
		if !hooked {
			hooked = true
			if err := runTunHook(opts.hook, opts.tunDev, mtu, w.endpoint); err != nil {
				tunLog("hook failed: %v", err)
			}
		}
		connCtx, connDone := context.WithCancel(ctx)
		if opts.stateFile != "" {
			go watchExit(connCtx, exitClient(opts.tunDev), func(e tunExit) { state.setExit(connCtx, e) })
		}
		started := time.Now()
		if err := t.live().watch(ctx, liveInterval, probeWait); ctx.Err() == nil {
			tunLog("connection to %s lost: %v", w.endpoint, err)
		}
		connDone()
		t.drop()
		if time.Since(started) >= tunShortLife {
			shortLives = 0
		} else if shortLives++; shortLives >= tunShortLivesOK {
			shortLives = 0
			idx = (idx + 1) % len(ways)
		}
		if !sleepCtx(ctx, tunBackoffMin) {
			break
		}
	}
	t.drop()
	tunLog("Closing MASQUE session")
	return nil
}

func tunEndpoints(spec string, h2 bool) ([]string, error) {
	if strings.TrimSpace(spec) == "" {
		spec = defaultTunEndpoint
		if h2 {
			spec = defaultTunEndpointH2
		}
	}
	var out []string
	for _, f := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' }) {
		host, port, err := net.SplitHostPort(f)
		if err != nil {
			return nil, fmt.Errorf("endpoint %q: want ip:port", f)
		}
		if net.ParseIP(host) == nil {
			return nil, fmt.Errorf("endpoint %q: want an IP address, not a name", f)
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("endpoint %q: bad port", f)
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no endpoint given")
	}
	return out, nil
}

func tunLog(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// runTunHook tells netifd that the interface is up. It runs once, after the
// first successful connection: the TUN device and its addresses outlive every
// reconnect, so there is nothing to redo afterwards.
func runTunHook(path, dev string, mtu int, endpoint string) error {
	if path == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), tunHookTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path)
	cmd.Env = append(os.Environ(),
		"STATE=up",
		"DEVICE="+dev,
		"MTU="+strconv.Itoa(mtu),
		"ENDPOINT="+endpoint,
		"IPV4="+masqueAcct.IPv4,
		"IPV6="+masqueAcct.IPv6,
	)
	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		tunLog("hook: %s", strings.TrimSpace(string(out)))
	}
	return err
}

// exitClient goes out through the interface itself, whatever the routes say.
func exitClient(dev string) *http.Client {
	d := &net.Dialer{Control: deviceControl(dev, regTunnelMSS)}
	return &http.Client{Timeout: exitTimeout, Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}}
}

// kernelTunnel moves packets between the TUN device and the current CONNECT-IP
// connection. One reader owns the device for the whole run, exactly like the
// scanner's masqueTunnel: a per-connection reader would be left blocked in
// Read after a reconnect.
type kernelTunnel struct {
	dev  io.ReadWriteCloser
	link *linkServer // nil without -link

	mu  sync.Mutex
	cur *masqueSession
}

func (t *kernelTunnel) current() *masqueSession {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cur
}

func (t *kernelTunnel) live() *liveConn { return t.current().live }

// inject sends a packet of the second tunnel.
func (t *kernelTunnel) inject(p []byte) {
	if s := t.current(); s != nil {
		_, _ = s.conn.WritePacket(p)
	}
}

func (t *kernelTunnel) pumpOut() {
	buf := make([]byte, tunReadBuf)
	for {
		n, err := t.dev.Read(buf)
		if err != nil {
			return
		}
		s := t.current()
		if s == nil || n == 0 {
			continue
		}
		icmp, err := s.conn.WritePacket(buf[:n])
		if err != nil {
			continue
		}
		// The proxy answers an oversized or expired packet with an ICMP error
		// meant for the sender: hand it back through the device.
		if len(icmp) > 0 {
			_, _ = t.dev.Write(icmp)
		}
	}
}

func (t *kernelTunnel) connect(ctx context.Context, w tunWay, src netip.Addr) error {
	// Built anew every time: the client certificate in it is valid for a day,
	// and the interface stays up for longer.
	cfg, err := masqueAcct.tlsConfigFor(w.sni)
	if err != nil {
		return err
	}
	s, err := dialMasque(ctx, cfg, w, tunDialTimeout, src, func(p []byte) error {
		if t.link != nil && t.link.take(p) {
			return nil
		}
		if _, err := t.dev.Write(p); err != nil {
			return fmt.Errorf("write to TUN: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.cur = s
	t.mu.Unlock()
	return nil
}

func (t *kernelTunnel) drop() {
	t.mu.Lock()
	s := t.cur
	t.cur = nil
	t.mu.Unlock()
	if s != nil {
		s.close()
	}
}

// masqueSession is one CONNECT-IP connection that has passed data.
type masqueSession struct {
	conn  *connectip.Conn
	live  *liveConn
	close func()
}

// dialMasque connects and asks a question through the new tunnel: on a filtered
// network the handshake alone completes on endpoints that pass nothing.
func dialMasque(ctx context.Context, tlsCfg *tls.Config, w tunWay, timeout time.Duration, src netip.Addr, deliver func([]byte) error) (*masqueSession, error) {
	var remote net.Addr
	var err error
	if w.h2 {
		remote, err = net.ResolveTCPAddr("tcp", w.endpoint)
	} else {
		remote, err = net.ResolveUDPAddr("udp", w.endpoint)
	}
	if err != nil {
		return nil, err
	}
	muteLibLog.Do(func() { log.SetOutput(io.Discard) })

	// Only the dial is bounded: over HTTP/2 the CONNECT-IP stream is a request
	// carried by this context, so cancelling it after the dial would end the
	// tunnel (the scanner's handshake has the same rule).
	connCtx, cancelConn := context.WithCancel(ctx)
	type dialed struct {
		udp  *net.UDPConn
		tr   *http3.Transport
		conn *connectip.Conn
		err  error
	}
	results := make(chan dialed, 1)
	go func() {
		udp, tr, conn, _, err := api.ConnectTunnel(connCtx, tlsCfg,
			&quic.Config{EnableDatagrams: true, KeepAlivePeriod: tunKeepalive,
				HandshakeIdleTimeout: timeout, MaxIdleTimeout: tunIdleTimeout},
			masqueConnectURI, remote, w.h2)
		results <- dialed{udp, tr, conn, err}
	}()
	var d dialed
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case d = <-results:
	case <-timer.C:
		// A blocked endpoint can finish the QUIC handshake and never answer the
		// request, and cancelling does not end that wait: leave it behind.
		cancelConn()
		go func() {
			late := <-results
			closeMasqueTransport(late.udp, late.tr, late.conn)
		}()
		return nil, errors.New("dial timed out")
	}
	udpConn, tr, conn, err := d.udp, d.tr, d.conn, d.err
	closeAll := func() {
		cancelConn()
		// Closing says goodbye to the peer, which can block on a dead HTTP/2
		// connection: the next attempt must not wait for that.
		done := make(chan struct{})
		go func() {
			closeMasqueTransport(udpConn, tr, conn)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(tunCloseTimeout):
		}
	}
	if err != nil {
		closeAll()
		return nil, err
	}
	s := &masqueSession{conn: conn, live: newLiveConn(conn, src, deliver), close: closeAll}
	if !s.live.answers(ctx, probeWait) {
		closeAll()
		return nil, errTunnelSilent
	}
	return s, nil
}
