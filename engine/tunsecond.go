package main

// MASQUE fork: the life of the second interface ("tunnel -via"): wait for the
// first tunnel, find a gateway, connect, see that the sites really see another
// country, and keep looking.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

const (
	secondPoll = 2 * time.Second
	// How long the first tunnel may take to learn its own country.
	secondHomeWait = 15 * time.Second
	secondLook     = time.Minute
	secondFailMin  = 5 * time.Second
	secondFailMax  = time.Minute
	// Where the quick way does not work it is left alone for this long.
	secondQuickRest = time.Hour
	secondQuickMax  = 2
	secondCheck     = 10 * time.Second
	secondSlowPeer  = "162.159.198.1:443"
)

var errOwnCountry = errors.New("sites see our own country")

// firstTunnel is what the first interface says about itself.
func firstTunnel(path string) (s tunStateJSON, up bool) {
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &s) != nil {
		return tunStateJSON{}, false
	}
	return s, s.State == "connected"
}

// quickPeer is the address the quick way goes on to: the one the first tunnel
// uses, since that is known to work on this line. Only HTTP/3 can change its
// line, and the gateways reach IPv4 only.
func quickPeer(s tunStateJSON) (netip.AddrPort, bool) {
	a, err := netip.ParseAddrPort(s.Endpoint)
	return a, err == nil && s.Transport == "h3" && a.Addr().Is4()
}

// wrongCountry: the gateway is abroad, yet the sites see where we are.
func wrongCountry(seen, home string, g gateway) bool {
	return seen != "" && seen == home && seen != g.country
}

type second struct {
	opts      options
	src       netip.Addr
	state     *tunState
	t         *kernelTunnel
	last      string // country that worked
	quickRest time.Time
	hooked    bool
	dev       string
}

func runSecond(ctx context.Context, opts options, src netip.Addr, t *kernelTunnel, state *tunState) {
	s := &second{opts: opts, src: src, t: t, state: state, dev: opts.tunDev}
	defer t.drop()
	pause := secondFailMin
	var upSince time.Time
	waiting := false
	for ctx.Err() == nil {
		first, up := firstTunnel(opts.viaState)
		if !up {
			upSince = time.Time{}
			if !waiting {
				tunLog("waiting for the first tunnel")
				waiting = true
			}
			s.say("waiting", nil, "")
			if !sleepCtx(ctx, secondPoll) {
				return
			}
			continue
		}
		waiting = false
		if upSince.IsZero() {
			upSince = time.Now()
		}
		if first.Country == "" && time.Since(upSince) < secondHomeWait {
			s.say("waiting", nil, "")
			if !sleepCtx(ctx, secondPoll) {
				return
			}
			continue
		}
		sess, err := s.open(ctx, first)
		if ctx.Err() != nil {
			if sess != nil {
				sess.close()
			}
			return
		}
		if err != nil {
			tunLog("no way out: %v", err)
			s.say("noexit", nil, err.Error())
			if !sleepCtx(ctx, pause) {
				return
			}
			pause = min(pause*2, secondFailMax)
			continue
		}
		pause = secondFailMin
		err = s.keep(ctx, sess, first.Country)
		t.drop()
		if ctx.Err() == nil {
			tunLog("way out through %s lost: %v", sess.gate.country, err)
			s.say("connecting", sess, err.Error())
		}
		if !sleepCtx(ctx, tunBackoffMin) {
			return
		}
	}
}

func (s *second) say(state string, v *viaSession, why string) {
	if state == "connecting" && s.hooked {
		state = "reconnecting"
	}
	s.state.write(func(tunStateJSON) tunStateJSON {
		n := tunStateJSON{State: state, Error: why}
		if v != nil {
			n.Gateway = v.gate.country
			if state == "connected" {
				n.Mode = v.mode
			}
		}
		return n
	})
}

// open tries the gateways: first the quick way, then the slow one.
func (s *second) open(ctx context.Context, first tunStateJSON) (*viaSession, error) {
	order, err := gatewayOrder(s.opts.gateway, s.last, first.Country)
	if err != nil {
		return nil, err
	}
	peer, canQuick := quickPeer(first)
	if !canQuick {
		peer = netip.MustParseAddrPort(secondSlowPeer)
	}
	s.say("connecting", nil, "")
	ready, answered, err := aliveGateways(ctx, s.opts.viaLink, order, peer)
	if err != nil {
		return nil, err
	}
	if answered {
		tunLog("we are in %s, gateways that answer: %s", orUnknown(first.Country), countries(ready))
	} else {
		tunLog("we are in %s, no gateway answered the probe, trying all the same: %s", orUnknown(first.Country), countries(ready))
	}

	var why error
	moveFailed := false
	try := func(g gateway, quick bool) *viaSession {
		name := modeSlow
		if quick {
			name = modeQuick
		}
		s.say("connecting", &viaSession{gate: g}, "")
		v, err := s.dial(ctx, first, g, peer, quick)
		if err != nil {
			why = fmt.Errorf("%s, %s way: %w", g.country, name, err)
			tunLog("%v", why)
			moveFailed = moveFailed || quick && (errors.Is(err, errNotMoved) || errors.Is(err, errOwnCountry))
			return nil
		}
		return v
	}
	mode := s.opts.exitMode
	if mode != modeSlow {
		switch {
		case !canQuick:
			why = errors.New("the quick way needs the first tunnel on HTTP/3 over IPv4")
			tunLog("%v", why)
		case mode != modeQuick && time.Now().Before(s.quickRest):
			tunLog("the quick way did not work here a while ago, taking the slow one")
		default:
			tries := ready
			if mode != modeQuick && len(tries) > secondQuickMax {
				tries = tries[:secondQuickMax]
			}
			for _, g := range tries {
				if v := try(g, true); v != nil || ctx.Err() != nil {
					return v, ctx.Err()
				}
			}
			if _, up := firstTunnel(s.opts.viaState); !up {
				return nil, errors.New("the first tunnel is gone")
			}
			// A gateway that is down says nothing about the quick way.
			if moveFailed {
				s.quickRest = time.Now().Add(secondQuickRest)
			}
		}
	}
	if mode != modeQuick {
		for _, g := range ready {
			if v := try(g, false); v != nil || ctx.Err() != nil {
				return v, ctx.Err()
			}
		}
	}
	return nil, why
}

// dial connects and looks at the country before the interface gets to use it.
func (s *second) dial(ctx context.Context, first tunStateJSON, g gateway, peer netip.AddrPort, quick bool) (*viaSession, error) {
	sni := first.SNI
	if sni == "" {
		sni = masqueDefaultSNI
	}
	cfg, err := masqueAcct.tlsConfigFor(sni)
	if err != nil {
		return nil, err
	}
	var sink atomic.Pointer[func([]byte) error]
	nothing := func([]byte) error { return nil }
	sink.Store(&nothing)
	v, err := dialVia(ctx, cfg, s.opts.viaLink, g, peer, quick, s.src, func(p []byte) error { return (*sink.Load())(p) })
	if err != nil {
		return nil, err
	}
	seen, ok := askInside(ctx, v, s.src, &sink)
	switch {
	case !ok:
		err = errors.New("connected, but sites do not answer")
	case wrongCountry(seen.Country, first.Country, g):
		err = errOwnCountry
	}
	if err != nil {
		v.close()
		return nil, err
	}
	if err := setLink(s.dev, v.mtu); err != nil {
		tunLog("%v", err)
	}
	toDev := func(p []byte) error {
		if _, err := s.t.dev.Write(p); err != nil {
			return fmt.Errorf("write to TUN: %w", err)
		}
		return nil
	}
	sink.Store(&toDev)
	s.t.mu.Lock()
	s.t.cur = v.masqueSession
	s.t.mu.Unlock()
	s.last = g.country
	tunLog("Connected through %s, %s way, MTU %d, sites see %s", g.country, v.mode, v.mtu, orUnknown(seen.Country))
	s.say("connected", v, "")
	s.state.setExit(ctx, seen)
	if !s.hooked {
		s.hooked = true
		if err := runTunHook(s.opts.hook, s.dev, v.mtu, g.country); err != nil {
			tunLog("hook failed: %v", err)
		}
	}
	return v, nil
}

// keep watches the connection and the country until either is lost.
func (s *second) keep(ctx context.Context, v *viaSession, home string) error {
	connCtx, done := context.WithCancelCause(ctx)
	defer done(nil)
	go func() {
		client := exitClient(s.dev)
		for sleepCtx(connCtx, secondLook) {
			e, ok := askExit(connCtx, client)
			if !ok || connCtx.Err() != nil {
				continue
			}
			s.state.setExit(connCtx, e)
			// We may be elsewhere ourselves by now.
			if first, up := firstTunnel(s.opts.viaState); up && first.Country != "" {
				home = first.Country
			}
			if wrongCountry(e.Country, home, v.gate) {
				done(errOwnCountry)
				return
			}
		}
	}()
	err := v.live.watch(connCtx, liveInterval, probeWait)
	if cause := context.Cause(connCtx); errors.Is(cause, errOwnCountry) {
		return cause
	}
	return err
}

// askInside asks what the sites see on a userspace stack of its own: the
// router's traffic must not go out before the answer is there.
func askInside(ctx context.Context, v *viaSession, src netip.Addr, sink *atomic.Pointer[func([]byte) error]) (tunExit, bool) {
	dev, stack, err := newIPStack([]netip.Addr{src}, v.mtu)
	if err != nil {
		return tunExit{}, false
	}
	defer dev.Close()
	in := func(p []byte) error { _, _ = dev.Write([][]byte{p}, 0); return nil }
	sink.Store(&in)
	defer func() { out := func([]byte) error { return nil }; sink.Store(&out) }()
	go func() {
		buf := make([]byte, tunReadBuf)
		sizes := []int{0}
		for {
			if _, err := dev.Read([][]byte{buf}, sizes, 0); err != nil {
				return
			}
			_, _ = v.conn.WritePacket(buf[:sizes[0]])
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, secondCheck)
	defer cancel()
	client := &http.Client{Timeout: exitTimeout, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return stack.tnet.DialContext(ctx, "tcp", addr)
		}}}
	return askExit(ctx, client)
}

func orUnknown(country string) string {
	if country == "" {
		return "an unknown country"
	}
	return country
}

func checkSecondOpts(o options) error {
	if o.gateway != gatewayAuto {
		if _, err := gatewayOrder(o.gateway, "", ""); err != nil {
			return fmt.Errorf("-gateway: %w, want auto or one of %s", err, countries(gateways))
		}
	}
	if o.exitMode != gatewayAuto && o.exitMode != modeQuick && o.exitMode != modeSlow {
		return fmt.Errorf("-exit-mode %q: want %s", o.exitMode, strings.Join([]string{gatewayAuto, modeQuick, modeSlow}, ", "))
	}
	if o.viaState == "" {
		return errors.New("-via needs -via-state")
	}
	return nil
}
