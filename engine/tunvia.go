package main

// MASQUE fork: one connection of the second interface. It is made through a
// gateway abroad, inside the first tunnel. Then either the same QUIC connection
// goes on from a socket on our own line, as it does when a phone gets another
// address, and keeps the country it was made in (quick), or it stays where it
// is and all the traffic goes through the gateway (slow). Taken over from WM
// (tools/usque/patch/wm_via.go.api).

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

const (
	// What a UDP packet over IPv6 may hold in the first tunnel, whose MTU is 1280.
	viaMaxPacket   = 1280 - ipv6HeaderLen - udpHeaderLen
	viaFirstPacket = 1200
	viaHandshake   = 7 * time.Second
	viaAnswer      = 2500 * time.Millisecond
	// Each from another port, which may lead to another server of Cloudflare.
	viaMoves   = 6
	viaMoved   = 1100 * time.Millisecond
	viaGrow    = 4 * time.Second
	viaSockBuf = 7 << 20

	viaQuickMTU = 1280
	viaSlowMax  = 1200
	viaSlowMin  = 1100

	modeQuick = "quick"
	modeSlow  = "slow"
)

// The gateway worked, our own line did not take the connection over.
var errNotMoved = errors.New("did not move to our own line")

// viaConn is a UDP socket whose packets go through the first tunnel and, after
// move, straight to the peer. QUIC sees one socket and one peer all the time.
type viaConn struct {
	peer   *net.UDPAddr
	gate   netip.AddrPort
	link   *linkClient
	dummy  *net.UDPConn // what quic-go sets options on before the move
	mu     sync.Mutex
	direct atomic.Pointer[net.UDPConn]
	held   [][]byte
	stop   atomic.Bool
}

func newViaConn(linkPath string, g gateway, peer netip.AddrPort) (*viaConn, error) {
	l, err := dialLink(linkPath, randomLinkPort())
	if err != nil {
		return nil, err
	}
	dummy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		l.Close()
		return nil, err
	}
	return &viaConn{peer: net.UDPAddrFromAddrPort(peer), gate: netip.AddrPortFrom(g.embed(peer.Addr()), peer.Port()), link: l, dummy: dummy}, nil
}

func (c *viaConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if d := c.direct.Load(); d != nil {
		return d.WriteToUDP(b, c.peer)
	}
	if len(b) > viaMaxPacket {
		// QUIC is looking for a larger packet size; that is a question to our
		// own line, so it waits for the move. Without a move it stays unanswered.
		c.mu.Lock()
		if len(c.held) < 8 {
			c.held = append(c.held, append([]byte(nil), b...))
		}
		c.mu.Unlock()
		return len(b), nil
	}
	if err := c.link.send(c.gate, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *viaConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		if c.stop.Load() {
			return 0, nil, os.ErrDeadlineExceeded
		}
		if d := c.direct.Load(); d != nil {
			n, from, err := d.ReadFromUDPAddrPort(b)
			if err != nil {
				if c.stop.Load() {
					return 0, nil, os.ErrDeadlineExceeded
				}
				if c.direct.Load() != d {
					continue // moved once more
				}
				return n, nil, err
			}
			if int(from.Port()) == c.peer.Port && c.peer.IP.Equal(from.Addr().Unmap().AsSlice()) {
				return n, c.peer, nil
			}
			continue
		}
		p, from, err := c.link.recv()
		if c.direct.Load() != nil || c.stop.Load() {
			continue
		}
		if err != nil {
			return 0, nil, err
		}
		if from == c.gate {
			return copy(b, p), c.peer, nil
		}
	}
}

// move goes on from a new socket on our own line; the link is not used any more.
func (c *viaConn) move() error {
	d, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return err
	}
	_ = d.SetReadBuffer(viaSockBuf)
	_ = d.SetWriteBuffer(viaSockBuf)
	setProbeMTU(d)
	if old := c.direct.Swap(d); old != nil {
		_ = old.Close()
	} else {
		c.link.Close()
	}
	c.mu.Lock()
	held := c.held
	c.held = nil
	c.mu.Unlock()
	for _, b := range held {
		_, _ = d.WriteToUDP(b, c.peer)
	}
	return nil
}

func (c *viaConn) Close() error {
	c.stop.Store(true)
	c.link.Close()
	_ = c.dummy.Close()
	if d := c.direct.Load(); d != nil {
		_ = d.Close()
	}
	return nil
}

func (c *viaConn) LocalAddr() net.Addr { return c.dummy.LocalAddr() }

// Only what quic-go needs to end its reading.
func (c *viaConn) SetReadDeadline(t time.Time) error {
	c.stop.Store(!t.IsZero())
	if d := c.direct.Load(); d != nil {
		return d.SetReadDeadline(t)
	}
	return c.link.c.SetReadDeadline(t)
}
func (c *viaConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *viaConn) SetWriteDeadline(time.Time) error { return nil }

// quic-go looks for a larger packet size only on a socket it can set "do not
// fragment" on.
func (c *viaConn) SyscallConn() (syscall.RawConn, error) { return c.dummy.SyscallConn() }

// viaSession is a masqueSession that knows how it came about.
type viaSession struct {
	*masqueSession
	mode string
	gate gateway
	mtu  int
}

// dialVia makes the connection; deliver gets the packets that come in.
func dialVia(ctx context.Context, tlsCfg *tls.Config, linkPath string, g gateway, peer netip.AddrPort, quick bool, src netip.Addr, deliver func([]byte) error) (_ *viaSession, err error) {
	c, err := newViaConn(linkPath, g, peer)
	if err != nil {
		return nil, err
	}
	// without ConnectionIDLength the backend now and then ends the connection
	qtr := &quic.Transport{Conn: c, ConnectionIDLength: 20}
	tr := &http3.Transport{EnableDatagrams: true, AdditionalSettings: map[uint64]uint64{0x276: 1}, DisableCompression: true}
	connCtx, cancel := context.WithCancel(ctx)
	var conn *quic.Conn
	var ipConn *connectip.Conn
	closeAll := func() {
		cancel()
		if ipConn != nil {
			_ = ipConn.Close()
		}
		_ = tr.Close()
		if conn != nil {
			_ = conn.CloseWithError(0, "tunnel closed")
		}
		_ = qtr.Close()
		_ = c.Close()
	}
	defer func() {
		if err != nil {
			closeAll()
		}
	}()

	cfg := &quic.Config{EnableDatagrams: true, KeepAlivePeriod: tunKeepalive,
		HandshakeIdleTimeout: viaHandshake, MaxIdleTimeout: tunIdleTimeout, InitialPacketSize: viaFirstPacket}
	if !quick {
		cfg.InitialPacketSize, cfg.DisablePathMTUDiscovery = viaMaxPacket, true
	}
	limited, done := context.WithTimeout(connCtx, viaHandshake)
	defer done()
	if conn, err = qtr.Dial(limited, c.peer, tlsCfg, cfg); err != nil {
		return nil, fmt.Errorf("no handshake through the gateway: %w", err)
	}
	// A deadline in the context would end the session as well, later on.
	slow := time.AfterFunc(viaHandshake, func() { _ = conn.CloseWithError(0, "too slow") })
	var rsp *http.Response
	ipConn, rsp, err = connectip.Dial(connCtx, tr.NewClientConn(conn), uritemplate.MustNew(masqueConnectURI), "cf-connect-ip",
		http.Header{"User-Agent": []string{""}}, true)
	if !slow.Stop() && err == nil {
		err = errors.New("too slow")
	}
	if err != nil {
		return nil, fmt.Errorf("no tunnel through the gateway: %w", err)
	}
	if rsp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Cloudflare answers %s", rsp.Status)
	}

	live := newLiveConn(ipConn, src, deliver)
	s := &viaSession{masqueSession: &masqueSession{conn: ipConn, live: live, close: closeAll}, mode: modeSlow, gate: g}
	if !live.asks(ctx, viaAnswer) {
		return nil, errors.New("the gateway does not carry the tunnel")
	}
	if !quick {
		if s.mtu = live.fits(viaSlowMax, viaSlowMin); s.mtu == 0 {
			return nil, errors.New("the packets of the tunnel do not fit through the gateway")
		}
		return s, nil
	}
	moved := false
	for i := 0; i < viaMoves && !moved; i++ {
		if err = c.move(); err != nil {
			return nil, err
		}
		moved = live.asks(ctx, viaMoved)
	}
	if !moved {
		return nil, errNotMoved
	}
	// The tunnel's packets need larger ones than the gateway takes: QUIC finds
	// the size itself, but only while something is sent.
	for end := time.Now().Add(viaGrow); live.fits(viaQuickMTU, viaQuickMTU) == 0; {
		if time.Now().After(end) {
			return nil, fmt.Errorf("%w: large packets do not get through", errNotMoved)
		}
		_ = live.asks(ctx, 100*time.Millisecond)
	}
	s.mode, s.mtu = modeQuick, viaQuickMTU
	return s, nil
}
