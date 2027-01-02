package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

var linkSrc = netip.MustParseAddr("2606:4700:110::2")

// startLink is a first tunnel whose far end is the function handed over.
func startLink(t *testing.T, far func(p []byte)) (*linkServer, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "link.sock")
	s, err := newLinkServer(path, linkSrc, far)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, path
}

func TestLink(t *testing.T) {
	seen := make(chan []byte, 8)
	s, path := startLink(t, func(p []byte) { seen <- append([]byte(nil), p...) })
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("socket: %v %v", st, err)
	}
	c, err := dialLink(path, 250)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	to := netip.MustParseAddrPort("[2a01:4f9:c010:3f02:64::1]:443")
	if err := c.send(to, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	p := <-seen
	from, port, ok := udp6(p)
	if !ok || from != 250 || port != 443 || netip.AddrFrom16([16]byte(p[24:40])) != to.Addr() {
		t.Fatalf("packet %x", p)
	}
	// The checksum over the packet with its own checksum in it comes out as zero.
	pseudo := uint32(protoUDP) + uint32(len(p)-ipv6HeaderLen)
	for i := 8; i < ipv6HeaderLen; i += 2 {
		pseudo += uint32(p[i])<<8 | uint32(p[i+1])
	}
	if sum := onesComplement(p[ipv6HeaderLen:], pseudo); sum != 0 {
		t.Errorf("checksum off by %x", sum)
	}

	// Nothing but our own ports goes in, nothing but answers to them is taken out.
	c.src = netip.AddrPortFrom(c.src.Addr(), 5000)
	_ = c.send(to, []byte("other port"))
	c.src = netip.AddrPortFrom(netip.MustParseAddr("2001:db8::1"), 250)
	_ = c.send(to, []byte("other address"))
	c.src = netip.AddrPortFrom(linkSrc, 250)
	_ = c.send(to, []byte("last"))
	if p := <-seen; !bytes.HasSuffix(p, []byte("last")) {
		t.Errorf("a foreign packet got in: %q", p[48:])
	}
	if s.take(packet6(to, netip.AddrPortFrom(linkSrc, 5000), []byte("x"))) {
		t.Error("took a packet of the router's own")
	}
	if s.take([]byte{0x45, 0, 0, 20}) {
		t.Error("took an IPv4 packet")
	}
	if !s.take(packet6(to, netip.AddrPortFrom(linkSrc, 250), []byte("answer"))) {
		t.Fatal("did not take the answer")
	}
	if b, who, err := c.recv(); err != nil || string(b) != "answer" || who != to {
		t.Errorf("recv: %q %v %v", b, who, err)
	}

	// The last client wins, and one that does not read holds nobody up.
	d, err := dialLink(path, 251)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 * linkQueue {
			s.take(packet6(to, netip.AddrPortFrom(linkSrc, 251), make([]byte, 1200)))
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a client that does not read blocks the first tunnel")
	}
	if _, _, err := c.recv(); err == nil {
		t.Error("the first client is still connected")
	}
}

func TestGateways(t *testing.T) {
	if got := gateways[0].embed(netip.MustParseAddr("162.159.198.1")); got != netip.MustParseAddr("2a01:4f9:c010:3f02:64::a29f:c601") {
		t.Errorf("FI: %v", got)
	}
	if got := gateways[1].embed(netip.MustParseAddr("162.159.198.1")); got != netip.MustParseAddr("2a00:1098:2c::5:a29f:c601") {
		t.Errorf("GB: %v", got)
	}
	for _, c := range []struct{ want, last, home, out string }{
		{"auto", "", "", "FI, GB, NL, DE, DE, US, US"},
		{"auto", "", "FI", "GB, NL, DE, DE, US, US"},
		{"auto", "NL", "FI", "NL, GB, DE, DE, US, US"},
		{"auto", "FI", "FI", "GB, NL, DE, DE, US, US"},
		{"DE", "NL", "FI", "DE, DE"},
		{"FI", "", "FI", "FI"}, // asked for by name: theirs to decide
	} {
		list, err := gatewayOrder(c.want, c.last, c.home)
		if err != nil || countries(list) != c.out {
			t.Errorf("%+v: %s %v", c, countries(list), err)
		}
	}
	if _, err := gatewayOrder("XX", "", ""); err == nil {
		t.Error("no error for an unknown country")
	}
	if !wrongCountry("RU", "RU", gateways[0]) || wrongCountry("FI", "RU", gateways[0]) || wrongCountry("FI", "FI", gateways[0]) || wrongCountry("", "", gateways[0]) {
		t.Error("wrongCountry")
	}
}

func TestAliveGateways(t *testing.T) {
	target := netip.MustParseAddrPort("162.159.198.1:443")
	var s *linkServer
	s, path := startLink(t, func(p []byte) {
		from, _, _ := udp6(p)
		who := netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[24:40])), 443)
		if len(p) < ipv6HeaderLen+udpHeaderLen+1200 {
			t.Errorf("probe of %d bytes", len(p))
		}
		if who.Addr() == gateways[2].embed(target.Addr()) {
			s.take(packet6(who, netip.AddrPortFrom(linkSrc, from), []byte{0x80, 0, 0, 0, 0, 1, 2, 3}))
		}
	})
	got, answered, err := aliveGateways(t.Context(), path, gateways, target)
	if err != nil || !answered || countries(got) != "NL" {
		t.Errorf("%s %v %v", countries(got), answered, err)
	}
	got, answered, err = aliveGateways(t.Context(), path, gateways[:2], target)
	if err != nil || answered || len(got) != 2 {
		t.Errorf("nobody: %s %v %v", countries(got), answered, err)
	}
}

// A QUIC connection begins through the gateway, moves to our own line and lives
// on, more than once; the server sees the new address.
func TestViaConnMoves(t *testing.T) {
	srvTLS := testTLS(t)
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	l, err := quic.Listen(srv, srvTLS, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	peer := srv.LocalAddr().(*net.UDPAddr).AddrPort()

	// The gateway: a NAT between the link and the server.
	gate, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	ports := make(chan uint16, 1)
	var port uint16
	var largest atomic.Int64
	s, path := startLink(t, func(p []byte) {
		from, to, _ := udp6(p)
		if to != peer.Port() || netip.AddrFrom16([16]byte(p[24:40])) != gateways[0].embed(peer.Addr()) {
			t.Errorf("sent to %x", p[24:40])
		}
		largest.Store(max(largest.Load(), int64(len(p))))
		if port != from {
			port = from
			ports <- from
		}
		_, _ = gate.Write(p[ipv6HeaderLen+udpHeaderLen:])
	})
	go func() {
		from := <-ports
		buf := make([]byte, 2048)
		for {
			n, err := gate.Read(buf)
			if err != nil {
				return
			}
			s.take(packet6(netip.AddrPortFrom(gateways[0].embed(peer.Addr()), peer.Port()), netip.AddrPortFrom(linkSrc, from), buf[:n]))
		}
	}()

	remote := make(chan net.Addr, 16)
	go func() {
		conn, err := l.Accept(context.Background())
		if err != nil {
			return
		}
		st, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		buf := make([]byte, 4)
		for {
			if _, err := io.ReadFull(st, buf); err != nil {
				return
			}
			remote <- conn.RemoteAddr()
			_, _ = st.Write(buf)
		}
	}()

	c, err := newViaConn(path, gateways[0], peer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tr := &quic.Transport{Conn: c, ConnectionIDLength: 20}
	conn, err := tr.Dial(t.Context(), c.peer, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"x"}}, &quic.Config{InitialPacketSize: viaFirstPacket})
	if err != nil {
		t.Fatal(err)
	}
	st, err := conn.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	echo := func() net.Addr {
		t.Helper()
		_ = st.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := st.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 4)
		if _, err := io.ReadFull(st, b); err != nil || string(b) != "ping" {
			t.Fatalf("echo %q %v", b, err)
		}
		return <-remote
	}
	if a := echo(); a.String() != gate.LocalAddr().String() {
		t.Errorf("before the move the server sees %v, the gateway is %v", a, gate.LocalAddr())
	}
	for i := range 2 {
		if err := c.move(); err != nil {
			t.Fatal(err)
		}
		want := c.direct.Load().LocalAddr().(*net.UDPAddr).Port
		ok := false
		for range 20 {
			if ok = echo().(*net.UDPAddr).Port == want; ok {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !ok {
			t.Errorf("move %d: the server does not see the new port", i+1)
		}
	}
	if largest.Load() > 1280 {
		t.Errorf("a packet of %d bytes went into the first tunnel", largest.Load())
	}
	_ = conn.CloseWithError(0, "")
	ended := make(chan struct{})
	go func() { _ = tr.Close(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("closing hangs")
	}
}

func testTLS(t *testing.T) *tls.Config {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"x"}}
}

// narrowConn takes packets up to a size, like a connection through a gateway.
type narrowConn struct {
	*fakeConn
	most int
}

func (c narrowConn) WritePacket(p []byte) ([]byte, error) {
	if len(p) > c.most {
		return []byte("too large"), nil
	}
	return c.fakeConn.WritePacket(p)
}

func TestLiveConnAsksAndFits(t *testing.T) {
	src := netip.MustParseAddr("172.16.0.2")
	l := newLiveConn(narrowConn{newFakeConn(dnsAnswer), 1150}, src, func([]byte) error { return nil })
	if !l.asks(t.Context(), time.Second) || !l.asks(t.Context(), time.Second) {
		t.Error("no answer")
	}
	if got := l.fits(viaSlowMax, viaSlowMin); got > 1150 || got < 1146 {
		t.Errorf("fits %d", got)
	}
	if got := l.fits(viaQuickMTU, viaQuickMTU); got != 0 {
		t.Errorf("1280 fits: %d", got)
	}
	silent := newLiveConn(newFakeConn(silence), src, func([]byte) error { return nil })
	if silent.asks(t.Context(), 400*time.Millisecond) {
		t.Error("an answer out of nowhere")
	}
}

func TestSecondWaits(t *testing.T) {
	dir := t.TempDir()
	first, own := filepath.Join(dir, "first.json"), filepath.Join(dir, "own.json")
	state := &tunState{path: own}
	opts := options{viaLink: filepath.Join(dir, "none.sock"), viaState: first, gateway: "GB", exitMode: gatewayAuto, tunDev: "x"}
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() {
		runSecond(ctx, opts, netip.MustParseAddr("172.16.0.2"), &kernelTunnel{}, state)
		close(ended)
	}()
	want := func(st string) tunStateJSON {
		t.Helper()
		var s tunStateJSON
		for range 100 {
			b, _ := os.ReadFile(own)
			if s = (tunStateJSON{}); json.Unmarshal(b, &s) == nil && s.State == st {
				return s
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("state %+v, want %s", s, st)
		return s
	}
	want("waiting")
	if err := os.WriteFile(first, []byte(`{"state":"connected","endpoint":"162.159.198.1:443","transport":"h3","country":"FI"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := want("noexit"); s.Error == "" {
		t.Error("no reason given")
	}
	cancel()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Error("does not end")
	}
}

func TestSecondOptions(t *testing.T) {
	good := options{viaLink: "l", viaState: "s", gateway: "FI", exitMode: modeSlow}
	if err := checkSecondOpts(good); err != nil {
		t.Error(err)
	}
	for _, change := range []func(*options){
		func(o *options) { o.gateway = "RU" }, func(o *options) { o.exitMode = "fast" }, func(o *options) { o.viaState = "" },
	} {
		bad := good
		change(&bad)
		if checkSecondOpts(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	h3 := tunStateJSON{Endpoint: "162.159.198.2:500", Transport: "h3"}
	if a, ok := quickPeer(h3); !ok || a.Port() != 500 {
		t.Error("quickPeer h3")
	}
	for _, s := range []tunStateJSON{{Endpoint: "162.159.198.2:443", Transport: "h2"}, {Endpoint: "[2606:4700:103::1]:443", Transport: "h3"}, {}} {
		if _, ok := quickPeer(s); ok {
			t.Errorf("quick over %+v", s)
		}
	}
}
