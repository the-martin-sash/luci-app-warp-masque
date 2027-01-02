package main

// MASQUE fork: the gateways abroad for the second interface. Cloudflare gives a
// device an address of the country it connects from, so the connection is made
// from inside the first tunnel through a public NAT64 gateway: for Cloudflare
// the device is where the gateway is. The gateway sees only encrypted packets
// between two addresses of Cloudflare. The same list and order as in WM; the
// idea is Aether's (github.com/CluvexStudio/Aether).

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	mrand "math/rand/v2"
	"net/netip"
	"strings"
	"time"
)

type gateway struct {
	country string
	prefix  netip.Addr // the first 96 bits
}

// See nat64.xyz. In December 2026 Finland and Britain carried 35 to 55 Mbit/s,
// the Netherlands 3 to 14.
var gateways = []gateway{
	{"FI", netip.MustParseAddr("2a01:4f9:c010:3f02:64::")},
	{"GB", netip.MustParseAddr("2a00:1098:2c::5:0:0")},
	{"NL", netip.MustParseAddr("2a00:1098:2b::1:0:0")},
	{"DE", netip.MustParseAddr("2a01:4f8:c2c:123f:64::")},
	{"DE", netip.MustParseAddr("2001:67c:2960:6464::")},
	{"US", netip.MustParseAddr("2602:fc59:11:64::")},
	{"US", netip.MustParseAddr("2602:fc59:b0:64::")},
}

const (
	gatewayAuto = "auto"
	gatewayWait = 2500 * time.Millisecond
	// Long enough for QUIC servers to answer at all.
	gatewayProbeSize = 1200
)

// embed puts an IPv4 address behind the gateway's prefix.
func (g gateway) embed(ip netip.Addr) netip.Addr {
	b := g.prefix.As16()
	v4 := ip.As4()
	copy(b[12:], v4[:])
	return netip.AddrFrom16(b)
}

// gatewayOrder lists the gateways of one country, or for "auto" all of them but
// our own country's: the one that worked last first.
func gatewayOrder(want, last, home string) ([]gateway, error) {
	var first, rest []gateway
	for _, g := range gateways {
		switch {
		case want != gatewayAuto && g.country != want:
		case want == gatewayAuto && g.country == home:
		case g.country == last:
			first = append(first, g)
		default:
			rest = append(rest, g)
		}
	}
	out := append(first, rest...)
	if len(out) == 0 {
		return nil, fmt.Errorf("no gateway for %q", want)
	}
	return out, nil
}

// versionProbe is a QUIC packet of a version that does not exist: a server has
// to answer it with the versions it knows, without a handshake.
func versionProbe() []byte {
	p := make([]byte, gatewayProbeSize)
	_, _ = rand.Read(p)
	p[0] = 0xc0
	binary.BigEndian.PutUint32(p[1:], 0x1a2a3a4a)
	p[5], p[14] = 8, 8 // lengths of the two connection IDs
	return p
}

// aliveGateways asks Cloudflare through all of them at once. Nobody answering
// says little, so then all are returned.
func aliveGateways(ctx context.Context, linkPath string, list []gateway, target netip.AddrPort) ([]gateway, bool, error) {
	l, err := dialLink(linkPath, randomLinkPort())
	if err != nil {
		return nil, false, err
	}
	defer l.Close()
	stop := context.AfterFunc(ctx, l.Close)
	defer stop()
	round := func() error {
		for _, g := range list {
			if err := l.send(netip.AddrPortFrom(g.embed(target.Addr()), target.Port()), versionProbe()); err != nil {
				return err
			}
		}
		return nil
	}
	if err := round(); err != nil {
		return nil, false, err
	}
	// Apart, so that one bad moment does not take all the questions.
	for _, after := range []time.Duration{500 * time.Millisecond, 1200 * time.Millisecond} {
		again := time.AfterFunc(after, func() { _ = round() })
		defer again.Stop()
	}
	_ = l.c.SetReadDeadline(time.Now().Add(gatewayWait))
	up := map[netip.Addr]bool{}
	for len(up) < len(list) {
		b, from, err := l.recv()
		if err != nil {
			break
		}
		// version 0 is the answer "I know others"
		if len(b) > 5 && b[0]&0x80 != 0 && binary.BigEndian.Uint32(b[1:]) == 0 {
			up[from.Addr()] = true
		}
	}
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	var out []gateway
	for _, g := range list {
		if up[g.embed(target.Addr())] {
			out = append(out, g)
		}
	}
	if len(out) == 0 {
		return list, false, nil
	}
	return out, true, nil
}

func countries(list []gateway) string {
	var out []string
	for _, g := range list {
		out = append(out, g.country)
	}
	return strings.Join(out, ", ")
}

func randomLinkPort() uint16 {
	return uint16(linkPortMin + mrand.IntN(linkPortMax-linkPortMin+1))
}
