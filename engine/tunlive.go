package main

// MASQUE fork: is data still getting through a CONNECT-IP connection? A finished
// handshake does not say so (a filtered network completes it and then passes
// nothing), and over HTTP/2 a dead TCP connection goes unnoticed until the
// kernel gives up on it, many minutes later. So a quiet connection is asked a
// real question: a DNS query to Cloudflare's resolver, written into the tunnel
// next to the traffic of the interface and taken out of it again on the way back.

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// Reserved port: masquerading picks ports from 600 up for clients that use
	// 512 and higher, so nothing on the network is likely to share this one.
	probePort     = 211
	probeName     = "cloudflare.com"
	probeTries    = 3
	probeWait     = 2 * time.Second
	liveInterval  = 20 * time.Second
	probeTTL      = 64
	ipv4HeaderLen = 20
	udpHeaderLen  = 8
	protoUDP      = 17
	dnsPort       = 53
)

var errTunnelSilent = errors.New("no answer through the tunnel")

var probeServers = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1")}

// packetConn is the part of connectip.Conn the tunnel works with.
type packetConn interface {
	ReadPacket(b []byte, allowAny bool) (int, error)
	WritePacket(b []byte) (icmp []byte, err error)
}

// liveConn reads one connection and knows whether anything arrives over it.
type liveConn struct {
	conn packetConn
	src  netip.Addr
	// arrived holds at most one token: something came in since it was drained.
	arrived chan struct{}
	replies chan uint16 // IDs of the probes answered
	nextID  atomic.Uint32
	lost    chan error
}

// newLiveConn starts reading. Packets go to deliver, answers to the probes do
// not: nobody on this side asked for them.
func newLiveConn(conn packetConn, src netip.Addr, deliver func([]byte) error) *liveConn {
	l := &liveConn{conn: conn, src: src, arrived: make(chan struct{}, 1), replies: make(chan uint16, 16), lost: make(chan error, 1)}
	go func() {
		buf := make([]byte, tunReadBuf)
		for {
			n, err := conn.ReadPacket(buf, true)
			if err != nil {
				l.lost <- err
				return
			}
			select {
			case l.arrived <- struct{}{}:
			default:
			}
			if isProbeReply(buf[:n], src) {
				if id, ok := probeReplyID(buf[:n]); ok {
					select {
					case l.replies <- id:
					default:
					}
				}
				continue
			}
			if err := deliver(buf[:n]); err != nil {
				l.lost <- err
				return
			}
		}
	}()
	return l
}

func (l *liveConn) drain() {
	select {
	case <-l.arrived:
	default:
	}
}

// answers sends up to probeTries queries and reports whether anything at all
// came in: a packet of the user's own traffic proves the same thing.
func (l *liveConn) answers(ctx context.Context, wait time.Duration) bool {
	l.drain()
	for i := range probeTries {
		pkt := probePacket(l.src, probeServers[i%len(probeServers)], uint16(i+1))
		// Over HTTP/2 a write to a dead connection blocks once its buffers are
		// full, which is one of the cases this is here to notice.
		go func() { _, _ = l.conn.WritePacket(pkt) }()
		t := time.NewTimer(wait)
		select {
		case <-l.arrived:
			t.Stop()
			return true
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return false
		}
	}
	return false
}

// asks sends a question until this very one is answered: after a connection has
// moved to another line, a late answer over the old one proves nothing.
func (l *liveConn) asks(ctx context.Context, limit time.Duration) bool {
	id := uint16(0x1000 + l.nextID.Add(1)%0x1000)
	end := time.NewTimer(limit)
	defer end.Stop()
	again := time.NewTicker(300 * time.Millisecond)
	defer again.Stop()
	for i := 0; ; i++ {
		pkt := probePacket(l.src, probeServers[i%len(probeServers)], id)
		go func() { _, _ = l.conn.WritePacket(pkt) }()
	wait:
		for {
			select {
			case got := <-l.replies:
				if got == id {
					return true
				}
			case <-again.C:
				break wait
			case <-end.C:
				return false
			case <-ctx.Done():
				return false
			}
		}
	}
}

// fits returns the largest size from most down to least that the connection
// takes whole, 0 for none.
func (l *liveConn) fits(most, least int) int {
	for size := most; size >= least; size -= 4 {
		icmp, err := l.conn.WritePacket(padded(probePacket(l.src, probeServers[0], 1), size))
		if err != nil {
			return 0
		}
		if len(icmp) == 0 {
			return size
		}
	}
	return 0
}

// padded makes an IPv4 packet larger. Its UDP part keeps its own length, so the
// bytes behind it are of no meaning to the receiver.
func padded(p []byte, size int) []byte {
	if len(p) < size {
		p = append(p, make([]byte, size-len(p))...)
	}
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:], onesComplement(p[:ipv4HeaderLen], 0))
	return p
}

func probeReplyID(p []byte) (uint16, bool) {
	at := int(p[0]&0x0f)*4 + udpHeaderLen
	if len(p) < at+2 {
		return 0, false
	}
	return binary.BigEndian.Uint16(p[at:]), true
}

// watch returns when the connection is over: closed, silent, or ctx is done.
// A connection with traffic coming in is never probed.
func (l *liveConn) watch(ctx context.Context, every, wait time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-l.lost:
			return err
		case <-t.C:
		}
		select {
		case <-l.arrived:
			continue
		default:
		}
		if l.answers(ctx, wait) {
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case err := <-l.lost:
			return err
		default:
			return errTunnelSilent
		}
	}
}

// probePacket is an IPv4 packet with a DNS query for the A records of probeName.
func probePacket(src, dst netip.Addr, id uint16) []byte {
	dns := make([]byte, 12, 48)
	binary.BigEndian.PutUint16(dns[0:], id)
	dns[2] = 1 // recursion desired
	dns[5] = 1 // one question
	for _, label := range strings.Split(probeName, ".") {
		dns = append(dns, byte(len(label)))
		dns = append(dns, label...)
	}
	dns = append(dns, 0, 0, 1, 0, 1) // end of the name, type A, class IN

	p := make([]byte, ipv4HeaderLen+udpHeaderLen, ipv4HeaderLen+udpHeaderLen+len(dns))
	p = append(p, dns...)
	s, d := src.As4(), dst.As4()
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8], p[9] = probeTTL, protoUDP
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[10:], onesComplement(p[:ipv4HeaderLen], 0))

	udp := p[ipv4HeaderLen:]
	binary.BigEndian.PutUint16(udp[0:], probePort)
	binary.BigEndian.PutUint16(udp[2:], dnsPort)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	pseudo := uint32(protoUDP) + uint32(len(udp))
	for _, a := range [][4]byte{s, d} {
		pseudo += uint32(binary.BigEndian.Uint16(a[0:])) + uint32(binary.BigEndian.Uint16(a[2:]))
	}
	sum := onesComplement(udp, pseudo)
	if sum == 0 {
		sum = 0xffff // zero means "no checksum" in UDP
	}
	binary.BigEndian.PutUint16(udp[6:], sum)
	return p
}

func onesComplement(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func isProbeReply(p []byte, src netip.Addr) bool {
	if len(p) < ipv4HeaderLen || p[0]>>4 != 4 || p[9] != protoUDP {
		return false
	}
	ihl := int(p[0]&0x0f) * 4
	if ihl < ipv4HeaderLen || len(p) < ihl+udpHeaderLen {
		return false
	}
	from := netip.AddrFrom4([4]byte(p[12:16]))
	return netip.AddrFrom4([4]byte(p[16:20])) == src &&
		(from == probeServers[0] || from == probeServers[1]) &&
		binary.BigEndian.Uint16(p[ihl:]) == dnsPort &&
		binary.BigEndian.Uint16(p[ihl+2:]) == probePort
}
