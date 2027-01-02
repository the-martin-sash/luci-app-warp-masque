package main

// MASQUE fork: a side door into a running tunnel. The second interface makes its
// connection from inside the first one, and it does so through this socket
// rather than through the router's network: no address, route or firewall rule
// of the first interface is needed for it, and none is changed.
//
// On the socket every packet is a whole IPv6 packet behind its length (two
// bytes). The first frame from the server is the tunnel's own IPv6 address.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

const (
	// Like probePort: masquerading does not use these for anyone else.
	linkPortMin = 212
	linkPortMax = 311

	linkQueue        = 512
	linkWriteTimeout = 2 * time.Second
	ipv6HeaderLen    = 40
	linkMaxFrame     = 2048
)

func writeFrame(w io.Writer, p []byte) error {
	b := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(b, uint16(len(p)))
	copy(b[2:], p)
	_, err := w.Write(b)
	return err
}

func readFrame(r io.Reader, buf []byte) (int, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n > len(buf) {
		return 0, errors.New("link: frame too long")
	}
	_, err := io.ReadFull(r, buf[:n])
	return n, err
}

// linkServer belongs to the first tunnel. One client at a time, the last one.
type linkServer struct {
	l      net.Listener
	src    netip.Addr
	inject func([]byte)

	mu  sync.Mutex
	out chan []byte
	cur net.Conn
}

func newLinkServer(path string, src netip.Addr, inject func([]byte)) (*linkServer, error) {
	if !src.Is6() {
		return nil, errors.New("the account has no IPv6 address")
	}
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	s := &linkServer{l: l, src: src, inject: inject}
	go s.accept()
	return s, nil
}

func (s *linkServer) accept() {
	for {
		c, err := s.l.Accept()
		if err != nil {
			return
		}
		out := make(chan []byte, linkQueue)
		addr := s.src.As16()
		out <- addr[:]
		s.mu.Lock()
		if s.cur != nil {
			s.cur.Close()
		}
		s.cur, s.out = c, out
		s.mu.Unlock()
		done := make(chan struct{})
		go func() {
			defer c.Close()
			for {
				select {
				case p := <-out:
					_ = c.SetWriteDeadline(time.Now().Add(linkWriteTimeout))
					if writeFrame(c, p) != nil {
						return
					}
				case <-done:
					return
				}
			}
		}()
		go func() {
			defer close(done)
			r := bufio.NewReaderSize(c, 64<<10)
			buf := make([]byte, linkMaxFrame)
			for {
				n, err := readFrame(r, buf)
				if err != nil {
					return
				}
				if port, _, ok := udp6(buf[:n]); ok && linkPort(port) && netip.AddrFrom16([16]byte(buf[8:24])) == s.src {
					s.inject(buf[:n])
				}
			}
		}()
	}
}

// take keeps a packet that answers the client. It never waits: the first
// tunnel's own traffic goes through the same reader.
func (s *linkServer) take(p []byte) bool {
	_, port, ok := udp6(p)
	if !ok || !linkPort(port) || netip.AddrFrom16([16]byte(p[24:40])) != s.src {
		return false
	}
	s.mu.Lock()
	out := s.out
	s.mu.Unlock()
	if out != nil {
		select {
		case out <- append([]byte(nil), p...):
		default:
		}
	}
	return true
}

func (s *linkServer) Close() {
	s.l.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil {
		s.cur.Close()
	}
}

func linkPort(p uint16) bool { return p >= linkPortMin && p <= linkPortMax }

// udp6 returns the ports of an IPv6 UDP packet without extension headers.
func udp6(p []byte) (from, to uint16, ok bool) {
	if len(p) < ipv6HeaderLen+udpHeaderLen || p[0]>>4 != 6 || p[6] != protoUDP {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(p[ipv6HeaderLen:]), binary.BigEndian.Uint16(p[ipv6HeaderLen+2:]), true
}

func packet6(src, dst netip.AddrPort, payload []byte) []byte {
	p := make([]byte, ipv6HeaderLen+udpHeaderLen+len(payload))
	udp := p[ipv6HeaderLen:]
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(udp)))
	p[6], p[7] = protoUDP, probeTTL
	s, d := src.Addr().As16(), dst.Addr().As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	binary.BigEndian.PutUint16(udp[0:], src.Port())
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[udpHeaderLen:], payload)
	pseudo := uint32(protoUDP) + uint32(len(udp))
	for i := 8; i < ipv6HeaderLen; i += 2 {
		pseudo += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	sum := onesComplement(udp, pseudo)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], sum)
	return p
}

// linkClient sends and receives UDP inside the first tunnel.
type linkClient struct {
	c    net.Conn
	r    *bufio.Reader
	src  netip.AddrPort
	wmu  sync.Mutex
	rbuf []byte
}

func dialLink(path string, port uint16) (*linkClient, error) {
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("the first tunnel does not listen: %w", err)
	}
	l := &linkClient{c: c, r: bufio.NewReaderSize(c, 64<<10), rbuf: make([]byte, linkMaxFrame)}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := readFrame(l.r, l.rbuf)
	if err != nil || n != 16 {
		c.Close()
		return nil, fmt.Errorf("the first tunnel does not answer: %v", err)
	}
	_ = c.SetReadDeadline(time.Time{})
	l.src = netip.AddrPortFrom(netip.AddrFrom16([16]byte(l.rbuf[:16])), port)
	return l, nil
}

func (l *linkClient) send(to netip.AddrPort, payload []byte) error {
	p := packet6(l.src, to, payload)
	l.wmu.Lock()
	defer l.wmu.Unlock()
	_ = l.c.SetWriteDeadline(time.Now().Add(linkWriteTimeout))
	return writeFrame(l.c, p)
}

// recv returns the next payload for our port and who sent it. One reader only.
func (l *linkClient) recv() ([]byte, netip.AddrPort, error) {
	for {
		n, err := readFrame(l.r, l.rbuf)
		if err != nil {
			return nil, netip.AddrPort{}, err
		}
		p := l.rbuf[:n]
		if from, to, ok := udp6(p); ok && to == l.src.Port() {
			return p[ipv6HeaderLen+udpHeaderLen:], netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[8:24])), from), nil
		}
	}
}

func (l *linkClient) Close() { l.c.Close() }
