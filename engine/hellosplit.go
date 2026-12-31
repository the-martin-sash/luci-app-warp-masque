package main

import (
	"bytes"
	"context"
	"net"
	"time"
)

// MASQUE fork: the first TLS packet cut in two, in the middle of the site name.
// A filter that looks for the name in one packet does not find it; Cloudflare
// puts the parts together. The same two ways as in WM.
type helloCut int

const (
	cutRecords  helloCut = iota // two TLS records, each in a TCP segment of its own
	cutSegments                 // one TLS record in two TCP segments
)

func (c helloCut) String() string {
	if c == cutRecords {
		return "split hello, records"
	}
	return "split hello, segments"
}

const (
	// Long enough for the parts not to be sent as one segment.
	helloCutPause = 60 * time.Millisecond

	tlsRecordHeader    = 5
	tlsRecordHandshake = 0x16
)

// splitDial cuts the first TLS record that a connection to host sends.
func splitDial(dial apiDialFunc, host string, mode helloCut) apiDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &splitConn{Conn: c, host: host, mode: mode}, nil
	}
}

type splitConn struct {
	net.Conn
	host string
	mode helloCut
	sent bool // crypto/tls does not write from two goroutines before the handshake ends
}

func (c *splitConn) Write(b []byte) (int, error) {
	if c.sent {
		return c.Conn.Write(b)
	}
	c.sent = true
	for i, part := range cutHello(b, c.host, c.mode) {
		if i > 0 {
			time.Sleep(helloCutPause)
		}
		if _, err := c.Conn.Write(part); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

// cutHello returns b whole when it is not a TLS handshake record.
func cutHello(b []byte, host string, mode helloCut) [][]byte {
	if len(b) < tlsRecordHeader || b[0] != tlsRecordHandshake {
		return [][]byte{b}
	}
	size := int(b[3])<<8 | int(b[4])
	end := tlsRecordHeader + size
	if size < 2 || len(b) < end {
		return [][]byte{b}
	}
	pos := tlsRecordHeader + size/2
	if at := bytes.Index(b[tlsRecordHeader:end], []byte(host)); at >= 0 {
		pos = tlsRecordHeader + at + len(host)/2
	}
	if mode == cutSegments {
		return [][]byte{b[:pos], b[pos:]}
	}
	record := func(body []byte) []byte {
		return append([]byte{b[0], b[1], b[2], byte(len(body) >> 8), byte(len(body))}, body...)
	}
	// Whatever follows the record goes with its second half.
	return [][]byte{record(b[tlsRecordHeader:pos]), append(record(b[pos:end]), b[end:]...)}
}
