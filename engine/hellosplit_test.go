package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type writeLog struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (w *writeLog) Write(b []byte) (int, error) {
	w.mu.Lock()
	w.writes = append(w.writes, append([]byte(nil), b...))
	w.mu.Unlock()
	return w.Conn.Write(b)
}

// A real TLS server has to understand both cuts, and the name must not be whole
// in any packet. The httptest certificate is issued for example.com.
func TestSplitHelloHandshake(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	for _, mode := range []helloCut{cutRecords, cutSegments} {
		var seen *writeLog
		dial := splitDial(func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
			seen = &writeLog{Conn: c}
			return seen, err
		}, "example.com", mode)
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}}
		resp, err := client.Get("https://example.com/")
		if err != nil {
			t.Errorf("%s: %v", mode, err)
			continue
		}
		resp.Body.Close()
		seen.mu.Lock()
		if len(seen.writes) < 3 || seen.writes[0][0] != tlsRecordHandshake {
			t.Fatalf("%s: %d writes", mode, len(seen.writes))
		}
		if second := seen.writes[1][0] == tlsRecordHandshake; second != (mode == cutRecords) {
			t.Errorf("%s: the second part starts with %#x", mode, seen.writes[1][0])
		}
		for i, w := range seen.writes {
			if bytes.Contains(w, []byte("example.com")) {
				t.Errorf("%s: packet %d holds the whole name", mode, i)
			}
		}
		seen.mu.Unlock()
	}
}

func TestCutHelloOdd(t *testing.T) {
	for _, b := range [][]byte{nil, {0x16}, []byte("GET / HTTP/1.1\r\n"), {0x16, 3, 1, 0, 9, 1}, {0x16, 3, 1, 0, 1, 1}} {
		if got := cutHello(b, "example.com", cutRecords); len(got) != 1 || !bytes.Equal(got[0], b) {
			t.Errorf("% x was cut into %d parts", b, len(got))
		}
	}
	// No name inside: the middle of the record; what follows it is kept.
	b := []byte{0x16, 3, 1, 0, 4, 1, 2, 3, 4, 0x17}
	got := cutHello(b, "example.com", cutRecords)
	want := [][]byte{{0x16, 3, 1, 0, 2, 1, 2}, {0x16, 3, 1, 0, 2, 3, 4, 0x17}}
	if len(got) != 2 || !bytes.Equal(got[0], want[0]) || !bytes.Equal(got[1], want[1]) {
		t.Errorf("cut = % x", got)
	}
}
