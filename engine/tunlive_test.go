package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var testSrc = netip.MustParseAddr("172.16.0.2")

// fakeConn is a tunnel whose far end is a function of the packet sent.
type fakeConn struct {
	in     chan []byte
	closed chan struct{}
	reply  func(p []byte) []byte
	writes atomic.Int32
}

func newFakeConn(reply func(p []byte) []byte) *fakeConn {
	return &fakeConn{in: make(chan []byte, 16), closed: make(chan struct{}), reply: reply}
}

func (f *fakeConn) ReadPacket(b []byte, _ bool) (int, error) {
	select {
	case p := <-f.in:
		return copy(b, p), nil
	case <-f.closed:
		return 0, errors.New("closed")
	}
}

func (f *fakeConn) WritePacket(p []byte) ([]byte, error) {
	f.writes.Add(1)
	if r := f.reply(p); r != nil {
		f.in <- r
	}
	return nil, nil
}

// dnsAnswer turns a probe around: addresses and ports swapped.
func dnsAnswer(p []byte) []byte {
	r := append([]byte(nil), p...)
	copy(r[12:16], p[16:20])
	copy(r[16:20], p[12:16])
	copy(r[20:22], p[22:24])
	copy(r[22:24], p[20:22])
	return r
}

func silence([]byte) []byte { return nil }

func TestProbePacket(t *testing.T) {
	p := probePacket(testSrc, probeServers[0], 7)
	if int(binary.BigEndian.Uint16(p[2:])) != len(p) || p[8] <= 1 {
		t.Fatalf("bad IPv4 header % x", p[:20])
	}
	if onesComplement(p[:20], 0) != 0 {
		t.Error("IPv4 checksum does not add up")
	}
	pseudo := uint32(17) + uint32(len(p)-20)
	for i := 12; i < 20; i += 2 {
		pseudo += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	if onesComplement(p[20:], pseudo) != 0 {
		t.Error("UDP checksum does not add up")
	}
	if !strings.Contains(string(p), "\ncloudflare\x03com\x00") {
		t.Errorf("no question in % x", p[28:])
	}
	if isProbeReply(p, testSrc) {
		t.Error("the query itself passes for an answer")
	}
	r := dnsAnswer(p)
	if !isProbeReply(r, testSrc) {
		t.Error("the answer is not recognised")
	}
	binary.BigEndian.PutUint16(r[22:], 40000)
	if isProbeReply(r, testSrc) {
		t.Error("the user's own DNS answer would be swallowed")
	}
	for n := range 30 {
		isProbeReply(p[:n], testSrc) // must not panic on a short packet
	}
}

func TestLiveConnKeepsProbeAnswersToItself(t *testing.T) {
	f := newFakeConn(dnsAnswer)
	defer close(f.closed)
	got := make(chan int, 4)
	l := newLiveConn(f, testSrc, func(p []byte) error { got <- len(p); return nil })
	if !l.answers(context.Background(), time.Second) {
		t.Fatal("an answering tunnel counts as silent")
	}
	f.in <- make([]byte, 99)
	if n := <-got; n != 99 {
		t.Errorf("delivered %d bytes first, want the user's packet of 99", n)
	}
}

func TestLiveConnNoticesSilence(t *testing.T) {
	f := newFakeConn(silence)
	defer close(f.closed)
	l := newLiveConn(f, testSrc, func([]byte) error { return nil })
	if l.answers(context.Background(), 5*time.Millisecond) {
		t.Error("a silent tunnel counts as working")
	}
	if err := l.watch(context.Background(), 5*time.Millisecond, 5*time.Millisecond); !errors.Is(err, errTunnelSilent) {
		t.Errorf("watch = %v, want %v", err, errTunnelSilent)
	}
}

// A dead HTTP/2 connection blocks the writer; the check must end regardless.
func TestLiveConnBlockedWrites(t *testing.T) {
	block := make(chan struct{})
	f := newFakeConn(func([]byte) []byte { <-block; return nil })
	defer close(f.closed)
	defer close(block)
	l := newLiveConn(f, testSrc, func([]byte) error { return nil })
	done := make(chan bool, 1)
	go func() { done <- l.answers(context.Background(), 5*time.Millisecond) }()
	select {
	case ok := <-done:
		if ok {
			t.Error("a blocked tunnel counts as working")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the check hangs with the writer")
	}
}

func TestLiveConnTrafficNeedsNoProbe(t *testing.T) {
	f := newFakeConn(silence)
	l := newLiveConn(f, testSrc, func([]byte) error { return nil })
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				close(f.closed)
				return
			case <-time.After(2 * time.Millisecond):
				f.in <- make([]byte, 60)
			}
		}
	}()
	go func() { time.Sleep(300 * time.Millisecond); close(stop) }()
	err := l.watch(context.Background(), 50*time.Millisecond, 20*time.Millisecond)
	if err == nil || errors.Is(err, errTunnelSilent) {
		t.Errorf("watch = %v, want the read error", err)
	}
	if n := f.writes.Load(); n != 0 {
		t.Errorf("%d probes sent over a busy tunnel", n)
	}
}

func TestTunWays(t *testing.T) {
	plain := tunWays([]string{"162.159.199.2:500", "162.159.198.1:443"}, false, masqueDefaultSNI, false)
	if len(plain) != 2 || plain[0].endpoint != "162.159.199.2:500" || plain[0].spare {
		t.Fatalf("without fallback: %v", plain)
	}
	ways := tunWays([]string{"162.159.199.2:500", "162.159.198.1:443"}, false, masqueDefaultSNI, true)
	want := []string{
		"162.159.199.2:500 h3 " + masqueDefaultSNI, "162.159.198.1:443 h3 " + masqueDefaultSNI,
		"162.159.198.1:8443 h3 " + masqueDefaultSNI, "162.159.198.2:443 h2 " + masqueDefaultSNI,
		"162.159.199.1:443 h3 ozon.ru", "162.159.199.1:8443 h3 ozon.ru", "162.159.199.2:443 h2 ozon.ru",
	}
	if len(ways) != len(want) {
		t.Fatalf("got %d ways, want %d: %v", len(ways), len(want), ways)
	}
	for i, w := range ways {
		if got := w.endpoint + " " + w.transport() + " " + w.sni; got != want[i] || w.spare != (i >= 2) {
			t.Errorf("way %d = %s spare=%v, want %s", i, got, w.spare, want[i])
		}
	}
	for _, w := range tunWays(nil, true, "wb.ru", true) {
		if w.h2 && strings.HasSuffix(w.endpoint, ".1:443") {
			t.Errorf("%s: .1 does not take MASQUE over HTTP/2", w)
		}
		if w.sni == "ozon.ru" {
			t.Errorf("%s: want the default name as the other one", w)
		}
	}
}

func TestTunState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := &tunState{path: path}
	s.set("connected", tunWay{"162.159.198.2:443", true, "ozon.ru", true}, "P-256")
	b, err := os.ReadFile(path)
	want := `{"state":"connected","endpoint":"162.159.198.2:443","transport":"h2","sni":"ozon.ru","kex":"P-256","spare":true}` + "\n"
	if err != nil || string(b) != want {
		t.Errorf("state = %s, %v; want %s", b, err, want)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.setExit(ctx, tunExit{"104.28.1.2", "FI", "HEL"})
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), `"exit_ip":"104.28.1.2","country":"FI","node":"HEL"`) {
		t.Errorf("no exit in %s", b)
	}
	cancel()
	s.set("reconnecting", tunWay{endpoint: "162.159.198.2:443"}, "")
	s.setExit(ctx, tunExit{"104.28.1.2", "FI", "HEL"}) // late, from the connection before
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "exit_ip") {
		t.Errorf("the exit outlives its connection: %s", b)
	}
	s.clear()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("the state outlives the tunnel")
	}
	(&tunState{}).set("connected", tunWay{}, "") // no -state: nothing to write
}

func TestPickSNI(t *testing.T) {
	targets := []string{"a", "b", "c", "d"}
	run := func(works map[string]int) (string, int, []sniScore) {
		var last atomic.Int32
		best, all := pickSNI(context.Background(), []string{"one", "two", "three"}, targets,
			func(_ context.Context, sni, ep string) bool { return strings.Index("abcd", ep) < works[sni] },
			func(done, _ int) { last.Store(int32(done)) })
		return best.sni, int(last.Load()), all
	}
	if sni, _, all := run(map[string]int{"one": 3, "two": 4}); sni != "one" || len(all) != 1 {
		t.Errorf("good enough at once: got %s after %d names", sni, len(all))
	}
	if sni, done, _ := run(map[string]int{"one": 1, "two": 2, "three": 2}); sni != "two" || done != 12 {
		t.Errorf("got %s after %d checks, want two after 12", sni, done)
	}
	if sni, _, _ := run(nil); sni != "" {
		t.Errorf("nothing works, got %q", sni)
	}
	if got := strings.Join(sniOrder("my.ru"), ","); got != "my.ru,ozon.ru,wb.ru,"+masqueDefaultSNI {
		t.Errorf("order %s", got)
	}
	if got := strings.Join(sniOrder(""), ","); got != "ozon.ru,wb.ru,"+masqueDefaultSNI {
		t.Errorf("order without a typed name %s", got)
	}
}
