package main

// MASQUE fork: what the tunnel tries, in which order, and what it reports about
// it. The configured endpoints come first; the spare ways cover a network that
// blocks QUIC, one port or one name.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

// Tried by -sni-auto and by the spare ways. Large Russian shops: networks that
// drop Cloudflare's own name let these through (measured in WM and Trames).
var russianSNIs = []string{"ozon.ru", "wb.ru"}

type tunWay struct {
	endpoint string
	h2       bool
	sni      string
	spare    bool // not in the interface's settings
}

func (w tunWay) transport() string {
	if w.h2 {
		return "h2"
	}
	return "h3"
}

func (w tunWay) mode() string {
	if w.h2 {
		return "HTTP/2"
	}
	return "HTTP/3"
}

func (w tunWay) String() string {
	return fmt.Sprintf("%s over %s (SNI %s)", w.endpoint, w.mode(), w.sni)
}

// tunWays: HTTP/3 on 443, HTTP/3 on 8443, HTTP/2 on 443 with the configured
// name, then the same on the other network with another name. Over HTTP/2 only
// the .2 addresses take MASQUE.
func tunWays(endpoints []string, h2 bool, sni string, fallback bool) []tunWay {
	var out []tunWay
	seen := map[tunWay]bool{}
	add := func(w tunWay) {
		key := w
		key.spare = false
		if !seen[key] {
			seen[key] = true
			out = append(out, w)
		}
	}
	for _, ep := range endpoints {
		add(tunWay{ep, h2, sni, false})
	}
	if !fallback {
		return out
	}
	other := masqueDefaultSNI
	if sni == masqueDefaultSNI {
		other = russianSNIs[0]
	}
	for _, w := range []tunWay{
		{"162.159.198.1:443", false, sni, true},
		{"162.159.198.1:8443", false, sni, true},
		{"162.159.198.2:443", true, sni, true},
		{"162.159.199.1:443", false, other, true},
		{"162.159.199.1:8443", false, other, true},
		{"162.159.199.2:443", true, other, true},
	} {
		add(w)
	}
	return out
}

// tunState is the file behind the status on the LuCI page. netifd keeps the
// interface up through every reconnect, so its own "up" says nothing about
// whether data gets through right now.
type tunState struct {
	path string
	mu   sync.Mutex
	cur  tunStateJSON
}

type tunStateJSON struct {
	State     string `json:"state"` // connecting, connected, reconnecting
	Endpoint  string `json:"endpoint"`
	Transport string `json:"transport"`
	SNI       string `json:"sni"`
	Kex       string `json:"kex,omitempty"`
	Spare     bool   `json:"spare"`
	ExitIP    string `json:"exit_ip,omitempty"`
	Country   string `json:"country,omitempty"`
	Node      string `json:"node,omitempty"`
	// The second interface only.
	Mode    string `json:"mode,omitempty"`    // quick or slow
	Gateway string `json:"gateway,omitempty"` // its country
	Error   string `json:"error,omitempty"`
}

func (s *tunState) set(state string, w tunWay, kex string) {
	s.write(func(tunStateJSON) tunStateJSON {
		return tunStateJSON{State: state, Endpoint: w.endpoint, Transport: w.transport(), SNI: w.sni, Kex: kex, Spare: w.spare}
	})
}

// setExit adds what the sites see. ctx is the connection it was asked through.
func (s *tunState) setExit(ctx context.Context, e tunExit) {
	s.write(func(c tunStateJSON) tunStateJSON {
		if ctx.Err() == nil {
			c.ExitIP, c.Country, c.Node = e.IP, e.Country, e.Node
		}
		return c
	})
}

func (s *tunState) write(change func(tunStateJSON) tunStateJSON) {
	if s.path == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := change(s.cur)
	if next == s.cur {
		return
	}
	b, err := json.Marshal(next)
	if err != nil {
		return
	}
	tmp := s.path + ".tmp"
	if os.WriteFile(tmp, append(b, '\n'), 0o644) == nil && os.Rename(tmp, s.path) == nil {
		s.cur = next
	}
}

func (s *tunState) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != "" {
		_ = os.Remove(s.path)
	}
}
