package main

// MASQUE fork: which address and country the sites see behind the interface.

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	exitTimeout = 7 * time.Second
	// netifd gives the interface its address only after the hook.
	exitFirst = 3 * time.Second
	exitRetry = 10 * time.Second
	exitEvery = 10 * time.Minute
)

// By address: the router's own DNS may answer with podkop's made-up addresses.
var exitURLs = []string{"https://1.1.1.1/cdn-cgi/trace", "https://1.0.0.1/cdn-cgi/trace"}

type tunExit struct{ IP, Country, Node string }

func parseTrace(text string) (e tunExit, ok bool) {
	for _, line := range strings.Split(text, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "ip":
			e.IP = v
		case "loc":
			// XX: Cloudflare does not know
			if len(v) == 2 && v != "XX" {
				e.Country = v
			}
		case "colo":
			e.Node = v
		}
	}
	return e, e.IP != ""
}

func askExit(ctx context.Context, client *http.Client) (tunExit, bool) {
	for _, u := range exitURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		if e, ok := parseTrace(string(body)); ok {
			return e, true
		}
	}
	return tunExit{}, false
}

// watchExit asks until ctx, the life of one connection, is over. No answer keeps
// the last known exit: whether the tunnel works is decided elsewhere.
func watchExit(ctx context.Context, client *http.Client, found func(tunExit)) {
	wait := exitFirst
	for sleepCtx(ctx, wait) {
		wait = exitRetry
		if e, ok := askExit(ctx, client); ok && ctx.Err() == nil {
			found(e)
			wait = exitEvery
		}
	}
}
