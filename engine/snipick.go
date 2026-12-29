package main

// MASQUE fork: -sni-auto. Finds the SNI a scan should use before the scan: a few
// names, each tried on a few endpoints with real data through the tunnel.

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"
)

type sniScore struct {
	sni            string
	working, total int
}

// sniOrder: the user's own name first, then the names known to pass where
// Cloudflare's own is filtered, then Cloudflare's.
func sniOrder(typed string) []string {
	var out []string
	seen := map[string]bool{"": true}
	for _, s := range append(append([]string{typed}, russianSNIs...), masqueDefaultSNI) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sniTargets(h2 bool) []string {
	if h2 {
		return []string{"162.159.198.2:443", "162.159.199.2:443"}
	}
	return []string{"162.159.198.1:443", "162.159.199.1:443", "162.159.198.2:443",
		"162.159.198.1:8443", "162.159.199.1:8443", "162.159.199.2:8443"}
}

// pickSNI returns the name that worked on most targets, the earlier one on a
// tie, and stops at the first that works well enough. try is one check.
func pickSNI(ctx context.Context, names, targets []string, try func(ctx context.Context, sni, endpoint string) bool, report func(done, total int)) (sniScore, []sniScore) {
	var best sniScore
	var all []sniScore
	done, total := 0, len(names)*len(targets)
	report(done, total)
	for _, name := range names {
		if ctx.Err() != nil {
			break
		}
		score := sniScore{sni: name, total: len(targets)}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, ep := range targets {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ok := try(ctx, name, ep)
				mu.Lock()
				defer mu.Unlock()
				if ok {
					score.working++
				}
				done++
				report(done, total)
			}()
		}
		wg.Wait()
		all = append(all, score)
		if score.working > best.working {
			best = score
		}
		if score.working*100 >= score.total*defaultSNIThreshold {
			break
		}
	}
	return best, all
}

// chooseSNI sets masqueSNI for the scan. When no name works the given one stays:
// the scan itself then says that nothing answers.
func chooseSNI(ctx context.Context, h2 bool, timeout time.Duration, pw *progressWriter) {
	typed := masqueSNI
	if typed == masqueDefaultSNI {
		typed = ""
	}
	src, err := netip.ParseAddr(masqueAcct.IPv4)
	if err != nil {
		return
	}
	given := masqueSNI
	best, all := pickSNI(ctx, sniOrder(typed), sniTargets(h2), func(ctx context.Context, sni, ep string) bool {
		cfg, err := masqueAcct.tlsConfigFor(sni)
		if err != nil {
			return false
		}
		s, err := dialMasque(ctx, cfg, tunWay{endpoint: ep, h2: h2, sni: sni}, timeout, src, func([]byte) error { return nil })
		if err != nil {
			return false
		}
		s.close()
		return true
	}, func(done, total int) { pw.set("sni", done, total) })
	for _, s := range all {
		fmt.Fprintf(os.Stderr, "SNI %s: %d of %d endpoints work\n", s.sni, s.working, s.total)
	}
	if best.working == 0 {
		fmt.Fprintf(os.Stderr, "no SNI works, scanning with %s\n", given)
		return
	}
	masqueSNI = best.sni
	fmt.Fprintf(os.Stderr, "scanning with SNI %s\n", best.sni)
}
