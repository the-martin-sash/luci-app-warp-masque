package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseTrace(t *testing.T) {
	e, ok := parseTrace("fl=1\nh=1.1.1.1\nip=104.28.1.2\nts=1.0\ncolo=HEL\nloc=FI\r\nwarp=on\n")
	if !ok || e != (tunExit{"104.28.1.2", "FI", "HEL"}) {
		t.Errorf("got %+v, %v", e, ok)
	}
	if e, ok := parseTrace("ip=104.28.1.2\nloc=XX\n"); !ok || e.Country != "" {
		t.Errorf("unknown country: %+v, %v", e, ok)
	}
	if _, ok := parseTrace("<html>blocked</html>"); ok {
		t.Error("a page passes for a trace")
	}
}

func TestAskExitTakesTheSecondServer(t *testing.T) {
	bad := httptest.NewServer(http.NotFoundHandler())
	defer bad.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ip=104.28.1.2\nloc=GB\ncolo=LHR\n"))
	}))
	defer good.Close()
	old := exitURLs
	defer func() { exitURLs = old }()
	exitURLs = []string{bad.URL, good.URL}
	if e, ok := askExit(context.Background(), http.DefaultClient); !ok || e.Country != "GB" {
		t.Errorf("got %+v, %v", e, ok)
	}
	exitURLs = []string{bad.URL}
	if _, ok := askExit(context.Background(), http.DefaultClient); ok {
		t.Error("an error page passes for an answer")
	}
}
