package fetch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kyomufs/proxprobe/internal/sources"
)

func TestAllFetchesThroughProxy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct"))
	}))
	defer target.Close()

	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.RequestURI)
		_, _ = w.Write([]byte("via-proxy"))
	}))
	defer proxy.Close()

	res := All(context.Background(), []sources.Source{{
		URL:   target.URL + "/sub",
		Proxy: proxy.URL,
	}}, Options{Attempts: 1})

	if len(res) != 1 || res[0].Err != nil {
		t.Fatalf("fetch failed: %+v", res)
	}
	if body := strings.TrimSpace(string(res[0].Body)); body != "via-proxy" {
		t.Errorf("body = %q, want the proxy answer", body)
	}
	if len(seen) != 1 || !strings.HasSuffix(seen[0], "/sub") {
		t.Errorf("proxy saw %v, want one /sub request", seen)
	}
}

func TestAllFallsBackToDirectWhenProxyIsDead(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct"))
	}))
	defer target.Close()

	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	dead.Close() // порт закрыт: отказ мгновенный, как у погашенного ядра

	res := All(context.Background(), []sources.Source{{
		URL:   target.URL,
		Proxy: dead.URL,
	}}, Options{Attempts: 1})

	if len(res) != 1 || res[0].Err != nil {
		t.Fatalf("fetch failed: %+v", res)
	}
	if body := strings.TrimSpace(string(res[0].Body)); body != "direct" {
		t.Errorf("body = %q, want the direct answer", body)
	}
}
