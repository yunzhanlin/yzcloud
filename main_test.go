package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	f := filepath.Join(t.TempDir(), "test.json")
	for _, v := range []struct {
		url   string
		valid bool
	}{{"https://example.org/entry/", true}, {"http://127.0.0.1:8000", true}, {"http://example.org", false}, {"https://other@host", false}, {"https://host?param=1", false}, {"http://127.0.0.1@host", false}} {
		b := fmt.Sprintf(`[{"name":"demo","url":%q,"token":%q}]`, v.url, strings.Repeat("a", 64))
		if err := os.WriteFile(f, []byte(b), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := readHosts(f)
		if (err == nil) != v.valid {
			t.Fatal(v.url)
		}
	}
}
func TestProbe(t *testing.T) {
	c := client()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected redirect") }))
	defer second.Close()
	key := strings.Repeat("b", 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+key {
			t.Error("missing agent authorization")
		}
		now := time.Now()
		switch strings.Split(r.URL.Path, "/")[1] {
		case "redirect":
			http.Redirect(w, r, second.URL, 302)
			return
		case "revoked":
			w.WriteHeader(401)
			return
		case "stale":
			now = now.Add(-time.Hour)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"version":"app-modules-1","time":%q,"health":{"sampled_at":%q,"cpu_cores":4,"cpu_percent":95,"cpu_available":true,"memory_available":true,"memory_percent":0,"disk_percent_available":true,"disk_percent":50}}`, now.Format(time.RFC3339), now.Format(time.RFC3339))
	}))
	defer srv.Close()
	for p, want := range map[string]string{"redirect": "offline", "revoked": "denied", "stale": "invalid", "current": "warning"} {
		r := poll(c, host{URL: srv.URL + "/" + p, Token: key, Warn: 90})
		if r.State != want || (r.Metrics != nil) != (want == "warning") {
			t.Fatal(p, r.State)
		}
	}
}
