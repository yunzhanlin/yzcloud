package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestSelectedInspection(t *testing.T) {
	calls := make(chan string, 10)
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- r.URL.Path
		<-gate
		w.WriteHeader(401)
	}))
	defer srv.Close()
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	defer release()
	old := time.Now().Add(-time.Minute)
	d := &dashboard{client: client(), key: "session", address: "127.0.0.1:42", hosts: []host{{Name: "a", URL: srv.URL + "/a"}, {Name: "b", URL: srv.URL + "/b"}}, snap: snapshot{Updated: old, Rows: []result{{Name: "a", State: "ok"}, {Name: "b", State: "ok"}}}}
	check := func(payload string, want int) {
		r := httptest.NewRequest("POST", "http://"+d.address+"/api/inspect", strings.NewReader(payload))
		r.Header.Set("Authorization", "Bearer session")
		r.Header.Set("Origin", "http://"+d.address)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	for _, v := range []string{`{"Names":["x"],"Revision":0}`, `{"Names":["a","a"],"Revision":0}`, `{"Names":["a"]}`, `{"Names":["a"],"Revision":0,"url":"https://example.org"}`} {
		check(v, 400)
	}
	check(`{"Names":["a"],"Revision":1}`, 409)
	const one = `{"Names":["b"],"Revision":0}`
	check(one, 202)
	select {
	case path := <-calls:
		if path != "/b/api/platform/agent" {
			t.Fatal(path)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no call")
	}
	check(one, 409)
	release()
	for i := 0; i < 200; i++ {
		d.mu.Lock()
		done := !d.snap.Running
		d.mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	check(one, 429)
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.snap
	if s.Running || !s.Updated.Equal(old) || s.Rows[0].State != "ok" || s.Rows[1].State != "denied" || len(calls) != 0 || len(s.Events) != 1 || s.Inspection.Completed != 1 || len(s.Inspection.Results) != 1 || s.Inspection.Finished == nil {
		t.Fatal("unexpected selection or receipt")
	}
}

func TestActivityLimit(t *testing.T) {
	d := new(dashboard)
	d.logActivity("old", "手动巡检", "ok", "")
	for range 200 {
		d.logActivity("new", "手动巡检", "warning", "")
	}
	if len(d.snap.Activities) != 200 || d.snap.Activities[0].Name != "new" || len(d.snap.Events) != 0 {
		t.Fatal("incorrect activity retention")
	}
}

func TestTerminalScope(t *testing.T) {
	h := host{Name: "one", URL: "https://one.invalid", TerminalSSH: "site-alpha"}
	id := terminalID(h)
	c, e := terminalCommand([]host{h}, id)
	if e != nil || c.Args[len(c.Args)-1] != "site-alpha" || c.Args[len(c.Args)-2] != "--" {
		t.Fatal("invalid terminal destination")
	}
	h.URL = "https://two.invalid"
	if _, e = terminalCommand([]host{h}, id); e == nil {
		t.Fatal("stale entry")
	}
	for _, bad := range []string{"", "-oForwardAgent=yes", "one two", "site\nother"} {
		h.TerminalSSH = bad
		if _, e = terminalCommand([]host{h}, terminalID(h)); e == nil {
			t.Fatal("unsafe alias")
		}
	}
}

func TestFleetHistory(t *testing.T) {
	var s snapshot
	now := time.Now()
	yes := true
	zero := 0.0
	total, free := uint64(100), uint64(5)
	m := metrics{CPU: &zero, RAM: &zero, Disk: &zero, CPUOK: &yes, RAMOK: &yes, DiskOK: &yes, SwapTotal: &total, SwapFree: &free}
	r := result{Name: "a", Warn: 90}
	evaluate(&r, m)
	if r.State != "warning" || *r.Metrics.Swap != 95 {
		t.Fatal(r)
	}
	for i := 125; i >= 0; i-- {
		r.Metrics.Sampled = now.Add(-time.Duration(i) * time.Second)
		s.recordSample(r, now)
		s.recordSample(r, now)
	}
	if len(s.History["a"]) != 120 || *s.History["a"][0].CPU != 0 {
		t.Fatal("history limits")
	}
	s.recordSample(result{Name: "a"}, now.Add(2*time.Hour))
	if len(s.History) > 0 {
		t.Fatal("expired samples retained")
	}
	free = 101
	r = result{State: "invalid"}
	evaluate(&r, m)
	if r.Metrics != nil {
		t.Fatal("invalid swap")
	}
}
