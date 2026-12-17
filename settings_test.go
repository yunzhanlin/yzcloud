package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBatch(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hosts.json")
	h := []host{{"one", "G", "http://127.0.0.1:1", strings.Repeat("a", 64), 90, "", "", false}, {"two", "G", "http://127.0.0.1:2", strings.Repeat("b", 64), 90, "", "", false}}
	write := func() {
		raw, _ := json.Marshal(h)
		if e := os.WriteFile(file, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write()
	d := dashboard{key: "session", address: "127.0.0.1:42", config: file, hosts: slices.Clone(h)}
	for _, v := range h {
		d.snap.Rows = append(d.snap.Rows, result{Name: v.Name, State: "offline", Warn: 90})
	}
	check := func(origin, payload string, want int) {
		r := httptest.NewRequest("POST", "http://"+d.address+"/api/settings", strings.NewReader(payload))
		r.Header.Set("Origin", origin)
		r.Header.Set("Authorization", "Bearer session")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	const ok = "http://127.0.0.1:42"
	const edit = `{"Names":["one","two"],"Group":"生产","Warn":74,"Revision":0}`
	check("", edit, 403)
	for _, bad := range []string{`{"Names":["one"],"Warn":101}`, `{"Names":["one","bad"],"Warn":80}`, `{"Names":["one","one"],"Warn":80}`, `{"Names":["two"],"Token":"other"}`} {
		check(ok, bad, 400)
	}
	check(ok, edit, 204)
	check(ok, edit, 409)
	loaded, e := readHosts(file)
	if e != nil || !slices.Equal(loaded, d.hosts) {
		t.Fatal("reload")
	}
	for i, v := range loaded {
		if v.Group != "生产" || v.Warn != 74 || v.Token != h[i].Token || v.URL != h[i].URL {
			t.Fatal("unexpected settings")
		}
	}
	write()
	check(ok, `{"Names":["one"],"Warn":75,"Revision":1}`, 409)
	stored, _ := readHosts(file)
	if !slices.Equal(stored, h) {
		t.Fatal("external edit overwritten")
	}
}
