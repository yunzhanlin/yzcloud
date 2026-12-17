package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMemberBoundary(t *testing.T) {
	d := dashboard{key: "root", address: "127.0.0.1:1234", hosts: []host{{Name: "a"}, {Name: "b"}}}
	d.snap = snapshot{Rows: []result{{Name: "a", TerminalID: "secret"}, {Name: "b", Group: "secret"}}, History: map[string][]point{"secret": {}}, Events: []event{{Name: "b", Reason: "secret"}}, Activities: []activity{{Name: "a", Result: "secret"}}}
	call := func(path, token, body string, want int) string {
		t.Helper()
		method := "POST"
		if body == "" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "http://"+d.address+"/api/"+path, strings.NewReader(body))
		r.Header.Set("Origin", "http://"+d.address)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(path, w.Code, want)
		}
		return w.Body.String()
	}
	for _, role := range []string{"viewer", "operator"} {
		raw := call("access", "root", `{"Action":"issue","Role":"`+role+`","Name":"qa","Minutes":2,"Hosts":["a"]}`, 200)
		var key struct{ Key string }
		if json.Unmarshal([]byte(raw), &key) != nil || len(key.Key) != 64 {
			t.Fatal("issuance")
		}
		m := d.users[sum([]byte(key.Key))]
		response := call("status", key.Key, "", 200)
		if strings.Contains(response, "secret") || strings.Contains(response, key.Key) {
			t.Fatal("leak")
		}
		for _, endpoint := range []string{"access", "settings", "maintenance", "archive", "refresh", "passwords"} {
			call(endpoint, key.Key, "{}", 403)
		}
		call("inspect", key.Key, `{"Revision":0,"Names":["b"]}`, 403)
		if role == "viewer" {
			call("inspect", key.Key, `{"Revision":0,"Names":["a"]}`, 403)
		}
		call("access", "root", `{"Action":"revoke","ID":"`+m.ID+`"}`, 204)
		call("status", key.Key, "", 401)
		m.Expires = time.Now().Unix() - 1
		d.users[sum([]byte(key.Key))] = m
		call("status", key.Key, "", 401)
	}
}
func TestVaultSettings(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain")
	key := filepath.Join(dir, "key")
	sealed := filepath.Join(dir, "sealed")
	token := strings.Repeat("a", 64)
	raw := []byte(`[{"name":"a","url":"https://a.invalid","token":"` + token + `","terminal_ssh":"host-a","jump_ssh":"gateway"}]`)
	if os.WriteFile(plain, raw, 0600) != nil || vaultCommand("keygen", key, "", "") != nil || vaultCommand("seal", key, plain, sealed) != nil {
		t.Fatal("vault initialization")
	}
	k, _ := os.ReadFile(key)
	h, e := loadHosts(sealed, k)
	if e != nil {
		t.Fatal(e)
	}
	c, e := terminalCommand(h, terminalID(h[0]))
	if e != nil || !strings.Contains(strings.Join(c.Args, " "), "-J gateway -- host-a") {
		t.Fatal(e)
	}
	d := dashboard{hosts: h, vaultKey: k, config: sealed}
	next := append([]host{}, h...)
	next[0].Group = "changed"
	if e = d.persist(next); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(sealed)
	if bytes.Contains(b, []byte(token)) || bytes.Contains(b, []byte("changed")) {
		t.Fatal("plaintext persisted")
	}
	if _, e = loadHosts(plain, k); e == nil {
		t.Fatal("downgrade")
	}
	if _, e = loadHosts(sealed, make([]byte, 32)); e == nil {
		t.Fatal("wrong key")
	}
	b[len(b)-1] ^= 1
	if _, e = protect(k, b, false); e == nil {
		t.Fatal("tamper")
	}
	if vaultCommand("unseal", key, sealed, plain) == nil {
		t.Fatal("overwrite")
	}
}
