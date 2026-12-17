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

func TestAccountsRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts")
	makeDashboard := func() *dashboard {
		return &dashboard{address: "127.0.0.1:4433", key: "owner", vaultKey: bytes.Repeat([]byte{3}, 32), hosts: []host{{Name: "local", URL: "https://example.test"}}}
	}
	d := makeDashboard()
	call := func(path, key, body string, want int) string {
		t.Helper()
		method := "POST"
		if body == "" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "http://"+d.address+"/api/"+path, strings.NewReader(body))
		r.Header.Set("Origin", "http://"+d.address)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(path, w.Code, want)
		}
		var resp struct{ Key string }
		json.Unmarshal(w.Body.Bytes(), &resp)
		return resp.Key
	}
	if d.openAccounts(path) != nil {
		t.Fatal("open")
	}
	if makeDashboard().openAccounts(path) == nil {
		t.Fatal("concurrent writer")
	}
	secret := call("access", "owner", `{"Action":"create","Role":"viewer","Name":"qa","Minutes":60,"Hosts":["local"]}`, 200)
	if len(secret) != 64 {
		t.Fatal("secret")
	}
	login := `{"Name":"qa","Secret":"` + secret + `"}`
	token := call("login", "", login, 200)
	call("status", token, "", 200)
	call("status", secret, "", 401)
	d.accountLock.Close()
	d = makeDashboard()
	if d.openAccounts(path) != nil {
		t.Fatal("restart")
	}
	call("status", token, "", 401)
	token = call("login", "", login, 200)
	call("status", token, "", 200)
	call("access", token, "{}", 403)
	id := d.accounts[sum([]byte(secret))].Member.ID
	call("logout", token, "{}", 204)
	call("status", token, "", 401)
	token = call("login", "", login, 200)
	next := call("access", "owner", `{"Action":"scope","ID":"`+id+`","Role":"operator","Hosts":["local"]}`, 200)
	call("status", token, "", 401)
	call("login", "", login, 401)
	login = strings.Replace(login, secret, next, 1)
	token = call("login", "", login, 200)
	if d.users[sum([]byte(token))].Role != "operator" {
		t.Fatal("scope not updated")
	}
	call("access", "owner", `{"Action":"revoke","ID":"`+id+`"}`, 204)
	call("status", token, "", 401)
	d.accountLock.Close()
	d = makeDashboard()
	if d.openAccounts(path) != nil {
		t.Fatal("reload")
	}
	defer d.accountLock.Close()
	call("login", "", login, 401)
}
func TestRecordingChain(t *testing.T) {
	f, e := os.CreateTemp(t.TempDir(), "cast")
	if e != nil {
		t.Fatal(e)
	}
	r := recorder{file: f, key: make([]byte, 32), start: time.Now(), id: "test"}
	r.Write([]byte("private-output"))
	r.Write([]byte("\033]0;title\a"))
	r.frame(nil, true)
	f.Close()
	raw, _ := os.ReadFile(f.Name())
	parts := bytes.Split(raw, []byte("\n"))
	var out bytes.Buffer
	if bytes.Contains(raw, []byte("private-output")) || replay(f.Name(), r.key, &out, false) != nil || strings.ContainsAny(out.String(), "\033\a") || !strings.Contains(out.String(), "private-output") {
		t.Fatal("playback")
	}
	for _, bad := range [][]byte{parts[0], bytes.Join([][]byte{parts[1], parts[0], parts[2]}, []byte("\n")), append(raw, '!')} {
		os.WriteFile(f.Name(), bad, 0600)
		out.Reset()
		if replay(f.Name(), r.key, &out, false) == nil || out.Len() > 0 {
			t.Fatal("unverified frame displayed")
		}
	}
}

func TestRotationScope(t *testing.T) {
	h := host{Name: "qa", URL: "https://qa.invalid", TerminalSSH: "test"}
	d := dashboard{hosts: []host{h}, rotation: terminalID(h) + ":alice"}
	c := credential{Host: "qa", Account: "alice"}
	if d.rotationHost(c) != "test" {
		t.Fatal("missing self")
	}
	for _, v := range []string{"root", "alice;", "other"} {
		c.Account = v
		if d.rotationHost(c) != "" {
			t.Fatal(v)
		}
	}
	c.Account = "alice"
	d.hosts[0].URL = "https://changed.invalid"
	if d.rotationHost(c) != "" {
		t.Fatal("binding changed")
	}
}
