package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMaintenanceBatch(t *testing.T) {
	var posts, queries atomic.Int32
	token := strings.Repeat("a", 64)
	actor := strings.Repeat("c", 32)
	digest := strings.Repeat("d", 64)
	var wire []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/plan"):
			var reply planReply
			reply.Plan.Format = 1
			reply.Plan.SHA = digest
			reply.Plan.Commands = []string{"nginx-check", "nginx-reload"}
			reply.Allowed = []string{"nginx-check"}
			reply.Actor = actor
			reply.Grant = sum([]byte(token))
			reply.Expires = expiryTest
			json.NewEncoder(w).Encode(reply)
		case r.Method == "POST":
			posts.Add(1)
			var in commandInput
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.Command != "nginx-check" {
				t.Error("unexpected operation")
				return
			}
			req := nativeRequest{1, sum([]byte(token)), actor, in}
			b, _ := json.Marshal(req)
			wire, _ = json.Marshal(map[string]any{"request": req, "request_sha256": sum(b), "format": 1, "state": "completed", "outcome": "config_valid"})
			w.WriteHeader(202)
		default:
			queries.Add(1)
			w.Write(wire)
		}
	}))
	defer server.Close()
	d := dashboard{key: "session", address: "127.0.0.1:42", grants: filepath.Join(t.TempDir(), "grants.json")}
	grants := []host{}
	for _, prefix := range []string{"one", "two"} {
		h := host{Name: prefix, URL: server.URL + "/" + prefix, Token: strings.Repeat("b", 64)}
		d.hosts = append(d.hosts, h)
		h.Token = token
		grants = append(grants, h)
	}
	raw, _ := json.Marshal(grants)
	if e := os.WriteFile(d.grants, raw, 0600); e != nil {
		t.Fatal(e)
	}
	run := func(input maintenanceInput, want int) *maintenanceBatch {
		body, _ := json.Marshal(input)
		r := httptest.NewRequest("POST", "http://"+d.address+"/api/maintenance", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer session")
		r.Header.Set("Origin", "http://"+d.address)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		d.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code, w.Body.String())
		}
		if want != 202 {
			return nil
		}
		for i := 0; i < 300; i++ {
			d.mu.Lock()
			b := d.snap.Maintenance
			d.mu.Unlock()
			if b != nil && b.State != "处理中" {
				return b
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("timeout")
		return nil
	}
	plan := maintenanceInput{Action: "plan", Names: []string{"one", "two"}, Command: "nginx-reload"}
	if run(plan, 202).State != "预检失败" {
		t.Fatal("unauthorized reload")
	}
	plan.Command = "nginx-check"
	if b := run(plan, 202); len(b.Rows) != 2 || b.State != "待确认" {
		t.Fatal("batch preview")
	}
	plan.Names = []string{"one"}
	b := run(plan, 202)
	raw, _ = json.Marshal(b)
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), server.URL) {
		t.Fatal("credential leak")
	}
	execute := maintenanceInput{Action: "execute", ID: b.ID, Confirm: "wrong"}
	run(execute, 409)
	execute.Confirm = b.Command + " " + b.ID
	if run(execute, 202).State != "待核对" {
		t.Fatal("lost reply")
	}
	run(execute, 409)
	run(plan, 409)
	b = run(maintenanceInput{Action: "query", ID: b.ID}, 202)
	if b.Rows[0].State != "配置有效" || posts.Load() != 1 || queries.Load() != 1 {
		t.Fatal("original receipt not used")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rows := d.snap.Activities
	if len(rows) != 7 || rows[0].Result != "授权或计划无效" || rows[4].RequestID != b.Rows[0].ID || rows[5].Result != "待核对" || rows[6].Result != "配置有效" || rows[5].RequestID != rows[6].RequestID || rows[6].RequestID != b.Rows[0].ID {
		t.Fatal("receipt correlation")
	}
	raw, _ = json.Marshal(rows)
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), server.URL) {
		t.Fatal("activity disclosure")
	}
}

var expiryTest = time.Now().Unix() + 1800
