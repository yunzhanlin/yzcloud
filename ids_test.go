package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestIDSSyncIndependentReceipt(t *testing.T) {
	token := strings.Repeat("c", 64)
	r := syncReceipt{Grant: sum([]byte(token)), Revision: 4, State: "ready", Expires: time.Now().Unix() + 600, Sequence: 7}
	count := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer "+token || req.URL.Path != "/api/platform-maintenance/ids" {
			t.Error("scope")
			return
		}
		if req.Method == "POST" {
			count++
			var in struct {
				Request  string `json:"request_id"`
				Revision int64  `json:"revision"`
				Grant    string `json:"grant_id"`
			}
			if json.NewDecoder(req.Body).Decode(&in) != nil || in.Revision != 4 || in.Grant != r.Grant || in.Request == "" {
				t.Error("invalid request")
				return
			}
			r.State = "queued"
			r.Request = in.Request
		} else if r.Request != "" {
			r.State = "verified"
			r.Sequence = 8
			r.Checked = time.Now().Unix()
		}
		json.NewEncoder(w).Encode(r)
	}))
	defer server.Close()
	o := operation{ID: identifier(), peer: host{URL: server.URL, Token: token}}
	c := client()
	if !o.idsPreview(c) {
		t.Fatal("preview")
	}
	o.idsRun(c, false)
	if o.State != "待核对" {
		t.Fatal("false positive")
	}
	wrong := o
	wrong.ID = identifier()
	wrong.idsRun(c, true)
	if wrong.State != "待核对" {
		t.Fatal("wrong request")
	}
	o.idsRun(c, true)
	if o.State != "已验签并缓存" || o.Sequence != 8 || count != 1 {
		t.Fatal("incorrect acknowledgement")
	}
	raw, _ := json.Marshal(o)
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), server.URL) {
		t.Fatal("disclosure")
	}
}
func TestRollingReloadStopsBeforeNextHost(t *testing.T) {
	b := maintenanceBatch{Command: "nginx-reload", Rolling: true, Deadline: time.Now().Add(time.Minute), Rows: []operation{{Name: "a"}, {Name: "b"}}}
	d := dashboard{}
	d.processMaintenance(b, "execute")
	if d.snap.Maintenance.Rows[1].State != "批次已停止，未执行" {
		t.Fatal("continued after failed recheck")
	}
}

func TestIDSOnlyAndExpiredReceipt(t *testing.T) {
	path := t.TempDir() + "/hosts.json"
	h := host{Name: "IDS", URL: "https://example.invalid", IDSOnly: true}
	for _, valid := range []bool{true, false} {
		if !valid {
			h.Token = strings.Repeat("a", 64)
		}
		raw, _ := json.Marshal([]host{h})
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		rows, err := readHosts(path)
		if (err == nil) != valid {
			t.Fatalf("valid=%v err=%v", valid, err)
		}
		if valid && poll(nil, rows[0]).State != "ids" {
			t.Fatal("unexpected polling")
		}
	}
	b := maintenanceBatch{Command: "ids-sync", State: "待核对", Rows: []operation{{ID: identifier(), State: "待核对", Expires: time.Now().Unix() - 1}}}
	d := dashboard{snap: snapshot{Maintenance: &b}}
	d.processMaintenance(b, "query")
	if d.snap.Maintenance.State != "存在未知结果" || d.snap.Maintenance.Rows[0].ID != b.Rows[0].ID {
		t.Fatal("lost expired receipt")
	}
}
