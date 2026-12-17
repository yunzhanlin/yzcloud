package main

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
)

type member struct {
	ID, Name, Role string
	Hosts          []string
	Persistent     bool
	Expires        int64
}

func (d *dashboard) access(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.Header.Get("Origin") != "http://"+d.address || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(403)
		return
	}
	var q struct {
		Action, ID, Name, Role string
		Hosts                  []string
		Minutes                int
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF {
		w.WriteHeader(400)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if d.users == nil {
		d.users = map[string]member{}
	}
	var update member
	for _, a := range d.accounts {
		m := a.Member
		if m.ID == q.ID && q.Action == "scope" {
			update = m
			continue
		}
		if m.ID == q.ID && (q.Action == "revoke" || q.Action == "reset") {
			key := ""
			if q.Action == "reset" {
				key = identifier() + identifier()
			}
			d.accountChange(w, m.ID, key, m)
			return
		}
		if strings.EqualFold(m.Name, strings.TrimSpace(q.Name)) {
			w.WriteHeader(409)
			return
		}
	}
	for hash, m := range d.users {
		if m.Expires <= time.Now().Unix() {
			delete(d.users, hash)
			continue
		}
		if q.Action == "revoke" && q.ID == m.ID {
			delete(d.users, hash)
			d.logActivity(m.Hosts[0], "撤销授权 · "+m.Name, m.Role, m.ID)
			w.WriteHeader(204)
			return
		}
	}
	q.Name = strings.TrimSpace(q.Name)
	if q.Action == "scope" {
		if !update.Persistent {
			w.WriteHeader(404)
			return
		}
		q.Name = update.Name
	} else if q.Action == "create" {
		if d.accounts == nil || len(d.accounts) >= 64 {
			w.WriteHeader(400)
			return
		}
	} else if q.Action != "issue" || q.Minutes < 1 || q.Minutes > 1440 || len(d.users) >= 128 {
		w.WriteHeader(400)
		return
	}
	if q.Name == "" || len(q.Name) > 80 || strings.IndexFunc(q.Name, unicode.IsControl) >= 0 || q.Role != "viewer" && q.Role != "operator" || len(q.Hosts) < 1 || len(q.Hosts) > len(d.hosts) {
		w.WriteHeader(400)
		return
	}
	for _, m := range d.users {
		if m.ID != update.ID && strings.EqualFold(m.Name, q.Name) {
			w.WriteHeader(409)
			return
		}
	}
	for i, name := range q.Hosts {
		if slices.Contains(q.Hosts[:i], name) || !slices.ContainsFunc(d.hosts, func(h host) bool { return h.Name == name && (!h.IDSOnly || q.Role == "viewer") }) {
			w.WriteHeader(400)
			return
		}
	}
	m := member{identifier(), q.Name, q.Role, q.Hosts, q.Action == "create", time.Now().Unix() + int64(60*q.Minutes)}
	key := identifier() + identifier()
	if q.Action == "scope" {
		update.Role = q.Role
		update.Hosts = q.Hosts
		d.accountChange(w, update.ID, key, update)
		return
	}
	if m.Persistent {
		m.Expires = 0
		d.accountChange(w, "", key, m)
		return
	}
	d.users[sum([]byte(key))] = m
	d.logActivity(m.Hosts[0], "签发授权 · "+m.Name, m.Role, m.ID)
	json.NewEncoder(w).Encode(map[string]string{"key": key})
}
func (d *dashboard) memberRequest(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") || !validKey.MatchString(auth[7:]) {
		w.WriteHeader(401)
		return
	}
	hash := sum([]byte(auth[7:]))
	d.mu.Lock()
	m, ok := d.users[hash]
	if !ok || m.Expires <= time.Now().Unix() {
		d.mu.Unlock()
		w.WriteHeader(401)
		return
	}
	if r.URL.Path == "/api/logout" && r.Method == "POST" && r.Header.Get("Origin") == "http://"+d.address {
		delete(d.users, hash)
		d.logActivity(m.Hosts[0], "成员退出 · "+m.Name, m.Role, m.ID)
		d.mu.Unlock()
		w.WriteHeader(204)
		return
	}
	if r.URL.Path == "/api/inspect" && m.Role == "operator" {
		d.mu.Unlock()
		d.inspectAs(w, r, hash)
		return
	}
	if r.URL.Path != "/api/status" || r.Method != "GET" {
		d.mu.Unlock()
		w.WriteHeader(403)
		return
	}
	out := snapshot{Role: m.Role, Account: m.Name, Updated: d.snap.Updated, Revision: d.snap.Revision, Running: d.snap.Running, History: map[string][]point{}}
	for _, row := range d.snap.Rows {
		if !slices.Contains(m.Hosts, row.Name) {
			continue
		}
		row.TerminalID = ""
		row.ViaJump = false
		out.Rows = append(out.Rows, row)
		out.History[row.Name] = d.snap.History[row.Name]
	}
	for _, e := range d.snap.Events {
		if slices.Contains(m.Hosts, e.Name) {
			out.Events = append(out.Events, e)
		}
	}
	if t := d.snap.Inspection; t != nil && t.owner == m.ID {
		out.Inspection = t
	}
	data, _ := json.Marshal(out)
	d.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}
