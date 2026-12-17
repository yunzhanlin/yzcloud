package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

type account struct {
	Member  member
	Targets []string
}
type directory struct {
	Version  int
	Accounts map[string]account
}

func (d *dashboard) targets(m member) []string {
	var ids []string
	for _, n := range m.Hosts {
		i := slices.IndexFunc(d.hosts, func(h host) bool { return h.Name == n && (!h.IDSOnly || m.Role == "viewer") })
		if i < 0 {
			return nil
		}
		ids = append(ids, terminalID(d.hosts[i]))
	}
	return ids
}

func (d *dashboard) openAccounts(path string) error {
	if len(d.vaultKey) != 32 {
		return vaultErr
	}
	lock, e := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		lock.Close()
		return vaultErr
	}
	d.accountLock = lock
	d.accountPath = path
	var dir directory
	if _, e = os.Lstat(path); os.IsNotExist(e) {
		dir = directory{1, map[string]account{}}
		if e = d.savePrivate(path, dir); e != nil {
			return e
		}
	} else {
		b, e := privateFile(path, 128<<10)
		if e != nil {
			return e
		}
		raw, e := protect(d.vaultKey, b, false)
		if e != nil {
			return e
		}
		defer clear(raw)
		if json.Unmarshal(raw, &dir) != nil || dir.Version != 1 || dir.Accounts == nil || len(dir.Accounts) > 64 {
			return vaultErr
		}
	}
	for hash, a := range dir.Accounts {
		m := a.Member
		if !validKey.MatchString(hash) || m.Name == "" || len(m.Hosts) == 0 || !m.Persistent || m.Role != "viewer" && m.Role != "operator" || !slices.Equal(a.Targets, d.targets(m)) || len(a.Targets) == 0 {
			return vaultErr
		}
	}
	d.accounts = dir.Accounts
	return nil
}
func (d *dashboard) accountChange(w http.ResponseWriter, remove, add string, m member) {
	next := make(map[string]account)
	for hash, a := range d.accounts {
		if a.Member.ID != remove {
			next[hash] = a
		}
	}
	if add != "" {
		next[sum([]byte(add))] = account{m, d.targets(m)}
	}
	if d.savePrivate(d.accountPath, directory{1, next}) != nil {
		w.WriteHeader(500)
		return
	}
	d.accounts = next
	for k, u := range d.users {
		if u.ID == remove {
			delete(d.users, k)
		}
	}
	action := "撤销账户"
	if add != "" {
		action = "签发账户密钥"
	}
	d.logActivity(m.Hosts[0], action+" · "+m.Name, m.Role, m.ID)
	if add == "" {
		w.WriteHeader(204)
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"key": add})
}
func (d *dashboard) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.Header.Get("Origin") != "http://"+d.address || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(403)
		return
	}
	var q struct{ Name, Secret string }
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || !validKey.MatchString(q.Secret) {
		w.WriteHeader(401)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	a, ok := d.accounts[sum([]byte(q.Secret))]
	m := a.Member
	if !ok || m.Name != strings.TrimSpace(q.Name) || !slices.Equal(a.Targets, d.targets(m)) {
		w.WriteHeader(401)
		return
	}
	if d.users == nil {
		d.users = map[string]member{}
	}
	for h, u := range d.users {
		if u.ID == m.ID || u.Expires <= time.Now().Unix() {
			delete(d.users, h)
		}
	}
	key := identifier() + identifier()
	m.Expires = time.Now().Add(time.Hour).Unix()
	d.users[sum([]byte(key))] = m
	d.logActivity(m.Hosts[0], "成员登录 · "+m.Name, m.Role, m.ID)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"key": key})
}
