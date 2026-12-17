package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
)

type credential struct {
	Host, Account, Password string
	Changed                 int64
}
type secretView struct {
	CanRotate, Pending bool
	Host, Account      string
	Changed            int64
}
type passwordBook struct {
	Pending  *credential `json:",omitempty"`
	Revision uint64
	Items    []credential
}

func (d *dashboard) readBook() (passwordBook, error) {
	b, e := privateFile(d.passwords, 129<<10)
	if e != nil {
		return passwordBook{}, vaultErr
	}
	raw, e := protect(d.vaultKey, b, false)
	if e != nil {
		return passwordBook{}, vaultErr
	}
	defer clear(raw)
	var book passwordBook
	if json.Unmarshal(raw, &book) != nil || book.Items == nil || len(book.Items) > 128 {
		return passwordBook{}, vaultErr
	}
	return book, nil
}
func (d *dashboard) passwordAPI(w http.ResponseWriter, r *http.Request) {
	if d.passwords == "" || len(d.vaultKey) != 32 {
		w.WriteHeader(403)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	lock, e := os.OpenFile(d.passwords+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		w.WriteHeader(503)
		return
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		w.WriteHeader(409)
		return
	}
	book, e := d.readBook()
	if e != nil {
		w.WriteHeader(503)
		return
	}
	if r.Method == "POST" {
		if r.Header.Get("Origin") != "http://"+d.address || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(403)
			return
		}
		var q struct {
			Action, Host, Account, Password string
			Revision                        *uint64
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || q.Revision == nil || q.Account == "" || len(q.Account) > 96 || strings.TrimSpace(q.Account) != q.Account || strings.IndexFunc(q.Account, unicode.IsControl) >= 0 || !slices.ContainsFunc(d.hosts, func(h host) bool { return h.Name == q.Host }) {
			w.WriteHeader(400)
			return
		}
		if *q.Revision != book.Revision {
			w.WriteHeader(409)
			return
		}
		i := slices.IndexFunc(book.Items, func(c credential) bool { return c.Host == q.Host && c.Account == q.Account })
		if book.Pending != nil && (i < 0 || book.Pending.Account != q.Account || book.Pending.Host != q.Host || q.Action != "keep" && q.Action != "accept") {
			w.WriteHeader(409)
			return
		}
		switch q.Action {
		case "keep", "accept":
			if book.Pending == nil {
				w.WriteHeader(409)
				return
			}
			if q.Action == "accept" {
				book.Items[i] = *book.Pending
			}
			book.Pending = nil
		case "self":
			if i < 0 || d.rotationHost(book.Items[i]) == "" || len(q.Password) < 16 || len(q.Password) > 128 || q.Password == book.Items[i].Password || strings.ContainsAny(book.Items[i].Password+q.Password, "\r\n\x00") {
				w.WriteHeader(400)
				return
			}
			book.Pending = &credential{q.Host, q.Account, q.Password, time.Now().Unix()}
			book.Revision++
			if d.saveBook(book) != nil {
				w.WriteHeader(503)
				return
			}
			d.logActivity(q.Host, "本人改密 · "+q.Account, "待核对", identifier())
			if !changeOwnPassword(d.rotationHost(book.Items[i]), book.Items[i], q.Password) {
				w.WriteHeader(502)
				return
			}
			book.Items[i] = *book.Pending
			book.Pending = nil
		case "create", "rotate":
			if len(q.Password) < 1 || len(q.Password) > 512 || strings.ContainsRune(q.Password, 0) {
				w.WriteHeader(400)
				return
			}
			if q.Action == "create" {
				if i >= 0 || len(book.Items) >= 128 {
					w.WriteHeader(409)
					return
				}
				i = len(book.Items)
				book.Items = append(book.Items, credential{})
			} else if i < 0 {
				w.WriteHeader(409)
				return
			}
			book.Items[i] = credential{q.Host, q.Account, q.Password, time.Now().Unix()}
		case "remove":
			if i < 0 {
				w.WriteHeader(409)
				return
			}
			book.Items = slices.Delete(book.Items, i, i+1)
		default:
			w.WriteHeader(400)
			return
		}
		book.Revision++
		if d.saveBook(book) != nil {
			w.WriteHeader(503)
			return
		}
		d.logActivity(q.Host, map[string]string{"self": "远端改密完成", "keep": "保留原密码", "accept": "确认新密码", "create": "托管密码", "rotate": "更新托管密码", "remove": "删除托管密码"}[q.Action], "已保存", identifier())
	} else if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	items := []secretView{}
	for _, c := range book.Items {
		items = append(items, secretView{d.rotationHost(c) != "" && book.Pending == nil, book.Pending != nil && book.Pending.Host == c.Host && book.Pending.Account == c.Account, c.Host, c.Account, c.Changed})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"revision": book.Revision, "items": items})
}
func (d *dashboard) saveBook(book passwordBook) error {
	return d.savePrivate(d.passwords, book)
}
func (d *dashboard) savePrivate(path string, book any) error {
	b, e := json.Marshal(book)
	if e != nil || len(b) > 128<<10 {
		return vaultErr
	}
	defer clear(b)
	cipher, e := protect(d.vaultKey, b, true)
	if e != nil {
		return e
	}
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".book-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(cipher)
	syncErr := f.Sync()
	closeErr := f.Close()
	if e != nil || syncErr != nil || closeErr != nil {
		return vaultErr
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	parent, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer parent.Close()
	return parent.Sync()
}
