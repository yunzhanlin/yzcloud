package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"
)

type batch struct {
	Revision uint64
	Names    []string
	Group    *string
	Warn     *int
}

func (d *dashboard) save(b batch) (int, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.snap.Running || b.Revision != d.snap.Revision || len(d.snap.Rows) != len(d.hosts) {
		return 409, "采样中或设置已更新，请刷新后重试"
	}
	if len(b.Names) == 0 || len(b.Names) > len(d.hosts) || b.Group == nil && b.Warn == nil {
		return 400, "请选择主机和设置项"
	}
	if b.Group != nil {
		*b.Group = strings.TrimSpace(*b.Group)
		if *b.Group == "" || len(*b.Group) > 96 || strings.Contains(*b.Group, "#") || strings.IndexFunc(*b.Group, unicode.IsControl) >= 0 {
			return 400, "分组名称无效"
		}
	}
	if b.Warn != nil && (*b.Warn < 1 || *b.Warn > 100) {
		return 400, "阈值应为 1 到 100 的整数"
	}
	next := slices.Clone(d.hosts)
	seen := map[string]bool{}
	for _, name := range b.Names {
		index := slices.IndexFunc(next, func(h host) bool { return h.Name == name })
		if index < 0 || seen[name] {
			return 400, "主机不存在或重复"
		}
		seen[name] = true
		if b.Group != nil {
			next[index].Group = *b.Group
		}
		if b.Warn != nil {
			next[index].Warn = *b.Warn
		}
	}
	if slices.Equal(next, d.hosts) {
		return 400, "设置未变化"
	}
	if err := d.persist(next); err != nil {
		return 409, "配置已变化、被占用或不可写，请检查文件并重启云控"
	}
	for i, h := range next {
		prev := d.hosts[i]
		if prev.Group != h.Group || prev.Warn != h.Warn {
			d.logActivity(h.Name, "批量设置", fmt.Sprintf("分组 %q → %q，阈值 %d%% → %d%%", prev.Group, h.Group, prev.Warn, h.Warn), "")
		}
	}
	d.hosts = next
	d.snap.Revision++
	for i, h := range next {
		r := &d.snap.Rows[i]
		r.Group = h.Group
		r.Warn = h.Warn
		if r.Metrics != nil {
			before := *r
			evaluate(r, *r.Metrics)
			if before.State != r.State || before.Reason != r.Reason {
				d.record(*r)
			}
		}
	}
	return 204, ""
}

func (d *dashboard) persist(next []host) error {
	info, err := os.Lstat(d.config)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("配置路径无效")
	}
	original, err := os.Open(d.config)
	if err != nil {
		return err
	}
	defer original.Close()
	if err = syscall.Flock(int(original.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	locked, err := original.Stat()
	if err != nil || !os.SameFile(locked, info) {
		return errors.New("配置已变化")
	}
	current, err := loadHosts(d.config, d.vaultKey)
	if err != nil || !slices.Equal(current, d.hosts) {
		return errors.New("配置冲突")
	}
	f, err := os.CreateTemp(filepath.Dir(d.config), ".yzcloud-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	raw, err := json.MarshalIndent(next, "", "  ")
	defer clear(raw)
	if err == nil && len(d.vaultKey) > 0 {
		raw, err = protect(d.vaultKey, raw, true)
	}
	if err == nil {
		_, err = f.Write(raw)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	check, err := loadHosts(f.Name(), d.vaultKey)
	if err != nil || !slices.Equal(next, check) {
		return errors.New("写入校验失败")
	}
	latest, err := os.Lstat(d.config)
	if err != nil || !os.SameFile(locked, latest) || locked.ModTime() != latest.ModTime() || locked.Size() != latest.Size() {
		return errors.New("配置已变化")
	}
	return os.Rename(f.Name(), d.config)
}

func (d *dashboard) settings(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.Header.Get("Origin") != "http://"+d.address || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(403)
		return
	}
	var b batch
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
	dec.DisallowUnknownFields()
	if dec.Decode(&b) != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "请求格式错误", 400)
		return
	}
	code, msg := d.save(b)
	if code != 204 {
		http.Error(w, msg, code)
		return
	}
	w.WriteHeader(code)
}
