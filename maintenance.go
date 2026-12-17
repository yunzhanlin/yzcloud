package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

type planReply struct {
	Plan struct {
		Format   int      `json:"format"`
		SHA      string   `json:"sha256"`
		Commands []string `json:"commands"`
	} `json:"plan"`
	Grant   string   `json:"grant_id"`
	Actor   string   `json:"actor_id"`
	Allowed []string `json:"allowed_commands"`
	Expires int64    `json:"expires_at"`
}
type commandInput struct {
	ID      string `json:"request_id"`
	Command string `json:"command"`
	SHA     string `json:"expected_plan_sha256"`
	Confirm string `json:"confirm"`
}
type nativeRequest struct {
	Format int          `json:"format"`
	Grant  string       `json:"grant_id"`
	Actor  string       `json:"actor_id"`
	Input  commandInput `json:"input"`
}
type operation struct {
	Name, ID, Plan, State string
	Expires               int64
	peer                  host
	ids                   syncReceipt
	Checked               int64  `json:",omitempty"`
	Sequence              uint64 `json:",omitempty"`
	expected              nativeRequest
}
type maintenanceBatch struct {
	ID, Command, State string
	Rolling            bool
	Deadline           time.Time
	Rows               []operation
}
type maintenanceInput struct {
	Action, ID, Command, Confirm string
	Rolling                      bool
	Names                        []string
}

func identifier() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
func sum(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
func callMaintenance(c *http.Client, h host, method, suffix string, body any, out any) bool {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req, e := http.NewRequest(method, strings.TrimRight(h.URL, "/")+"/api/platform-maintenance/"+suffix, bytes.NewReader(raw))
	if e != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+h.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	res, e := c.Do(req)
	if e != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return false
	}
	buf, e := io.ReadAll(io.LimitReader(res.Body, 4097))
	if e != nil || len(buf) > 4096 {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	return dec.Decode(out) == nil && dec.Decode(new(any)) == io.EOF
}
func (o *operation) preview(c *http.Client, command string) bool {
	var p planReply
	actorOK := func() bool {
		_, e := hex.DecodeString(p.Actor)
		return e == nil && len(p.Actor) == 32 && strings.ToLower(p.Actor) == p.Actor
	}
	if !callMaintenance(c, o.peer, "GET", "plan", nil, &p) || !actorOK() || p.Grant != sum([]byte(o.peer.Token)) || p.Plan.Format != 1 || !validKey.MatchString(p.Plan.SHA) || !slices.Equal(p.Plan.Commands, []string{"nginx-check", "nginx-reload"}) || !slices.Contains(p.Allowed, command) || p.Expires <= time.Now().Unix() || p.Expires > time.Now().Unix()+86520 {
		return false
	}
	op := commandInput{ID: o.ID, Command: command, SHA: p.Plan.SHA}
	if command == "nginx-reload" {
		op.Confirm = "RELOAD NGINX " + op.SHA
	}
	o.expected = nativeRequest{1, p.Grant, p.Actor, op}
	o.Plan = p.Plan.SHA
	o.Expires = p.Expires
	return true
}
func (o *operation) run(c *http.Client, query bool) {
	var record struct {
		Format  int           `json:"format"`
		Request nativeRequest `json:"request"`
		SHA     string        `json:"request_sha256"`
		State   string        `json:"state"`
		Outcome string        `json:"outcome"`
	}
	var ok bool
	o.State = "待核对"
	if query {
		ok = callMaintenance(c, o.peer, "GET", "commands/"+o.ID, nil, &record)
	} else {
		check := *o
		if !check.preview(c, o.expected.Input.Command) || check.expected != o.expected || check.Expires != o.Expires {
			o.State = "计划或授权变化，未执行"
			return
		}
		ok = callMaintenance(c, o.peer, "POST", "commands", o.expected.Input, &record)
	}
	raw, _ := json.Marshal(o.expected)
	if !ok || record.Format != 1 || record.Request != o.expected || record.SHA != sum(raw) {
		return
	}
	switch {
	case record.State == "completed" && record.Outcome == "config_valid" && o.expected.Input.Command == "nginx-check":
		o.State = "配置有效"
	case record.State == "completed" && record.Outcome == "reload_signal_submitted" && o.expected.Input.Command == "nginx-reload":
		o.State = "已提交重载信号"
	case record.State == "failed" && record.Outcome == "command_failed":
		o.State = "执行失败"
	case record.State == "failed" && record.Outcome == "plan_changed_before_command":
		o.State = "配置已变化，未执行"
	}
}

func (d *dashboard) maintain(w http.ResponseWriter, r *http.Request) {
	if d.grants == "" && d.idsGrants == "" || r.Method != "POST" || r.Header.Get("Origin") != "http://"+d.address || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(403)
		return
	}
	var in maintenanceInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "维护请求格式错误", 400)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	current := d.snap.Maintenance
	if current != nil && current.State == "处理中" {
		http.Error(w, "上一批仍在执行", 409)
		return
	}
	var b maintenanceBatch
	switch in.Action {
	case "plan":
		if current != nil && current.State == "待核对" {
			http.Error(w, "请先核对上一批回执", 409)
			return
		}
		if len(in.Names) < 1 || len(in.Names) > 64 || (in.Command != "nginx-check" && in.Command != "nginx-reload" && in.Command != "ids-sync") || in.Rolling && in.Command != "nginx-reload" {
			http.Error(w, "请选择主机和维护操作", 400)
			return
		}
		grants, e := loadHosts(d.grantFile(in.Command), d.vaultKey)
		if e != nil {
			http.Error(w, "维护授权文件无效", 409)
			return
		}
		b = maintenanceBatch{ID: identifier(), Command: in.Command, Rolling: in.Rolling}
		seen := map[string]bool{}
		for _, name := range in.Names {
			idx := slices.IndexFunc(d.hosts, func(h host) bool { return h.Name == name })
			j := slices.IndexFunc(grants, func(h host) bool { return h.Name == name })
			if idx < 0 || j < 0 || grants[j].IDSOnly || d.hosts[idx].IDSOnly && in.Command != "ids-sync" || d.hosts[idx].URL != grants[j].URL || d.hosts[idx].Token == grants[j].Token || seen[strings.TrimRight(grants[j].URL, "/")] || in.Command == "ids-sync" && seen[grants[j].Token] {
				http.Error(w, "主机重复、地址不符或缺少独立维护授权", 409)
				return
			}
			seen[strings.TrimRight(grants[j].URL, "/")] = true
			if in.Command == "ids-sync" {
				seen[grants[j].Token] = true
			}
			b.Rows = append(b.Rows, operation{Name: name, ID: identifier(), State: "等待核对", peer: grants[j]})
		}
	case "execute", "query":
		if current == nil || current.ID != in.ID {
			http.Error(w, "请选择当前批次", 409)
			return
		}
		b = *current
		b.Rows = slices.Clone(current.Rows)
		if in.Action == "execute" {
			if b.State != "待确认" || time.Now().After(b.Deadline) || in.Confirm != b.Command+" "+b.ID {
				http.Error(w, "计划已过期或确认不匹配", 409)
				return
			}
			grants, e := loadHosts(d.grantFile(b.Command), d.vaultKey)
			for _, o := range b.Rows {
				if e != nil || !slices.Contains(grants, o.peer) || o.Expires <= time.Now().Unix() {
					http.Error(w, "维护授权已变化，请重新预检", 409)
					return
				}
			}
		} else if b.State != "待核对" {
			http.Error(w, "当前没有待核对结果", 409)
			return
		}
	default:
		http.Error(w, "不支持的维护操作", 400)
		return
	}
	b.State = "处理中"
	d.snap.Maintenance = &b
	go d.processMaintenance(b, in.Action)
	w.WriteHeader(202)
}

func (d *dashboard) processMaintenance(b maintenanceBatch, action string) {
	// Private copy prevents partially verified receipts from reaching the UI.
	b.Rows = slices.Clone(b.Rows)
	c := client()
	c.Timeout = 25 * time.Second
	defer c.CloseIdleConnections()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	stopped := false
	for i := range b.Rows {
		o := &b.Rows[i]
		if action == "query" && o.State != "待核对" {
			continue
		}
		if action == "query" && o.Expires > 0 && time.Now().Unix() >= o.Expires {
			o.State = "授权已过期，结果未知"
			continue
		}
		if b.Rolling && action == "execute" {
			if stopped || time.Now().After(b.Deadline) {
				o.State = "批次已停止，未执行"
				continue
			}
			o.run(c, false)
			if o.State != "已提交重载信号" {
				stopped = true
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			if action == "plan" {
				if (b.Command == "ids-sync" && o.idsPreview(c)) || (b.Command != "ids-sync" && o.preview(c, b.Command)) {
					o.State = "预检通过"
				} else {
					o.State = "授权或计划无效"
				}
			} else {
				if b.Command == "ids-sync" {
					o.idsRun(c, action == "query")
				} else {
					o.run(c, action == "query")
				}
			}
		}()
	}
	wg.Wait()
	b.State = "已结束"
	if action == "plan" {
		b.State = "待确认"
		b.Deadline = time.Now().Add(time.Minute)
		for _, o := range b.Rows {
			if o.State != "预检通过" {
				b.State = "预检失败"
				break
			}
			if exp := time.Unix(o.Expires, 0); exp.Before(b.Deadline) {
				b.Deadline = exp
			}
		}
	} else {
		for _, o := range b.Rows {
			if o.State == "授权已过期，结果未知" {
				b.State = "存在未知结果"
			}
			if o.State == "待核对" {
				b.State = "待核对"
				break
			}
		}
	}
	d.mu.Lock()
	phase := map[string]string{"plan": "预检", "execute": "执行", "query": "核对"}[action]
	command := map[string]string{"nginx-check": "Nginx 检查配置", "nginx-reload": "Nginx 重载配置", "ids-sync": "IDS 规则同步"}[b.Command]
	for i, o := range b.Rows {
		if action == "query" && d.snap.Maintenance.Rows[i].State != "待核对" {
			continue
		}
		d.logActivity(o.Name, phase+" · "+command, o.State, o.ID)
	}
	d.snap.Maintenance = &b
	d.mu.Unlock()
}

func (d *dashboard) grantFile(command string) string {
	if command == "ids-sync" {
		return d.idsGrants
	}
	return d.grants
}
