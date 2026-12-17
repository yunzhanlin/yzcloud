package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed ui/*
var ui embed.FS

type host struct {
	Name        string `json:"name"`
	Group       string `json:"group"`
	URL         string `json:"url"`
	Token       string `json:"token"`
	Warn        int    `json:"warn"`
	JumpSSH     string `json:"jump_ssh,omitempty"`
	TerminalSSH string `json:"terminal_ssh,omitempty"`
	IDSOnly     bool   `json:"ids_only,omitempty"`
}
type point struct {
	At                            time.Time
	CPU, Memory, Disk, Swap, Load *float64
}
type metrics struct {
	Arch        string   `json:"arch,omitempty"`
	Kernel      string   `json:"kernel,omitempty"`
	Uptime      *float64 `json:"uptime_seconds,omitempty"`
	Load        *float64 `json:"load_1,omitempty"`
	MemoryTotal *uint64  `json:"memory_total,omitempty"`
	DiskTotal   *uint64  `json:"disk_total,omitempty"`
	SwapTotal   *uint64  `json:"swap_total,omitempty"`
	SwapFree    *uint64  `json:"swap_free,omitempty"`
	Swap        *float64 `json:"-"`

	Hostname string    `json:"hostname"`
	OS       string    `json:"os"`
	Cores    int       `json:"cpu_cores"`
	CPU      *float64  `json:"cpu_percent"`
	RAM      *float64  `json:"memory_percent"`
	Disk     *float64  `json:"disk_percent"`
	CPUOK    *bool     `json:"cpu_available"`
	RAMOK    *bool     `json:"memory_available"`
	DiskOK   *bool     `json:"disk_percent_available"`
	Nginx    *bool     `json:"nginx_active"`
	Sampled  time.Time `json:"sampled_at"`
}
type result struct {
	ViaJump                    bool   `json:",omitempty"`
	TerminalID                 string `json:",omitempty"`
	Name, Group, State, Reason string
	Warn                       int
	Latency                    int64
	Metrics                    *metrics
}
type event struct {
	At                  time.Time
	Name, State, Reason string
}
type inspection struct {
	owner            string
	Started          time.Time
	Finished         *time.Time
	Total, Completed int
	Results          []result
}
type activity struct {
	At                   time.Time
	Name, Action, Result string
	RequestID            string `json:",omitempty"`
}

// Caller holds d.mu. Keep only display fields, never host or grant objects.
func (d *dashboard) logActivity(name, action, result, id string) {
	rows := append(d.snap.Activities, activity{time.Now(), name, action, result, id})
	if len(rows) > 200 {
		rows = rows[len(rows)-200:]
	}
	d.snap.Activities = rows
}

type snapshot struct {
	Passwords       bool
	Role, Account   string
	AccountsEnabled bool
	Members         []member
	Encrypted       bool
	History         map[string][]point `json:",omitempty"`

	Archives           []archiveStatus
	Activities         []activity
	MaintenanceEnabled bool
	IDSEnabled         bool
	NginxEnabled       bool
	Maintenance        *maintenanceBatch
	Inspection         *inspection
	Revision           uint64
	Rows               []result
	Events             []event
	Updated            time.Time
	Running            bool
}
type dashboard struct {
	rotation             string
	passwords            string
	vaultKey             []byte
	accounts             map[string]account
	accountPath          string
	accountLock          *os.File
	users                map[string]member
	routes               []archiveRoute
	grants, idsGrants    string
	mu                   sync.Mutex
	pendingFull          bool
	manualAt             time.Time
	hosts                []host
	snap                 snapshot
	key, address, config string
	client               *http.Client
}

var validKey = regexp.MustCompile("^[0-9a-f]{64}$")

func readHosts(path string) ([]host, error) { return loadHosts(path, nil) }
func loadHosts(path string, key []byte) ([]host, error) {
	raw, err := privateFile(path, 129<<10)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(key) > 0 {
		raw, err = protect(key, raw, false)
		if err != nil {
			return nil, err
		}
		defer clear(raw)
	}
	if len(raw) > 128<<10 {
		return nil, vaultErr
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var hosts []host
	if d.Decode(&hosts) != nil || d.Decode(new(any)) != io.EOF || len(hosts) < 1 || len(hosts) > 64 {
		return nil, errors.New("配置无效，需登记 1 至 64 台主机")
	}
	seen := map[string]bool{}
	for i := range hosts {
		h := &hosts[i]
		h.Name = strings.TrimSpace(h.Name)
		h.Group = strings.TrimSpace(h.Group)
		if h.Group == "" {
			h.Group = "默认分组"
		}
		if h.Warn == 0 {
			h.Warn = 90
		}
		u, e := url.Parse(h.URL)
		if h.JumpSSH != "" && (h.TerminalSSH == "" || !aliasPattern.MatchString(h.JumpSSH) || h.JumpSSH == h.TerminalSSH) {
			return nil, errors.New("跳板机或目标别名无效")
		}
		if h.TerminalSSH != "" && !aliasPattern.MatchString(h.TerminalSSH) {
			return nil, fmt.Errorf("第 %d 台主机终端别名无效", i+1)
		}
		if h.Name == "" || len(h.Name) > 96 || len(h.Group) > 96 || seen[h.Name] || h.Warn < 1 || h.Warn > 100 || (h.IDSOnly && h.Token != "" || !h.IDSOnly && !validKey.MatchString(h.Token)) || e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || len(h.URL) > 2048 || strings.ContainsAny(h.URL+h.Name+h.Group, "\r\n\x00#") || !(u.Scheme == "https" || u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()) {
			return nil, fmt.Errorf("第 %d 台主机无效，检查名称、地址、阈值和只读令牌", i+1)
		}
		seen[h.Name] = true
	}
	return hosts, nil
}
func client() *http.Client {
	return &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{MaxResponseHeaderBytes: 16384, IdleConnTimeout: 45 * time.Second, TLSHandshakeTimeout: 4 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func fresh(t, now time.Time) bool {
	return !t.Before(now.Add(-2*time.Minute)) && !t.After(now.Add(30*time.Second))
}
func poll(c *http.Client, h host) result {
	r := result{Name: h.Name, Group: h.Group, Warn: h.Warn, State: "offline", Reason: "连接失败"}
	if h.TerminalSSH != "" {
		r.TerminalID = terminalID(h)
		r.ViaJump = h.JumpSSH != ""
	}
	if h.IDSOnly {
		r.State, r.Reason = "ids", "未配置资源监控"
		return r
	}
	req, err := http.NewRequest("GET", strings.TrimRight(h.URL, "/")+"/api/platform/agent?metrics=swap", nil)
	if err != nil {
		return r
	}
	req.Header.Set("Authorization", "Bearer "+h.Token)
	req.Header.Set("Accept", "application/json")
	start := time.Now()
	res, err := c.Do(req)
	if err != nil {
		return r
	}
	defer res.Body.Close()
	r.Latency = time.Since(start).Milliseconds()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		r.State = "denied"
		r.Reason = "授权失效"
		return r
	}
	if res.StatusCode != 200 {
		r.Reason = fmt.Sprintf("HTTP %d", res.StatusCode)
		return r
	}
	r.State = "invalid"
	r.Reason = "采样无效或过期"
	media, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	raw, err := io.ReadAll(io.LimitReader(res.Body, 262145))
	if err != nil || len(raw) > 262144 || media != "application/json" {
		return r
	}
	var data struct {
		Version string
		Time    time.Time
		Health  metrics
	}
	if json.Unmarshal(raw, &data) != nil || data.Version != "app-modules-1" || !fresh(data.Time, start) {
		return r
	}
	m := data.Health
	if !fresh(m.Sampled, start) || m.Cores < 1 || m.Cores > 65536 || len(m.Hostname) > 256 || len(m.OS) > 256 {
		return r
	}
	evaluate(&r, m)
	return r
}
func evaluate(r *result, m metrics) {
	var issues []string
	for _, x := range []struct {
		label string
		v     *float64
		ok    *bool
	}{{"CPU", m.CPU, m.CPUOK}, {"内存", m.RAM, m.RAMOK}, {"磁盘", m.Disk, m.DiskOK}} {
		if x.ok == nil || *x.ok != (x.v != nil) || x.v != nil && (*x.v < 0 || *x.v > 100) {
			return
		}
		if x.v == nil {
			issues = append(issues, x.label+" 未采集")
		} else if *x.v >= float64(r.Warn) {
			issues = append(issues, x.label+" 达到阈值")
		}
	}
	if len(m.Arch) > 64 || len(m.Kernel) > 256 || m.Load != nil && *m.Load < 0 || m.Uptime != nil && *m.Uptime < 0 {
		return
	}
	if (m.SwapTotal == nil) != (m.SwapFree == nil) {
		return
	}
	if m.SwapTotal != nil {
		if *m.SwapFree > *m.SwapTotal || *m.SwapTotal > 1<<53-1 {
			return
		}
		if *m.SwapTotal > 0 {
			percent := 100 * float64(*m.SwapTotal-*m.SwapFree) / float64(*m.SwapTotal)
			m.Swap = &percent
			if percent >= float64(r.Warn) {
				issues = append(issues, "交换空间 达到阈值")
			}
		}
	}
	if m.Nginx != nil && !*m.Nginx {
		issues = append(issues, "Nginx 未运行")
	}
	r.Metrics = &m
	r.State = "ok"
	r.Reason = ""
	if len(issues) > 0 {
		r.State = "warning"
		r.Reason = strings.Join(issues, "、")
	}
}
func (d *dashboard) refresh() {
	d.mu.Lock()
	if d.snap.Running {
		if d.snap.Inspection != nil && d.snap.Inspection.Finished == nil {
			d.pendingFull = true
		}
		d.mu.Unlock()
		return
	}
	if time.Since(d.snap.Updated) < 5*time.Second {
		d.mu.Unlock()
		return
	}
	d.snap.Running = true
	d.mu.Unlock()
	d.collect(nil)
}

func (d *dashboard) inspect(w http.ResponseWriter, r *http.Request) { d.inspectAs(w, r, "") }
func (d *dashboard) inspectAs(w http.ResponseWriter, r *http.Request, hash string) {
	if r.Method != "POST" || r.Header.Get("Origin") != "http://"+d.address || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(403)
		return
	}
	var req struct {
		Revision *uint64
		Names    []string
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || len(req.Names) < 1 || len(req.Names) > 64 || req.Revision == nil {
		http.Error(w, "请选择主机", 400)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var who member
	if hash != "" {
		who = d.users[hash]
		if who.Role != "operator" || who.Expires <= time.Now().Unix() {
			w.WriteHeader(403)
			return
		}
		for _, name := range req.Names {
			if !slices.Contains(who.Hosts, name) {
				w.WriteHeader(403)
				return
			}
		}
	}
	if d.snap.Running || len(d.snap.Rows) != len(d.hosts) || *req.Revision != d.snap.Revision {
		http.Error(w, "采样中或配置已更新，请刷新后重试", 409)
		return
	}
	if time.Since(d.manualAt) < 5*time.Second {
		http.Error(w, "请间隔 5 秒后再巡检", 429)
		return
	}
	names := make(map[string]bool, len(req.Names))
	for _, name := range req.Names {
		if names[name] || !slices.ContainsFunc(d.hosts, func(h host) bool { return h.Name == name && !h.IDSOnly }) {
			http.Error(w, "主机不存在、重复或仅接入 IDS", 400)
			return
		}
		names[name] = true
	}
	d.manualAt = time.Now()
	d.snap.Running = true
	if hash != "" {
		for name := range names {
			d.logActivity(name, "巡检申请 · "+who.Name, "已受理", who.ID)
		}
	}
	d.snap.Inspection = &inspection{owner: who.ID, Started: d.manualAt, Total: len(names)}
	go d.collect(names)
	w.WriteHeader(http.StatusAccepted)
}

func (d *dashboard) collect(names map[string]bool) {
	d.mu.Lock()
	rows := slices.Clone(d.snap.Rows)
	if names == nil {
		rows = make([]result, len(d.hosts))
	}
	d.mu.Unlock()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, h := range d.hosts {
		if names != nil && !names[h.Name] {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rows[i] = poll(d.client, h)
			if names != nil {
				d.mu.Lock()
				d.snap.Inspection.Completed++
				d.mu.Unlock()
			}
		}()
	}
	wg.Wait()
	d.mu.Lock()
	now := time.Now()
	for i, r := range rows {
		if names != nil {
			if !names[r.Name] {
				continue
			}
			d.logActivity(r.Name, "手动巡检", r.State, "")
			receipt := r
			receipt.Metrics = nil
			d.snap.Inspection.Results = append(d.snap.Inspection.Results, receipt)
		}
		d.snap.recordSample(r, now)
		if len(d.snap.Rows) == 0 && (r.State == "ok" || r.State == "ids") {
			continue
		}
		if i < len(d.snap.Rows) && d.snap.Rows[i].State == r.State && d.snap.Rows[i].Reason == r.Reason {
			continue
		}
		d.record(r)
	}
	if names == nil {
		d.snap.Updated = now
	} else {
		d.snap.Inspection.Finished = &now
	}
	d.snap.Rows = rows
	again := d.pendingFull
	d.pendingFull = false
	d.snap.Running = again
	d.mu.Unlock()
	if again {
		d.collect(nil)
	}
}

func (d *dashboard) record(r result) {
	d.snap.Events = append(d.snap.Events, event{time.Now(), r.Name, r.State, r.Reason})
	if len(d.snap.Events) > 200 {
		d.snap.Events = d.snap.Events[len(d.snap.Events)-200:]
	}
}
func (d *dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'")
	if r.Host != d.address {
		w.WriteHeader(403)
		return
	}
	switch r.URL.Path {
	case "/api/logout":
		d.memberRequest(w, r)
	case "/api/login":
		d.login(w, r)
	case "/api/passwords", "/api/access", "/api/status", "/api/refresh", "/api/settings", "/api/inspect", "/api/maintenance", "/api/archive":
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+d.key)) != 1 {
			d.memberRequest(w, r)
			return
		}
		if r.URL.Path == "/api/passwords" {
			d.passwordAPI(w, r)
			return
		}
		if r.URL.Path == "/api/access" {
			d.access(w, r)
			return
		}
		if r.URL.Path == "/api/archive" {
			d.archive(w, r)
			return
		}
		if r.URL.Path == "/api/maintenance" {
			d.maintain(w, r)
			return
		}
		if r.URL.Path == "/api/inspect" {
			d.inspect(w, r)
			return
		}
		if r.URL.Path == "/api/settings" {
			d.settings(w, r)
			return
		}
		if r.URL.Path == "/api/refresh" {
			if r.Method != "POST" || r.Header.Get("Origin") != "http://"+d.address {
				w.WriteHeader(403)
				return
			}
			go d.refresh()
		} else if r.Method != "GET" {
			w.WriteHeader(405)
			return
		}
		d.mu.Lock()
		out := d.snap
		out.AccountsEnabled = d.accounts != nil
		for _, a := range d.accounts {
			out.Members = append(out.Members, a.Member)
		}
		out.Passwords = d.passwords != ""
		out.Encrypted = len(d.vaultKey) > 0
		for k, m := range d.users {
			if m.Expires <= time.Now().Unix() {
				delete(d.users, k)
			} else if !m.Persistent {
				out.Members = append(out.Members, m)
			}
		}
		slices.SortFunc(out.Members, func(a, b member) int { return strings.Compare(a.Name, b.Name) })
		data, _ := json.Marshal(out)
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	case "/", "/app.js", "/style.css":
		name := r.URL.Path
		if name == "/" {
			name = "/index.html"
		}
		data, _ := ui.ReadFile("ui" + name)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
	default:
		http.NotFound(w, r)
	}
}
func terminalID(h host) string {
	return sum([]byte(h.JumpSSH + "\x00" + h.Name + "\x00" + h.URL + "\x00" + h.TerminalSSH))[:24]
}
func terminalCommand(hosts []host, id string) (*exec.Cmd, error) {
	for _, h := range hosts {
		if h.TerminalSSH != "" && aliasPattern.MatchString(h.TerminalSSH) && terminalID(h) == id {
			c := exec.Command("ssh", "-t", "-oStrictHostKeyChecking=yes", "-oControlPath=none", "-oForwardAgent=no", "-oClearAllForwardings=yes", "-oForwardX11=no", "-oPermitLocalCommand=no", "-oRemoteCommand=none", "--", h.TerminalSSH)
			if h.JumpSSH != "" {
				if !aliasPattern.MatchString(h.JumpSSH) || h.JumpSSH == h.TerminalSSH {
					return nil, errors.New("跳板机别名无效")
				}
				c.Args = slices.Insert(c.Args, len(c.Args)-2, "-J", h.JumpSSH)
			}
			c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
			return c, nil
		}
	}
	return nil, errors.New("终端入口未授权或主机信息已变化")
}
func main() {
	passwords := flag.String("passwords", "", "加密的密码托管簿")
	vault := flag.String("vault", "", "keygen、seal 或 unseal")
	keyFile := flag.String("key-file", "", "独立的 32 字节托管密钥文件")
	input := flag.String("in", "", "托管输入文件")
	output := flag.String("out", "", "托管输出文件，不覆盖已有文件")
	record := flag.String("record", "", "新建加密终端输出录像")
	play := flag.String("replay", "", "回放加密终端输出")
	realtime := flag.Bool("realtime", false, "按原始时间间隔回放")
	rotation := flag.String("rotate-self", "", "授权本人改密，格式为终端编号:普通用户名")
	accounts := flag.String("accounts", "", "加密成员账户文件")
	audit := flag.String("audit", "", "本机会话审计文件")
	minutes := flag.Int("session-minutes", 60, "终端会话时长上限")
	terminal := flag.String("terminal-id", "", "在当前终端连接指定主机")
	routes := flag.String("archives", "", "互备任务文件")
	peer := flag.Bool("archive-stdio", false, "仅处理一次 SSH 互备请求")
	idsGrants := flag.String("ids-grants", "", "IDS 单次规则检查授权文件")
	grants := flag.String("grants", "", "独立维护授权文件")
	config := flag.String("config", "hosts.json", "主机配置")
	port := flag.Int("port", 17862, "本机端口")
	flag.Parse()
	if *vault != "" {
		if e := vaultCommand(*vault, *keyFile, *input, *output); e != nil {
			log.Fatal(e)
		}
		return
	}
	var vaultKey []byte
	if *keyFile != "" {
		var e error
		vaultKey, e = privateFile(*keyFile, 32)
		if e != nil || len(vaultKey) != 32 {
			log.Fatal(vaultErr)
		}
		defer clear(vaultKey)
	}
	if *play != "" {
		if replay(*play, vaultKey, os.Stdout, *realtime) != nil {
			log.Fatal("录像校验失败")
		}
		return
	}
	if *peer {
		home, e := os.UserHomeDir()
		if e != nil || os.Geteuid() == 0 || archivePeer(home+"/.yzcloud-archives", os.Stdin, os.Stdout) != nil {
			os.Exit(1)
		}
		return
	}
	hosts, err := loadHosts(*config, vaultKey)
	if err != nil {
		log.Fatal(err)
	}
	if *terminal != "" {
		if st, e := os.Stdin.Stat(); e != nil || st.Mode()&os.ModeCharDevice == 0 || flag.NArg() != 0 {
			log.Fatal("需要在本机交互终端运行")
		}
		if e := runTerminal(hosts, *terminal, *audit, *minutes, *record, vaultKey); e != nil {
			log.Fatal(e)
		}
		return
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatal(err)
	}
	var key [32]byte
	if _, err = rand.Read(key[:]); err != nil {
		log.Fatal(err)
	}
	d := &dashboard{rotation: *rotation, vaultKey: vaultKey, grants: *grants, idsGrants: *idsGrants, snap: snapshot{MaintenanceEnabled: *grants != "" || *idsGrants != "", IDSEnabled: *idsGrants != "", NginxEnabled: *grants != ""}, config: *config, hosts: hosts, address: ln.Addr().String(), key: hex.EncodeToString(key[:]), client: client()}
	if *passwords != "" {
		d.passwords = *passwords
		if _, e := d.readBook(); e != nil {
			log.Fatal("请提供有效的加密密码簿和密钥")
		}
	}
	if *accounts != "" {
		if d.openAccounts(*accounts) != nil {
			log.Fatal("无法打开成员账户，请核对密钥、文件锁和主机绑定")
		}
	}
	if *routes != "" {
		d.routes, d.snap.Archives, err = loadArchives(*routes, hosts)
		if err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("http://%s/#%s\n", d.address, d.key)
	go func() {
		for {
			d.refresh()
			time.Sleep(30 * time.Second)
		}
	}()
	srv := http.Server{Handler: d, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 16384}
	log.Fatal(srv.Serve(ln))
}

func (s *snapshot) recordSample(r result, now time.Time) {
	if s.History == nil {
		s.History = make(map[string][]point)
	}
	series := s.History[r.Name]
	for len(series) > 0 && now.Sub(series[0].At) > time.Hour {
		series = series[1:]
	}
	if m := r.Metrics; m != nil && (len(series) == 0 || m.Sampled.After(series[len(series)-1].At)) {
		series = append(series, point{m.Sampled, m.CPU, m.RAM, m.Disk, m.Swap, m.Load})
	}
	if len(series) > 120 {
		series = series[len(series)-120:]
	}
	if len(series) == 0 {
		delete(s.History, r.Name)
	} else {
		s.History[r.Name] = series
	}
}
