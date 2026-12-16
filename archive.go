package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const archiveLimit = 16 << 30

type archiveRoute struct {
	From, To, SourceSSH, TargetSSH, SHA256 string
	Size                                   int64
}
type archiveStatus struct {
	From, To, SHA256, State, Request string
	Size                             int64
	Running                          bool
}
type archiveMessage struct {
	Action, SHA256 string
	Size           int64
}

var aliasPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$`)
var noReceipt = errors.New("未收到完整回执")
var wrongReceipt = errors.New("回执摘要不一致")
var sourceError = errors.New("来源归档不完整或摘要不一致")
var badArchive = errors.New("归档参数或校验无效")

func loadArchives(path string, hosts []host) ([]archiveRoute, []archiveStatus, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 65536 {
		return nil, nil, badArchive
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var routes []archiveRoute
	if dec.Decode(&routes) != nil || dec.Decode(new(any)) != io.EOF || len(routes) < 1 || len(routes) > 64 {
		return nil, nil, badArchive
	}
	var rows []archiveStatus
	known := func(n string) bool { return slices.ContainsFunc(hosts, func(h host) bool { return h.Name == n }) }
	aliases := map[string]string{}
	names := map[string]string{}
	for _, r := range routes {
		if !known(r.From) || !known(r.To) || r.From == r.To || !validKey.MatchString(r.SHA256) || r.Size <= 0 || r.Size > archiveLimit {
			return nil, nil, badArchive
		}
		for name, alias := range map[string]string{r.From: r.SourceSSH, r.To: r.TargetSSH} {
			if !aliasPattern.MatchString(alias) || aliases[alias] != "" && aliases[alias] != name || names[name] != "" && names[name] != alias {
				return nil, nil, badArchive
			}
			aliases[alias], names[name] = name, alias
		}
		rows = append(rows, archiveStatus{From: r.From, To: r.To, SHA256: r.SHA256, Size: r.Size, State: "待核验"})
	}
	return routes, rows, nil
}

func readArchive(path string, m archiveMessage, w io.Writer) error {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() != m.Size {
		return badArchive
	}
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(st, opened) {
		return badArchive
	}
	digest := sha256.New()
	n, e := io.Copy(io.MultiWriter(w, digest), io.LimitReader(f, m.Size+1))
	if e != nil || n != m.Size || fmt.Sprintf("%x", digest.Sum(nil)) != m.SHA256 {
		return badArchive
	}
	return nil
}

// The SSH account owns a private, flat directory. No path is accepted over stdin.
func archivePeer(root string, input io.Reader, out io.Writer) error {
	st, e := os.Lstat(root)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return badArchive
	}
	reader := bufio.NewReaderSize(input, 1024)
	line, e := reader.ReadSlice('\n')
	var m archiveMessage
	if e != nil || json.Unmarshal(line, &m) != nil || !validKey.MatchString(m.SHA256) || m.Size <= 0 || m.Size > archiveLimit {
		return badArchive
	}
	path := filepath.Join(root, m.SHA256)
	switch m.Action {
	case "export", "fetch":
		suffix := ".export"
		if m.Action == "fetch" {
			suffix = ".backup"
		}
		if readArchive(path+suffix, m, io.Discard) != nil {
			return badArchive
		}
		return readArchive(path+suffix, m, out)
	case "verify", "verify-restored":
		suffix := ".backup"
		if m.Action == "verify-restored" {
			suffix = ".restored"
		}
		if readArchive(path+suffix, m, io.Discard) != nil {
			return badArchive
		}
	case "store", "restore":
		suffix := ".backup"
		if m.Action == "restore" {
			suffix = ".restored"
		}
		file, e := os.CreateTemp(root, ".partial-")
		if e != nil {
			return e
		}
		defer os.Remove(file.Name())
		digest := sha256.New()
		n, e := io.Copy(io.MultiWriter(file, digest), io.LimitReader(reader, m.Size+1))
		syncErr := file.Sync()
		closeErr := file.Close()
		if e != nil || syncErr != nil || closeErr != nil || n != m.Size || fmt.Sprintf("%x", digest.Sum(nil)) != m.SHA256 {
			return badArchive
		}
		if e = os.Link(file.Name(), path+suffix); e != nil {
			return e
		}
		dir, e := os.Open(root)
		if e != nil {
			return e
		}
		defer dir.Close()
		if dir.Sync() != nil || readArchive(path+suffix, m, io.Discard) != nil {
			return badArchive
		}
	default:
		return badArchive
	}
	_, e = fmt.Fprintln(out, m.SHA256)
	return e
}

func archiveSSH(ctx context.Context, alias string) *exec.Cmd {
	return exec.CommandContext(ctx, "ssh", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oClearAllForwardings=yes", "-oForwardAgent=no", "-oConnectTimeout=10", "-oControlPath=none", "--", alias, "yzcloud -archive-stdio")
}
func moveArchive(ctx context.Context, r archiveRoute, action string, cmd func(context.Context, string) *exec.Cmd) error {
	src, dst, read, write := r.SourceSSH, r.TargetSSH, "export", "store"
	switch action {
	case "restore":
		src, dst, read, write = dst, src, "fetch", "restore"
	case "verify":
		write = "verify"
	case "verify-restored":
		dst, write = src, "verify-restored"
	case "backup":
	default:
		return badArchive
	}
	header := func(op string) string {
		b, _ := json.Marshal(archiveMessage{op, r.SHA256, r.Size})
		return string(b) + "\n"
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sink := cmd(cctx, dst)
	var stream io.Reader = strings.NewReader(header(write))
	var source *exec.Cmd
	var pipe io.ReadCloser
	var body *io.LimitedReader
	digest := sha256.New()
	if action == "backup" || action == "restore" {
		source = cmd(cctx, src)
		source.Stdin = strings.NewReader(header(read))
		var e error
		pipe, e = source.StdoutPipe()
		if e != nil {
			return e
		}
		if e = source.Start(); e != nil {
			return e
		}
		defer func() {
			if source.ProcessState == nil {
				cancel()
				pipe.Close()
				source.Wait()
			}
		}()
		body = &io.LimitedReader{R: pipe, N: r.Size + 1}
		stream = io.MultiReader(stream, io.TeeReader(body, digest))
	}
	sink.Stdin = stream
	reply, e := sink.StdoutPipe()
	if e != nil {
		return e
	}
	if e = sink.Start(); e != nil {
		return e
	}
	b, e := io.ReadAll(io.LimitReader(reply, 66))
	if e != nil || len(b) != 65 || b[64] != '\n' {
		cancel()
		if pipe != nil {
			pipe.Close()
		}
		reply.Close()
		sink.Wait()
		return noReceipt
	}
	if string(b[:64]) != r.SHA256 {
		cancel()
		if pipe != nil {
			pipe.Close()
		}
		reply.Close()
		sink.Wait()
		return wrongReceipt
	}
	// A matching header alone cannot attest to a completed transfer.
	if e = sink.Wait(); e != nil {
		return noReceipt
	}
	if body != nil {
		if body.N != 1 || fmt.Sprintf("%x", digest.Sum(nil)) != r.SHA256 {
			return sourceError
		}
		if e = source.Wait(); e != nil {
			return noReceipt
		}
	}
	return nil
}

func (d *dashboard) archive(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.Header.Get("Origin") != "http://"+d.address || r.Header.Get("Content-Type") != "application/json" {
		w.WriteHeader(403)
		return
	}
	var in struct {
		Index           int
		Action, Confirm string
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF || in.Index < 0 || in.Index >= len(d.routes) || !slices.Contains([]string{"backup", "verify", "restore", "verify-restored"}, in.Action) {
		w.WriteHeader(400)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	row := &d.snap.Archives[in.Index]
	route := d.routes[in.Index]
	if in.Confirm != in.Action+" "+route.SHA256+" "+row.Request || slices.ContainsFunc(d.snap.Archives, func(a archiveStatus) bool { return a.Running }) {
		w.WriteHeader(409)
		return
	}
	row.Running, row.State, row.Request = true, "处理中", identifier()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		e := moveArchive(ctx, route, in.Action, archiveSSH)
		d.mu.Lock()
		defer d.mu.Unlock()
		row.Running = false
		row.State = map[string]string{"backup": "副本摘要已核验", "verify": "摘要一致", "restore": "已恢复至独立文件", "verify-restored": "恢复文件摘要一致"}[in.Action]
		if e != nil {
			switch {
			case ctx.Err() != nil:
				row.State = "操作超时，结果未确认"
			case errors.Is(e, wrongReceipt), errors.Is(e, sourceError):
				row.State = e.Error() + "，结果未确认"
			case errors.Is(e, noReceipt):
				row.State = "回执缺失，结果未确认"
			default:
				row.State = "连接或启动失败，结果未确认"
			}
		}
		d.logActivity(route.From, map[string]string{"backup": "备份至 ", "verify": "核验副本 ", "restore": "从节点恢复 ", "verify-restored": "核验恢复文件，备份节点 "}[in.Action]+route.To, row.State, row.Request)
	}()
	w.WriteHeader(202)
}
