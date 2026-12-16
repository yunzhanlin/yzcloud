package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestArchiveHelper(t *testing.T) {
	if os.Getenv("YZ_TEST_PEER") != "" {
		if archivePeer(os.Getenv("YZ_TEST_PEER"), os.Stdin, os.Stdout) != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
}
func TestArchiveRoundTrip(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, path := range []string{a, b} {
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	data := bytes.Repeat([]byte("归档"), 40000)
	r := archiveRoute{From: "甲", To: "乙", SHA256: sum(data), Size: int64(len(data)), SourceSSH: a, TargetSSH: b}
	source := filepath.Join(a, r.SHA256+".export")
	if e := os.WriteFile(source, data, 0600); e != nil {
		t.Fatal(e)
	}
	cmd := func(ctx context.Context, path string) *exec.Cmd {
		c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestArchiveHelper$")
		c.Env = append(os.Environ(), "YZ_TEST_PEER="+path)
		return c
	}
	run := func(action string, ok bool) {
		t.Helper()
		if e := moveArchive(context.Background(), r, action, cmd); (e == nil) != ok {
			t.Fatalf("%s: %v", action, e)
		}
	}
	run("backup", true)
	run("backup", false)
	run("verify", true)
	run("verify-restored", false)
	run("restore", true)
	run("verify-restored", true)
	run("restore", false)
	restored, e := os.ReadFile(filepath.Join(a, r.SHA256+".restored"))
	if e != nil || !bytes.Equal(data, restored) {
		t.Fatal("restored data")
	}
	if e = os.WriteFile(filepath.Join(a, r.SHA256+".restored"), bytes.Repeat([]byte("x"), len(data)), 0600); e != nil {
		t.Fatal(e)
	}
	run("verify-restored", false)
	run("verify", true)
	if e = os.WriteFile(filepath.Join(b, r.SHA256+".backup"), []byte("bad"), 0600); e != nil {
		t.Fatal(e)
	}
	run("verify", false)
	for _, m := range []archiveMessage{{"store", "../escape", 1}, {"store", sum(data), 1}, {"shell", sum(data), 1}} {
		header, _ := json.Marshal(m)
		if archivePeer(a, bytes.NewReader(append(header, '\n', 'x')), new(bytes.Buffer)) == nil {
			t.Fatal("accepted invalid request")
		}
	}
}

func TestArchiveScope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routes.json")
	h := []host{{Name: "source"}, {Name: "target"}}
	r := archiveRoute{From: "source", To: "target", SourceSSH: "src-ops", TargetSSH: "dst-ops", SHA256: sum([]byte("ok")), Size: 2}
	for _, bad := range []string{"", "-oProxyCommand", r.SourceSSH, "dst ops", "ssh@host", "dst\n"} {
		invalid := r
		invalid.TargetSSH = bad
		b, _ := json.Marshal([]archiveRoute{invalid})
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		if _, _, e := loadArchives(path, h); e == nil {
			t.Fatal("unsafe alias")
		}
	}
	b, _ := json.Marshal([]archiveRoute{r})
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
	routes, rows, e := loadArchives(path, h)
	if e != nil {
		t.Fatal(e)
	}
	d := dashboard{key: "private", address: "127.0.0.1:1122", routes: routes, snap: snapshot{Archives: rows}}
	data, _ := json.Marshal(d.snap)
	if bytes.Contains(data, []byte("ops")) || bytes.Contains(data, []byte("private")) {
		t.Fatal("credentials disclosed")
	}
	for i, want := range []int{401, 403, 409, 409} {
		body, _ := json.Marshal(map[string]any{"Index": 0, "Action": "backup", "Confirm": "backup " + r.SHA256 + " "})
		req := httptest.NewRequest("POST", "http://"+d.address+"/api/archive", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if i > 0 {
			req.Header.Set("Authorization", "Bearer private")
		}
		if i > 1 {
			req.Header.Set("Origin", "http://"+d.address)
		}
		if i == 2 {
			rows[0].Running = true
		}
		if i == 3 {
			rows[0].Running = false
			rows[0].Request = "prior"
		}
		w := httptest.NewRecorder()
		d.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatal(i, w.Code)
		}
	}
}

func TestArchiveMissingReply(t *testing.T) {
	ctx := context.Background()
	r := archiveRoute{SourceSSH: "src", TargetSSH: "dst", Size: 4, SHA256: sum([]byte("data"))}
	for _, tc := range []struct {
		payload, reply string
		want           error
	}{
		{"data", "", noReceipt},
		{"data", sum([]byte("test")), wrongReceipt},
		{"dat", r.SHA256, sourceError},
		{"dAta", r.SHA256, sourceError},
		{"data", r.SHA256, nil},
	} {
		run := func(ctx context.Context, alias string) *exec.Cmd {
			if alias == "src" {
				return exec.CommandContext(ctx, "sh", "-c", `cat >/dev/null; printf %s "$1"`, "src", tc.payload)
			}
			return exec.CommandContext(ctx, "sh", "-c", `cat >/dev/null; printf '%s\n' "$1"`, "dst", tc.reply)
		}
		if e := moveArchive(ctx, r, "backup", run); e != tc.want {
			t.Fatalf("got %v want %v", e, tc.want)
		}
	}
}
