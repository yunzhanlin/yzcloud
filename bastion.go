package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func sessionLog(path string, cmd *exec.Cmd, jump, id, state string) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errors.New("审计文件权限无效")
	}
	if e = json.NewEncoder(f).Encode(map[string]any{"time": time.Now().UTC(), "session": id, "uid": os.Geteuid(), "target": cmd.Args[len(cmd.Args)-1], "jump": jump, "state": state}); e != nil {
		return e
	}
	return f.Sync()
}
func runTerminal(hosts []host, id, audit string, minutes int) error {
	c, e := terminalCommand(hosts, id)
	if e != nil {
		return e
	}
	var jump string
	for _, h := range hosts {
		if terminalID(h) == id {
			jump = h.JumpSSH
		}
	}
	if minutes < 1 || minutes > 480 {
		return errors.New("会话时长须为 1 至 480 分钟")
	}
	if jump != "" {
		if audit == "" {
			return errors.New("堡垒机会话需要 -audit 指定私有日志文件")
		}
		check, err := exec.Command("ssh", "-G", "--", jump).Output()
		policy := "\n" + string(check)
		if err != nil || !strings.Contains(policy, "\nstricthostkeychecking true\n") || !strings.Contains(policy, "\nforwardagent no\n") {
			return errors.New("请核对跳板机别名的 StrictHostKeyChecking yes 和 ForwardAgent no")
		}
	}
	session := identifier()
	if audit != "" && sessionLog(audit, c, jump, session, "start") != nil {
		return errors.New("无法写入会话审计")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(minutes)*time.Minute)
	defer cancel()
	process := exec.CommandContext(ctx, c.Path, c.Args[1:]...)
	process.Stdin, process.Stdout, process.Stderr = c.Stdin, c.Stdout, c.Stderr
	e = process.Run()
	state := "closed"
	if e != nil {
		state = "failed"
	}
	if ctx.Err() != nil {
		state = "expired"
	}
	if audit != "" && sessionLog(audit, c, jump, session, state) != nil {
		return errors.New("会话结束审计写入失败")
	}
	if state == "expired" {
		return errors.New("会话已达到时间上限")
	}
	return e
}
