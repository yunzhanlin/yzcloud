package main

import (
	"context"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var localAccount = regexp.MustCompile("^[a-z_][a-z0-9_-]{0,30}$")

func (d *dashboard) rotationHost(c credential) string {
	if c.Account == "root" || !localAccount.MatchString(c.Account) {
		return ""
	}
	for _, h := range d.hosts {
		if d.rotation == terminalID(h)+":"+c.Account && h.Name == c.Host && h.JumpSSH == "" && !h.IDSOnly && aliasPattern.MatchString(h.TerminalSSH) {
			return h.TerminalSSH
		}
	}
	return ""
}

// Only the signed-in unprivileged account can change its own password.
// The command and arguments never contain either password.
func changeOwnPassword(alias string, c credential, next string) bool {
	if !aliasPattern.MatchString(alias) || !localAccount.MatchString(c.Account) || c.Account == "root" || c.Password == "" || strings.ContainsAny(c.Password+next, "\r\n\x00") || next == c.Password || len(next) < 16 || len(next) > 128 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-T", "-oBatchMode=yes", "-oPreferredAuthentications=publickey", "-oStrictHostKeyChecking=yes", "-oControlPath=none", "-oForwardAgent=no", "-oClearAllForwardings=yes", "-oForwardX11=no", "-oPermitLocalCommand=no", "-oRemoteCommand=none", "-oProxyJump=none", "--", alias,
		`test "$(/usr/bin/id -u)" -ge 1000 && test "$(/usr/bin/id -un)" = `+c.Account+` && exec /usr/bin/passwd`)
	cmd.Stdin = strings.NewReader(c.Password + "\n" + next + "\n" + next + "\n")
	return cmd.Run() == nil
}
