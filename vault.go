package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"syscall"
)

var vaultHeader = []byte("YZCLOUD-VAULT-1\n")
var vaultErr = errors.New("无法核对凭据文件、权限或密钥")

func privateFile(path string, max int64) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > max || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, vaultErr
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, vaultErr
	}
	defer f.Close()
	now, e := f.Stat()
	if e != nil || !os.SameFile(st, now) {
		return nil, vaultErr
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || len(b) == 0 || int64(len(b)) > max {
		return nil, vaultErr
	}
	return b, nil
}
func protect(key, data []byte, seal bool) ([]byte, error) {
	if len(key) != 32 {
		return nil, vaultErr
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, vaultErr
	}
	a, e := cipher.NewGCM(block)
	if e != nil {
		return nil, vaultErr
	}
	if seal {
		nonce := make([]byte, a.NonceSize())
		if _, e = rand.Read(nonce); e != nil {
			return nil, vaultErr
		}
		return a.Seal(append(bytes.Clone(vaultHeader), nonce...), nonce, data, vaultHeader), nil
	}
	if !bytes.HasPrefix(data, vaultHeader) || len(data) < len(vaultHeader)+a.NonceSize()+a.Overhead() {
		return nil, vaultErr
	}
	b := data[len(vaultHeader):]
	out, e := a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], vaultHeader)
	if e != nil {
		return nil, vaultErr
	}
	return out, nil
}
func vaultCommand(op, keyPath, src, dst string) error {
	var data []byte
	if op == "keygen" {
		if src != "" || dst != "" {
			return vaultErr
		}
		dst = keyPath
		data = make([]byte, 32)
		if _, e := rand.Read(data); e != nil {
			return vaultErr
		}
	} else {
		if op != "seal" && op != "unseal" {
			return vaultErr
		}
		k, e := privateFile(keyPath, 32)
		if e != nil {
			return vaultErr
		}
		defer clear(k)
		raw, e := privateFile(src, 256<<10)
		if e != nil {
			return vaultErr
		}
		defer clear(raw)
		if op == "seal" && (len(raw) > 128<<10 || bytes.HasPrefix(raw, vaultHeader)) {
			return vaultErr
		}
		data, e = protect(k, raw, op == "seal")
		if e != nil {
			return e
		}
	}
	defer clear(data)
	f, e := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return vaultErr
	}
	_, err := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err != nil || syncErr != nil || closeErr != nil {
		os.Remove(dst)
		return vaultErr
	}
	return nil
}
