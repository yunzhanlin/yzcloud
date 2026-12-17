package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
	"unicode"
)

const recordingLimit = 64 << 20

type recorder struct {
	file     *os.File
	key      []byte
	id, prev string
	start    time.Time
	size     int
}
type frame struct {
	Session, Previous string
	Millis            int64
	Output            []byte
	End               bool
}

func (r *recorder) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return r.frame(p, false)
}
func (r *recorder) frame(p []byte, end bool) (int, error) {
	raw, e := json.Marshal(frame{r.id, r.prev, time.Since(r.start).Milliseconds(), p, end})
	if e != nil {
		return 0, e
	}
	enc, e := protect(r.key, raw, true)
	clear(raw)
	if e != nil {
		return 0, e
	}
	line, e := json.Marshal(enc)
	if e != nil || r.size+len(line)+1 > recordingLimit {
		return 0, vaultErr
	}
	if _, e = r.file.Write(append(line, '\n')); e != nil {
		return 0, e
	}
	r.size += len(line) + 1
	r.prev = sum(enc)
	return len(p), nil
}
func replay(path string, key []byte, out io.Writer, realtime bool) error {
	data, e := privateFile(path, recordingLimit)
	if e != nil {
		return e
	}
	// Verify the whole chain before rendering any untrusted terminal output.
	for pass := 0; pass < 2; pass++ {
		dec := json.NewDecoder(bytes.NewReader(data))
		var prev, id string
		var last int64
		for {
			var enc []byte
			if dec.Decode(&enc) != nil {
				return vaultErr
			}
			raw, e := protect(key, enc, false)
			if e != nil {
				return e
			}
			var f frame
			if json.Unmarshal(raw, &f) != nil || f.Session == "" || prev != "" && id != f.Session || prev != f.Previous || f.Millis < last || f.Millis > 480*60000+60000 {
				return vaultErr
			}
			clear(raw)
			if f.End {
				if dec.Decode(new(any)) != io.EOF || len(f.Output) != 0 {
					return vaultErr
				}
				break
			}
			if pass == 1 {
				if realtime {
					time.Sleep(time.Duration(f.Millis-last) * time.Millisecond)
				}
				clean := bytes.Map(func(c rune) rune {
					if c != '\n' && c != '\t' && !unicode.IsPrint(c) {
						return -1
					}
					return c
				}, f.Output)
				if _, e = fmt.Fprintf(out, "[%d ms] %s", f.Millis, clean); e != nil {
					return e
				}
			}
			last = f.Millis
			id = f.Session
			prev = sum(enc)
		}
	}
	return nil
}
