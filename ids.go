package main

import (
	"fmt"
	"net/http"
	"time"
)

type syncReceipt struct {
	Grant    string `json:"grant_id"`
	Expires  int64  `json:"expires"`
	Revision int64  `json:"revision"`
	Sequence uint64 `json:"sequence"`
	Checked  int64  `json:"checked"`
	Request  string `json:"request_id"`
	State    string `json:"state"`
}

func (o *operation) idsPreview(c *http.Client) bool {
	var r syncReceipt
	if !callMaintenance(c, o.peer, "GET", "ids", nil, &r) || r.Grant != sum([]byte(o.peer.Token)) || r.State != "ready" || r.Request != "" || r.Revision < 1 || r.Expires <= time.Now().Unix() || r.Expires > time.Now().Unix()+1830 {
		return false
	}
	o.Plan = sum([]byte(fmt.Sprintf("ids:%s:%d:%d:%d", r.Grant, r.Revision, r.Expires, r.Sequence)))
	o.Expires = r.Expires
	o.ids = r
	o.Sequence = r.Sequence
	o.Checked = r.Checked
	return true
}
func (o *operation) idsRun(c *http.Client, query bool) {
	o.State = "待核对"
	var r syncReceipt
	if query {
		if !callMaintenance(c, o.peer, "GET", "ids", nil, &r) {
			return
		}
	} else {
		copy := *o
		if !copy.idsPreview(c) || copy.Plan != o.Plan {
			o.State = "计划或授权变化，未执行"
			return
		}
		input := map[string]any{"request_id": o.ID, "grant_id": o.ids.Grant, "revision": o.ids.Revision}
		if !callMaintenance(c, o.peer, "POST", "ids", input, &r) {
			return
		}
	}
	if r.Request != o.ID || r.Grant != o.ids.Grant || r.Expires != o.Expires || r.Revision != o.ids.Revision || r.Sequence < o.Sequence {
		return
	}
	switch r.State {
	case "verified":
		if r.Checked > 0 && r.Sequence > 0 {
			o.State = "已验签并缓存"
			o.Sequence = r.Sequence
			o.Checked = r.Checked
		}
	case "failed":
		o.State = "规则检查失败"
	}
}
