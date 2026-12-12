package oa

import (
	"encoding/json"
	"sync"
	"time"
)

// CodeTooMany: too many handshakes from this agent, or to this business, this minute; try again after
// data.retryAfter seconds (§4.9).
const CodeTooMany = -32017

// HandshakeLimit bounds what strangers can cost a business (§4.9). A handshake costs a post-quantum signature check
// and a decapsulation, so each agent gets at most PerAgent a minute and the business at most Total; past that the
// handshake is answered at once, before any cryptography. With tickets (§4.8) a healthy agent shakes hands with a
// business about once a day, so the defaults leave a wide margin. A zero field takes its default; -1 turns it off.
type HandshakeLimit struct {
	PerAgent int
	Total    int
}

type handshakes struct {
	mu     sync.Mutex
	window int64
	total  int
	per    map[string]int
}

// allow counts one handshake from agent, or gives the seconds to wait.
func (h *handshakes) allow(l HandshakeLimit, agent string, now time.Time) (bool, int) {
	per, total := l.PerAgent, l.Total
	if per == 0 {
		per = 60
	}
	if total == 0 {
		total = 600
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	w := now.Unix() / 60
	if w != h.window {
		h.window, h.total, h.per = w, 0, map[string]int{}
	}
	wait := int(60 - now.Unix()%60)
	if (total > 0 && h.total >= total) || (per > 0 && h.per[agent] >= per) {
		return false, wait
	}
	if len(h.per) > 100_000 { // a flood of made-up agent names stays bounded
		return false, wait
	}
	h.total++
	h.per[agent]++
	return true, 0
}

func tooMany(id json.RawMessage, wait int) *Response {
	return &Response{JSONRPC: "2.0", ID: id, Error: &RPCError{Code: CodeTooMany, Message: "too many handshakes; try again later", Data: map[string]int{"retryAfter": wait}}}
}
