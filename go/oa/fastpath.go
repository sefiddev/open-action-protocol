package oa

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sefiddev/dcp/go/oacrypto"
)

// DCP 1.0's fast path (spec §13): the hello with the first call inside, idempotency keys, pipelines, receipts and
// listen. A business built on the Open Action draft never sees them: a business says it speaks them in its signed
// document ("dcp": "1")
// and in its capabilities, and an agent uses a part only with a business that said so.

const (
	// ExtensionDCP names the capabilities of §13.
	ExtensionDCP = "io.github.sefiddev/dcp"
	// MetaIdempotency is the key of a write the agent may retry (§13.2).
	MetaIdempotency = "io.github.sefiddev/dcp-idempotency"
	// MetaReceipt is the business's signature over a confirmed action and its result (§13.4).
	MetaReceipt = "io.github.sefiddev/dcp-receipt"

	// CodeIdempotencyConflict: the key was used before with another request.
	CodeIdempotencyConflict = -32014
	// CodeIdempotencyRequired: the tool changes money or an address and is called only with a key (§13.2).
	CodeIdempotencyRequired = -32016
	// MetaReplayed marks a result given again for a key that already ran (§13.2), as HTTP's Idempotent-Replayed.
	MetaReplayed = "io.github.sefiddev/dcp-replayed"
	// CodeEarlyRefused: the request may not ride the first flight; send it in the session.
	CodeEarlyRefused = -32015

	// PurposeReceipt is the signature purpose of a receipt.
	PurposeReceipt = "receipt"

	// IdempotencyLife is how long a business keeps the result of a keyed call.
	IdempotencyLife = 24 * time.Hour
	// MaxPipeline is the most steps of one pipeline.
	MaxPipeline = 16
	// MaxListen is the longest a listen is held open.
	MaxListen = 25 * time.Second
)

func (s *Server) draft() bool { return s.Legacy == "draft" }
func (s *Server) full() bool  { return s.Legacy == "" }

// ───────────────────────── idempotency (§13.2) ─────────────────────────

// Kept is where a business keeps its keyed calls (§13.2), shared by its instances so that a retry reaching another
// instance still runs nothing twice. Claim marks a key as running, with the request's hash, unless the key is known
// (atomically: Redis SET NX, INSERT … ON CONFLICT DO NOTHING); Get reads it (result nil while it runs); Put keeps a
// finished result; Drop forgets a run that failed, so a retry runs fresh (a failure is never kept). A store that
// cannot be reached fails closed: the call is answered busy, never run without the key.
type Kept interface {
	Claim(ctx context.Context, key string, hash [32]byte, ttl time.Duration) (claimed bool, err error)
	Get(ctx context.Context, key string) (hash [32]byte, result []byte, found bool, err error)
	Put(ctx context.Context, key string, hash [32]byte, result []byte, ttl time.Duration) error
	Drop(ctx context.Context, key string) error
}

// MemoryKept keeps keyed calls in this process: one instance.
type MemoryKept struct {
	mu   sync.Mutex
	kept map[string]*memKept
	Now  func() time.Time
}

type memKept struct {
	hash   [32]byte
	result []byte
	until  time.Time
}

func (m *MemoryKept) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *MemoryKept) Claim(_ context.Context, key string, hash [32]byte, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if m.kept == nil {
		m.kept = map[string]*memKept{}
	}
	if k, ok := m.kept[key]; ok && now.Before(k.until) {
		return false, nil
	}
	if len(m.kept) > 200_000 {
		for id, k := range m.kept {
			if !now.Before(k.until) {
				delete(m.kept, id)
			}
		}
	}
	m.kept[key] = &memKept{hash: hash, until: now.Add(ttl)}
	return true, nil
}

func (m *MemoryKept) Get(_ context.Context, key string) ([32]byte, []byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.kept[key]
	if !ok || !m.now().Before(k.until) {
		return [32]byte{}, nil, false, nil
	}
	return k.hash, k.result, true, nil
}

func (m *MemoryKept) Put(_ context.Context, key string, hash [32]byte, result []byte, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.kept == nil {
		m.kept = map[string]*memKept{}
	}
	m.kept[key] = &memKept{hash: hash, result: result, until: m.now().Add(ttl)}
	return nil
}

func (m *MemoryKept) Drop(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.kept, key)
	return nil
}

// keyedOutcome is what a keyed call came to.
type keyedOutcome int

const (
	keyedRan keyedOutcome = iota
	keyedReplayed
	keyedConflict
	keyedBusy
)

// inFlightWait is how long a retry waits for the first run of its key before it is answered busy (§13.2).
const inFlightWait = 3 * time.Second

// keyedOnce runs a keyed call the first time its key is seen and gives the kept result after that. The same key with
// another request is a conflict; a retry while the first run is still going waits for it a little, then is busy; a
// run that failed keeps nothing, so the next one runs. A store that fails is busy (fail closed).
func (s *Server) keyedOnce(ctx context.Context, key string, hash [32]byte, run func() (*CallResult, error)) (*CallResult, keyedOutcome, error) {
	kept := s.kept()
	for attempt := 0; attempt < 3; attempt++ {
		claimed, err := kept.Claim(ctx, key, hash, IdempotencyLife)
		if err != nil {
			s.log().Error("open action: idempotency store", "err", err)
			return nil, keyedBusy, nil
		}
		if claimed {
			res, err := run()
			if err != nil {
				_ = kept.Drop(ctx, key)
				return nil, keyedRan, err
			}
			if b, merr := json.Marshal(res); merr == nil {
				if perr := kept.Put(ctx, key, hash, b, IdempotencyLife); perr != nil {
					s.log().Error("open action: idempotency store", "err", perr)
				}
			}
			return res, keyedRan, nil
		}
		deadline := s.now().Add(inFlightWait)
		for {
			h, b, found, err := kept.Get(ctx, key)
			if err != nil {
				s.log().Error("open action: idempotency store", "err", err)
				return nil, keyedBusy, nil
			}
			if !found {
				break // the first run failed and was forgotten: claim it again
			}
			if h != hash {
				return nil, keyedConflict, nil
			}
			if b != nil {
				var res CallResult
				if json.Unmarshal(b, &res) != nil {
					return nil, keyedBusy, nil
				}
				return &res, keyedReplayed, nil
			}
			if !s.now().Before(deadline) {
				return nil, keyedBusy, nil
			}
			select {
			case <-ctx.Done():
				return nil, keyedBusy, ctx.Err()
			case <-time.After(25 * time.Millisecond):
			}
		}
	}
	return nil, keyedBusy, nil
}

func idempotencyKey(meta map[string]json.RawMessage) string {
	var key string
	if m, has := meta[MetaIdempotency]; has {
		_ = json.Unmarshal(m, &key)
	}
	if len(key) > 128 {
		return ""
	}
	return key
}

// ───────────────────────── receipts (§13.4) ─────────────────────────

// Receipt is the business's proof of a confirmed action: its signature over who asked, what, and the answer.
type Receipt struct {
	Time int64  `json:"time"`
	Sig  string `json:"sig,omitempty"`
	// JWS is the same receipt on the standard road (decision 0257): a compact JWS of type TypReceipt over the canonical
	// bytes Sig signs
	JWS string `json:"jws,omitempty"`
}

func receiptBytes(agent, business, tool string, args json.RawMessage, e *Envelope, t int64) ([]byte, error) {
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	return oacrypto.CanonicalOf(struct {
		Agent     string          `json:"agent"`
		Business  string          `json:"business"`
		Tool      string          `json:"tool"`
		Arguments json.RawMessage `json:"arguments"`
		Result    *Envelope       `json:"result"`
		Time      int64           `json:"time"`
	}{agent, business, tool, args, e, t})
}

// VerifyReceipt checks the receipt on a result: that this business signed this result for this request of this
// agent. It gives the receipt to keep, or an error when there is none or it does not hold.
func VerifyReceipt(business oacrypto.PublicIdentity, businessHost, agentURL, tool string, args any, res *CallResult) (*Receipt, error) {
	m, has := res.Meta[MetaReceipt]
	if !has || res.StructuredContent == nil {
		return nil, errors.New("dcp: no receipt")
	}
	var r Receipt
	if err := json.Unmarshal(m, &r); err != nil {
		return nil, err
	}
	body, err := receiptBytes(agentURL, businessHost, tool, raw(args), res.StructuredContent, r.Time)
	if err != nil {
		return nil, err
	}
	if r.JWS != "" {
		payload, err := VerifyJWS(r.JWS, business.Ed25519(), TypReceipt)
		if err != nil || string(payload) != string(body) {
			return nil, errors.New("dcp: receipt refused")
		}
		return &r, nil
	}
	if err := business.Verify(PurposeReceipt, body, r.Sig); err != nil {
		return nil, err
	}
	return &r, nil
}

// ───────────────────────── pipelines (§13.3) ─────────────────────────

// Step is one call of a pipeline. In its arguments, {"$from": "<an earlier step's id>", "path": "<JSON Pointer>"}
// stands for a value in that step's result data.
type Step struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// StepResult is what one step gave: a result or an error. The pipeline stops at the first step that is not done.
type StepResult struct {
	ID     string      `json:"id"`
	Result *CallResult `json:"result,omitempty"`
	Error  *RPCError   `json:"error,omitempty"`
}

// PipelineResult is the answer of dcp/pipeline.
type PipelineResult struct {
	ResultType string       `json:"resultType"`
	Steps      []StepResult `json:"steps"`
}

type pipelineParams struct {
	Steps []Step                     `json:"steps"`
	Meta  map[string]json.RawMessage `json:"_meta,omitempty"`
}

// pointer reads a JSON Pointer (RFC 6901) in a decoded JSON value.
func pointer(v any, path string) (any, bool) {
	if path == "" {
		return v, true
	}
	if !strings.HasPrefix(path, "/") {
		return nil, false
	}
	for _, tok := range strings.Split(path[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch x := v.(type) {
		case map[string]any:
			next, ok := x[tok]
			if !ok {
				return nil, false
			}
			v = next
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(x) {
				return nil, false
			}
			v = x[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// resolve replaces every {"$from","path"} in v by the value it names in an earlier step's data.
func resolve(v any, data map[string]any) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		if from, ok := x["$from"].(string); ok && len(x) == 2 {
			if path, ok := x["path"].(string); ok {
				src, known := data[from]
				if !known {
					return nil, errors.New("dcp: step " + strconv.Quote(from) + " has no result to read")
				}
				got, found := pointer(src, path)
				if !found {
					return nil, errors.New("dcp: nothing at " + strconv.Quote(path) + " in step " + strconv.Quote(from))
				}
				return got, nil
			}
		}
		for k, child := range x {
			r, err := resolve(child, data)
			if err != nil {
				return nil, err
			}
			x[k] = r
		}
	case []any:
		for i, child := range x {
			r, err := resolve(child, data)
			if err != nil {
				return nil, err
			}
			x[i] = r
		}
	}
	return v, nil
}

func (s *Server) pipeline(ctx context.Context, req Request, agent string) *Response {
	var p pipelineParams
	if err := json.Unmarshal(req.Params, &p); err != nil || len(p.Steps) == 0 || len(p.Steps) > MaxPipeline {
		return rpcErr(req.ID, CodeInvalidParams, "bad dcp/pipeline")
	}
	out := PipelineResult{ResultType: ResultComplete}
	data := map[string]any{}
	baseKey := idempotencyKey(p.Meta)
	for _, st := range p.Steps {
		if st.ID == "" || st.Name == "" {
			return rpcErr(req.ID, CodeInvalidParams, "a step needs an id and a name")
		}
		if _, twice := data[st.ID]; twice {
			return rpcErr(req.ID, CodeInvalidParams, "step ids must differ")
		}
		args := st.Arguments
		if len(args) > 0 {
			var v any
			if err := json.Unmarshal(args, &v); err != nil {
				return rpcErr(req.ID, CodeInvalidParams, "bad arguments in step "+st.ID)
			}
			r, err := resolve(v, data)
			if err != nil {
				out.Steps = append(out.Steps, StepResult{ID: st.ID, Error: &RPCError{Code: CodeInvalidParams, Message: err.Error()}})
				break
			}
			args, _ = json.Marshal(r)
		}
		meta := map[string]json.RawMessage{}
		for k, v := range p.Meta {
			meta[k] = v
		}
		if baseKey != "" { // each step is kept under its own key, so a retried pipeline runs nothing twice
			meta[MetaIdempotency] = raw(baseKey + ":" + st.ID)
		}
		cp, _ := json.Marshal(CallParams{Name: st.Name, Arguments: args, Meta: meta})
		resp := s.call(ctx, Request{JSONRPC: "2.0", ID: req.ID, Method: "tools/call", Params: cp}, true, agent)
		if resp.Error != nil {
			out.Steps = append(out.Steps, StepResult{ID: st.ID, Error: resp.Error})
			break
		}
		var res CallResult
		if err := json.Unmarshal(resp.Result, &res); err != nil {
			return rpcErr(req.ID, CodeInternal, "pipeline")
		}
		out.Steps = append(out.Steps, StepResult{ID: st.ID, Result: &res})
		if res.StructuredContent == nil || res.StructuredContent.Status != StatusDone {
			break // needs something, or refused: the agent decides what comes next
		}
		var d any
		if len(res.StructuredContent.Data) > 0 {
			_ = json.Unmarshal(res.StructuredContent.Data, &d)
		}
		data[st.ID] = d
	}
	return ok(req.ID, out)
}

// ───────────────────────── listen (§13.5) ─────────────────────────

// toldCall is a call the business wants an agent to run, waiting for an agent that listens.
type toldCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	answer    chan *CallResult
}

type listeners struct {
	mu      sync.Mutex
	queued  map[string][]*toldCall // by agent, not yet handed over
	waiting map[string]*toldCall   // by call id, handed over, not yet answered
	wake    map[string]chan struct{}
	seq     int64
}

func (l *listeners) signal(agent string) chan struct{} {
	if l.wake == nil {
		l.wake = map[string]chan struct{}{}
	}
	ch, ok := l.wake[agent]
	if !ok {
		ch = make(chan struct{}, 1)
		l.wake[agent] = ch
	}
	return ch
}

// Tell asks an agent that listens (an agent with no endpoint of its own) to run one of its tools, and waits for
// the result. It is the same call the business would make to an agent's endpoint, carried down the agent's own
// sealed session.
func (s *Server) Tell(ctx context.Context, agent, name string, args any) (*CallResult, error) {
	l := &s.listen
	l.mu.Lock()
	if l.queued == nil {
		l.queued, l.waiting = map[string][]*toldCall{}, map[string]*toldCall{}
	}
	l.seq++
	c := &toldCall{ID: "t" + strconv.FormatInt(l.seq, 10), Name: name, Arguments: raw(args), answer: make(chan *CallResult, 1)}
	l.queued[agent] = append(l.queued[agent], c)
	ch := l.signal(agent)
	l.mu.Unlock()
	select {
	case ch <- struct{}{}:
	default:
	}
	select {
	case res := <-c.answer:
		return res, nil
	case <-ctx.Done():
		l.mu.Lock()
		delete(l.waiting, c.ID)
		q := l.queued[agent]
		for i, x := range q {
			if x == c {
				l.queued[agent] = append(q[:i:i], q[i+1:]...)
				break
			}
		}
		l.mu.Unlock()
		return nil, ctx.Err()
	}
}

type listenParams struct {
	Wait    int `json:"wait"` // seconds to hold the request open when nothing is queued
	Results []struct {
		ID     string      `json:"id"`
		Result *CallResult `json:"result"`
	} `json:"results,omitempty"`
}

// ListenResult is the answer of dcp/listen: the calls the business wants run.
type ListenResult struct {
	ResultType string      `json:"resultType"`
	Calls      []*toldCall `json:"calls"`
}

func (s *Server) listenCall(ctx context.Context, req Request, agent string) *Response {
	var p listenParams
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return rpcErr(req.ID, CodeInvalidParams, "bad dcp/listen")
	}
	l := &s.listen
	l.mu.Lock()
	if l.queued == nil {
		l.queued, l.waiting = map[string][]*toldCall{}, map[string]*toldCall{}
	}
	for _, r := range p.Results {
		if c, ok := l.waiting[r.ID]; ok && r.Result != nil {
			delete(l.waiting, r.ID)
			c.answer <- r.Result
		}
	}
	take := func() []*toldCall {
		q := l.queued[agent]
		delete(l.queued, agent)
		for _, c := range q {
			l.waiting[c.ID] = c
		}
		return q
	}
	calls := take()
	ch := l.signal(agent)
	l.mu.Unlock()
	if len(calls) == 0 {
		wait := time.Duration(p.Wait) * time.Second
		if wait > MaxListen {
			wait = MaxListen
		}
		if wait > 0 {
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-ch:
				l.mu.Lock()
				calls = take()
				l.mu.Unlock()
			case <-t.C:
			case <-ctx.Done():
			}
		}
	}
	if calls == nil {
		calls = []*toldCall{}
	}
	return ok(req.ID, ListenResult{ResultType: ResultComplete, Calls: calls})
}

// ───────────────────────── the hello (§13.1) ─────────────────────────

type sealedPart struct {
	Nonce string `json:"nonce"`
	Time  int64  `json:"time"`
	Body  string `json:"body"` // base64url of the sealed bytes
}

type helloParams struct {
	Hello json.RawMessage `json:"hello"`
	Early *sealedPart     `json:"early,omitempty"`
}

type helloResult struct {
	Answer oacrypto.HelloAnswer `json:"answer"`
	Early  *sealedPart          `json:"early,omitempty"`
}

var b64url = base64.RawURLEncoding

type pathKey struct{}

func (s *Server) hello(ctx context.Context, req Request) *Response {
	if !s.full() {
		return rpcErr(req.ID, CodeNoMethod, "method not found")
	}
	var p helloParams
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return rpcErr(req.ID, CodeInvalidParams, "bad dcp/hello")
	}
	h, err := oacrypto.ParseHelloRequest(p.Hello)
	if err != nil {
		return rpcErr(req.ID, CodeInvalidParams, "bad dcp/hello")
	}
	kem, found := s.KEMs[h.KID]
	if !found {
		return rpcErr(req.ID, CodeRefused, "unknown kid")
	}
	if s.Agents == nil || (s.Sessions == nil && s.tickets == nil) {
		return rpcErr(req.ID, CodeRefused, "sessions are off")
	}
	if ok, wait := s.shakes.allow(s.Limit, h.Agent, s.now()); !ok {
		return tooMany(req.ID, wait) // §4.9: before any lookup or cryptography
	}
	a, err := s.Agents.Agent(ctx, h.Agent)
	if err != nil {
		return rpcErr(req.ID, CodeRefused, "unknown agent")
	}
	must, err := oacrypto.NeedHybrid(s.Doc.PQ, s.Identity.Hybrid() && kem.Hybrid(), a.PQ, a.Hybrid)
	if err != nil {
		return rpcErr(req.ID, CodeRefused, err.Error())
	}
	sess, early, ans, err := oacrypto.AcceptHello(kem, h, a.Sign, must, s.now())
	if err != nil {
		s.log().Warn("dcp: hello refused", "agent", h.Agent, "err", err)
		return rpcErr(req.ID, CodeRefused, "hello refused")
	}
	// a hello is taken once: a resent one (with its early request) is refused inside the clock window, and the
	// clock refuses it after
	if s.Replay != nil && s.Replay.Seen("hello\x00"+h.Agent, h.Nonce, 2*oacrypto.MaxSkew+time.Minute) {
		return rpcErr(req.ID, CodeRefused, "hello already used")
	}
	if err := s.keepSession(ctx, sess, h.Agent); err != nil {
		return rpcErr(req.ID, CodeInternal, "session store")
	}
	out := helloResult{Answer: ans}
	if p.Early != nil {
		path, _ := ctx.Value(pathKey{}).(string)
		body, err := b64url.DecodeString(p.Early.Body)
		if err != nil {
			return rpcErr(req.ID, CodeInvalidParams, "bad early")
		}
		var resp *Response
		plain, err := early.Open("POST", path, oacrypto.Sealed{Session: early.ID, Nonce: p.Early.Nonce, Time: p.Early.Time, Body: body}, nil, s.now())
		switch {
		case err != nil:
			resp = rpcErr(nil, CodeEarlyRefused, "the early request did not open")
		case !s.earlyAllowed(plain):
			resp = rpcErr(nil, CodeEarlyRefused, "only a read or a keyed call may ride the hello; send it in the session")
		default:
			resp = s.handle(ctx, plain, sess != nil, h.Agent, "")
		}
		rb, _ := json.Marshal(resp)
		m, err := sess.Seal("POST", path, rb, s.now())
		if err != nil {
			return rpcErr(req.ID, CodeInternal, "seal")
		}
		out.Early = &sealedPart{Nonce: m.Nonce, Time: m.Time, Body: b64url.EncodeToString(m.Body)}
	}
	return ok(req.ID, out)
}

// earlyAllowed: the first flight has no forward secrecy and its replay guard is only as wide as the instances that
// share it, so it carries a call to a tool marked read, or a call the business will run once whatever happens
// (an idempotency key). Nothing else.
func (s *Server) earlyAllowed(plain []byte) bool {
	var req Request
	if json.Unmarshal(plain, &req) != nil || req.Method != "tools/call" {
		return false
	}
	var p CallParams
	if json.Unmarshal(req.Params, &p) != nil {
		return false
	}
	t, found := s.byName[p.Name]
	if !found {
		return false
	}
	return t.Meta.Read || idempotencyKey(p.Meta) != ""
}

func argsHash(name string, args json.RawMessage) [32]byte {
	return sha256.Sum256(append(append([]byte(name), 0), args...))
}
