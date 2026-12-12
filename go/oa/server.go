package oa

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sefiddev/dcp/go/oacrypto"
)

// MaxBody is the largest request body a server reads.
const MaxBody = 1 << 20

// Call is one tools/call as a handler sees it.
type Call struct {
	Name      string
	Args      json.RawMessage
	Inputs    map[string]json.RawMessage // answers to an earlier InputRequiredResult, by its keys ({"action","content"})
	State     string                     // the requestState the server sent with it, echoed back
	Identity  *Claims                    // the signed-in person, verified; nil for none
	Guest     string                     // the guest cart handle, when there is no identity
	IfVersion string                     // the version the agent holds, for a cheap re-check
	Agent     string                     // the agent's discovery URL; "" for a plain public call
	Meta      map[string]json.RawMessage
}

// Tool is one tool a server offers.
type Tool struct {
	Def    ToolDef
	Meta   ToolMeta
	Handle func(ctx context.Context, c *Call) (*CallResult, error)
}

// Answer wraps an envelope as a tools/call result, with the plain text MCP clients read.
func Answer(e *Envelope) *CallResult {
	return &CallResult{ResultType: ResultComplete, Content: []Content{{Type: "text", Text: e.Text()}}, StructuredContent: e, IsError: e.Status == StatusRefused}
}

// Knowledge is what a server offers as resources.
type Knowledge interface {
	List(ctx context.Context, cursor string) (ResourceList, error)
	// Read gives the item, or notModified when ifVersion is still its version.
	Read(ctx context.Context, uri, ifVersion string, agent string) (ReadResult, error)
}

// AgentInfo is what a server knows of an agent: its signing key and its post-quantum stance.
type AgentInfo struct {
	Sign   oacrypto.PublicIdentity
	PQ     string
	Hybrid bool
	// Notices is where to send change notices.
	Notices string
	// Interventions are the steps the agent's document says it can carry out with the person (§3.4)
	Interventions []string
}

// AgentCan says whether the calling agent's document lists an intervention (§3.4): a business asks for a step only
// when the agent can carry it out, and otherwise answers with its own page to continue on.
func (s *Server) AgentCan(ctx context.Context, c *Call, what string) bool {
	if s.Agents == nil || c == nil || c.Agent == "" {
		return false
	}
	a, err := s.Agents.Agent(ctx, c.Agent)
	return err == nil && slices.Contains(a.Interventions, what)
}

// Agents finds an agent by its discovery URL: pinned in config, or fetched and pinned on first contact.
type Agents interface {
	Agent(ctx context.Context, url string) (AgentInfo, error)
}

// StaticAgents is a fixed set of agents the business trusts, pinned in its config.
type StaticAgents map[string]AgentInfo

// Agent finds a pinned agent.
func (s StaticAgents) Agent(_ context.Context, url string) (AgentInfo, error) {
	a, ok := s[url]
	if !ok {
		return AgentInfo{}, errors.New("open action: unknown agent")
	}
	return a, nil
}

// Sessions keeps open sessions; a server with several instances keeps them in a shared store.
type Sessions interface {
	Put(ctx context.Context, st oacrypto.Stored, agent string) error
	Get(ctx context.Context, sid string) (oacrypto.Stored, string, bool)
}

// MemorySessions is an in-process Sessions.
type MemorySessions struct {
	mu sync.Mutex
	m  map[string]memSession
}

type memSession struct {
	st    oacrypto.Stored
	agent string
}

// Put keeps a session.
func (m *MemorySessions) Put(_ context.Context, st oacrypto.Stored, agent string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m == nil {
		m.m = map[string]memSession{}
	}
	now := time.Now().Unix()
	for k, v := range m.m {
		if v.st.Expires < now {
			delete(m.m, k)
		}
	}
	m.m[st.ID] = memSession{st, agent}
	return nil
}

// Get finds a session.
func (m *MemorySessions) Get(_ context.Context, sid string) (oacrypto.Stored, string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.m[sid]
	return s.st, s.agent, ok
}

// Server is an Open Action business endpoint.
type Server struct {
	Doc      Document // name, endpoint, pq, notices and profiles; keys are filled from Identity and KEMs
	Host     string   // this business's host, the aud of identities
	Identity *oacrypto.Identity
	// PreviousIdentity, for at least 7 days after a key change, vouches for Identity in the document (spec §3.3), so
	// every agent that pinned the old key moves its pin to the new one
	PreviousIdentity *oacrypto.Identity
	KEMs             map[string]*oacrypto.KEMKey // by kid; the first published is Doc.Keys.KEM[0]
	SignKID          string
	Agents           Agents
	Sessions         Sessions
	Replay           oacrypto.ReplayGuard
	// KeepSessions keeps each session here even when its agent carries it as a ticket (§4.8): for a business that
	// seals notices to its agents down their own sessions (§3.1); without it a ticketed session is kept nowhere
	KeepSessions bool
	// GuardReads remembers every sealed message's nonce, reads too: DCP's rule before 2026-12-12 (§4.5 now lets reads
	// go unremembered); for a business that wants it, and for measuring the difference
	GuardReads bool
	// TicketKeys holds the random hourly ticket keys (§4.8), shared by every instance of this business: one record per
	// hour, never one per agent. Nil keeps them in this process (one instance; a restart makes agents shake hands
	// again once); several instances give the same store (Redis SET NX, a table row per hour).
	TicketKeys oacrypto.TicketKeys
	// Kept holds keyed calls (§13.2), shared by every instance so a retry that reaches another runs nothing twice; nil
	// keeps them in this process (one instance).
	Kept Kept
	// Limit bounds handshakes per agent and in all, per minute (§4.9); the zero value takes the defaults (60, 600)
	Limit     HandshakeLimit
	Tools     []Tool
	Knowledge Knowledge
	Feed      Feed
	Version   string
	// Path is the endpoint's public path, which sealed messages are bound to, when a proxy in front rewrites it
	// (default: the request's own path).
	Path string
	// AllowOrigins are the browser origins allowed to call (MCP: a present, unknown Origin is refused with 403).
	AllowOrigins []string

	// Legacy makes the server behave as a business built on the Open Action draft (2026-12-08), before DCP 1.0:
	// "draft" is that draft as it was (every identity verified on every call, none of §13); "draft+ref" adds identity
	// by reference only. For measuring the difference and for testing a DCP 1.0 agent against an older business;
	// leave it empty.
	Legacy string

	ids     identities        // verified identities by agent and reference (1.1, §4.7.1)
	tickets *oacrypto.Tickets // session tickets and sealed references (§4.8): nothing kept per agent
	opened  openedTickets     // tickets this instance opened lately: a cache, never the truth
	memKept MemoryKept        // keyed calls (§13.2) when no shared Kept is given
	shakes  handshakes        // handshakes this minute (§4.9)
	listen  listeners         // calls waiting for agents that listen (2, §13.5)
	Log     *slog.Logger
	Now     func() time.Time

	once    sync.Once
	docBody []byte
	docErr  error
	byName  map[string]*Tool
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// kept is the store of keyed calls: the business's own, or this process.
func (s *Server) kept() Kept {
	if s.Kept != nil {
		return s.Kept
	}
	return &s.memKept
}

func (s *Server) setup() {
	s.once.Do(func() {
		if s.Identity != nil && s.full() {
			keys := s.TicketKeys
			if keys == nil {
				keys = &oacrypto.MemoryTicketKeys{}
			}
			s.tickets = &oacrypto.Tickets{Keys: keys}
		}
		s.byName = map[string]*Tool{}
		for i := range s.Tools {
			t := &s.Tools[i]
			if t.Def.Meta == nil {
				t.Def.Meta = map[string]any{}
			}
			t.Def.Meta[Extension] = t.Meta
			if t.Def.InputSchema == nil {
				t.Def.InputSchema = json.RawMessage(`{"type":"object"}`)
			}
			s.byName[t.Def.Name] = t
		}
		if s.Doc.PQ == "" {
			s.Doc.PQ = "preferred"
		}
		d := s.Doc
		d.MCP = []string{MCPVersion}
		if s.full() {
			d.DCP = "1"
		}
		d.Keys.Sign = []Key{{KID: s.SignKID, Alg: s.Identity.Public().Alg, Pub: s.Identity.Public().Encode()}}
		d.Keys.KEM = nil
		d.Signatures, d.SigningKeys = SigProfile, []oacrypto.JWK{s.Identity.Public().JWK()}
		kids := make([]string, 0, len(s.KEMs))
		for kid := range s.KEMs {
			kids = append(kids, kid)
		}
		sort.Strings(kids)
		for _, kid := range kids {
			k := s.KEMs[kid]
			d.Keys.KEM = append(d.Keys.KEM, Key{KID: kid, Alg: k.Public().Alg, Pub: k.Public().Encode()})
		}
		s.docBody, s.docErr = SignDocumentRotated(d, s.Identity, s.PreviousIdentity, s.now())
	})
}

// Discovery is the signed discovery document to serve at WellKnown.
func (s *Server) Discovery() ([]byte, error) {
	s.setup()
	return s.docBody, s.docErr
}

// ServeDiscovery serves the discovery document, with its ETag: an agent that has it already gets 304 and no body,
// about 0.3 kB in place of 9 kB (a hybrid document is two post-quantum keys and one hybrid signature; decision 0251).
func (s *Server) ServeDiscovery(w http.ResponseWriter, r *http.Request) {
	body, err := s.Discovery()
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	tag := DocETag(body)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("ETag", tag)
	if r != nil && ETagMatch(r.Header.Get("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(body)
}

// DocETag is a document's strong ETag: the first 16 bytes of its SHA-256, base64url, quoted.
func DocETag(body []byte) string {
	h := sha256.Sum256(body)
	return `"` + base64.RawURLEncoding.EncodeToString(h[:16]) + `"`
}

// ETagMatch says whether an If-None-Match header names tag (RFC 9110 §13.1.2: a list, «*», weak tags compared weakly).
func ETagMatch(header, tag string) bool {
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimPrefix(strings.TrimSpace(t), "W/")
		if t == "*" || (t != "" && t == strings.TrimPrefix(tag, "W/")) {
			return true
		}
	}
	return false
}

// ServeHTTP is the endpoint: plain JSON-RPC for discovery, the handshake and public tools; sealed for the rest.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.setup()
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil || len(body) > MaxBody {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	path := r.URL.Path
	if s.Path != "" {
		path = s.Path
	}
	ctx := context.WithValue(r.Context(), pathKey{}, path)
	if o := r.Header.Get("Origin"); o != "" && !slices.Contains(s.AllowOrigins, o) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	if r.Header.Get("Signature-Input") != "" {
		s.serveSigned(ctx, w, r, body, path)
		return
	}
	if r.Header.Get("Content-Type") != SealedType {
		var probe struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(body, &probe) == nil && len(probe.ID) == 0 && strings.HasPrefix(probe.Method, "notifications/") {
			w.WriteHeader(http.StatusAccepted) // a notification has no answer
			return
		}
		var ticketOut string
		if r.Header.Get("OA-Tickets") == "1" && s.tickets != nil {
			ctx = context.WithValue(ctx, ticketKey{}, &ticketOut) // §4.8: this agent carries its session
		}
		resp := s.handle(ctx, body, false, "", r.Header.Get("MCP-Protocol-Version"))
		if ticketOut != "" {
			w.Header().Set("OA-Ticket", ticketOut)
		}
		status := http.StatusOK
		if resp.Error != nil {
			switch resp.Error.Code {
			case CodeParse, CodeInvalidRequest, CodeInvalidParams, CodeHeaderMismatch, CodeUnsupportedVersion:
				status = http.StatusBadRequest
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(resp)
		return
	}
	sid := r.Header.Get("OA-Session")
	var st oacrypto.Stored
	var agent string
	ok := false
	// §4.8: the session the agent carries, opened with today's or yesterday's key; else the one kept here
	var sess *oacrypto.Session
	if tk := r.Header.Get("OA-Ticket"); tk != "" && s.tickets != nil {
		// an instance that opened this ticket lately has its session ready (the keys, the ciphers); any other opens it
		if c, hit := s.opened.get(tk, s.now()); hit && c.sess.ID == sid {
			sess, agent, ok = c.sess, c.agent, true
		} else if got, a, err := s.tickets.OpenTicket(tk, s.now()); err == nil && got.ID == sid {
			if sess, err = oacrypto.Load(got, s.now()); err == nil {
				agent, ok = a, true
				s.opened.put(tk, sess, a)
			}
		}
	}
	if !ok && s.Sessions != nil {
		st, agent, ok = s.Sessions.Get(ctx, sid)
		if ok {
			sess, err = oacrypto.Load(st, s.now())
		}
	}
	if !ok || err != nil {
		writeJSON(w, rpcErr(nil, CodeSessionUnknown, "session unknown or expired"))
		return
	}
	t, _ := strconv.ParseInt(r.Header.Get("OA-Time"), 10, 64)
	nonce := r.Header.Get("OA-Nonce")
	plain, err := sess.Open(r.Method, path, oacrypto.Sealed{Session: sid, Nonce: nonce, Time: t, Body: body}, nil, s.now())
	// §4.5: a message that changes anything is refused the second time its nonce is seen; one that only reads is
	// answered again (its answer is sealed to the agent, a replay changes nothing), so 98% of a store's day keeps no
	// memory at all
	if err == nil && s.Replay != nil && (s.GuardReads || !s.readOnly(plain)) && s.Replay.Seen(sid, nonce, oacrypto.ReplayWindow) {
		err = oacrypto.ErrReplay
	}
	if err != nil {
		s.log().Warn("open action: sealed message refused", "err", err)
		writeJSON(w, rpcErr(nil, CodeSessionUnknown, "message refused"))
		return
	}
	resp := s.handle(ctx, plain, true, agent, "")
	out, _ := json.Marshal(resp)
	m, err := sess.Seal(r.Method, path, out, s.now())
	if err != nil {
		writeJSON(w, rpcErr(nil, CodeSessionUnknown, "session expired"))
		return
	}
	writeSealed(w, m)
}

// serveSigned answers a request on the standard road (decision 0257): RFC 9421 signed, over TLS, answered in plain
// JSON. The caller is the agent named by Signature-Agent; nothing is kept per agent.
func (s *Server) serveSigned(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, path string) {
	agent, sigID, err := VerifyRequest(ctx, r, body, path, s.agentKey, s.now())
	if err != nil {
		s.log().Warn("open action: signature refused", "err", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(rpcErr(nil, CodeRefused, "signature refused"))
		return
	}
	// a write is refused the second time its signature is seen; a read is answered again (the answer goes to the
	// same agent over TLS, a replay changes nothing), so most of a store's day keeps no record at all
	if s.Replay != nil && (s.GuardReads || !s.readOnly(body)) && s.Replay.Seen(agent, sigID, SigWindow) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(rpcErr(nil, CodeRefused, "signature already used"))
		return
	}
	resp := s.handle(context.WithValue(ctx, signedKey{}, true), body, true, agent, r.Header.Get("MCP-Protocol-Version"))
	writeJSON(w, resp)
}

type signedKey struct{}

// signedRoadCall says whether this call came on the standard road (decision 0257).
func signedRoadCall(ctx context.Context) bool { v, _ := ctx.Value(signedKey{}).(bool); return v }

// agentKey finds a calling agent's key through Agents (pinned, or fetched and pinned on first contact).
func (s *Server) agentKey(ctx context.Context, url, _ string) (oacrypto.PublicIdentity, error) {
	if s.Agents == nil {
		return oacrypto.PublicIdentity{}, errors.New("open action: no agents known")
	}
	a, err := s.Agents.Agent(ctx, url)
	if err != nil {
		return oacrypto.PublicIdentity{}, err
	}
	return a.Sign, nil
}

// SealedType is the content type of a sealed message.
const SealedType = "application/oa-sealed"

func writeSealed(w http.ResponseWriter, m oacrypto.Sealed) {
	w.Header().Set("Content-Type", SealedType)
	w.Header().Set("OA-Session", m.Session)
	w.Header().Set("OA-Nonce", m.Nonce)
	w.Header().Set("OA-Time", strconv.FormatInt(m.Time, 10))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(m.Body)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func rpcErr(id json.RawMessage, code int, msg string) *Response {
	return &Response{JSONRPC: "2.0", ID: id, Error: &RPCError{Code: code, Message: msg}}
}

func ok(id json.RawMessage, v any) *Response {
	b, err := json.Marshal(v)
	if err != nil {
		return rpcErr(id, CodeInternal, "internal error")
	}
	return &Response{JSONRPC: "2.0", ID: id, Result: b}
}

// mcpMethods are MCP's own; each request of them carries the protocol version and the client's capabilities in _meta.
var mcpMethods = map[string]bool{"server/discover": true, "tools/list": true, "tools/call": true, "resources/list": true, "resources/read": true}

// checkMeta applies MCP 2026-07-28's per-request rules (basic/versioning, streamable-http).
func checkMeta(req Request, header string) *Response {
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	_ = json.Unmarshal(req.Params, &p)
	var version string
	if v, has := p.Meta[MetaProtocolVersion]; !has || json.Unmarshal(v, &version) != nil || version == "" {
		// an older MCP client (initialize first, no per-request _meta) is served as such
		if header == "" || slices.Contains(LegacyVersions, header) {
			return nil
		}
		return rpcErr(req.ID, CodeInvalidParams, "_meta needs "+MetaProtocolVersion)
	}
	if c, has := p.Meta[MetaClientCapabilities]; !has || len(c) == 0 || c[0] != '{' {
		return rpcErr(req.ID, CodeInvalidParams, "_meta needs "+MetaClientCapabilities)
	}
	if header != "" && header != version {
		return rpcErr(req.ID, CodeHeaderMismatch, "MCP-Protocol-Version differs from _meta")
	}
	if version != MCPVersion {
		e := rpcErr(req.ID, CodeUnsupportedVersion, "unsupported protocol version")
		e.Error.Data = map[string]any{"supported": []string{MCPVersion}, "requested": version}
		return e
	}
	return nil
}

// handle answers one JSON-RPC message; sess is nil for a plain (unsealed) one. header is the plain request's
// MCP-Protocol-Version header ("" inside a sealed message, where only _meta counts).
func (s *Server) handle(ctx context.Context, body []byte, authed bool, agent, header string) *Response {
	var req Request
	// §4.6: a request two parsers could read differently (a key twice, an integer a double cannot hold, a lone
	// surrogate) is refused before anything reads it
	if err := oacrypto.CheckJSON(body); err != nil {
		return rpcErr(nil, CodeParse, "parse error: "+err.Error())
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return rpcErr(nil, CodeParse, "parse error")
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		return rpcErr(req.ID, CodeInvalidRequest, "invalid request")
	}
	if mcpMethods[req.Method] {
		if bad := checkMeta(req, header); bad != nil {
			return bad
		}
	}
	sealed := authed // a sealed session or an RFC 9421 signature: the caller is a known agent
	switch req.Method {
	case "ping":
		return ok(req.ID, struct{}{})
	case "initialize":
		// older MCP revisions begin with initialize; answer in the client's revision when it is one we know
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		v := LegacyVersions[0]
		if slices.Contains(LegacyVersions, p.ProtocolVersion) || p.ProtocolVersion == MCPVersion {
			v = p.ProtocolVersion
		}
		d := s.discover().(map[string]any)
		return ok(req.ID, map[string]any{"protocolVersion": v, "capabilities": d["capabilities"], "serverInfo": map[string]string{"name": s.Doc.Name, "version": s.Version}})
	case "server/discover":
		return ok(req.ID, s.discover())
	case "oa/session.open":
		return s.sessionOpen(ctx, req)
	case "dcp/hello":
		return s.hello(ctx, req)
	case "dcp/pipeline", "dcp/listen":
		if !s.full() {
			return rpcErr(req.ID, CodeNoMethod, "method not found")
		}
		if !sealed {
			return rpcErr(req.ID, CodeSessionNeeded, "this needs a sealed session")
		}
		if req.Method == "dcp/listen" {
			return s.listenCall(ctx, req, agent)
		}
		return s.pipeline(ctx, req, agent)
	case "tools/list":
		list := ToolList{ResultType: ResultComplete, Tools: []ToolDef{}, TTLMs: 3600_000, CacheScope: "public"}
		for _, t := range s.Tools {
			list.Tools = append(list.Tools, t.Def)
		}
		return ok(req.ID, list)
	case "tools/call":
		return s.call(ctx, req, sealed, agent)
	case "resources/list", "resources/read":
		if s.Knowledge == nil {
			return rpcErr(req.ID, CodeNoMethod, "no knowledge")
		}
		return s.resources(ctx, req, agent)
	case "oa/changes":
		if s.Feed == nil {
			return rpcErr(req.ID, CodeNoMethod, "no change feed")
		}
		if !sealed {
			return rpcErr(req.ID, CodeSessionNeeded, "the change feed needs a sealed session")
		}
		var p struct {
			Cursor string `json:"cursor"`
			Limit  int    `json:"limit"`
		}
		_ = json.Unmarshal(req.Params, &p)
		page, err := s.Feed.Changes(ctx, p.Cursor, p.Limit)
		if err != nil {
			s.log().Error("open action: changes", "err", err)
			return rpcErr(req.ID, CodeInternal, "changes unavailable")
		}
		page.ResultType = ResultComplete
		return ok(req.ID, page)
	}
	return rpcErr(req.ID, CodeNoMethod, "method not found")
}

func (s *Server) discover() any {
	return map[string]any{
		"resultType":        ResultComplete,
		"supportedVersions": []string{MCPVersion},
		"capabilities": map[string]any{
			"tools":      map[string]any{},
			"resources":  map[string]any{},
			"extensions": s.extensions(),
		},
		"_meta":      map[string]any{MetaServerInfo: map[string]string{"name": s.Doc.Name, "version": s.Version}},
		"ttlMs":      3600_000,
		"cacheScope": "public",
	}
}

// extensions is what this business speaks: the Open Action extension every party knows, and DCP 1.0's parts beside it.
func (s *Server) extensions() map[string]any {
	x := map[string]any{Extension: map[string]any{"version": "1", "identityRef": !s.draft(), "profiles": s.Doc.Profiles, "pq": s.Doc.PQ, "changes": s.Feed != nil}}
	if s.full() {
		x[ExtensionDCP] = map[string]any{"version": "1.0", "hello": true, "idempotency": true, "pipeline": true, "receipts": true, "listen": true, "tickets": s.tickets != nil}
	}
	return x
}

func (s *Server) sessionOpen(ctx context.Context, req Request) *Response {
	open, err := oacrypto.ParseOpenRequest(req.Params)
	if err != nil {
		return rpcErr(req.ID, CodeInvalidParams, "bad session.open")
	}
	kem, found := s.KEMs[open.KID]
	if !found {
		return rpcErr(req.ID, CodeRefused, "unknown kid")
	}
	if s.Agents == nil || (s.Sessions == nil && s.tickets == nil) {
		return rpcErr(req.ID, CodeRefused, "sessions are off")
	}
	if ok, wait := s.shakes.allow(s.Limit, open.Agent, s.now()); !ok {
		return tooMany(req.ID, wait) // §4.9: before any lookup or cryptography
	}
	a, err := s.Agents.Agent(ctx, open.Agent)
	if err != nil {
		return rpcErr(req.ID, CodeRefused, "unknown agent")
	}
	must, err := oacrypto.NeedHybrid(s.Doc.PQ, s.Identity.Hybrid() && kem.Hybrid(), a.PQ, a.Hybrid)
	if err != nil {
		return rpcErr(req.ID, CodeRefused, err.Error())
	}
	sess, ans, err := oacrypto.AcceptSession(s.Identity, kem, open, a.Sign, must, s.now())
	if err != nil {
		s.log().Warn("open action: session refused", "agent", open.Agent, "err", err)
		return rpcErr(req.ID, CodeRefused, "session refused")
	}
	if err := s.keepSession(ctx, sess, open.Agent); err != nil {
		return rpcErr(req.ID, CodeInternal, "session store")
	}
	return ok(req.ID, ans)
}

func (s *Server) call(ctx context.Context, req Request, sealed bool, agent string) *Response {
	var p CallParams
	if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
		return rpcErr(req.ID, CodeInvalidParams, "bad tools/call")
	}
	t, found := s.byName[p.Name]
	if !found {
		return rpcErr(req.ID, CodeInvalidParams, "unknown tool")
	}
	if !sealed && !t.Meta.Public {
		return rpcErr(req.ID, CodeSessionNeeded, "this tool needs a sealed session")
	}
	c := &Call{Name: p.Name, Args: p.Arguments, Inputs: p.InputResponses, State: p.RequestState, Agent: agent, Meta: p.Meta}
	identityRefOut := ""
	if c.Args == nil {
		c.Args = json.RawMessage(`{}`)
	}
	if m, has := p.Meta[Extension]; has {
		var x struct {
			IfVersion string `json:"ifVersion"`
		}
		_ = json.Unmarshal(m, &x)
		c.IfVersion = x.IfVersion
	}
	if g, has := p.Meta[MetaGuest]; has {
		_ = json.Unmarshal(g, &c.Guest)
	}
	if id, has := p.Meta[MetaIdentity]; has {
		if !sealed {
			return rpcErr(req.ID, CodeSessionNeeded, "an identity travels only sealed")
		}
		a, err := s.Agents.Agent(ctx, agent)
		if err != nil {
			return rpcErr(req.ID, CodeRefused, "unknown agent")
		}
		// 1.1 (§4.7.1): a reference to an identity this agent already proved, or the full identity, verified once
		// and held until it expires
		if jws := jwsOf(id); jws != "" {
			// the standard road (decision 0257): the identity as a JWS the agent signed; nothing is held for it
			if c.Identity, err = VerifyClaimsJWS(jws, a.Sign, s.Host, s.now()); err != nil {
				return ok(req.ID, Answer(Needs(ReasonSignin, "The sign-in is not valid any more; sign in again.", nil)))
			}
		} else if s.draft() {
			if c.Identity, err = VerifyClaims(id, a.Sign, s.Host, s.now()); err != nil {
				return ok(req.ID, Answer(Needs(ReasonSignin, "The sign-in is not valid any more; sign in again.", nil)))
			}
		} else if ref := refOf(id); ref != "" {
			if strings.HasPrefix(ref, "r2.") && s.tickets != nil {
				// §4.7.1: a sealed reference, the identity this business verified, opened with its own day key
				raw, err := s.tickets.OpenRef(ref, agent, s.now())
				var cl Claims
				if err != nil || json.Unmarshal(raw, &cl) != nil || cl.Exp <= s.now().Unix() {
					return rpcErr(req.ID, CodeIdentityUnknown, "identity reference unknown; send the identity")
				}
				c.Identity = &cl
			} else {
				held, has := s.ids.get(agent, ref, s.now())
				if !has {
					return rpcErr(req.ID, CodeIdentityUnknown, "identity reference unknown; send the identity")
				}
				c.Identity = held
			}
		} else {
			ref := IdentityRef(id)
			if held, has := s.ids.get(agent, ref, s.now()); has {
				c.Identity = held
			} else {
				if c.Identity, err = VerifyClaims(id, a.Sign, s.Host, s.now()); err != nil {
					return ok(req.ID, Answer(Needs(ReasonSignin, "The sign-in is not valid any more; sign in again.", nil)))
				}
				if s.tickets == nil {
					s.ids.put(agent, ref, c.Identity, s.now())
				}
			}
			identityRefOut = ref
			if s.tickets != nil {
				// nothing kept: the reference is the identity itself, sealed for this agent until it expires
				cl := *c.Identity
				cl.Sig = "" // verified once here; the 4.4 kB signature need not travel again
				body, _ := json.Marshal(cl)
				if sealed, err := s.tickets.SealRef(agent, body, c.Identity.Exp, s.now()); err == nil {
					identityRefOut = sealed
				}
			}
		}
	}
	if t.Meta.Signin == "yes" && c.Identity == nil {
		return ok(req.ID, Answer(Needs(ReasonSignin, "Sign in first.", nil)))
	}
	if t.Meta.MaxAge > 0 && c.Identity != nil && s.now().Unix()-c.Identity.IAT > int64(t.Meta.MaxAge) {
		return ok(req.ID, Answer(Needs(ReasonSignin, "Sign in again for this step.", map[string]int{"maxAge": t.Meta.MaxAge})))
	}
	if t.Meta.Scope != "" && c.Identity != nil && len(c.Identity.Scope) > 0 && !slices.Contains(c.Identity.Scope, t.Meta.Scope) {
		// §9.4: the person let this agent do less than this; the agent asks them, it never widens the scope itself
		return ok(req.ID, Answer(Needs(ReasonScope, "The person has not allowed this step for this agent.", map[string]string{"scope": t.Meta.Scope})))
	}
	run := func() (*CallResult, error) { return t.Handle(ctx, c) }
	var res *CallResult
	var err error
	key := idempotencyKey(p.Meta)
	if key == "" && t.Meta.Key == "required" && sealed && s.full() {
		// §13.2: a call that places an order, makes a payment link or changes an address is taken only with a key, so
		// a retry after a lost answer can never do it twice
		return rpcErr(req.ID, CodeIdempotencyRequired, "this tool is called only with an idempotency key")
	}
	replayed := false
	if key != "" && sealed && s.full() {
		// the same key is the same call: it runs once, and a retry gets the first answer (§13.2)
		var out keyedOutcome
		res, out, err = s.keyedOnce(ctx, agent+"\x00"+key, argsHash(p.Name, c.Args), run)
		switch out {
		case keyedConflict:
			return rpcErr(req.ID, CodeIdempotencyConflict, "this idempotency key was used with another request")
		case keyedBusy:
			if err == nil {
				b := Refused(ReasonBusy, "The same request is still running; try again in a moment.")
				b.Reason.RetryAfter = 2
				return ok(req.ID, Answer(b))
			}
		case keyedReplayed:
			replayed = true
		}
		if res != nil {
			cp := *res // the kept result is shared; this answer's _meta is its own
			cp.Meta = nil
			res = &cp
		}
	} else {
		res, err = run()
	}
	if err != nil {
		s.log().Error("open action: tool failed", "tool", p.Name, "err", err)
		return ok(req.ID, Answer(Refused(ReasonBusy, "The shop did not answer; try again in a moment.")))
	}
	if res.StructuredContent != nil && len(res.Content) == 0 {
		res.Content = []Content{{Type: "text", Text: res.StructuredContent.Text()}}
		res.IsError = res.StructuredContent.Status == StatusRefused
	}
	if res.ResultType == "" {
		res.ResultType = ResultComplete
	}
	if identityRefOut != "" {
		if res.Meta == nil {
			res.Meta = map[string]json.RawMessage{}
		}
		res.Meta[MetaIdentity] = raw(identityRef{identityRefOut})
	}
	if replayed { // §13.2: the agent knows this answer is the first run's, given again
		if res.Meta == nil {
			res.Meta = map[string]json.RawMessage{}
		}
		res.Meta[MetaReplayed] = raw(true)
	}
	// a receipt for what the person said yes to: the business's signature over the request and its answer (§13.4)
	if s.full() && sealed && t.Meta.Confirm == "yes" && res.StructuredContent != nil && res.StructuredContent.Status == StatusDone {
		now := s.now().Unix()
		if body, err := receiptBytes(agent, s.Host, p.Name, c.Args, res.StructuredContent, now); err == nil {
			rc := Receipt{Time: now}
			if signedRoadCall(ctx) {
				rc.JWS, err = SignJWS(s.Identity, body, TypReceipt) // the standard road (decision 0257)
			} else {
				rc.Sig, err = s.Identity.Sign(PurposeReceipt, body)
			}
			if err == nil {
				if res.Meta == nil {
					res.Meta = map[string]json.RawMessage{}
				}
				res.Meta[MetaReceipt] = raw(rc)
			}
		}
	}
	if s.full() && sealed {
		// only a DCP client reads a sealed answer, and it reads structuredContent: the text copy MCP asks for plain
		// clients is left out, about half of every read's bytes (spec §4.5; DCP lightness, 2026-12-12)
		res.Content = []Content{}
	}
	return ok(req.ID, res)
}

func (s *Server) resources(ctx context.Context, req Request, agent string) *Response {
	var p struct {
		Cursor string                     `json:"cursor"`
		URI    string                     `json:"uri"`
		Meta   map[string]json.RawMessage `json:"_meta"`
	}
	_ = json.Unmarshal(req.Params, &p)
	if req.Method == "resources/list" {
		list, err := s.Knowledge.List(ctx, p.Cursor)
		if err != nil {
			return rpcErr(req.ID, CodeInternal, "resources unavailable")
		}
		list.ResultType = ResultComplete
		return ok(req.ID, list)
	}
	var x struct {
		IfVersion string `json:"ifVersion"`
	}
	if m, has := p.Meta[Extension]; has {
		_ = json.Unmarshal(m, &x)
	}
	res, err := s.Knowledge.Read(ctx, p.URI, x.IfVersion, agent)
	if err != nil {
		return rpcErr(req.ID, CodeInvalidParams, "no such resource")
	}
	res.ResultType = ResultComplete
	return ok(req.ID, res)
}

type ticketKey struct{}

// keepSession hands the session to its agent as a ticket when the agent asked for one (§4.8), else keeps it here.
func (s *Server) keepSession(ctx context.Context, sess *oacrypto.Session, agent string) error {
	if out, _ := ctx.Value(ticketKey{}).(*string); out != nil && s.tickets != nil {
		tk, err := s.tickets.SealTicket(sess.Store(), agent, s.now())
		if err == nil {
			*out = tk
			if s.KeepSessions && s.Sessions != nil {
				return s.Sessions.Put(ctx, sess.Store(), agent)
			}
			return nil
		}
	}
	if s.Sessions == nil {
		return errors.New("open action: no session store and no ticket")
	}
	return s.Sessions.Put(ctx, sess.Store(), agent)
}

// readOnly says whether a sealed request only reads (§4.5): discovery's own methods, a tool marked read, a pipeline of
// tools marked read. Anything else, or anything unreadable, counts as a write.
func (s *Server) readOnly(plain []byte) bool {
	var req struct {
		Method string `json:"method"`
		Params struct {
			Name  string `json:"name"`
			Steps []struct {
				Name string `json:"name"`
			} `json:"steps"`
		} `json:"params"`
	}
	if json.Unmarshal(plain, &req) != nil {
		return false
	}
	read := func(name string) bool { t := s.byName[name]; return t != nil && t.Meta.Read }
	switch req.Method {
	case "tools/list", "resources/list", "resources/read", "ping":
		return true
	case "tools/call":
		return read(req.Params.Name)
	case "dcp/pipeline":
		if len(req.Params.Steps) == 0 {
			return false
		}
		for _, st := range req.Params.Steps {
			if !read(st.Name) {
				return false
			}
		}
		return true
	}
	return false
}

// openedTickets keeps the sessions of tickets this instance opened lately, so a busy agent's every request does not
// open its ticket again. A cache only: bounded, dropped at random when full, never consulted for a ticket it does not
// hold exactly, and a session past its expiry is not served from it.
type openedTickets struct {
	mu sync.Mutex
	m  map[string]openedTicket
}

type openedTicket struct {
	sess  *oacrypto.Session
	agent string
}

const openedTicketsMax = 8192

func (o *openedTickets) get(tk string, now time.Time) (openedTicket, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	c, ok := o.m[tk]
	if ok && !now.Before(c.sess.Expires) {
		delete(o.m, tk)
		return openedTicket{}, false
	}
	return c, ok
}

func (o *openedTickets) put(tk string, sess *oacrypto.Session, agent string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = map[string]openedTicket{}
	}
	if len(o.m) >= openedTicketsMax {
		for k := range o.m { // Go's map order is random: this drops an arbitrary one
			delete(o.m, k)
			break
		}
	}
	o.m[tk] = openedTicket{sess, agent}
}
