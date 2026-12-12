package oa

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sefiddev/dcp/go/oacrypto"
)

// Pins keeps the signing key each business showed on first contact (spec §3, trust).
type Pins interface {
	Pin(site string) (oacrypto.PublicIdentity, bool)
	Keep(site string, key oacrypto.PublicIdentity)
}

// MemoryPins is an in-process Pins.
type MemoryPins struct {
	mu sync.Mutex
	m  map[string]oacrypto.PublicIdentity
}

// Pin gives the kept key.
func (p *MemoryPins) Pin(site string) (oacrypto.PublicIdentity, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k, ok := p.m[site]
	return k, ok
}

// Keep keeps a key.
func (p *MemoryPins) Keep(site string, key oacrypto.PublicIdentity) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]oacrypto.PublicIdentity{}
	}
	p.m[site] = key
}

// Client is an agent speaking Open Action to businesses.
type Client struct {
	Identity *oacrypto.Identity
	AgentURL string // the agent's own discovery URL, which businesses pin
	PQ       string // the agent's own stance: "required", "preferred" or "none"
	HTTP     *http.Client
	Pins     Pins
	Now      func() time.Time
	// Road picks how calls that need a known agent travel: "" takes the standard road (RFC 9421 over TLS, decision
	// 0257) when the business offers it, else the sealed session; "sealed" keeps the sealed session.
	Road string

	mu       sync.Mutex
	sites    map[string]*Site
	nextID   atomic.Int64
	sessions map[string]*oacrypto.Session
	tickets  map[string]string // each site's session ticket, when it gave one (§4.8)
	claims   map[string]signedClaims
	safe     *http.Client // the §3.2 client, made once when HTTP is nil
}

type signedClaims struct {
	body  json.RawMessage
	until time.Time
	refs  map[string]string // by business discovery URL: the reference that business gave for this identity (1.1)
}

// claimsFor signs the person's identity for a business once and reuses it for most of its 300 s life: one ML-DSA
// signature per person per business every four minutes instead of one per call. It only travels sealed. It also
// gives the reference the business at site gave for it, when it gave one (1.1).
func (c *Client) claimsFor(aud, site string, who Claims) (body json.RawMessage, key, ref string, err error) {
	key = aud + "\x00" + who.Sub + "\x00" + who.Phone + "\x00" + who.Email + "\x00" + who.Via
	now := c.now()
	c.mu.Lock()
	hit, ok := c.claims[key]
	c.mu.Unlock()
	if ok && now.Before(hit.until) {
		return hit.body, key, hit.refs[site], nil
	}
	body, err = SignClaims(who, c.Identity, aud, now)
	if err != nil {
		return nil, "", "", err
	}
	c.mu.Lock()
	if c.claims == nil || len(c.claims) > 100_000 {
		c.claims = map[string]signedClaims{}
	}
	c.claims[key] = signedClaims{body: body, until: now.Add(MaxIdentityLife - 60*time.Second)}
	c.mu.Unlock()
	return body, key, "", nil
}

// keepRef remembers the reference a business gave for the identity it was just sent (never for an older one).
func (c *Client) keepRef(key, site string, body json.RawMessage, ref string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	hit, ok := c.claims[key]
	if !ok || string(hit.body) != string(body) {
		return
	}
	if hit.refs == nil {
		hit.refs = map[string]string{}
	}
	hit.refs[site] = ref
	c.claims[key] = hit
}

func (c *Client) forgetRef(key, site string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if hit, ok := c.claims[key]; ok {
		delete(hit.refs, site)
	}
}

// Site is a business as the client knows it.
type Site struct {
	URL      string // the discovery URL
	Doc      *Document
	Endpoint *url.URL
	Fetched  time.Time
	ETag     string // the document's ETag, asked back with If-None-Match on the hourly refresh (decision 0251)
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.safe == nil {
		c.safe = SafeHTTPClient(20 * time.Second) // §3.2: https, no redirect, no special-use address
	}
	return c.safe
}

// ErrKeyChanged is a business whose key changed without being signed by the pinned key; its owner must confirm it.
var ErrKeyChanged = errors.New("open action: the business's key changed; confirm it in the panel")

// Discover reads and checks a business's discovery document. docURL is the full URL of the document (usually
// https://<host>/.well-known/open-action.json). A document is kept for an hour.
func (c *Client) Discover(ctx context.Context, docURL string) (*Site, error) {
	c.mu.Lock()
	prev, had := c.sites[docURL]
	if had && c.now().Sub(prev.Fetched) < time.Hour {
		c.mu.Unlock()
		return prev, nil
	}
	c.mu.Unlock()
	if err := CheckFetchURL(docURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, docURL, nil)
	if err != nil {
		return nil, err
	}
	if had && prev.ETag != "" {
		req.Header.Set("If-None-Match", prev.ETag)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && had && prev.ETag != "" {
		// the same signed document: already verified against the pin, so only its time moves
		s := *prev
		s.Fetched = c.now()
		c.mu.Lock()
		c.sites[docURL] = &s
		c.mu.Unlock()
		return &s, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("open action: discovery: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	if err != nil {
		return nil, err
	}
	var pinned *oacrypto.PublicIdentity
	if c.Pins != nil {
		if k, ok := c.Pins.Pin(docURL); ok {
			pinned = &k
		}
	}
	doc, err := VerifyDocument(body, pinned)
	if err != nil {
		if pinned != nil {
			return nil, ErrKeyChanged
		}
		return nil, err
	}
	ep, err := url.Parse(doc.Endpoint)
	if err != nil || ep.Host == "" {
		return nil, errors.New("open action: discovery has no endpoint")
	}
	if c.Pins != nil {
		if k, err := doc.SignKey(); err == nil {
			c.Pins.Keep(docURL, k)
		}
	}
	s := &Site{URL: docURL, Doc: doc, Endpoint: ep, Fetched: c.now(), ETag: resp.Header.Get("ETag")}
	c.mu.Lock()
	if c.sites == nil {
		c.sites = map[string]*Site{}
	}
	if old, had := c.sites[docURL]; had && old.Doc.Sig != doc.Sig {
		delete(c.sessions, docURL)
	}
	c.sites[docURL] = s
	c.mu.Unlock()
	return s, nil
}

// session gives the open session with a site, opening one when there is none or it is near its end.
func (c *Client) session(ctx context.Context, s *Site, fresh bool) (*oacrypto.Session, error) {
	c.mu.Lock()
	sess := c.sessions[s.URL]
	c.mu.Unlock()
	if sess != nil && !fresh && sess.Expires.Sub(c.now()) > 5*time.Minute {
		return sess, nil
	}
	if s.Doc.DCP == "1" { // one round trip, forward secrecy, key confirmation (§13.1)
		if _, err := c.hello(ctx, s, nil, nil); err != nil {
			return nil, err
		}
		c.mu.Lock()
		sess = c.sessions[s.URL]
		c.mu.Unlock()
		return sess, nil
	}
	hybrid, err := oacrypto.NeedHybrid(c.PQ, c.Identity.Hybrid(), s.Doc.PQ, s.Doc.HybridKeys())
	if err != nil {
		return nil, err
	}
	kid, kem, err := s.Doc.KEMKey(hybrid)
	if err != nil {
		return nil, err
	}
	p, err := oacrypto.OpenSession(c.Identity, c.AgentURL, kid, kem, hybrid, c.now())
	if err != nil {
		return nil, err
	}
	var ans oacrypto.OpenAnswer
	if err := c.plain(ctx, s, "oa/session.open", p.Request(), &ans); err != nil {
		c.dropSite(s.URL) // the document may be old (a key rotated); the next call reads it again
		return nil, err
	}
	business, err := s.Doc.SignKey()
	if err != nil {
		return nil, err
	}
	if sess, err = p.Finish(ans, business, c.now()); err != nil {
		c.dropSite(s.URL)
		return nil, err
	}
	c.mu.Lock()
	if c.sessions == nil {
		c.sessions = map[string]*oacrypto.Session{}
	}
	c.sessions[s.URL] = sess
	c.mu.Unlock()
	return sess, nil
}

// ClientName and ClientVersion are what the client says it is (MCP clientInfo).
var (
	ClientName    = "open-action-go"
	ClientVersion = "1"
)

// request builds one JSON-RPC request; MCP's own methods carry the protocol version, the client's capabilities
// (with this extension) and its name in _meta, as MCP 2026-07-28 asks of every request.
func (c *Client) request(method string, params any) ([]byte, error) {
	p, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	if mcpMethods[method] {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(p, &m); err != nil {
			return nil, err
		}
		meta := map[string]json.RawMessage{}
		if old, has := m["_meta"]; has {
			_ = json.Unmarshal(old, &meta)
		}
		meta[MetaProtocolVersion] = raw(MCPVersion)
		meta[MetaClientCapabilities] = raw(map[string]any{"extensions": map[string]any{Extension: map[string]string{"version": "1"}}})
		meta[MetaClientInfo] = raw(map[string]string{"name": ClientName, "version": ClientVersion})
		m["_meta"] = raw(meta)
		if p, err = json.Marshal(m); err != nil {
			return nil, err
		}
	}
	id := strconv.FormatInt(c.nextID.Add(1), 10)
	return json.Marshal(Request{JSONRPC: "2.0", ID: json.RawMessage(id), Method: method, Params: p})
}

// headerValue is an MCP header value: as it is when plain ASCII, else =?base64?…?= (streamable-http).
func headerValue(v string) string {
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
		}
	}
	return v
}

func decode(body []byte, out any) error {
	var resp Response
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("open action: bad answer: %w", err)
	}
	if resp.Error != nil {
		return resp.Error
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(resp.Result, out)
}

func (c *Client) post(ctx context.Context, s *Site, body []byte, header http.Header) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("MCP-Protocol-Version", MCPVersion)
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 8*MaxBody))
	return resp, out, err
}

// plain sends one unsealed message (discovery, the handshake, public tools).
func (c *Client) plain(ctx context.Context, s *Site, method string, params, out any) error {
	body, err := c.request(method, params)
	if err != nil {
		return err
	}
	h := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"}, "Mcp-Method": {method}}
	if pm, ok := params.(CallParams); ok && method == "tools/call" {
		h.Set("Mcp-Name", headerValue(pm.Name))
	}
	handshake := method == "oa/session.open" || method == "dcp/hello"
	if handshake {
		h.Set("OA-Tickets", "1") // §4.8: this client carries its session, so the business keeps none
	}
	hr, resp, err := c.post(ctx, s, body, h)
	if err != nil {
		return err
	}
	if handshake {
		c.mu.Lock()
		if c.tickets == nil {
			c.tickets = map[string]string{}
		}
		c.tickets[s.URL] = hr.Header.Get("OA-Ticket") // empty: the business keeps the session itself
		c.mu.Unlock()
	}
	return decode(resp, out)
}

// sealed sends one sealed message, opening a session first, and once more on a fresh session when the business
// forgot the old one.
func (c *Client) sealed(ctx context.Context, s *Site, method string, params, out any) error {
	return c.sealedOpt(ctx, s, method, params, out, false)
}

// sealedOpt is sealed; early says the request may ride a DCP hello when there is no session yet (§13.1).
func (c *Client) sealedOpt(ctx context.Context, s *Site, method string, params, out any, early bool) error {
	body, err := c.request(method, params)
	if err != nil {
		return err
	}
	if c.signedRoad(s) {
		return c.signedSend(ctx, s, method, body, out)
	}
	if early && s.Doc.DCP == "1" && !c.hasSession(s) {
		answered, err := c.hello(ctx, s, body, out)
		if err != nil || answered {
			return err
		}
		// the business would not run it in the first flight; the session is open, send it there
	}
	for try := 0; try < 2; try++ {
		sess, err := c.session(ctx, s, try > 0)
		if err != nil {
			return err
		}
		m, err := sess.Seal(http.MethodPost, s.Endpoint.Path, body, c.now())
		if err != nil {
			return err
		}
		h := http.Header{"Content-Type": {SealedType}, "Oa-Session": {m.Session}, "Oa-Nonce": {m.Nonce}, "Oa-Time": {strconv.FormatInt(m.Time, 10)}}
		c.mu.Lock()
		if tk := c.tickets[s.URL]; tk != "" {
			h.Set("OA-Ticket", tk)
		}
		c.mu.Unlock()
		resp, rb, err := c.post(ctx, s, m.Body, h)
		if err != nil {
			return err
		}
		if resp.Header.Get("Content-Type") != SealedType {
			err := decode(rb, out)
			var rpc *RPCError
			if errors.As(err, &rpc) && rpc.Code == CodeSessionUnknown && try == 0 {
				continue
			}
			if err == nil {
				return errors.New("open action: a sealed call got a plain answer")
			}
			return err
		}
		t, _ := strconv.ParseInt(resp.Header.Get("OA-Time"), 10, 64)
		plain, err := sess.Open(http.MethodPost, s.Endpoint.Path, oacrypto.Sealed{Session: resp.Header.Get("OA-Session"), Nonce: resp.Header.Get("OA-Nonce"), Time: t, Body: rb}, nil, c.now())
		if err != nil {
			return err
		}
		return decode(plain, out)
	}
	return errors.New("open action: session refused twice")
}

// CallOptions are the extras of one tool call.
type CallOptions struct {
	Identity  *Claims // the signed-in person; signed by the client for this business
	Guest     string  // the guest cart handle when there is no identity
	IfVersion string
	Inputs    map[string]json.RawMessage // by the keys of the InputRequiredResult: {"action":"accept","content":{…}}
	State     string                     // the requestState it came with
	Plain     bool                       // a public tool with no session, as plain MCP
	// IdempotencyKey (§13.2): the same key is the same call; a retry gets the first answer. Use NewKey.
	IdempotencyKey string
	// Read says the tool is marked read (the agent knows from its tools list), so with a DCP 1.0 business the call
	// may ride the hello when there is no session yet (§13.1). A keyed call may too.
	Read bool
}

// Call calls a tool and gives its result: an envelope, or the missing-input form.
func (c *Client) Call(ctx context.Context, s *Site, tool string, args any, o CallOptions) (*CallResult, error) {
	p := CallParams{Name: tool, Arguments: raw(args), InputResponses: o.Inputs, RequestState: o.State, Meta: map[string]json.RawMessage{}}
	if p.Arguments == nil {
		p.Arguments = json.RawMessage(`{}`)
	}
	if o.IfVersion != "" {
		p.Meta[Extension] = raw(map[string]string{"ifVersion": o.IfVersion})
	}
	if o.Guest != "" && o.Identity == nil {
		p.Meta[MetaGuest] = raw(o.Guest)
	}
	if o.IdempotencyKey != "" {
		p.Meta[MetaIdempotency] = raw(o.IdempotencyKey)
	}
	early := o.Read || o.IdempotencyKey != ""
	var res CallResult
	var err error
	if o.Identity == nil {
		if o.Plain {
			err = c.plain(ctx, s, "tools/call", p, &res)
		} else {
			err = c.sealedOpt(ctx, s, "tools/call", p, &res, early)
		}
	} else {
		// 1.1 (§4.7.1): the reference this business gave for the identity when it holds one, else the full signed
		// identity; a business that lost the reference says so and gets the full identity once
		if c.signedRoad(s) {
			// the standard road (decision 0257): the identity as a JWS, verified on every call, held nowhere
			claims, cerr := SignClaimsJWS(*o.Identity, c.Identity, s.Endpoint.Host, c.now())
			if cerr != nil {
				return nil, cerr
			}
			p.Meta[MetaIdentity] = claims
			res = CallResult{}
			if err := c.sealedOpt(ctx, s, "tools/call", p, &res, early); err != nil {
				return nil, err
			}
			return &res, nil
		}
		for try := 0; try < 2; try++ {
			claims, key, ref, cerr := c.claimsFor(s.Endpoint.Host, s.URL, *o.Identity)
			if cerr != nil {
				return nil, cerr
			}
			if ref != "" && try == 0 {
				p.Meta[MetaIdentity] = raw(identityRef{ref})
			} else {
				p.Meta[MetaIdentity] = claims
			}
			res = CallResult{}
			err = c.sealedOpt(ctx, s, "tools/call", p, &res, early)
			var rpc *RPCError
			if errors.As(err, &rpc) && rpc.Code == CodeIdentityUnknown && try == 0 {
				c.forgetRef(key, s.URL)
				continue
			}
			if err == nil {
				if m, has := res.Meta[MetaIdentity]; has {
					if got := refOf(m); got != "" {
						c.keepRef(key, s.URL, claims, got)
					}
				}
			}
			break
		}
	}
	if err != nil {
		return nil, err
	}
	if res.ResultType == "" && res.StructuredContent == nil {
		return nil, errors.New("open action: a tool answered with no envelope")
	}
	return &res, nil
}

// Tools lists a site's tools.
func (c *Client) Tools(ctx context.Context, s *Site) (ToolList, error) {
	var l ToolList
	return l, c.sealed(ctx, s, "tools/list", map[string]any{}, &l)
}

// PublicTools lists a site's tools as any plain MCP client can, with no session.
func (c *Client) PublicTools(ctx context.Context, s *Site) (ToolList, error) {
	var l ToolList
	return l, c.plain(ctx, s, "tools/list", map[string]any{}, &l)
}

// Resources lists a site's knowledge.
func (c *Client) Resources(ctx context.Context, s *Site, cursor string) (ResourceList, error) {
	var l ResourceList
	return l, c.sealed(ctx, s, "resources/list", map[string]any{"cursor": cursor}, &l)
}

// Read reads one knowledge item; with ifVersion an unchanged item answers NotModified.
func (c *Client) Read(ctx context.Context, s *Site, uri, ifVersion string) (ReadResult, error) {
	p := map[string]any{"uri": uri}
	if ifVersion != "" {
		p["_meta"] = map[string]any{Extension: map[string]string{"ifVersion": ifVersion}}
	}
	var r ReadResult
	return r, c.sealed(ctx, s, "resources/read", p, &r)
}

// Changes reads the change feed after cursor.
func (c *Client) Changes(ctx context.Context, s *Site, cursor string, limit int) (ChangesPage, error) {
	var p ChangesPage
	return p, c.sealed(ctx, s, "oa/changes", map[string]any{"cursor": cursor, "limit": limit}, &p)
}

func (c *Client) dropSite(siteURL string) {
	c.mu.Lock()
	delete(c.sites, siteURL)
	c.mu.Unlock()
}

// Forget drops the session with a site (on a key change or a sign-out of the agent).
func (c *Client) Forget(siteURL string) {
	c.mu.Lock()
	delete(c.sessions, siteURL)
	delete(c.sites, siteURL)
	c.mu.Unlock()
}

// signedRoad says whether calls to this business take the standard road (decision 0257).
func (c *Client) signedRoad(s *Site) bool {
	return c.Road != "sealed" && s.Doc.Signatures == SigProfile && c.Identity != nil && c.AgentURL != ""
}

// signedSend sends one call signed with RFC 9421 over TLS and reads the plain answer.
func (c *Client) signedSend(ctx context.Context, s *Site, method string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", MCPVersion)
	req.Header.Set("Mcp-Method", method)
	if err := SignRequest(req, c.Identity, c.AgentURL); err != nil {
		return err
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 8*MaxBody))
	if err != nil {
		return err
	}
	return decode(rb, out)
}

