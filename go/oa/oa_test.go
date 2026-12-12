package oa

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sefiddev/dcp/go/oacrypto"
)

type kb struct{ version string }

func (k kb) List(context.Context, string) (ResourceList, error) {
	return ResourceList{Resources: []Resource{{URI: "kb://shipping", Name: "Shipping", MimeType: "text/markdown",
		Meta: map[string]any{Extension: map[string]any{"cache": Cache{Mode: CacheUntilChanged, Version: k.version, Scope: "public"}}}}}}, nil
}

func (k kb) Read(_ context.Context, uri, ifVersion, _ string) (ReadResult, error) {
	if uri != "kb://shipping" {
		return ReadResult{}, errors.New("none")
	}
	if ifVersion == k.version {
		return ReadResult{NotModified: true}, nil
	}
	return ReadResult{Contents: []ResourceText{{URI: uri, MimeType: "text/markdown", Text: "Sent in 2 days."}}}, nil
}

type world struct {
	srv    *Server
	ts     *httptest.Server
	client *Client
	site   *Site
	feed   *MemoryFeed
	sess   *MemorySessions
	calls  atomic.Int64
}

func newWorld(t testing.TB, bizHybrid, agentHybrid bool, agentPQ string) *world {
	t.Helper()
	return newWorldRev(t, bizHybrid, agentHybrid, agentPQ, "")
}

// newWorldRev is newWorld with a business that speaks only an older revision ("draft", "draft+ref"), or DCP 1.0 ("").
func newWorldRev(t testing.TB, bizHybrid, agentHybrid bool, agentPQ, rev string) *world {
	t.Helper()
	bizID, _ := oacrypto.NewIdentity(bizHybrid)
	bizKEM, _ := oacrypto.NewKEMKey(bizHybrid)
	agentID, _ := oacrypto.NewIdentity(agentHybrid)
	w := &world{feed: &MemoryFeed{}, sess: &MemorySessions{}}
	mux := http.NewServeMux()
	w.ts = httptest.NewServer(mux)
	t.Cleanup(w.ts.Close)
	host := strings.TrimPrefix(w.ts.URL, "http://")
	agentURL := "https://agent.example/.well-known/open-action.json"
	w.srv = &Server{
		Doc:       Document{Name: "Test shop", Endpoint: w.ts.URL + "/oa", Profiles: []string{CommerceProfile}},
		Legacy:    rev,
		Host:      host,
		Identity:  bizID,
		KEMs:      map[string]*oacrypto.KEMKey{"k1": bizKEM},
		SignKID:   "s1",
		Agents:    StaticAgents{agentURL: {Sign: agentID.Public(), PQ: agentPQ, Hybrid: agentHybrid}},
		Sessions:  w.sess,
		Replay:    &oacrypto.MemoryGuard{},
		Feed:      w.feed,
		Knowledge: kb{version: "v3"},
		Tools: []Tool{
			{Def: ToolDef{Name: "products.search"}, Meta: ToolMeta{Public: true, Read: true, Out: "product-list@1"},
				Handle: func(_ context.Context, c *Call) (*CallResult, error) {
					w.calls.Add(1)
					var a struct{ Q string }
					_ = json.Unmarshal(c.Args, &a)
					return Answer(Done("product-list@1", map[string]any{"products": []map[string]any{{"id": "1", "title": a.Q}}}).
						WithCache(Cache{Mode: CacheTTL, TTL: 60, Scope: "public"})), nil
				}},
			{Def: ToolDef{Name: "cart.add"}, Meta: ToolMeta{Confirm: "none"},
				Handle: func(_ context.Context, c *Call) (*CallResult, error) {
					var a struct{ Quantity int }
					_ = json.Unmarshal(c.Args, &a)
					who := c.Guest
					if c.Identity != nil {
						who = c.Identity.Phone
					}
					if a.Quantity > 3 {
						return Answer(Limited("cart@1", map[string]any{"rev": 2, "who": who}, "3 added; more needs an inquiry.")), nil
					}
					return Answer(Done("cart@1", map[string]any{"rev": 1, "who": who})), nil
				}},
			{Def: ToolDef{Name: "addresses.add"}, Meta: ToolMeta{Signin: "yes"},
				Handle: func(_ context.Context, c *Call) (*CallResult, error) {
					if _, has := c.Inputs["postcode"]; !has {
						return NeedInput("postcode", "Postcode?", map[string]any{"type": "object", "properties": map[string]any{"postcode": map[string]string{"type": "string"}}}), nil
					}
					return Answer(Done("address-list@1", map[string]any{"addresses": []any{}})), nil
				}},
			{Def: ToolDef{Name: "orders.list"}, Meta: ToolMeta{Signin: "yes"},
				Handle: func(_ context.Context, c *Call) (*CallResult, error) {
					return Answer(Refused(ReasonRefused, "No orders yet.")), nil
				}},
		},
	}
	mux.Handle("/oa", w.srv)
	mux.HandleFunc(WellKnown, w.srv.ServeDiscovery)
	w.client = &Client{Identity: agentID, AgentURL: agentURL, PQ: agentPQ, Pins: &MemoryPins{}, Road: "sealed"}
	site, err := w.client.Discover(context.Background(), w.ts.URL+WellKnown)
	if err != nil {
		t.Fatal(err)
	}
	w.site = site
	return w
}

func TestEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name              string
		biz, agent        bool
		pq                string
		wantHybridSession bool
	}{{"hybrid", true, true, "preferred", true}, {"classic agent", true, false, "preferred", false}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t, tc.biz, tc.agent, tc.pq)
			ctx := context.Background()
			if got := w.site.Doc.HybridKeys(); got != tc.biz {
				t.Fatalf("hybrid keys %v", got)
			}

			// a public tool as plain MCP
			r, err := w.client.Call(ctx, w.site, "products.search", map[string]string{"q": "Shahnameh"}, CallOptions{Plain: true})
			if err != nil || r.StructuredContent.Status != StatusDone || !strings.Contains(string(r.StructuredContent.Data), "Shahnameh") {
				t.Fatalf("plain search: %+v %v", r, err)
			}
			// a private tool refuses plain
			if _, err := w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Plain: true, Guest: "g"}); err == nil {
				t.Fatal("cart.add went plain")
			} else if rpc := new(RPCError); !errors.As(err, &rpc) || rpc.Code != CodeSessionNeeded {
				t.Fatalf("plain cart: %v", err)
			}
			// sealed, guest
			r, err = w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 5}, CallOptions{Guest: "guest-123"})
			if err != nil || r.StructuredContent.Reason.Code != ReasonLimited || !strings.Contains(string(r.StructuredContent.Data), "guest-123") {
				t.Fatalf("sealed guest: %+v %v", r, err)
			}
			// sign-in needed
			r, _ = w.client.Call(ctx, w.site, "orders.list", nil, CallOptions{})
			if r.StructuredContent.Status != StatusNeeds || r.StructuredContent.Reason.Code != ReasonSignin {
				t.Fatalf("needs signin: %+v", r.StructuredContent)
			}
			// with identity, refused in the shop's words
			me := &Claims{Phone: "+989120000000", Via: "business"}
			r, _ = w.client.Call(ctx, w.site, "orders.list", nil, CallOptions{Identity: me})
			// the shop's words in the envelope; a sealed answer carries no text copy (only a DCP client reads it)
			if !r.IsError || r.StructuredContent.Reason == nil || r.StructuredContent.Reason.Text != "No orders yet." || len(r.Content) != 0 {
				t.Fatalf("refused: %+v", r)
			}
			// identity reaches the tool
			r, _ = w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: me, Guest: "ignored"})
			if !strings.Contains(string(r.StructuredContent.Data), "+989120000000") {
				t.Fatalf("identity: %s", r.StructuredContent.Data)
			}
			// missing input, then answered
			r, _ = w.client.Call(ctx, w.site, "addresses.add", map[string]string{"city": "Tehran"}, CallOptions{Identity: me})
			if r.ResultType != "input_required" || r.InputRequests["postcode"].Params.Mode != "form" {
				t.Fatalf("input: %+v", r)
			}
			r, _ = w.client.Call(ctx, w.site, "addresses.add", map[string]string{"city": "Tehran"}, CallOptions{Identity: me, Inputs: map[string]json.RawMessage{"postcode": json.RawMessage(`{"postcode":"12345"}`)}})
			if r.StructuredContent == nil || r.StructuredContent.Status != StatusDone {
				t.Fatalf("input answered: %+v", r)
			}
			// knowledge and the cheap re-check
			l, err := w.client.Resources(ctx, w.site, "")
			if err != nil || len(l.Resources) != 1 {
				t.Fatalf("resources: %v", err)
			}
			rr, _ := w.client.Read(ctx, w.site, "kb://shipping", "")
			if len(rr.Contents) != 1 {
				t.Fatal("read")
			}
			rr, _ = w.client.Read(ctx, w.site, "kb://shipping", "v3")
			if !rr.NotModified {
				t.Fatal("not modified")
			}
			// change feed: coalesced, paged, cursor kept
			for i := 0; i < 5; i++ {
				w.feed.Put("product:1", "v"+string(rune('0'+i)), "upsert")
			}
			w.feed.Put("kb:shipping", "v4", "upsert")
			w.feed.Put("product:2", "v1", "delete")
			p, err := w.client.Changes(ctx, w.site, "", 2)
			if err != nil || len(p.Changes) != 2 || !p.More || p.Changes[0].ID != "product:1" || p.Changes[0].Version != "v4" {
				t.Fatalf("changes 1: %+v %v", p, err)
			}
			p2, _ := w.client.Changes(ctx, w.site, p.Cursor, 2)
			if len(p2.Changes) != 1 || p2.More || p2.Changes[0].ID != "product:2" {
				t.Fatalf("changes 2: %+v", p2)
			}
			p3, _ := w.client.Changes(ctx, w.site, p2.Cursor, 2)
			if len(p3.Changes) != 0 || p3.Cursor != p2.Cursor {
				t.Fatalf("changes 3: %+v", p3)
			}
		})
	}
}

// The business forgets a session (a restart): the client opens a new one and the call still goes through.
func TestSessionReopen(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	ctx := context.Background()
	if _, err := w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Guest: "g"}); err != nil {
		t.Fatal(err)
	}
	w.sess.m = nil
	if _, err := w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Guest: "g"}); err != nil {
		t.Fatalf("after restart: %v", err)
	}
}

// A business that requires post-quantum refuses a classic-only agent; the agent never silently goes classic.
func TestRequiredPQ(t *testing.T) {
	w := newWorld(t, true, false, "preferred")
	w.srv.Doc.PQ = "required"
	_, err := w.client.Call(context.Background(), w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Guest: "g"})
	if err == nil {
		t.Fatal("classic agent got in")
	}
}

func TestPinnedKeyChange(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	other, _ := oacrypto.NewIdentity(true)
	body, _ := SignDocument(Document{Name: "evil", Endpoint: w.ts.URL + "/oa", PQ: "preferred",
		Keys: Keys{Sign: []Key{{KID: "x", Alg: other.Public().Alg, Pub: other.Public().Encode()}}}}, other, time.Now())
	evil := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { _, _ = rw.Write(body) }))
	defer evil.Close()
	pins := w.client.Pins.(*MemoryPins)
	k, _ := pins.Pin(w.site.URL)
	pins.Keep(evil.URL, k) // as if evil.URL had shown the real key before
	if _, err := w.client.Discover(context.Background(), evil.URL); !errors.Is(err, ErrKeyChanged) {
		t.Fatalf("key change: %v", err)
	}
}

func TestTamperedDocument(t *testing.T) {
	id, _ := oacrypto.NewIdentity(true)
	body, _ := SignDocument(Document{Name: "a", Endpoint: "https://a/oa", PQ: "preferred",
		Keys: Keys{Sign: []Key{{KID: "x", Alg: id.Public().Alg, Pub: id.Public().Encode()}}}}, id, time.Now())
	if _, err := VerifyDocument(body, nil); err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(body), `"pq":"preferred"`, `"pq":"none"`, 1)
	if _, err := VerifyDocument([]byte(bad), nil); err == nil {
		t.Fatal("stripped pq accepted")
	}
	// a newer sender's extra field does not break the signature check
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	delete(m, "sig")
	m["future"] = map[string]any{"x": 1}
	canon, _ := oacrypto.CanonicalOf(m)
	sig, _ := id.Sign(oacrypto.PurposeDiscovery, canon)
	m["sig"] = sig
	withExtra, _ := json.Marshal(m)
	if _, err := VerifyDocument(withExtra, nil); err != nil {
		t.Fatalf("extra field: %v", err)
	}
}

func TestClaims(t *testing.T) {
	id, _ := oacrypto.NewIdentity(true)
	now := time.Now()
	c, _ := SignClaims(Claims{Phone: "+98912"}, id, "shop.example", now)
	if _, err := VerifyClaims(c, id.Public(), "shop.example", now); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyClaims(c, id.Public(), "other.example", now); err == nil {
		t.Fatal("other audience")
	}
	if _, err := VerifyClaims(c, id.Public(), "shop.example", now.Add(6*time.Minute)); err == nil {
		t.Fatal("expired")
	}
}

func TestNotices(t *testing.T) {
	biz, _ := oacrypto.NewIdentity(true)
	var got []Notice
	recv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		n, err := VerifyNotice(b, biz.Public())
		if err != nil {
			rw.WriteHeader(400)
			return
		}
		got = append(got, *n)
	}))
	defer recv.Close()
	n := &Notifier{Site: "https://shop/.well-known/open-action.json", Identity: biz}
	for i := 0; i < 50; i++ {
		n.Moved(recv.URL, "c"+string(rune('a'+i%26)), 1)
	}
	if sent := n.Flush(context.Background()); sent != 1 || len(got) != 1 || got[0].Count != 50 {
		t.Fatalf("coalesced: sent %d got %+v", sent, got)
	}
	body, _ := SignNotice(got[0], biz)
	t.Logf("signed notice: %d bytes", len(body))
	forged := strings.Replace(string(body), `"count":50`, `"count":51`, 1)
	if _, err := VerifyNotice([]byte(forged), biz.Public()); err == nil {
		t.Fatal("forged notice")
	}
}

func TestResultCache(t *testing.T) {
	var c ResultCache
	now := time.Now()
	read := ToolMeta{Read: true}
	e := Done("product@1", nil).WithCache(Cache{Mode: CacheTTL, TTL: 30 * 24 * 3600})
	if !c.Keep("k", read, "product:1", e, now) {
		t.Fatal("not kept")
	}
	if _, ok := c.Get("k", now.Add(8*24*time.Hour)); ok {
		t.Fatal("ttl over 7 days")
	}
	c.Keep("k", read, "product:1", e, now)
	if c.Changed("product:1") != 1 {
		t.Fatal("changed did not drop")
	}
	if _, ok := c.Get("k", now); ok {
		t.Fatal("dropped item still there")
	}
	if c.Keep("a", ToolMeta{}, "", e, now) {
		t.Fatal("an action result was kept")
	}
	if c.Keep("n", read, "", Done("x", nil).WithCache(Cache{Mode: CacheNone}), now) {
		t.Fatal("mode none kept")
	}
	u := Done("x", nil).WithCache(Cache{Mode: CacheUntilChanged})
	c.Keep("u", read, "kb:1", u, now)
	if _, ok := c.Get("u", now.Add(25*time.Hour)); ok {
		t.Fatal("until-changed past 24 h")
	}
	small := ResultCache{Max: 10}
	for i := 0; i < 1000; i++ {
		small.Keep(string(rune(i+100)), read, "", e, now)
	}
	if len(small.m) > 10 {
		t.Fatalf("cache grew to %d", len(small.m))
	}
}

// A sealed notice from the business reaches the agent under their session, small, and only once.
func TestSealedNotice(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	w.srv.KeepSessions = true // this business seals notices down its agents' own sessions (§3.1, §4.8)
	ctx := context.Background()
	if _, err := w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Guest: "g"}); err != nil {
		t.Fatal(err)
	}
	var bizSess *oacrypto.Session
	for _, v := range w.sess.m {
		bizSess, _ = oacrypto.Load(v.st, time.Now())
	}
	guard := &oacrypto.MemoryGuard{}
	var got []*Notice
	var size int
	recv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		size = int(r.ContentLength)
		n, site, err := w.client.ReceiveNotice(r, guard)
		if err != nil || site != w.site {
			rw.WriteHeader(400)
			return
		}
		got = append(got, n)
	}))
	defer recv.Close()
	n := &Notifier{Site: w.site.URL, Identity: w.srv.Identity, Session: func(string) *oacrypto.Session { return bizSess }}
	n.Moved(recv.URL+"/notices", "42", 3)
	if n.Flush(ctx) != 1 || len(got) != 1 || got[0].Cursor != "42" {
		t.Fatalf("sealed notice: %+v", got)
	}
	t.Logf("sealed notice body: %d bytes", size)
	if size > 200 {
		t.Fatalf("sealed notice %d bytes, budget 200", size)
	}
}

// A business that changed its keys without the pinned key's signature: the client reads the document again after the
// failed handshake and then says plainly that the key changed (never a silent pass, never stuck on an old document).
func TestKeyRotationUnsigned(t *testing.T) {
	// the base handshake: the business signs it, so a changed signing key fails there. The hello: the business is proved by
	// its session key (key confirmation), so the handshake fails when that key changed; a business that makes new
	// keys changes both.
	for _, rev := range []string{"draft+ref", ""} {
		w := newWorldRev(t, true, true, "preferred", rev)
		ctx := context.Background()
		if _, err := w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Guest: "g"}); err != nil {
			t.Fatal(err)
		}
		w.client.mu.Lock()
		w.client.sessions = nil
		w.client.mu.Unlock()
		newID, _ := oacrypto.NewIdentity(true)
		newKEM, _ := oacrypto.NewKEMKey(true)
		w.srv.Identity, w.srv.once, w.srv.docBody = newID, sync.Once{}, nil
		w.srv.KEMs = map[string]*oacrypto.KEMKey{"k1": newKEM}
		if _, err := w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Guest: "g"}); err == nil {
			t.Fatalf("rev %s: a new unsigned key went through", rev)
		}
		if _, err := w.client.Discover(ctx, w.site.URL); !errors.Is(err, ErrKeyChanged) {
			t.Fatalf("rev %s, after the failure: %v", rev, err)
		}
	}
}
