//go:build interop

package oa

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sefiddev/dcp/go/oacrypto"
)

// The Go client against the TypeScript business (conformance/ts-server.ts), on the real wire.
func TestInteropWithTypeScript(t *testing.T) {
	for _, road := range []string{"sealed", ""} {
		for _, hybrid := range []bool{true, false} {
			name := map[bool]string{true: "hybrid", false: "classic business"}[hybrid] + map[string]string{"sealed": " sealed", "": " signed"}[road]
			t.Run(name, func(t *testing.T) {
				agent, _ := oacrypto.NewIdentity(true)
				cmd := exec.Command("bun", "../../conformance/ts-server.ts")
				cmd.Env = append(os.Environ(), "OA_AGENT_ALG="+agent.Public().Alg, "OA_AGENT_PUB="+agent.Public().Encode(), "OA_HYBRID="+map[bool]string{true: "1", false: "0"}[hybrid])
				out, _ := cmd.StdoutPipe()
				cmd.Stderr = os.Stderr
				if err := cmd.Start(); err != nil {
					t.Skip("bun not found:", err)
				}
				defer cmd.Process.Kill()
				line, err := bufio.NewReader(out).ReadString('\n')
				if err != nil || !strings.HasPrefix(line, "PORT ") {
					t.Fatalf("ts server: %q %v", line, err)
				}
				base := "http://127.0.0.1:" + strings.TrimSpace(strings.TrimPrefix(line, "PORT "))
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				c := &Client{Identity: agent, AgentURL: "https://agent.example/.well-known/open-action.json", PQ: "preferred", Pins: &MemoryPins{}, Road: road}
				site, err := c.Discover(ctx, base+WellKnown)
				if err != nil {
					t.Fatalf("discover: %v", err)
				}
				if site.Doc.HybridKeys() != hybrid {
					t.Fatalf("hybrid keys %v", site.Doc.HybridKeys())
				}
				r, err := c.Call(ctx, site, "products.search", map[string]string{"q": "Shahnameh"}, CallOptions{Plain: true})
				if err != nil || !strings.Contains(string(r.StructuredContent.Data), "Shahnameh") || r.StructuredContent.Cache.Mode != CacheTTL {
					t.Fatalf("plain: %+v %v", r, err)
				}
				r, err = c.Call(ctx, site, "cart.add", map[string]int{"quantity": 5}, CallOptions{Guest: "guest-1"})
				if err != nil || r.StructuredContent.Reason.Code != ReasonLimited || !strings.Contains(string(r.StructuredContent.Data), "guest-1") {
					t.Fatalf("sealed: %+v %v", r, err)
				}
				me := &Claims{Phone: "+989120000000", Via: "business"}
				r, err = c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: me})
				if err != nil || !strings.Contains(string(r.StructuredContent.Data), "+989120000000") {
					t.Fatalf("identity: %+v %v", r, err)
				}
				r, _ = c.Call(ctx, site, "orders.list", nil, CallOptions{})
				if r.StructuredContent.Reason.Code != ReasonSignin {
					t.Fatalf("needs signin: %+v", r.StructuredContent)
				}
				r, _ = c.Call(ctx, site, "orders.list", nil, CallOptions{Identity: me})
				if !r.IsError || r.StructuredContent.Reason == nil || r.StructuredContent.Reason.Text != "No orders yet." || len(r.Content) != 0 {
					t.Fatalf("refused: %+v", r)
				}
				r, _ = c.Call(ctx, site, "addresses.add", nil, CallOptions{Identity: me})
				if r.ResultType != "input_required" {
					t.Fatalf("input: %+v", r)
				}
				r, _ = c.Call(ctx, site, "addresses.add", nil, CallOptions{Identity: me, Inputs: map[string]json.RawMessage{"postcode": json.RawMessage(`"12345"`)}})
				if r.StructuredContent.Status != StatusDone {
					t.Fatalf("input answered: %+v", r)
				}
				r, _ = c.Call(ctx, site, "boom", nil, CallOptions{})
				if r.StructuredContent.Reason.Code != ReasonBusy {
					t.Fatalf("boom: %+v", r.StructuredContent)
				}
				rr, err := c.Read(ctx, site, "kb://shipping", "v4")
				if err != nil || !rr.NotModified {
					t.Fatalf("not modified: %+v %v", rr, err)
				}
				p, err := c.Changes(ctx, site, "", 1)
				if err != nil || len(p.Changes) != 1 || p.Changes[0].Version != "v4" || !p.More {
					t.Fatalf("changes: %+v %v", p, err)
				}
				tl, err := c.Tools(ctx, site)
				if err != nil || len(tl.Tools) != 8 || !tl.Tools[0].OAMeta().Public {
					t.Fatalf("tools: %+v %v", tl, err)
				}
				if true { // the fast path (§13) on both roads
					fastPathTS(t, ctx, c, site, me, base)
				}
			})
		}
	}
}

// DCP 1.0's fast path (§13) against the TypeScript business (2026-12-12, decision 0251): the document says dcp 1,
// a keyed call runs once and a reused key with other arguments is refused, a pipeline reads an earlier step, a
// confirmed action carries a receipt the business's pinned key verifies, and the business calls a listening agent.
func fastPathTS(t *testing.T, ctx context.Context, c *Client, site *Site, me *Claims, base string) {
	t.Helper()
	if site.Doc.DCP != "1" {
		t.Fatalf("the TS business does not say dcp 1: %q", site.Doc.DCP)
	}
	// §4.8 and §4.7.1: the TypeScript business gives a ticket and seals the identity's reference
	fresh := &Claims{Phone: "+989120000078", Via: "business"}
	r1, err := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: fresh})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: fresh}); err != nil {
		t.Fatalf("a call by sealed reference: %v", err)
	}
	c.mu.Lock()
	tk := c.tickets[site.URL]
	c.mu.Unlock()
	if c.signedRoad(site) {
		// the standard road (decision 0257) has no ticket and no reference: the identity is a JWS each time
		if tk != "" || refOf(r1.Meta[MetaIdentity]) != "" {
			t.Fatalf("a ticket or reference on the standard road: %q %q", tk, refOf(r1.Meta[MetaIdentity]))
		}
	} else if !strings.HasPrefix(tk, "t2.") || !strings.HasPrefix(refOf(r1.Meta[MetaIdentity]), "r2.") {
		t.Fatalf("no ticket or sealed reference from TypeScript: %q %q", tk, refOf(r1.Meta[MetaIdentity]))
	}
	k := NewKey()
	a1, err := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: me, IdempotencyKey: k})
	a2, err2 := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: me, IdempotencyKey: k})
	if err != nil || err2 != nil || string(a1.StructuredContent.Data) != string(a2.StructuredContent.Data) {
		t.Fatalf("idempotent retry: %v %v", err, err2)
	}
	if a1.Meta[MetaReplayed] != nil || string(a2.Meta[MetaReplayed]) != "true" {
		t.Fatalf("only the retry is marked replayed: %s / %s", a1.Meta[MetaReplayed], a2.Meta[MetaReplayed])
	}
	if _, err := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 2}, CallOptions{Identity: me, IdempotencyKey: k}); err == nil || !strings.Contains(err.Error(), "-32014") {
		t.Fatalf("a reused key with other arguments: %v", err)
	}
	steps, err := c.Pipeline(ctx, site, []Step{
		{ID: "cart", Name: "cart.add", Arguments: json.RawMessage(`{"quantity":1}`)},
		{ID: "order", Name: "checkout.start", Arguments: mustRaw(map[string]any{"addressId": From("cart", "/rev")})},
	}, CallOptions{Identity: me, IdempotencyKey: NewKey()})
	if err != nil || len(steps) != 2 || steps[1].Result == nil || !strings.Contains(string(steps[1].Result.StructuredContent.Data), `"o-1"`) {
		t.Fatalf("pipeline: %+v %v", steps, err)
	}
	args := map[string]string{"addressId": "a1"}
	if _, err := c.Call(ctx, site, "checkout.start", args, CallOptions{Identity: me}); err == nil || !strings.Contains(err.Error(), "-32016") {
		t.Fatalf("an order without an idempotency key must be refused: %v", err)
	}
	quoteFlow(t, ctx, c, site, me)
	r, err := c.Call(ctx, site, "checkout.start", args, CallOptions{Identity: me, IdempotencyKey: NewKey()})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := site.Doc.SignKey()
	host := strings.TrimPrefix(base, "http://")
	if _, err := VerifyReceipt(key, host, c.AgentURL, "checkout.start", args, r); err != nil {
		t.Fatalf("receipt: %v (meta %v)", err, r.Meta)
	}
	got := make(chan string, 1)
	lctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		_ = c.Listen(lctx, site, func(_ context.Context, name string, a json.RawMessage) *CallResult {
			got <- name + " " + string(a)
			return Answer(Done("", map[string]bool{"ok": true}))
		})
	}()
	time.Sleep(300 * time.Millisecond)
	if _, err := c.Call(ctx, site, "ping.me", nil, CallOptions{Identity: me}); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-got:
		if !strings.Contains(s, "agent.hello") || !strings.Contains(s, "TS shop") {
			t.Fatalf("listen: %s", s)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the TS business never reached the listening agent")
	}
}

func mustRaw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// The Go client against the PHP business (conformance/php-server.php under PHP's built-in server), on the real wire.
func TestInteropWithPHP(t *testing.T) {
	for _, road := range []string{"sealed", ""} {
		for _, hybrid := range []bool{true, false} {
			t.Run(map[bool]string{true: "hybrid", false: "classic business"}[hybrid]+map[string]string{"sealed": " sealed", "": " signed"}[road], func(t *testing.T) {
				agent, _ := oacrypto.NewIdentity(true)
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				addr := l.Addr().String()
				l.Close()
				cmd := exec.Command("php", "-S", addr, "../../conformance/php-server.php")
				cmd.Env = append(os.Environ(), "OA_AGENT_ALG="+agent.Public().Alg, "OA_AGENT_PUB="+agent.Public().Encode(), "OA_HYBRID="+map[bool]string{true: "1", false: "0"}[hybrid], "OA_PHP_DIR="+t.TempDir())
				if err := cmd.Start(); err != nil {
					t.Skip("php not found:", err)
				}
				defer cmd.Process.Kill()
				base := "http://" + addr
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				c := &Client{Identity: agent, AgentURL: "https://agent.example/.well-known/open-action.json", PQ: "preferred", Pins: &MemoryPins{}, Road: road}
				var site *Site
				for i := 0; i < 50; i++ {
					if site, err = c.Discover(ctx, base+WellKnown); err == nil {
						break
					}
					time.Sleep(100 * time.Millisecond)
				}
				if err != nil {
					t.Fatalf("discover: %v", err)
				}
				if site.Doc.HybridKeys() != hybrid {
					t.Fatalf("hybrid keys %v", site.Doc.HybridKeys())
				}
				r, err := c.Call(ctx, site, "products.search", map[string]string{"q": "Shahnameh"}, CallOptions{Plain: true})
				if err != nil || !strings.Contains(string(r.StructuredContent.Data), "Shahnameh") {
					t.Fatalf("plain: %+v %v", r, err)
				}
				r, err = c.Call(ctx, site, "cart.add", map[string]int{"quantity": 5}, CallOptions{Guest: "guest-1"})
				if err != nil || r.StructuredContent.Reason.Code != ReasonLimited || !strings.Contains(string(r.StructuredContent.Data), "guest-1") {
					t.Fatalf("sealed: %+v %v", r, err)
				}
				me := &Claims{Phone: "+989120000000", Via: "business"}
				r, err = c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: me})
				if err != nil || !strings.Contains(string(r.StructuredContent.Data), "+989120000000") {
					t.Fatalf("identity: %+v %v", r, err)
				}
				if r, _ = c.Call(ctx, site, "orders.list", nil, CallOptions{}); r.StructuredContent.Reason.Code != ReasonSignin {
					t.Fatalf("needs signin: %+v", r.StructuredContent)
				}
				if r, _ = c.Call(ctx, site, "orders.list", nil, CallOptions{Identity: me}); !r.IsError || r.StructuredContent.Reason == nil || !strings.HasPrefix(r.StructuredContent.Reason.Text, "No orders yet.") || len(r.Content) != 0 {
					t.Fatalf("refused: %+v", r)
				}
				if r, _ = c.Call(ctx, site, "addresses.add", nil, CallOptions{Identity: me}); r.ResultType != "input_required" {
					t.Fatalf("input: %+v", r)
				}
				r, _ = c.Call(ctx, site, "addresses.add", nil, CallOptions{Identity: me, Inputs: map[string]json.RawMessage{"postcode": json.RawMessage(`{"action":"accept","content":{"postcode":"12345"}}`)}})
				if r.StructuredContent == nil || r.StructuredContent.Status != StatusDone {
					t.Fatalf("input answered: %+v", r)
				}
				if r, _ = c.Call(ctx, site, "boom", nil, CallOptions{}); r.StructuredContent.Reason.Code != ReasonBusy {
					t.Fatalf("boom: %+v", r.StructuredContent)
				}
				if tl, err := c.Tools(ctx, site); err != nil || len(tl.Tools) != 7 {
					t.Fatalf("tools: %+v %v", tl, err)
				}
				if true { // the fast path (§13) on both roads
					fastPathPHP(t, ctx, c, site, me, base)
				}
			})
		}
	}
}

// DCP 1.0's fast path against the PHP business, each request a fresh PHP process (2026-12-12, decision 0251): the
// hello (the sealed calls above already rode it), a keyed call kept across processes, a pipeline, a receipt; listen
// is not offered by a PHP business and says so.
func fastPathPHP(t *testing.T, ctx context.Context, c *Client, site *Site, me *Claims, base string) {
	t.Helper()
	if site.Doc.DCP != "1" {
		t.Fatalf("the PHP business does not say dcp 1: %q", site.Doc.DCP)
	}
	// §4.7.1 (DCP lightness, 2026-12-12): a fresh identity comes back with its reference, and a call by that reference
	// is the same person, verified once; a reference this business never gave is -32013, never a sign-out
	fresh := &Claims{Phone: "+989120000077", Via: "business"}
	r1, err := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: fresh})
	if err != nil || (!c.signedRoad(site) && refOf(r1.Meta[MetaIdentity]) == "") {
		t.Fatalf("no identity reference from PHP: %v %+v", err, r1)
	}
	r2, err := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: fresh})
	if err != nil || !strings.Contains(string(r2.StructuredContent.Data), "+989120000077") {
		t.Fatalf("a call by reference: %v %+v", err, r2)
	}
	if len(r2.Content) != 0 {
		t.Fatalf("a sealed answer carried a text copy: %+v", r2.Content)
	}
	// §4.8: the PHP business gave a ticket and keeps no session; every request here is a fresh PHP process, so each
	// sealed call above was opened from the ticket alone; its identity reference is sealed too
	c.mu.Lock()
	tk := c.tickets[site.URL]
	c.mu.Unlock()
	if c.signedRoad(site) {
		if tk != "" || refOf(r1.Meta[MetaIdentity]) != "" {
			t.Fatalf("a ticket or reference on the standard road: %q", tk)
		}
	} else if !strings.HasPrefix(tk, "t2.") || !strings.HasPrefix(refOf(r1.Meta[MetaIdentity]), "r2.") {
		t.Fatalf("no ticket or sealed reference from PHP: %q %q", tk, refOf(r1.Meta[MetaIdentity]))
	}
	k := NewKey()
	a1, err := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: me, IdempotencyKey: k})
	a2, err2 := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: me, IdempotencyKey: k})
	if err != nil || err2 != nil || string(a1.StructuredContent.Data) != string(a2.StructuredContent.Data) {
		t.Fatalf("idempotent retry: %v %v", err, err2)
	}
	if a1.Meta[MetaReplayed] != nil || string(a2.Meta[MetaReplayed]) != "true" {
		t.Fatalf("only the retry is marked replayed: %s / %s", a1.Meta[MetaReplayed], a2.Meta[MetaReplayed])
	}
	if _, err := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 2}, CallOptions{Identity: me, IdempotencyKey: k}); err == nil || !strings.Contains(err.Error(), "-32014") {
		t.Fatalf("a reused key with other arguments: %v", err)
	}
	pk := NewKey()
	chain := []Step{
		{ID: "cart", Name: "cart.add", Arguments: json.RawMessage(`{"quantity":1}`)},
		{ID: "order", Name: "checkout.start", Arguments: mustRaw(map[string]any{"addressId": From("cart", "/rev")})},
	}
	steps, err := c.Pipeline(ctx, site, chain, CallOptions{Identity: me, IdempotencyKey: pk})
	if err != nil || len(steps) != 2 || steps[1].Result == nil || !strings.Contains(string(steps[1].Result.StructuredContent.Data), `"o-1"`) {
		t.Fatalf("pipeline: %+v %v", steps, err)
	}
	// the same keyed pipeline sent again (a lost answer): every step's first answer, nothing run twice (2026-12-12:
	// the PHP business keeps a chain's answers in one place)
	again, err := c.Pipeline(ctx, site, chain, CallOptions{Identity: me, IdempotencyKey: pk})
	if err != nil || len(again) != 2 || string(again[0].Result.StructuredContent.Data) != string(steps[0].Result.StructuredContent.Data) || string(again[1].Result.StructuredContent.Data) != string(steps[1].Result.StructuredContent.Data) {
		t.Fatalf("a retried pipeline must give its first answers: %+v %v", again, err)
	}
	args := map[string]string{"addressId": "a1"}
	if _, err := c.Call(ctx, site, "checkout.start", args, CallOptions{Identity: me}); err == nil || !strings.Contains(err.Error(), "-32016") {
		t.Fatalf("an order without an idempotency key must be refused: %v", err)
	}
	quoteFlow(t, ctx, c, site, me)
	r, err := c.Call(ctx, site, "checkout.start", args, CallOptions{Identity: me, IdempotencyKey: NewKey()})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := site.Doc.SignKey()
	if _, err := VerifyReceipt(key, strings.TrimPrefix(base, "http://"), c.AgentURL, "checkout.start", args, r); err != nil {
		t.Fatalf("receipt: %v (meta %v)", err, r.Meta)
	}
	lctx, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	if err := c.Listen(lctx, site, func(context.Context, string, json.RawMessage) *CallResult { return nil }); err == nil || !strings.Contains(err.Error(), "-32601") {
		t.Fatalf("listen on PHP: %v", err)
	}
}

// §9.3 across SDKs: the business seals a quote, the Go agent verifies its signature, an order with the quote is
// placed, and a quote whose total was changed on the way is refused with totals_changed
func quoteFlow(t *testing.T, ctx context.Context, c *Client, site *Site, me *Claims) {
	t.Helper()
	qr, err := c.Call(ctx, site, "checkout.quote", map[string]string{"addressId": "a1"}, CallOptions{Identity: me, IdempotencyKey: NewKey()})
	if err != nil || qr.StructuredContent.Status != StatusDone {
		t.Fatalf("quote: %v %+v", err, qr)
	}
	q, err := VerifyQuote(site, qr.StructuredContent.Data, time.Now())
	if err != nil {
		t.Fatalf("the business's quote must verify: %v (%s)", err, qr.StructuredContent.Data)
	}
	r, err := c.Call(ctx, site, "checkout.start", map[string]any{"addressId": "a1", "quote": q}, CallOptions{Identity: me, IdempotencyKey: NewKey()})
	if err != nil || r.StructuredContent.Status != StatusDone {
		t.Fatalf("an order with its quote: %v %+v", err, r)
	}
	q["totals"] = []map[string]any{{"type": "subtotal", "amount": 1}, {"type": "total", "amount": 1}}
	r, err = c.Call(ctx, site, "checkout.start", map[string]any{"addressId": "a1", "quote": q}, CallOptions{Identity: me, IdempotencyKey: NewKey()})
	if err != nil || r.StructuredContent.Status != StatusRefused || r.StructuredContent.Reason.Code != "totals_changed" {
		t.Fatalf("a changed quote must be refused with totals_changed: %v %+v", err, r)
	}
	// §3.4: the business's signed document says which steps it may ask for, in any SDK
	if !slices.Contains(site.Doc.Interventions, "quote") {
		t.Fatalf("the business's document must list its interventions: %v", site.Doc.Interventions)
	}
	// §9.4: claims that allow only reading orders do not buy, in any SDK; the scope travels in the signed claims
	readOnly := *me
	readOnly.Scope = []string{"orders.read"}
	readOnly.Phone += "9"
	r, err = c.Call(ctx, site, "checkout.start", map[string]any{"addressId": "a1"}, CallOptions{Identity: &readOnly, IdempotencyKey: NewKey()})
	if err != nil || r.StructuredContent.Status != StatusNeeds || r.StructuredContent.Reason.Code != ReasonScope {
		t.Fatalf("a read-only scope must not buy: %v %+v", err, r)
	}
}
