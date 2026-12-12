package oa

import (
	"github.com/sefiddev/dcp/go/oacrypto"

	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

// 1.1, spec §4.7.1: the signed identity travels once; after that a short reference does.
func TestIdentityByReference(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	ctx := context.Background()
	who := &Claims{Phone: "09120000000", Via: "business"}
	var seen []json.RawMessage
	w.srv.Tools = append(w.srv.Tools, Tool{Def: ToolDef{Name: "whoami"}, Meta: ToolMeta{Signin: "yes"},
		Handle: func(_ context.Context, c *Call) (*CallResult, error) {
			seen = append(seen, c.Meta[MetaIdentity])
			return Answer(Done("who@1", map[string]string{"phone": c.Identity.Phone})), nil
		}})
	w.srv.once = sync.Once{} // the tool list changed; set up again

	call := func() *CallResult {
		t.Helper()
		r, err := w.client.Call(ctx, w.site, "whoami", nil, CallOptions{Identity: who})
		if err != nil || r.StructuredContent.Status != StatusDone {
			t.Fatalf("call: %v %+v", err, r)
		}
		return r
	}
	first := call()
	if refOf(first.Meta[MetaIdentity]) == "" {
		t.Fatal("the business gave no reference after a full identity")
	}
	if refOf(seen[0]) != "" {
		t.Fatal("the first call must carry the full signed identity")
	}
	second := call()
	// §4.7.1 with tickets (§4.8): the reference is the identity itself, sealed for this agent without its signature:
	// a few hundred bytes instead of 4.6 kB, and nothing kept on the business
	if refOf(seen[1]) == "" || len(seen[1]) > 512 {
		t.Fatalf("the second call must carry only the reference, got %d bytes", len(seen[1]))
	}
	if _, again := second.Meta[MetaIdentity]; again {
		t.Fatal("a call by reference needs no reference back")
	}
	if len(w.srv.ids.held) != 0 {
		t.Fatal("a business with tickets keeps no identity")
	}
	// a restart forgets nothing: another instance with the same key store opens the reference
	w.srv.tickets = &oacrypto.Tickets{Keys: w.srv.tickets.Keys}
	call()
	if refOf(seen[len(seen)-1]) == "" {
		t.Fatal("after a restart the reference must still serve")
	}
	// a reference is the presenting agent's alone, and dies with its identity
	ref := refOf(first.Meta[MetaIdentity])
	if _, err := w.srv.tickets.OpenRef(ref, "https://other.example/.well-known/open-action.json", time.Now()); err == nil {
		t.Fatal("another agent must not reach this identity by its reference")
	}
	if _, err := w.srv.tickets.OpenRef(ref, w.client.AgentURL, time.Now().Add(MaxIdentityLife+time.Minute)); err == nil {
		t.Fatal("a reference must not outlive its identity")
	}
}

// the same with a business that keeps references itself (no tickets): the reference is 16 bytes, kept until it expires
func TestIdentityByKeptReference(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, true, true, "preferred")
	who := &Claims{Phone: "09120000000", Via: "business"}
	var seen []json.RawMessage
	w.srv.Tools = append(w.srv.Tools, Tool{Def: ToolDef{Name: "whoami"}, Meta: ToolMeta{Signin: "yes"},
		Handle: func(_ context.Context, c *Call) (*CallResult, error) {
			seen = append(seen, c.Meta[MetaIdentity])
			return Answer(Done("who@1", map[string]string{"phone": c.Identity.Phone})), nil
		}})
	w.srv.once = sync.Once{}
	w.srv.setup()
	w.srv.tickets = nil
	call := func() *CallResult {
		t.Helper()
		r, err := w.client.Call(ctx, w.site, "whoami", nil, CallOptions{Identity: who})
		if err != nil || r.StructuredContent.Status != StatusDone {
			t.Fatalf("call: %v %+v", err, r)
		}
		return r
	}
	first := call()
	call()
	if refOf(seen[1]) == "" || len(seen[1]) > 64 {
		t.Fatalf("the second call must carry only the 16-byte reference, got %d bytes", len(seen[1]))
	}
	// the business forgot (a restart): it says so, the client sends the full identity once, the caller sees nothing
	w.srv.ids = identities{}
	call()
	if refOf(seen[len(seen)-1]) != "" {
		t.Fatal("after an unknown reference the full identity must travel again")
	}
	call()
	if refOf(seen[len(seen)-1]) == "" {
		t.Fatal("and the reference again after it")
	}
	if _, has := w.srv.ids.get("https://other.example/.well-known/open-action.json", refOf(first.Meta[MetaIdentity]), time.Now()); has {
		t.Fatal("another agent must not reach this identity by its reference")
	}
	if _, has := w.srv.ids.get(w.client.AgentURL, refOf(first.Meta[MetaIdentity]), time.Now().Add(MaxIdentityLife+time.Minute)); has {
		t.Fatal("a reference must not outlive its identity")
	}
}

// an unsealed call can never carry an identity, by reference either
func TestIdentityReferenceNeedsSeal(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	p := CallParams{Name: "products.search", Arguments: json.RawMessage(`{"q":"x"}`), Meta: map[string]json.RawMessage{MetaIdentity: raw(identityRef{"abc"})}}
	var res CallResult
	err := w.client.plain(context.Background(), w.site, "tools/call", p, &res)
	if rpc, ok := err.(*RPCError); !ok || rpc.Code != CodeSessionNeeded {
		t.Fatalf("want session-needed, got %v", err)
	}
}

// a DCP 1.0 agent with a business built on the draft: no reference is given, so the full identity travels every time, as before
func TestIdentityWithDraftBusiness(t *testing.T) {
	w := newWorldRev(t, true, true, "preferred", "draft")
	who := &Claims{Phone: "09120000000", Via: "business"}
	for i := 0; i < 3; i++ {
		r, err := w.client.Call(context.Background(), w.site, "orders.list", nil, CallOptions{Identity: who})
		if err != nil || r.StructuredContent == nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if _, has := r.Meta[MetaIdentity]; has {
			t.Fatal("a draft business gives no reference")
		}
	}
}
