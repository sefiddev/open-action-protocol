package oa

import (
	"context"
	"sync"
	"testing"
	"time"
)

// §9.4 (decision 0256): a person may let an agent read their orders without letting it buy; the business holds the
// agent to the scope in the person's signed claims, and claims without a scope still allow everything (v1).
func TestSigninScope(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	ctx := context.Background()
	ran := 0
	w.srv.Tools = append(w.srv.Tools,
		Tool{Def: ToolDef{Name: "orders.mine"}, Meta: ToolMeta{Signin: "yes", Read: true, Scope: "orders.read"},
			Handle: func(context.Context, *Call) (*CallResult, error) { ran++; return Answer(Done("orders@1", map[string]any{})), nil }},
		Tool{Def: ToolDef{Name: "checkout.start"}, Meta: ToolMeta{Signin: "yes", Scope: "checkout"},
			Handle: func(context.Context, *Call) (*CallResult, error) { ran++; return Answer(Done("order@1", map[string]any{})), nil }})
	w.srv.once = sync.Once{}
	status := func(tool string, who *Claims) (string, string) {
		t.Helper()
		r, err := w.client.Call(ctx, w.site, tool, map[string]any{}, CallOptions{Identity: who, IdempotencyKey: NewKey()})
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		code := ""
		if r.StructuredContent.Reason != nil {
			code = r.StructuredContent.Reason.Code
		}
		return r.StructuredContent.Status, code
	}
	readOnly := &Claims{Phone: "09120000001", Via: "business", Scope: []string{"orders.read"}}
	if st, _ := status("orders.mine", readOnly); st != StatusDone {
		t.Fatalf("orders.read must allow orders.mine, got %s", st)
	}
	if st, code := status("checkout.start", readOnly); st != StatusNeeds || code != ReasonScope {
		t.Fatalf("a read-only scope must not buy: %s %s", st, code)
	}
	if ran != 1 {
		t.Fatalf("the refused tool must not run (ran %d)", ran)
	}
	if st, _ := status("checkout.start", &Claims{Phone: "09120000002", Via: "business"}); st != StatusDone {
		t.Fatalf("claims without a scope allow everything (v1), got %s", st)
	}
	// maxAge: a step worth more asks for a fresh sign-in
	w.srv.Tools = append(w.srv.Tools, Tool{Def: ToolDef{Name: "payment.change"}, Meta: ToolMeta{Signin: "yes", MaxAge: 1},
		Handle: func(context.Context, *Call) (*CallResult, error) { return Answer(Done("ok@1", map[string]any{})), nil }})
	w.srv.once = sync.Once{}
	fresh := &Claims{Phone: "09120000003", Via: "business"}
	if st, _ := status("payment.change", fresh); st != StatusDone {
		t.Fatalf("a fresh sign-in must pass maxAge, got %s", st)
	}
	time.Sleep(2100 * time.Millisecond)
	if st, code := status("payment.change", fresh); st != StatusNeeds || code != ReasonSignin {
		t.Fatalf("an older sign-in must be asked again: %s %s", st, code)
	}
}

// §3.4: the business knows what the agent can carry out from the agent's own signed document.
func TestAgentCan(t *testing.T) {
	srv := &Server{Agents: StaticAgents{"https://agent.example/doc": {Interventions: []string{"form", "quote"}}}}
	c := &Call{Agent: "https://agent.example/doc"}
	if !srv.AgentCan(context.Background(), c, "quote") || srv.AgentCan(context.Background(), c, "signin_code") {
		t.Fatal("AgentCan must follow the agent's interventions")
	}
	if srv.AgentCan(context.Background(), &Call{}, "quote") {
		t.Fatal("a plain public call can carry out nothing")
	}
}
