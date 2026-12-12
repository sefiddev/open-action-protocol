package oa

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sefiddev/dcp/go/oacrypto"
)

// signedWorld is the test world on the standard road (decision 0257).
func signedWorld(t *testing.T) *world {
	w := newWorld(t, true, false, "preferred")
	w.client.Road = ""
	if w.site.Doc.Signatures != SigProfile || len(w.site.Doc.SigningKeys) != 1 {
		t.Fatalf("the document does not offer the standard road: %+v", w.site.Doc)
	}
	return w
}

func TestSignedRoadJourney(t *testing.T) {
	w := signedWorld(t)
	ctx := context.Background()
	if !w.client.signedRoad(w.site) {
		t.Fatal("the client did not take the standard road")
	}
	r, err := w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 5}, CallOptions{Guest: "guest-123"})
	if err != nil || r.StructuredContent.Status != StatusDone {
		t.Fatalf("guest cart: %+v %v", r, err)
	}
	me := &Claims{Phone: "+989120000000", Via: "business"}
	r, err = w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: me})
	if err != nil || !strings.Contains(string(r.StructuredContent.Data), "+989120000000") {
		t.Fatalf("signed-in cart: %+v %v", r, err)
	}
	r, err = w.client.Call(ctx, w.site, "addresses.add", map[string]string{"city": "Tehran"}, CallOptions{Identity: me, Inputs: map[string]json.RawMessage{"postcode": json.RawMessage(`{"postcode":"12345"}`)}})
	if err != nil || r.StructuredContent.Status != StatusDone {
		t.Fatalf("address with input: %+v %v", r, err)
	}
	if _, err := w.client.Changes(ctx, w.site, "", 10); err != nil {
		t.Fatalf("change feed on the standard road: %v", err)
	}
	if n := len(w.sess.m); n != 0 {
		t.Fatalf("the standard road kept %d sessions; it keeps none", n)
	}
}

// signedRequest builds a signed tools/call by hand, to tamper with it.
func signedRequest(t *testing.T, w *world, id *oacrypto.Identity, agentURL string, body []byte) *http.Request {
	req, _ := http.NewRequest(http.MethodPost, w.site.Endpoint.String(), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if err := SignRequest(req, id, agentURL); err != nil {
		t.Fatal(err)
	}
	return req
}

func callBody(tool string, args string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `,"_meta":{"io.modelcontextprotocol/protocolVersion":"` + MCPVersion + `","io.modelcontextprotocol/clientCapabilities":{},"io.github.sefiddev/guest":"g1"}}}`)
}

func status(t *testing.T, req *http.Request) (int, string) {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

func TestSignedRoadRefusals(t *testing.T) {
	w := signedWorld(t)
	agent := w.client.Identity
	url := w.client.AgentURL
	body := callBody("cart.add", `{"quantity":1}`)

	// a good call, then the same signature again: a write is refused the second time
	req := signedRequest(t, w, agent, url, body)
	sig, input, digest, who := req.Header.Get("Signature"), req.Header.Get("Signature-Input"), req.Header.Get("Content-Digest"), req.Header.Get(HeaderSignatureAgent)
	if code, out := status(t, req); code != 200 || strings.Contains(out, `"error"`) {
		t.Fatalf("first: %d %s", code, out)
	}
	again, _ := http.NewRequest(http.MethodPost, w.site.Endpoint.String(), bytes.NewReader(body))
	again.Header.Set("Signature", sig)
	again.Header.Set("Signature-Input", input)
	again.Header.Set("Content-Digest", digest)
	again.Header.Set(HeaderSignatureAgent, who)
	if code, _ := status(t, again); code != http.StatusUnauthorized {
		t.Fatalf("a replayed write answered %d", code)
	}

	// another body under the same signature
	req = signedRequest(t, w, agent, url, body)
	tampered, _ := http.NewRequest(http.MethodPost, w.site.Endpoint.String(), bytes.NewReader(callBody("cart.add", `{"quantity":9}`)))
	for _, h := range []string{"Signature", "Signature-Input", "Content-Digest", HeaderSignatureAgent} {
		tampered.Header.Set(h, req.Header.Get(h))
	}
	if code, _ := status(t, tampered); code != http.StatusUnauthorized {
		t.Fatalf("a changed body answered %d", code)
	}

	// a key the agent does not publish
	stranger, _ := oacrypto.NewIdentity(false)
	if code, _ := status(t, signedRequest(t, w, stranger, url, body)); code != http.StatusUnauthorized {
		t.Fatalf("a stranger's key answered %d", code)
	}
	// an agent nobody knows
	if code, _ := status(t, signedRequest(t, w, agent, "https://nobody.example/.well-known/open-action.json", body)); code != http.StatusUnauthorized {
		t.Fatalf("an unknown agent answered %d", code)
	}
	// claiming to be another agent with one's own key
	req = signedRequest(t, w, agent, url, body)
	req.Header.Set(HeaderSignatureAgent, `"https://other.example/.well-known/open-action.json"`)
	if code, _ := status(t, req); code != http.StatusUnauthorized {
		t.Fatalf("a swapped Signature-Agent answered %d", code)
	}
	// a read may be sent again: its answer goes to the same agent
	read := callBody("products.search", `{"q":"x"}`)
	req = signedRequest(t, w, agent, url, read)
	copyReq, _ := http.NewRequest(http.MethodPost, w.site.Endpoint.String(), bytes.NewReader(read))
	for _, h := range []string{"Signature", "Signature-Input", "Content-Digest", HeaderSignatureAgent} {
		copyReq.Header.Set(h, req.Header.Get(h))
	}
	if code, _ := status(t, req); code != 200 {
		t.Fatalf("read: %d", code)
	}
	if code, _ := status(t, copyReq); code != 200 {
		t.Fatalf("a read sent again answered %d", code)
	}
}

func TestJWKThumbprint(t *testing.T) {
	// RFC 8037 Appendix A.3: the thumbprint of its Ed25519 example key
	x := "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
	if got := oacrypto.Thumbprint(x); got != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Fatalf("thumbprint %s", got)
	}
	if _, err := oacrypto.ParseJWK(oacrypto.JWK{Kty: "OKP", Crv: "Ed25519", X: x, Kid: "wrong"}); err == nil {
		t.Fatal("a kid that is not the thumbprint was taken")
	}
}

func TestIdentityJWS(t *testing.T) {
	agent, _ := oacrypto.NewIdentity(false)
	now := time.Now()
	raw, err := SignClaimsJWS(Claims{Phone: "+98912"}, agent, "shop.example", now)
	if err != nil {
		t.Fatal(err)
	}
	jws := jwsOf(raw)
	if jws == "" {
		t.Fatalf("not a JWS on the wire: %s", raw)
	}
	if c, err := VerifyClaimsJWS(jws, agent.Public(), "shop.example", now); err != nil || c.Phone != "+98912" {
		t.Fatalf("own identity refused: %v", err)
	}
	if _, err := VerifyClaimsJWS(jws, agent.Public(), "other.example", now); err == nil {
		t.Fatal("an identity for another business was taken")
	}
	if _, err := VerifyClaimsJWS(jws, agent.Public(), "shop.example", now.Add(MaxIdentityLife+time.Minute)); err == nil {
		t.Fatal("an expired identity was taken")
	}
	other, _ := oacrypto.NewIdentity(false)
	if _, err := VerifyClaimsJWS(jws, other.Public(), "shop.example", now); err == nil {
		t.Fatal("an identity signed by another agent was taken")
	}
	// a quote JWS is not an identity
	q, _ := SignJWS(agent, []byte(`{"phone":"+98912","aud":"shop.example"}`), TypQuote)
	if _, err := VerifyClaimsJWS(q, agent.Public(), "shop.example", now); err == nil {
		t.Fatal("a JWS of another type was taken as an identity")
	}
}

func TestSignedNotice(t *testing.T) {
	w := signedWorld(t)
	n := &Notifier{Site: w.site.URL, Identity: w.srv.Identity, Signed: true}
	req, err := n.request(context.Background(), "https://agent.example/notices", Notice{Site: w.site.URL, Cursor: "c9", Count: 2})
	if err != nil {
		t.Fatal(err)
	}
	guard := &oacrypto.MemoryGuard{}
	in := httptest.NewRequest(http.MethodPost, "https://agent.example/notices", req.Body)
	in.Header = req.Header.Clone()
	body, _ := io.ReadAll(in.Body)
	in.Body = io.NopCloser(bytes.NewReader(body))
	got, site, err := w.client.ReceiveNotice(in, guard)
	if err != nil || got.Cursor != "c9" || site == nil {
		t.Fatalf("signed notice: %+v %v", got, err)
	}
	again := httptest.NewRequest(http.MethodPost, "https://agent.example/notices", bytes.NewReader(body))
	again.Header = req.Header.Clone()
	if _, _, err := w.client.ReceiveNotice(again, guard); err == nil {
		t.Fatal("a replayed notice was taken")
	}
	// a notice signed by a key the site does not publish
	stranger, _ := oacrypto.NewIdentity(false)
	fake := &Notifier{Site: w.site.URL, Identity: stranger, Signed: true}
	req, _ = fake.request(context.Background(), "https://agent.example/notices", Notice{Site: w.site.URL, Cursor: "c10"})
	in = httptest.NewRequest(http.MethodPost, "https://agent.example/notices", req.Body)
	in.Header = req.Header.Clone()
	if _, _, err := w.client.ReceiveNotice(in, guard); err == nil {
		t.Fatal("a notice from a stranger's key was taken")
	}
}

func TestSignedReceipt(t *testing.T) {
	w := signedWorld(t)
	w.srv.Tools = append(w.srv.Tools, Tool{Def: ToolDef{Name: "order.place"}, Meta: ToolMeta{Confirm: "yes"},
		Handle: func(context.Context, *Call) (*CallResult, error) {
			return Answer(Done("order@1", map[string]any{"id": "1001"})), nil
		}})
	w.srv.once, w.srv.docBody = sync.Once{}, nil
	ctx := context.Background()
	args := map[string]string{"cart": "c1"}
	r, err := w.client.Call(ctx, w.site, "order.place", args, CallOptions{Guest: "g"})
	if err != nil || r.StructuredContent.Status != StatusDone {
		t.Fatalf("order: %+v %v", r, err)
	}
	var rc Receipt
	_ = json.Unmarshal(r.Meta[MetaReceipt], &rc)
	if rc.JWS == "" || rc.Sig != "" {
		t.Fatalf("the standard road gives a JWS receipt: %+v", rc)
	}
	if _, err := VerifyReceipt(w.srv.Identity.Public(), w.srv.Host, w.client.AgentURL, "order.place", args, r); err != nil {
		t.Fatalf("receipt: %v", err)
	}
	if _, err := VerifyReceipt(w.srv.Identity.Public(), w.srv.Host, w.client.AgentURL, "order.place", map[string]string{"cart": "c2"}, r); err == nil {
		t.Fatal("a receipt for other arguments was taken")
	}
}
