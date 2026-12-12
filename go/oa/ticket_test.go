package oa

import (
	"bytes"
	"context"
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

// tap remembers the last sealed request a client sent, and can strip the ticket request (an older client).
type tap struct {
	base       http.RoundTripper
	mu         sync.Mutex
	last       *http.Request
	lastBody   []byte
	noTickets  bool
	sawTickets atomic.Int64
}

func (t *tap) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.noTickets {
		r = r.Clone(r.Context())
		r.Header.Del("OA-Tickets")
	}
	if r.Header.Get("OA-Ticket") != "" {
		t.sawTickets.Add(1)
	}
	if r.Header.Get("Content-Type") == SealedType {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		t.mu.Lock()
		t.last, t.lastBody = r.Clone(context.Background()), b
		t.mu.Unlock()
	}
	return t.base.RoundTrip(r)
}

// resend sends the last sealed request again, byte for byte, as a replay would; it gives the JSON-RPC error code
// or 0 when the business answered it (a sealed answer).
func (t *tap) resend(t2 *testing.T) int {
	t2.Helper()
	t.mu.Lock()
	r, b := t.last, t.lastBody
	t.mu.Unlock()
	q, _ := http.NewRequest(http.MethodPost, r.URL.String(), bytes.NewReader(b))
	q.Header = r.Header.Clone()
	resp, err := http.DefaultTransport.RoundTrip(q)
	if err != nil {
		t2.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") == SealedType {
		return 0
	}
	out, _ := io.ReadAll(resp.Body)
	if rpc, ok := decode(out, nil).(*RPCError); ok {
		return rpc.Code
	}
	return -1
}

// §4.8: a business that keeps no session and no identity. Four instances of it behind a round-robin balancer, sharing
// nothing per agent (only the hour's ticket key, one record an hour), answer every call of one agent: reads, writes,
// a signed-in person.
func TestTicketsFourInstancesNoSharedState(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	ctx := context.Background()
	var instances []*Server
	keys := &countingKeys{inner: &oacrypto.MemoryTicketKeys{}}
	for i := 0; i < 4; i++ {
		s := &Server{Doc: w.srv.Doc, Host: w.srv.Host, Identity: w.srv.Identity, KEMs: w.srv.KEMs, SignKID: w.srv.SignKID,
			Agents: w.srv.Agents, Replay: &oacrypto.MemoryGuard{}, Tools: w.srv.Tools, TicketKeys: keys} // no Sessions at all
		instances = append(instances, s)
	}
	var next atomic.Int64
	served := make([]atomic.Int64, 4)
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	defer ts.Close()
	mux.HandleFunc("/oa", func(rw http.ResponseWriter, r *http.Request) {
		i := int(next.Add(1)) % 4
		served[i].Add(1)
		instances[i].ServeHTTP(rw, r)
	})
	mux.HandleFunc(WellKnown, instances[0].ServeDiscovery)
	for _, s := range instances {
		s.Doc.Endpoint = ts.URL + "/oa"
		s.Host = strings.TrimPrefix(ts.URL, "http://")
	}
	tp := &tap{base: http.DefaultTransport}
	c := &Client{Identity: w.client.Identity, AgentURL: w.client.AgentURL, PQ: "preferred", Pins: &MemoryPins{}, Road: "sealed", HTTP: &http.Client{Transport: tp}}
	site, err := c.Discover(ctx, ts.URL+WellKnown)
	if err != nil {
		t.Fatal(err)
	}
	me := &Claims{Phone: "+989120000000", Via: "business"}
	for i := 0; i < 12; i++ {
		if r, err := c.Call(ctx, site, "products.search", map[string]string{"q": "x"}, CallOptions{}); err != nil || r.StructuredContent.Status != StatusDone {
			t.Fatalf("read %d: %v %+v", i, err, r)
		}
		if r, err := c.Call(ctx, site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Identity: me}); err != nil || !strings.Contains(string(r.StructuredContent.Data), "+989120000000") {
			t.Fatalf("write %d: %v %+v", i, err, r)
		}
	}
	for i := range served {
		if served[i].Load() < 5 {
			t.Fatalf("instance %d served %d requests: the balancer did not spread them", i, served[i].Load())
		}
	}
	if tp.sawTickets.Load() < 24 {
		t.Fatalf("the client sent its ticket %d times, want every sealed call", tp.sawTickets.Load())
	}
	// the shared store is read once an hour per instance, not once a request
	if n := keys.reads.Load(); n > 8 {
		t.Fatalf("the hour's key was read %d times for 25 calls on 4 instances, want at most 8", n)
	}

	// §4.5: a replayed read is answered (it changes nothing), a replayed write is refused
	if _, err := c.Call(ctx, site, "products.search", map[string]string{"q": "y"}, CallOptions{}); err != nil {
		t.Fatal(err)
	}
	// (a write's replay is refused by the guard that saw its nonce: a business with several instances shares that
	// guard for writes, 2% of a store's day, or sends writes to one instance; reads need neither, TestTicketReplay…)
	if code := tp.resend(t); code != 0 {
		t.Fatalf("a replayed read must be answered, got %d", code)
	}
}

func TestTicketReplayOfAWriteIsRefused(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	ctx := context.Background()
	tp := &tap{base: http.DefaultTransport}
	w.client.HTTP = &http.Client{Transport: tp}
	if _, err := w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Guest: "g"}); err != nil {
		t.Fatal(err)
	}
	if code := tp.resend(t); code != CodeSessionUnknown {
		t.Fatalf("a replayed write must be refused, got %d", code)
	}
	if _, err := w.client.Call(ctx, w.site, "products.search", map[string]string{"q": "z"}, CallOptions{}); err != nil {
		t.Fatal(err)
	}
	if code := tp.resend(t); code != 0 {
		t.Fatalf("a replayed read must be answered, got %d", code)
	}
	if len(w.sess.m) != 0 {
		t.Fatalf("a business whose agent carries a ticket keeps no session, kept %d", len(w.sess.m))
	}
}

// a changed ticket, or one for another session, is refused and the client opens a new session by itself; an older
// client that never asks for a ticket gets its session kept, as before
func TestTicketTamperedAndOlderClient(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	ctx := context.Background()
	if _, err := w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Guest: "g"}); err != nil {
		t.Fatal(err)
	}
	w.client.mu.Lock()
	tk := w.client.tickets[w.site.URL]
	w.client.tickets[w.site.URL] = tk[:len(tk)-3] + "AAA"
	w.client.mu.Unlock()
	if _, err := w.client.Call(ctx, w.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Guest: "g"}); err != nil {
		t.Fatalf("after a refused ticket the client must open a new session and go on: %v", err)
	}
	w.client.mu.Lock()
	again := w.client.tickets[w.site.URL]
	w.client.mu.Unlock()
	if again == "" || again == tk {
		t.Fatal("a new session must come with a new ticket")
	}
	if _, _, err := w.srv.tickets.OpenTicket(tk[:len(tk)-3]+"AAA", time.Now()); err == nil {
		t.Fatal("a changed ticket must not open")
	}
	other := &oacrypto.Tickets{Keys: &oacrypto.MemoryTicketKeys{}}
	if _, _, err := other.OpenTicket(tk, time.Now()); err == nil {
		t.Fatal("another business's key must not open this ticket")
	}

	old := newWorld(t, true, true, "preferred")
	otp := &tap{base: http.DefaultTransport, noTickets: true}
	old.client.HTTP = &http.Client{Transport: otp}
	for i := 0; i < 3; i++ {
		if _, err := old.client.Call(ctx, old.site, "cart.add", map[string]int{"quantity": 1}, CallOptions{Guest: "g"}); err != nil {
			t.Fatal(err)
		}
	}
	if len(old.sess.m) != 1 || otp.sawTickets.Load() != 0 {
		t.Fatalf("an older client: %d sessions kept, %d tickets sent", len(old.sess.m), otp.sawTickets.Load())
	}
}

// countingKeys counts the reads of a shared ticket key store.
type countingKeys struct {
	inner oacrypto.TicketKeys
	reads atomic.Int64
}

func (c *countingKeys) Get(hour int64, create bool) ([]byte, error) {
	c.reads.Add(1)
	return c.inner.Get(hour, create)
}
