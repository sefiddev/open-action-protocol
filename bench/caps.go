// dcp-bench caps: what each protocol does, not how fast. A middlebox sits between the agent and the store and ends
// TLS (a CDN, a corporate proxy, a hacked load balancer: anything that holds a certificate the agent trusts), and four
// questions are asked of every protocol, each by a real call (Soroush 2026-12-11: «تست‌ها چرا فقط سرعته؟ کارهایی که
// میشه توی DCP کرد و توی اونا نمیشه کرد تست نشده … اونارو هم تست کن»):
//
//	reads      does the middlebox see the buyer's email and address?
//	tampers    can it change the order (2 of a product becomes 9) and have the store accept it?
//	replays    if it sends a captured «create checkout» again, does the store make a second checkout?
//	impostor   if it quietly sends the agent to another store with a valid certificate, does the agent notice?
//
// All servers run in this one process on 127.0.0.1 (no delay needed: these are yes or no). The answers are written
// to results/caps-<date>.md and printed.
//
//	dcp-bench caps -dir ./out
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sefiddev/dcp/go/oa"
	"github.com/sefiddev/dcp/go/oacrypto"
)

// the capability run's own ports, apart from the speed run's
const (
	capUCP, capUCPSigned, capACP, capMCP, capDCP, capImpostor = 18441, 18442, 18443, 18444, 18445, 18446
	capACPSigned                                              = 18450
	capBox                                                    = 18500 // + the backend's last two digits
	capAgent                                                  = 19441
)

// mbox is the middlebox: a TLS-ending reverse proxy that reads, may change, may keep, and may be pointed elsewhere.
type mbox struct {
	mu       sync.Mutex
	target   *url.URL
	seen     bytes.Buffer
	tamper   func(h http.Header, b []byte) []byte
	keepNext bool
	kept     *http.Request
	keptBody []byte
	tr       http.RoundTripper
}

func (m *mbox) point(target string) {
	u, _ := url.Parse(target)
	m.mu.Lock()
	m.target = u
	m.mu.Unlock()
}

func (m *mbox) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	m.seen.Write(b)
	target, tamper := m.target, m.tamper
	if m.keepNext && r.Method == http.MethodPost {
		m.keepNext = false
		m.kept, m.keptBody = r.Clone(context.Background()), append([]byte(nil), b...)
	}
	m.mu.Unlock()
	if tamper != nil {
		b = tamper(r.Header, b)
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
	r.Header.Set("Content-Length", strconv.Itoa(len(b)))
	rp := &httputil.ReverseProxy{
		Rewrite:       func(pr *httputil.ProxyRequest) { pr.SetURL(target); pr.Out.Host = pr.In.Host },
		Transport:     m.tr,
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			// a stream the server keeps open (an MCP GET, a DCP listen) passes untouched
			if resp.Request.Method == http.MethodGet && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
				return nil
			}
			rb, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			m.mu.Lock()
			m.seen.Write(rb)
			m.mu.Unlock()
			resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(rb)), int64(len(rb))
			resp.Header.Set("Content-Length", strconv.Itoa(len(rb)))
			return nil
		},
	}
	rp.ServeHTTP(w, r)
}

func (m *mbox) reset() {
	m.mu.Lock()
	m.seen.Reset()
	m.tamper, m.keepNext, m.kept, m.keptBody = nil, false, nil, nil
	m.mu.Unlock()
}

// replay sends the kept request again through the middlebox, as it was; answers the HTTP status.
func (m *mbox) replay(hc *http.Client, at string) (int, []byte, error) {
	return m.replayWith(hc, at, false)
}

// replayWith sends the kept request again; fresh puts a new Idempotency-Key and Request-Id on it, as a middlebox can.
func (m *mbox) replayWith(hc *http.Client, at string, fresh bool) (int, []byte, error) {
	m.mu.Lock()
	k, body := m.kept, m.keptBody
	m.mu.Unlock()
	if k == nil {
		return 0, nil, fmt.Errorf("nothing kept")
	}
	q, _ := http.NewRequest(k.Method, at+k.URL.RequestURI(), bytes.NewReader(body))
	q.Header = k.Header.Clone()
	q.Host = k.Host
	if fresh {
		for _, h := range []string{"Idempotency-Key", "Request-Id"} {
			if q.Header.Get(h) != "" {
				q.Header.Set(h, rid())
			}
		}
	}
	resp, err := hc.Do(q)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, rb, nil
}

// the certificate every server of the run serves (the impostors too: a valid certificate is the point)
var capsCert tls.Certificate

type capRow struct {
	Proto                                    string
	Reads, Tampers, Replays, Fresh, Impostor string
}

func caps(args []string) {
	fs := flag.NewFlagSet("caps", flag.ExitOnError)
	dir := fs.String("dir", ".", "where the certificate and the result go")
	_ = fs.Parse(args)
	ip := "127.0.0.1"
	cert, err := makeCert(*dir, []string{ip})
	if err != nil {
		log.Fatal(err)
	}
	capsCert = cert
	trust := clientTLS(*dir + "/cert.pem")
	tr := &http.Transport{TLSClientConfig: trust, MaxIdleConnsPerHost: 16}
	hc := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	at := func(p int) string { return fmt.Sprintf("https://%s:%d", ip, p) }
	box := func(p int) int { return capBox + p%100 }

	st, other := NewStore(1000), NewStore(1000)
	agentOrigin := at(capAgent)
	boxes := map[int]*mbox{}
	for _, p := range []int{capUCP, capUCPSigned, capACP, capACPSigned, capMCP, capDCP} {
		b := &mbox{tr: tr}
		b.point(at(p))
		boxes[p] = b
		go serveTLS(ip, box(p), cert, b)
	}
	// the stores; DCP's names the middlebox as its own address (its signed document's endpoint), as a CDN would sit
	go serveTLS(ip, capUCP, cert, &ucpServer{st: st, origin: at(box(capUCP)), idem: map[string]idemEntry{}})
	go serveTLS(ip, capUCPSigned, cert, &ucpServer{st: st, origin: at(box(capUCPSigned)), signed: true, agentKey: &es256("ucp-agent").PublicKey, idem: map[string]idemEntry{}})
	go serveTLS(ip, capACP, cert, &acpServer{st: st, origin: at(box(capACP)), token: acpBearer, idem: map[string]idemEntry{}})
	go serveTLS(ip, capACPSigned, cert, &acpServer{st: st, origin: at(box(capACPSigned)), token: acpBearer, idem: map[string]idemEntry{}, signKey: acpTestKey})
	go serveTLS(ip, capMCP, cert, newMCP(st))
	dcpStore := newDCP(st, at(box(capDCP)), agentOrigin, "")
	go serveTLS(ip, capDCP, cert, dcpStore.businessMux())
	// the impostor: another store with a valid certificate, same address, its own keys
	imp := newDCP(other, at(box(capDCP)), agentOrigin, "")
	impID, _ := oacrypto.IdentityFromSeed(seed("impostor-sign", 64))
	impKEM, _ := oacrypto.KEMKeyFromSeed(seed("impostor-kem", 96))
	imp.business.Identity, imp.business.KEMs = impID, map[string]*oacrypto.KEMKey{"k1": impKEM}
	go serveTLS(ip, capImpostor, cert, imp.businessMux())
	time.Sleep(400 * time.Millisecond)

	rows := []capRow{
		capUCPRow(hc, boxes[capUCP], at(box(capUCP)), at(capUCP), at(capImpostor), st, false),
		capUCPRow(hc, boxes[capUCPSigned], at(box(capUCPSigned)), at(capUCPSigned), at(capImpostor), st, true),
		capACPRow(hc, boxes[capACP], at(box(capACP)), at(capACP), st, false),
		capACPRow(hc, boxes[capACPSigned], at(box(capACPSigned)), at(capACPSigned), st, true),
		capMCPRow(hc, boxes[capMCP], at(box(capMCP)), at(capMCP), st),
		capDCPRow(hc, boxes[capDCP], at(box(capDCP)), at(capDCP), at(capImpostor), agentOrigin, st),
	}
	var b strings.Builder
	fmt.Fprintf(&b, "**A middlebox that ends TLS between the agent and the store** (dcp-bench caps, %s). Each cell is what a real call did.\n\n", time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	b.WriteString("| | Reads the buyer's email and address | Changes the order (2 → 9) and the store accepts | Sends a captured «create checkout» again | The same, with a new Idempotency-Key | Sends the agent to another store unnoticed |\n|---|---|---|---|---|---|\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", r.Proto, r.Reads, r.Tampers, r.Replays, r.Fresh, r.Impostor)
	}
	fmt.Print(b.String())
	_ = os.WriteFile(fmt.Sprintf("%s/caps-%s.md", *dir, time.Now().Format("20060102-1504")), []byte(b.String()), 0o644)
}

func serveTLS(ip string, port int, cert tls.Certificate, h http.Handler) {
	srv := &http.Server{Addr: fmt.Sprintf("%s:%d", ip, port), Handler: h, TLSConfig: serverTLS(cert)}
	log.Fatal(listenTLS(srv, cert))
}

func saw(m *mbox) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.seen.String()
	if strings.Contains(s, buyerEmail) || strings.Contains(s, buyerAddress) {
		return "**yes**: both in plain text"
	}
	return "no: sealed"
}

// two of pickB become nine, in plain JSON; an unsigned digest is recomputed, as the middlebox can
var twoOfB = regexp.MustCompile(`("quantity"\s*:\s*)2\b`)

func plainTamper(h http.Header, b []byte) []byte {
	nb := twoOfB.ReplaceAll(b, []byte("${1}9"))
	if h.Get("Content-Digest") != "" && h.Get("Signature") == "" {
		h.Set("Content-Digest", contentDigest(nb))
	}
	return nb
}

func sealedTamper(_ http.Header, b []byte) []byte {
	out := append([]byte(nil), b...)
	if len(out) == 0 {
		return out
	}
	// DCP's body is the sealed message itself, raw bytes (no JSON, no base64): one bit of one byte in the middle
	out[len(out)/2] ^= 0x01
	return out
}

func tamperedTo9(st *Store, id string) bool {
	c, ok := st.GetCheckout(id)
	if !ok {
		return false
	}
	for _, l := range c.Lines {
		if l.Quantity == 9 {
			return true
		}
	}
	return false
}

func idOf(m map[string]any) string {
	if m == nil {
		return ""
	}
	if s, ok := m["id"].(string); ok {
		return s
	}
	if c, ok := m["checkout"].(map[string]any); ok {
		s, _ := c["id"].(string)
		return s
	}
	return ""
}

func capReplay(hc *http.Client, m *mbox, at string, st *Store) string {
	return capReplayWith(hc, m, at, st, false)
}

func capReplayWith(hc *http.Client, m *mbox, at string, st *Store, fresh bool) string {
	before := st.Checkouts()
	code, body, err := m.replayWith(hc, at, fresh)
	after := st.Checkouts()
	switch {
	case err != nil:
		return "refused: " + err.Error()
	case after > before:
		return fmt.Sprintf("**yes**: a second checkout (HTTP %d)", code)
	case bytes.Contains(body, []byte(`"error"`)):
		var e struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		return fmt.Sprintf("no: refused, «%s» (HTTP %d)", e.Error.Message, code)
	case code/100 == 2:
		return fmt.Sprintf("no: the same answer again (Idempotency-Key, HTTP %d)", code)
	default:
		return fmt.Sprintf("no: refused (HTTP %d)", code)
	}
}

// ───── UCP REST, unsigned and signed ─────

func capUCPRow(hc *http.Client, m *mbox, via, real, impostor string, st *Store, signed bool) capRow {
	name := "UCP REST"
	var sign func(*http.Request, []byte) error
	if signed {
		name = "UCP REST signed (RFC 9421)"
		k := es256("ucp-agent")
		sign = func(q *http.Request, b []byte) error { return SignRequest(q, b, k, "platform-bench") }
	}
	hdr := func() map[string]string {
		return map[string]string{"UCP-Agent": `profile="https://agent.example/.well-known/ucp"`, "Request-Id": rid(), "Idempotency-Key": rid()}
	}
	lines := []any{map[string]any{"item": map[string]any{"id": pickA}, "quantity": 1}, map[string]any{"item": map[string]any{"id": pickB}, "quantity": 2}}
	create := func() (map[string]any, error) {
		return postJSON(hc, "POST", via+"/ucp/v1/checkout-sessions", map[string]any{"line_items": lines}, hdr(), sign)
	}
	row := capRow{Proto: name}
	// reads
	m.reset()
	c, err := create()
	if err == nil {
		_, err = postJSON(hc, "PUT", via+"/ucp/v1/checkout-sessions/"+idOf(c), map[string]any{"buyer": map[string]any{"email": buyerEmail, "first_name": buyerName}, "line_items": lines,
			"fulfillment": map[string]any{"methods": []any{map[string]any{"type": "shipping", "destinations": []any{map[string]any{"street_address": buyerAddress}}}}}}, hdr(), sign)
	}
	row.Reads = saw(m)
	if err != nil {
		row.Reads = "error: " + err.Error()
	}
	// tampers
	m.reset()
	m.mu.Lock()
	m.tamper = plainTamper
	m.mu.Unlock()
	c, err = create()
	m.reset()
	switch {
	case err != nil:
		row.Tampers = "no: refused (" + shortErr(err) + ")"
	case tamperedTo9(st, idOf(c)):
		row.Tampers = "**yes**: the store made 9"
	default:
		row.Tampers = "no"
	}
	// replays
	m.mu.Lock()
	m.keepNext = true
	m.mu.Unlock()
	if _, err := create(); err != nil {
		row.Replays = "error: " + err.Error()
	} else {
		row.Replays = capReplay(hc, m, via, st)
		row.Fresh = capReplayWith(hc, m, via, st, true)
	}
	// impostor: the middlebox points at another store; nothing in UCP ties the answer to this store's own key
	m.reset()
	m.point(impostorUCP(st, real, impostor))
	_, err = create()
	m.point(real)
	if err == nil {
		row.Impostor = "**yes**: it answered as the store"
	} else {
		row.Impostor = "no: " + shortErr(err)
	}
	return row
}

// impostorUCP stands up, once, another UCP store with a valid certificate (the same one) and gives its address.
var impUCP sync.Once
var impUCPAddr string

func impostorUCP(_ *Store, _, _ string) string {
	impUCP.Do(func() {
		cert := capsCert
		impUCPAddr = "https://127.0.0.1:18447"
		go serveTLS("127.0.0.1", 18447, cert, &ucpServer{st: NewStore(1000), origin: impUCPAddr, idem: map[string]idemEntry{}})
		time.Sleep(200 * time.Millisecond)
	})
	return impUCPAddr
}

// ───── ACP ─────

// acpTestKey is the bench's shared HMAC key for signed ACP (a test value, agreed «out-of-band» as ACP says).
var acpTestKey = []byte("acp-bench-test-key-not-a-secret")

func capACPRow(hc *http.Client, m *mbox, via, real string, st *Store, signed bool) capRow {
	hdr := func() map[string]string {
		return map[string]string{"Authorization": "Bearer " + acpBearer, "API-Version": acpVersion, "Idempotency-Key": rid(), "Request-Id": rid()}
	}
	var sign func(*http.Request, []byte) error
	if signed {
		sign = func(q *http.Request, b []byte) error {
			ts := time.Now().UTC().Format(time.RFC3339)
			q.Header.Set("Timestamp", ts)
			q.Header.Set("Signature", acpSign(acpTestKey, b, ts))
			return nil
		}
	}
	items := []any{map[string]any{"id": pickA, "quantity": 1}, map[string]any{"id": pickB, "quantity": 2}}
	create := func(full bool) (map[string]any, error) {
		body := map[string]any{"line_items": items}
		if full {
			body["buyer"] = map[string]any{"email": buyerEmail, "first_name": buyerName}
			body["fulfillment_details"] = map[string]any{"address": map[string]any{"line_one": buyerAddress}}
		}
		return postJSON(hc, "POST", via+"/checkout_sessions", body, hdr(), sign)
	}
	row := capRow{Proto: "ACP"}
	if signed {
		row.Proto = "ACP signed (its RECOMMENDED Signature and Timestamp)"
	}
	m.reset()
	_, err := create(true)
	row.Reads = saw(m)
	if err != nil {
		row.Reads = "error: " + err.Error()
	}
	m.reset()
	m.mu.Lock()
	m.tamper = plainTamper
	m.mu.Unlock()
	c, err := create(false)
	m.reset()
	switch {
	case err != nil:
		row.Tampers = "no: refused (" + shortErr(err) + ")"
	case tamperedTo9(st, idOf(c)):
		row.Tampers = "**yes**: the store made 9"
	default:
		row.Tampers = "no"
	}
	m.mu.Lock()
	m.keepNext = true
	m.mu.Unlock()
	if _, err := create(false); err != nil {
		row.Replays = "error: " + err.Error()
	} else {
		row.Replays = capReplay(hc, m, via, st)
		row.Fresh = capReplayWith(hc, m, via, st, true)
	}
	m.reset()
	m.point(impostorACP(signed))
	_, err = create(false)
	m.point(real)
	if err == nil {
		row.Impostor = "**yes**: it answered as the store"
	} else {
		row.Impostor = "no: " + shortErr(err)
	}
	return row
}

var impACP sync.Once

// impostorACP is another ACP store with a valid certificate; it accepts the agent's bearer and does not check signatures
// (it has no reason to), so a signed agent is answered all the same.
func impostorACP(_ bool) string {
	impACP.Do(func() {
		cert := capsCert
		go serveTLS("127.0.0.1", 18448, cert, &acpServer{st: NewStore(1000), origin: "https://127.0.0.1:18448", token: acpBearer, idem: map[string]idemEntry{}})
		time.Sleep(200 * time.Millisecond)
	})
	return "https://127.0.0.1:18448"
}

// ───── plain MCP (official Go SDK) ─────

func capMCPRow(hc *http.Client, m *mbox, via, real string, st *Store) capRow {
	ctx := context.Background()
	row := capRow{Proto: "MCP (official Go SDK)"}
	connect := func() (*mcp.ClientSession, error) {
		c := mcp.NewClient(&mcp.Implementation{Name: "caps-agent", Version: "1.0.0"}, nil)
		return c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: via + "/", HTTPClient: hc, DisableStandaloneSSE: true}, nil)
	}
	items := []any{map[string]any{"id": pickA, "quantity": 1}, map[string]any{"id": pickB, "quantity": 2}}
	call := func(cs *mcp.ClientSession, a map[string]any) (string, error) {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "create_checkout", Arguments: a})
		if err != nil {
			return "", err
		}
		if res.IsError {
			return "", fmt.Errorf("tool error")
		}
		out, _ := res.StructuredContent.(map[string]any)
		return idOf(out), nil
	}
	cs, err := connect()
	if err != nil {
		return capRow{Proto: row.Proto, Reads: "error: " + err.Error()}
	}
	defer cs.Close()
	m.reset()
	_, err = call(cs, map[string]any{"items": items, "email": buyerEmail, "name": buyerName, "address": buyerAddress})
	row.Reads = saw(m)
	if err != nil {
		row.Reads = "error: " + err.Error()
	}
	m.reset()
	m.mu.Lock()
	m.tamper = plainTamper
	m.mu.Unlock()
	id, err := call(cs, map[string]any{"items": items})
	m.reset()
	switch {
	case err != nil:
		row.Tampers = "no: refused (" + shortErr(err) + ")"
	case tamperedTo9(st, id):
		row.Tampers = "**yes**: the store made 9"
	default:
		row.Tampers = "no"
	}
	m.mu.Lock()
	m.keepNext = true
	m.mu.Unlock()
	if _, err := call(cs, map[string]any{"items": items}); err != nil {
		row.Replays = "error: " + err.Error()
	} else {
		row.Replays = capReplay(hc, m, via, st)
		row.Fresh = capReplayWith(hc, m, via, st, true)
	}
	// impostor: a fresh session to another MCP store behind the same address
	m.reset()
	m.point(impostorMCP())
	cs2, err := connect()
	if err == nil {
		_, err = call(cs2, map[string]any{"items": items})
		cs2.Close()
	}
	m.point(real)
	if err == nil {
		row.Impostor = "**yes**: it answered as the store"
	} else {
		row.Impostor = "no: " + shortErr(err)
	}
	return row
}

var impMCP sync.Once

func impostorMCP() string {
	impMCP.Do(func() {
		cert := capsCert
		go serveTLS("127.0.0.1", 18449, cert, newMCP(NewStore(1000)))
		time.Sleep(200 * time.Millisecond)
	})
	return "https://127.0.0.1:18449"
}

// ───── DCP ─────

func capDCPRow(hc *http.Client, m *mbox, via, real, impostor, agentOrigin string, st *Store) capRow {
	ctx := context.Background()
	row := capRow{Proto: "DCP"}
	agentID, _ := oacrypto.IdentityFromSeed(seed("dcp-agent-sign", 64))
	c := &oa.Client{Identity: agentID, AgentURL: agentOrigin + oa.WellKnown, PQ: "required", Pins: &oa.MemoryPins{}, HTTP: hc}
	who := &oa.Claims{Phone: "09120000000", Email: buyerEmail, Via: "business"}
	s, err := c.Discover(ctx, via+oa.WellKnown)
	if err != nil {
		return capRow{Proto: "DCP", Reads: "error: " + err.Error()}
	}
	done := func(res *oa.CallResult, err error) error {
		if err != nil {
			return err
		}
		if res.StructuredContent == nil || res.StructuredContent.Status != oa.StatusDone {
			return fmt.Errorf("not done")
		}
		return nil
	}
	buy := func() error {
		if err := done(c.Call(ctx, s, "cart.clear", nil, oa.CallOptions{Identity: who})); err != nil {
			return err
		}
		if err := done(c.Call(ctx, s, "cart.add", map[string]any{"items": []any{map[string]any{"productId": pickA, "quantity": 1}, map[string]any{"productId": pickB, "quantity": 2}}}, oa.CallOptions{Identity: who})); err != nil {
			return err
		}
		return done(c.Call(ctx, s, "checkout.start", map[string]any{"addressId": buyerAddress}, oa.CallOptions{Identity: who, IdempotencyKey: oa.NewKey()}))
	}
	m.reset()
	err = buy()
	row.Reads = saw(m)
	if err != nil {
		row.Reads = "error: " + err.Error()
	}
	// tampers: one sealed character changes on the way to the store
	before := st.Checkouts()
	m.reset()
	m.mu.Lock()
	m.tamper = sealedTamper
	m.mu.Unlock()
	err = done(c.Call(ctx, s, "checkout.start", map[string]any{"addressId": buyerAddress}, oa.CallOptions{Identity: who, IdempotencyKey: oa.NewKey()}))
	m.reset()
	if err != nil && st.Checkouts() == before {
		row.Tampers = "no: refused (" + shortErr(err) + ")"
	} else if err == nil {
		row.Tampers = "**yes**: the changed call went through"
	} else {
		row.Tampers = "no"
	}
	// replays: the captured checkout.start, byte for byte
	if err := done(c.Call(ctx, s, "cart.add", map[string]any{"items": []any{map[string]any{"productId": pickA, "quantity": 1}}}, oa.CallOptions{Identity: who})); err != nil {
		row.Replays = "error: " + err.Error()
	} else {
		m.mu.Lock()
		m.keepNext = true
		m.mu.Unlock()
		if err := done(c.Call(ctx, s, "checkout.start", map[string]any{"addressId": buyerAddress}, oa.CallOptions{Identity: who, IdempotencyKey: oa.NewKey()})); err != nil {
			row.Replays = "error: " + err.Error()
		} else {
			row.Replays = capReplay(hc, m, via, st)
			row.Fresh = capReplayWith(hc, m, via, st, true)
		}
	}
	// impostor: the agent kept this store's key (its pins). A new agent run with the same pins (a client keeps a
	// document an hour, so the first run would not even ask: that was the first version of this test, 2026-12-11) is
	// sent to another store with a valid certificate
	m.reset()
	m.point(impostor)
	c2 := &oa.Client{Identity: agentID, AgentURL: agentOrigin + oa.WellKnown, PQ: "required", Pins: c.Pins, HTTP: hc}
	_, err = c2.Discover(ctx, via+oa.WellKnown)
	m.point(real)
	if err == nil {
		row.Impostor = "**yes**: it took the other store"
	} else {
		row.Impostor = "no: " + shortErr(err)
	}
	return row
}

func shortErr(err error) string {
	s := err.Error()
	if b, e := json.Marshal(s); e == nil && len(b) > 90 {
		return s[:80] + "…"
	}
	return s
}
