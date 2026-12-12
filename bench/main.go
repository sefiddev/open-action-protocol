// dcp-bench: the same store behind DCP, UCP (REST, REST signed, MCP binding), ACP and plain MCP, timed the same way.
//
//	dcp-bench serve -ip 10.66.0.1 -agent https://10.66.0.2:9440 -dir ./out     (the store, in its own network namespace)
//	dcp-bench run   -ip 10.66.0.2 -store 10.66.0.1 -dir ./out -n 1000 -warm 50 (the agent and the harness)
//
// Every operation is run warm-up times first, then n times; each run records its wall time, the bytes it put on and
// took off the wire (counted on the TCP connection, TLS included) and its HTTP requests. The first call of each
// protocol (a new connection, its discovery and, for DCP, its key exchange) is timed n times on its own.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sefiddev/dcp/go/oa"
	"github.com/sefiddev/dcp/go/oacrypto"
)

// ports of the store, one per protocol, so no handler is shared
const (
	portCtl       = 8440
	portUCP       = 8441
	portUCPSigned = 8442
	portACP       = 8443
	portMCP       = 8444
	portDCP       = 8445
	portDraft     = 8446 // the same business as it was under the Open Action draft of 2026-12-08, before DCP
	portAgent     = 9440 // the harness's receivers: UCP and ACP webhooks, the DCP agent endpoint
	portAgentDCP  = 9441
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("serve | run | table")
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "run":
		run(os.Args[2:])
	case "table":
		table(os.Args[2:])
	case "light":
		light(os.Args[2:])
		return
	case "light-report":
		lightAgain(os.Args[2:])
		return
	case "serve-one":
		serveOne(os.Args[2:])
		return
	case "capacity":
		capacity(os.Args[2:])
		return
	case "commerce":
		commerce(os.Args[2:])
		return
	case "caps":
		caps(os.Args[2:])
	default:
		log.Fatal("serve | run | table")
	}
}

// ─────────────────────────────── the store ───────────────────────────────

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	ip := fs.String("ip", "127.0.0.1", "the store's address")
	agentIP := fs.String("agent", "127.0.0.1", "the harness's address")
	dir := fs.String("dir", ".", "where the certificate and the catalog go")
	_ = fs.Parse(args)
	st := NewStore(1000)
	if err := st.WriteCatalog(*dir + "/catalog.json"); err != nil {
		log.Fatal(err)
	}
	cert, err := makeCert(*dir, []string{*ip, *agentIP, "127.0.0.1"})
	if err != nil {
		log.Fatal(err)
	}
	origin := func(p int) string { return fmt.Sprintf("https://%s:%d", *ip, p) }
	agentOrigin := fmt.Sprintf("https://%s:%d", *agentIP, portAgent)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS(*dir + "/cert.pem"), MaxIdleConnsPerHost: 64}}

	ucp := &ucpServer{st: st, origin: origin(portUCP), idem: map[string]idemEntry{}}
	ucpS := &ucpServer{st: st, origin: origin(portUCPSigned), signed: true, agentKey: &es256("ucp-agent").PublicKey, idem: map[string]idemEntry{}}
	acp := &acpServer{st: st, origin: origin(portACP), token: acpBearer, idem: map[string]idemEntry{}}
	agentDCP := fmt.Sprintf("https://%s:%d", *agentIP, portAgentDCP)
	dcp := newDCP(st, origin(portDCP), agentDCP, "")
	draft := newDCP(st, origin(portDraft), agentDCP, "draft")

	// the store's own DCP client, for orders.update on the agent (two ways, §3.1)
	dcpClient := &oa.Client{Identity: dcp.bizID, AgentURL: origin(portDCP) + oa.WellKnown, PQ: "required", Pins: &oa.MemoryPins{}, HTTP: hc}
	n := &notifier{st: st, hc: hc, agent: agentOrigin, dcpClient: dcpClient}

	go listen(*ip, portUCP, cert, ucp)
	go listen(*ip, portUCPSigned, cert, ucpS)
	go listen(*ip, portACP, cert, acp)
	go listen(*ip, portMCP, cert, newMCP(st))
	go listen(*ip, portDCP, cert, dcp.businessMux())
	go listen(*ip, portDraft, cert, draft.businessMux())

	ctl := http.NewServeMux()
	// the server's CPU time so far (user+system), for the harness to read before and after a batch
	ctl.HandleFunc("/cpu", func(w http.ResponseWriter, _ *http.Request) {
		var ru syscall.Rusage
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
		fmt.Fprintf(w, "%d", ru.Utime.Nano()+ru.Stime.Nano())
	})
	// the store tells the agent about an order, by one protocol; answers how long the send took, in ns
	ctl.HandleFunc("/notify", func(w http.ResponseWriter, r *http.Request) {
		o, ok := st.GetOrder(r.URL.Query().Get("order"))
		if !ok {
			http.Error(w, "no order", 404)
			return
		}
		ctx := r.Context()
		t := time.Now()
		var err error
		switch r.URL.Query().Get("proto") {
		case "ucp":
			err = n.ucp(ctx, o, ucp)
		case "acp":
			err = n.acp(ctx, o, acp)
		case "dcp":
			if n.dcpSite == nil {
				n.dcpSite, err = dcpClient.Discover(ctx, fmt.Sprintf("https://%s:%d", *agentIP, portAgentDCP)+oa.WellKnown)
			}
			if err == nil {
				err = n.dcp(ctx, o)
			}
		case "dcp-listen": // to an agent with no endpoint, down its own session (§13.5)
			var res *oa.CallResult
			res, err = dcp.business.Tell(ctx, agentDCP+oa.WellKnown, "orders.update", o)
			if err == nil && (res.StructuredContent == nil || res.StructuredContent.Status != oa.StatusDone) {
				err = fmt.Errorf("listen: not done")
			}
		case "dcp-cold":
			dcpClient.Forget(fmt.Sprintf("https://%s:%d", *agentIP, portAgentDCP))
			n.dcpSite, err = dcpClient.Discover(ctx, fmt.Sprintf("https://%s:%d", *agentIP, portAgentDCP)+oa.WellKnown)
			if err == nil {
				err = n.dcp(ctx, o)
			}
		}
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		fmt.Fprintf(w, "%d", time.Since(t).Nanoseconds())
	})
	// a buyer paying on the store's own page (DCP hands the agent a «pay» link; no protocol times this)
	ctl.HandleFunc("/pay", func(w http.ResponseWriter, r *http.Request) {
		_, o, err := st.Complete(r.URL.Query().Get("checkout"), testToken)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		fmt.Fprint(w, o.ID)
	})
	log.Printf("store up on %s (ctl %d)", *ip, portCtl)
	log.Fatal(http.ListenAndServe(fmt.Sprintf("%s:%d", *ip, portCtl), ctl))
}

func listen(ip string, port int, cert tls.Certificate, h http.Handler) {
	log.Fatal(listenTLS(&http.Server{Addr: fmt.Sprintf("%s:%d", ip, port), Handler: h}, cert))
}

func listenTLS(srv *http.Server, cert tls.Certificate) error {
	srv.TLSConfig = serverTLS(cert)
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	return srv.ServeTLS(ln, "", "")
}

func loadCert(dir string) (tls.Certificate, error) {
	return tls.LoadX509KeyPair(dir+"/cert.pem", dir+"/key.pem")
}

// ─────────────────────────────── the harness ───────────────────────────────

type counted struct {
	net.Conn
	in, out *atomic.Int64
}

func (c counted) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.in.Add(int64(n))
	return n, err
}
func (c counted) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.out.Add(int64(n))
	return n, err
}

// meter is one HTTP client whose every byte and request is counted
type meter struct {
	in, out, reqs atomic.Int64
	hc            *http.Client
	stream        *http.Client
}

type countRT struct {
	m *meter
	t http.RoundTripper
}

func (c countRT) RoundTrip(r *http.Request) (*http.Response, error) {
	c.m.reqs.Add(1)
	return c.t.RoundTrip(r)
}

func newMeter(dir string) *meter {
	m := &meter{}
	d := &net.Dialer{}
	tr := &http.Transport{
		TLSClientConfig: clientTLS(dir + "/cert.pem"), MaxIdleConnsPerHost: 8, ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return counted{c, &m.in, &m.out}, nil
		},
	}
	m.hc = &http.Client{Transport: countRT{m, tr}, Timeout: 30 * time.Second}
	// the MCP SDK keeps one long GET open for server notifications; a whole-request timeout would cut it every 30 s
	// and, after five cuts, the SDK closes the session (seen at RTT 80, where a cell lasts minutes). Same transport,
	// same byte counting, no overall timeout.
	m.stream = &http.Client{Transport: countRT{m, tr}}
	return m
}

type sample struct {
	proto, op string
	ns        int64
	in, out   int64
	reqs      int64
}

func (m *meter) time(proto, op string, f func() error) (sample, error) {
	in0, out0, r0 := m.in.Load(), m.out.Load(), m.reqs.Load()
	t := time.Now()
	err := f()
	return sample{proto, op, time.Since(t).Nanoseconds(), m.in.Load() - in0, m.out.Load() - out0, m.reqs.Load() - r0}, err
}

var reqSeq atomic.Int64

func rid() string { return fmt.Sprintf("req_%d_%d", time.Now().UnixNano(), reqSeq.Add(1)) }

func postJSON(hc *http.Client, method, url string, body any, hdr map[string]string, sign func(*http.Request, []byte) error) (map[string]any, error) {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	r, _ := http.NewRequest(method, url, bytes.NewReader(b))
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if sign != nil {
		if err := sign(r, b); err != nil {
			return nil, err
		}
	} else if body != nil && hdr["UCP-Agent"] != "" {
		r.Header.Set("Content-Digest", contentDigest(b))
	}
	resp, err := hc.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s %s: %d %s", method, url, resp.StatusCode, strings.TrimSpace(string(rb)))
	}
	var out map[string]any
	if err := json.Unmarshal(rb, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// the journey's fixed inputs, the same for every protocol
var (
	pickA, pickB = "p0042", "p0777"
	buyerEmail   = "buyer@example.com"
	buyerName    = "Sam"
	buyerAddress = "1 Main Street, Helsinki"
	testToken    = "tok_test_4242"
)

type runner struct {
	dir, store string
	n, warm    int
	out        []sample
	cpu        map[string]float64 // store CPU µs per timed run, by protocol|operation
}

// storeCPU is the store process's CPU time so far (user+system, ns), read from its control port.
func (r *runner) storeCPU() int64 {
	resp, err := http.Get(fmt.Sprintf("http://%s:%d/cpu", r.store, portCtl))
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var ns int64
	fmt.Sscan(string(b), &ns)
	return ns
}

func (r *runner) keepCPU(proto, op string, ns int64, runs int) {
	r.cpu[proto+"|"+op] = float64(ns) / float64(runs) / 1e3
}

func (r *runner) url(port int, path string) string {
	return fmt.Sprintf("https://%s:%d%s", r.store, port, path)
}

// repeat runs f warm times untimed, then n times timed.
func (r *runner) repeat(m *meter, proto, op string, f func() error) {
	for i := 0; i < r.warm; i++ {
		if err := f(); err != nil {
			log.Fatalf("%s %s warm-up: %v", proto, op, err)
		}
	}
	c0 := r.storeCPU()
	for i := 0; i < r.n; i++ {
		s, err := m.time(proto, op, f)
		if err != nil {
			log.Fatalf("%s %s: %v", proto, op, err)
		}
		r.out = append(r.out, s)
	}
	r.keepCPU(proto, op, r.storeCPU()-c0, r.n)
}

func run(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	ip := fs.String("ip", "127.0.0.1", "the harness's address (the agent)")
	store := fs.String("store", "127.0.0.1", "the store's address")
	dir := fs.String("dir", ".", "the certificate and where results go")
	n := fs.Int("n", 1000, "timed runs per operation")
	warm := fs.Int("warm", 50, "untimed runs first")
	label := fs.String("label", "loopback", "the network condition, for the file names")
	_ = fs.Parse(args)
	r := &runner{dir: *dir, store: *store, n: *n, warm: *warm, cpu: map[string]float64{}}
	go agentSide(*ip, *store, *dir)
	time.Sleep(300 * time.Millisecond)

	r.ucp(false)
	r.ucp(true)
	r.ucpMCP()
	r.acp()
	r.mcp()
	r.dcp(*ip, "Open Action draft (2026-12-08)", portDraft, "draft")
	r.dcp(*ip, "DCP", portDCP, "")
	r.write(*label)
}

// ───── UCP REST (unsigned and RFC 9421-signed) ─────

func (r *runner) ucp(signed bool) {
	proto, port := "UCP REST", portUCP
	var sign func(*http.Request, []byte) error
	if signed {
		proto, port = "UCP REST signed", portUCPSigned
		k := es256("ucp-agent")
		sign = func(q *http.Request, b []byte) error { return SignRequest(q, b, k, "platform-bench") }
	}
	base := r.url(port, "/ucp/v1")
	agent := `profile="https://agent.example/.well-known/ucp"`
	hdr := func(write bool) map[string]string {
		h := map[string]string{"UCP-Agent": agent, "Request-Id": rid()}
		if write {
			h["Idempotency-Key"] = rid()
		}
		return h
	}
	// first call: a new connection, the profile, then the product
	r.repeatCold(proto, func(m *meter) error {
		if _, err := postJSON(m.hc, "GET", r.url(port, "/.well-known/ucp"), nil, nil, nil); err != nil {
			return err
		}
		_, err := postJSON(m.hc, "POST", base+"/catalog/product", map[string]any{"id": pickA}, hdr(true), sign)
		return err
	})
	m := newMeter(r.dir)
	r.repeat(m, proto, "product lookup", func() error {
		_, err := postJSON(m.hc, "POST", base+"/catalog/product", map[string]any{"id": pickA}, hdr(true), sign)
		return err
	})
	lines := []any{map[string]any{"item": map[string]any{"id": pickA}, "quantity": 1}, map[string]any{"item": map[string]any{"id": pickB}, "quantity": 2}}
	var id, order string
	r.repeat(m, proto, "create checkout (2 lines)", func() error {
		c, err := postJSON(m.hc, "POST", base+"/checkout-sessions", map[string]any{"line_items": lines}, hdr(true), sign)
		if err == nil {
			id, _ = c["id"].(string)
		}
		return err
	})
	r.repeat(m, proto, "set buyer and address", func() error {
		_, err := postJSON(m.hc, "PUT", base+"/checkout-sessions/"+id, map[string]any{"buyer": map[string]any{"email": buyerEmail, "first_name": buyerName}, "line_items": lines,
			"fulfillment": map[string]any{"methods": []any{map[string]any{"type": "shipping", "destinations": []any{map[string]any{"street_address": buyerAddress}}}}}}, hdr(true), sign)
		return err
	})
	// the whole way to «ready to pay» as two real calls, one after the other
	r.repeat(m, proto, opJourney, func() error {
		if err := func() error {
			c, err := postJSON(m.hc, "POST", base+"/checkout-sessions", map[string]any{"line_items": lines}, hdr(true), sign)
			if err == nil {
				id, _ = c["id"].(string)
			}
			return err
		}(); err != nil {
			return err
		}
		return func() error {
			_, err := postJSON(m.hc, "PUT", base+"/checkout-sessions/"+id, map[string]any{"buyer": map[string]any{"email": buyerEmail, "first_name": buyerName}, "line_items": lines,
				"fulfillment": map[string]any{"methods": []any{map[string]any{"type": "shipping", "destinations": []any{map[string]any{"street_address": buyerAddress}}}}}}, hdr(true), sign)
			return err
		}()
	})
	r.completeTimed(m, proto, func() (string, error) {
		c, err := postJSON(m.hc, "POST", base+"/checkout-sessions", map[string]any{"line_items": lines}, hdr(true), sign)
		if err != nil {
			return "", err
		}
		return c["id"].(string), nil
	}, func(cid string) error {
		c, err := postJSON(m.hc, "POST", base+"/checkout-sessions/"+cid+"/complete", map[string]any{"payment": map[string]any{"instruments": []any{map[string]any{"id": "pi_1", "handler_id": "bench", "type": "card", "selected": true, "credential": map[string]any{"type": "token", "token": testToken}}}},
			"signals": map[string]any{"dev.ucp.buyer_ip": "203.0.113.7", "dev.ucp.user_agent": "bench"}}, hdr(true), sign)
		if err == nil {
			order, _ = c["order"].(map[string]any)["id"].(string)
		}
		return err
	})
	r.repeat(m, proto, "order status", func() error {
		_, err := postJSON(m.hc, "GET", base+"/orders/"+order, nil, hdr(false), sign)
		return err
	})
	if !signed {
		r.notify("UCP", "ucp", order)
	}
}

// completeTimed makes a fresh checkout before each run (untimed) and times only the complete call.
func (r *runner) completeTimed(m *meter, proto string, prep func() (string, error), complete func(string) error) {
	r.prepTimed(m, proto, "complete with payment", prep, complete)
}

// prepTimed runs prep untimed before each run and times only f.
func (r *runner) prepTimed(m *meter, proto, op string, prep func() (string, error), f func(string) error) {
	for i := 0; i < r.warm+r.n; i++ {
		id, err := prep()
		if err != nil {
			log.Fatalf("%s %s prep: %v", proto, op, err)
		}
		s, err := m.time(proto, op, func() error { return f(id) })
		if err != nil {
			log.Fatalf("%s %s: %v", proto, op, err)
		}
		if i >= r.warm {
			r.out = append(r.out, s)
		}
	}
}

// repeatCold times the first call: a new client (new TCP and TLS connection) each run.
func (r *runner) repeatCold(proto string, f func(m *meter) error) {
	for i := 0; i < r.warm+r.n; i++ {
		m := newMeter(r.dir)
		s, err := m.time(proto, "first call (new connection + discovery + product)", func() error { return f(m) })
		if err != nil {
			log.Fatalf("%s first call: %v", proto, err)
		}
		m.hc.CloseIdleConnections()
		if i >= r.warm {
			r.out = append(r.out, s)
		}
	}
}

func (r *runner) notify(proto, key, order string) {
	r.notifyOp(proto, key, order, "store tells the agent (order update)")
}

func (r *runner) notifyOp(proto, key, order, op string) {
	ctl := &http.Client{Timeout: 60 * time.Second}
	for i := 0; i < r.warm+r.n; i++ {
		resp, err := ctl.Get(fmt.Sprintf("http://%s:%d/notify?proto=%s&order=%s", r.store, portCtl, key, order))
		if err != nil {
			log.Fatalf("%s notify: %v", proto, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			log.Fatalf("%s notify: %s", proto, b)
		}
		var ns int64
		fmt.Sscan(string(b), &ns)
		if i >= r.warm {
			r.out = append(r.out, sample{proto: proto, op: op, ns: ns})
		}
	}
}

// ───── UCP MCP binding ─────

func (r *runner) ucpMCP() {
	proto := "UCP MCP binding"
	url := r.url(portUCP, "/ucp/mcp")
	var seq atomic.Int64
	call := func(m *meter, tool string, a map[string]any) (map[string]any, error) {
		a["meta"] = map[string]any{"ucp-agent": map[string]any{"profile": "https://agent.example/.well-known/ucp"}, "idempotency-key": rid()}
		res, err := postJSON(m.hc, "POST", url, map[string]any{"jsonrpc": "2.0", "id": seq.Add(1), "method": "tools/call", "params": map[string]any{"name": tool, "arguments": a}},
			map[string]string{"UCP-Agent": `profile="https://agent.example/.well-known/ucp"`, "Request-Id": rid()}, nil)
		if err != nil {
			return nil, err
		}
		if e, ok := res["error"]; ok {
			return nil, fmt.Errorf("%v", e)
		}
		sc, _ := res["result"].(map[string]any)["structuredContent"].(map[string]any)
		return sc, nil
	}
	r.repeatCold(proto, func(m *meter) error {
		if _, err := postJSON(m.hc, "GET", r.url(portUCP, "/.well-known/ucp"), nil, nil, nil); err != nil {
			return err
		}
		_, err := call(m, "get_product", map[string]any{"catalog": map[string]any{"id": pickA}})
		return err
	})
	m := newMeter(r.dir)
	r.repeat(m, proto, "product lookup", func() error {
		_, err := call(m, "get_product", map[string]any{"catalog": map[string]any{"id": pickA}})
		return err
	})
	lines := []any{map[string]any{"item": map[string]any{"id": pickA}, "quantity": 1}, map[string]any{"item": map[string]any{"id": pickB}, "quantity": 2}}
	var id string
	r.repeat(m, proto, "create checkout (2 lines)", func() error {
		c, err := call(m, "create_checkout", map[string]any{"checkout": map[string]any{"line_items": lines}})
		if err == nil {
			id, _ = c["id"].(string)
		}
		return err
	})
	r.repeat(m, proto, "set buyer and address", func() error {
		_, err := call(m, "update_checkout", map[string]any{"id": id, "checkout": map[string]any{"buyer": map[string]any{"email": buyerEmail, "first_name": buyerName}, "line_items": lines,
			"fulfillment": map[string]any{"methods": []any{map[string]any{"type": "shipping", "destinations": []any{map[string]any{"street_address": buyerAddress}}}}}}})
		return err
	})
	// the whole way to «ready to pay» as two real calls, one after the other
	r.repeat(m, proto, opJourney, func() error {
		if err := func() error {
			c, err := call(m, "create_checkout", map[string]any{"checkout": map[string]any{"line_items": lines}})
			if err == nil {
				id, _ = c["id"].(string)
			}
			return err
		}(); err != nil {
			return err
		}
		return func() error {
			_, err := call(m, "update_checkout", map[string]any{"id": id, "checkout": map[string]any{"buyer": map[string]any{"email": buyerEmail, "first_name": buyerName}, "line_items": lines,
				"fulfillment": map[string]any{"methods": []any{map[string]any{"type": "shipping", "destinations": []any{map[string]any{"street_address": buyerAddress}}}}}}})
			return err
		}()
	})
	r.completeTimed(m, proto, func() (string, error) {
		c, err := call(m, "create_checkout", map[string]any{"checkout": map[string]any{"line_items": lines}})
		if err != nil {
			return "", err
		}
		return c["id"].(string), nil
	}, func(cid string) error {
		_, err := call(m, "complete_checkout", map[string]any{"id": cid, "checkout": map[string]any{"payment": map[string]any{"instruments": []any{map[string]any{"id": "pi_1", "handler_id": "bench", "type": "card", "selected": true, "credential": map[string]any{"type": "token", "token": testToken}}}}}})
		return err
	})
}

// ───── ACP ─────

func (r *runner) acp() {
	proto := "ACP"
	hdr := func() map[string]string {
		return map[string]string{"Authorization": "Bearer " + acpBearer, "API-Version": acpVersion, "Idempotency-Key": rid(), "Request-Id": rid()}
	}
	items := []any{map[string]any{"id": pickA, "quantity": 1}, map[string]any{"id": pickB, "quantity": 2}}
	create := func(m *meter) (string, error) {
		c, err := postJSON(m.hc, "POST", r.url(portACP, "/checkout_sessions"), map[string]any{"line_items": items}, hdr(), nil)
		if err != nil {
			return "", err
		}
		return c["id"].(string), nil
	}
	// ACP has no product read: the first call is the discovery document and the first checkout
	r.repeatCold(proto, func(m *meter) error {
		if _, err := postJSON(m.hc, "GET", r.url(portACP, "/.well-known/acp.json"), nil, nil, nil); err != nil {
			return err
		}
		_, err := create(m)
		return err
	})
	m := newMeter(r.dir)
	var id string
	r.repeat(m, proto, "create checkout (2 lines)", func() error {
		var err error
		id, err = create(m)
		return err
	})
	r.repeat(m, proto, "set buyer and address", func() error {
		_, err := postJSON(m.hc, "POST", r.url(portACP, "/checkout_sessions/"+id), map[string]any{"buyer": map[string]any{"email": buyerEmail, "first_name": buyerName},
			"fulfillment_details": map[string]any{"address": map[string]any{"line_one": buyerAddress}}, "selected_fulfillment_options": []any{map[string]any{"type": "shipping", "shipping": map[string]any{"option_id": "std"}}}}, hdr(), nil)
		return err
	})
	// the whole way to «ready to pay» as two real calls, one after the other
	r.repeat(m, proto, opJourney, func() error {
		// one call: ACP's create takes the buyer and the address (2026-04-17, createCheckoutSession), and the store picks
		// the shipping, as DCP's does (fairness fix, 2026-12-11; before it this row made two calls)
		_, err := postJSON(m.hc, "POST", r.url(portACP, "/checkout_sessions"), map[string]any{"line_items": items, "buyer": map[string]any{"email": buyerEmail, "first_name": buyerName},
			"fulfillment_details": map[string]any{"address": map[string]any{"line_one": buyerAddress}}}, hdr(), nil)
		return err
	})
	var order string
	r.completeTimed(m, proto, func() (string, error) { return create(m) }, func(cid string) error {
		c, err := postJSON(m.hc, "POST", r.url(portACP, "/checkout_sessions/"+cid+"/complete"), map[string]any{"buyer": map[string]any{"email": buyerEmail, "first_name": buyerName},
			"payment_data": map[string]any{"handler_id": "bench", "instrument": map[string]any{"type": "card", "credential": map[string]any{"type": "spt", "token": testToken}}}}, hdr(), nil)
		if err == nil {
			order, _ = c["order"].(map[string]any)["id"].(string)
		}
		return err
	})
	r.notify(proto, "acp", order)
}

// ───── plain MCP, official Go SDK ─────

func (r *runner) mcp() {
	proto := "MCP (official Go SDK)"
	ctx := context.Background()
	connect := func(m *meter) (*mcp.ClientSession, error) {
		c := mcp.NewClient(&mcp.Implementation{Name: "bench-agent", Version: "1.0.0"}, nil)
		return c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: r.url(portMCP, "/"), HTTPClient: m.stream}, nil)
	}
	call := func(cs *mcp.ClientSession, tool string, a map[string]any) (map[string]any, error) {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: a})
		if err != nil {
			return nil, err
		}
		if res.IsError {
			return nil, fmt.Errorf("%s: tool error", tool)
		}
		out, _ := res.StructuredContent.(map[string]any)
		return out, nil
	}
	r.repeatCold(proto, func(m *meter) error {
		cs, err := connect(m)
		if err != nil {
			return err
		}
		defer cs.Close()
		_, err = call(cs, "get_product", map[string]any{"id": pickA})
		return err
	})
	m := newMeter(r.dir)
	cs, err := connect(m)
	if err != nil {
		log.Fatal(err)
	}
	defer cs.Close()
	r.repeat(m, proto, "product lookup", func() error { _, err := call(cs, "get_product", map[string]any{"id": pickA}); return err })
	items := []any{map[string]any{"id": pickA, "quantity": 1}, map[string]any{"id": pickB, "quantity": 2}}
	var id string
	r.repeat(m, proto, "create checkout (2 lines)", func() error {
		c, err := call(cs, "create_checkout", map[string]any{"items": items})
		if err == nil {
			id, _ = c["checkout"].(map[string]any)["id"].(string)
		}
		return err
	})
	r.repeat(m, proto, "set buyer and address", func() error {
		_, err := call(cs, "update_checkout", map[string]any{"id": id, "email": buyerEmail, "name": buyerName, "address": buyerAddress})
		return err
	})
	// the whole way to «ready to pay» as two real calls, one after the other
	r.repeat(m, proto, opJourney, func() error {
		// one call: plain MCP has no commerce spec, so its tools can take everything at once (fairness fix, 2026-12-11)
		_, err := call(cs, "create_checkout", map[string]any{"items": items, "email": buyerEmail, "name": buyerName, "address": buyerAddress})
		return err
	})
	var order string
	r.completeTimed(m, proto, func() (string, error) {
		c, err := call(cs, "create_checkout", map[string]any{"items": items})
		if err != nil {
			return "", err
		}
		return c["checkout"].(map[string]any)["id"].(string), nil
	}, func(cid string) error {
		c, err := call(cs, "complete_checkout", map[string]any{"id": cid, "token": testToken})
		if err == nil {
			order, _ = c["checkout"].(map[string]any)["order_id"].(string)
		}
		return err
	})
	r.repeat(m, proto, "order status", func() error { _, err := call(cs, "get_order", map[string]any{"id": order}); return err })
}

// ───── DCP ─────

func (r *runner) dcp(ip, proto string, port int, rev string) {
	rev11 := rev != "draft"
	ctx := context.Background()
	agentID, _ := oacrypto.IdentityFromSeed(seed("dcp-agent-sign", 64))
	agentURL := fmt.Sprintf("https://%s:%d", ip, portAgentDCP) + oa.WellKnown
	who := &oa.Claims{Phone: "09120000000", Email: buyerEmail, Via: "business"}
	newClient := func(m *meter) *oa.Client {
		return &oa.Client{Identity: agentID, AgentURL: agentURL, PQ: "required", Pins: &oa.MemoryPins{}, HTTP: m.hc}
	}
	doc := r.url(port, oa.WellKnown)
	done := func(res *oa.CallResult, err error) error {
		if err != nil {
			return err
		}
		if res.StructuredContent == nil || res.StructuredContent.Status != oa.StatusDone {
			return fmt.Errorf("dcp: %+v", res.StructuredContent)
		}
		return nil
	}
	// first call: a new connection, the signed document, the hybrid key exchange, then the product (sealed)
	r.repeatCold(proto, func(m *meter) error {
		c := newClient(m)
		s, err := c.Discover(ctx, doc)
		if err != nil {
			return err
		}
		return done(c.Call(ctx, s, "products.get", map[string]string{"id": pickA}, oa.CallOptions{Read: true}))
	})
	m := newMeter(r.dir)
	c := newClient(m)
	s, err := c.Discover(ctx, doc)
	if err != nil {
		log.Fatal(err)
	}
	asWho := oa.CallOptions{Identity: who}
	r.repeat(m, proto, "product lookup", func() error {
		return done(c.Call(ctx, s, "products.get", map[string]string{"id": pickA}, oa.CallOptions{}))
	})
	// the two lines go into the customer's cart: the draft has one line per call, DCP takes both in one (§9.1)
	putLines := func() error {
		if rev11 {
			return done(c.Call(ctx, s, "cart.add", map[string]any{"items": []any{map[string]any{"productId": pickA, "quantity": 1}, map[string]any{"productId": pickB, "quantity": 2}}}, asWho))
		}
		if err := done(c.Call(ctx, s, "cart.add", map[string]any{"productId": pickA, "quantity": 1}, asWho)); err != nil {
			return err
		}
		return done(c.Call(ctx, s, "cart.add", map[string]any{"productId": pickB, "quantity": 2}, asWho))
	}
	clear := func() error { return done(c.Call(ctx, s, "cart.clear", nil, asWho)) }
	r.prepTimed(m, proto, "create checkout (2 lines)", func() (string, error) { return "", clear() }, func(string) error { return putLines() })
	// checkout.start with the address makes the order ready to pay and returns the store's pay link
	var lastCheckout string
	r.prepTimed(m, proto, "set buyer and address", func() (string, error) {
		if err := clear(); err != nil {
			return "", err
		}
		return "", putLines()
	}, func(string) error {
		res, err := c.Call(ctx, s, "checkout.start", map[string]any{"addressId": buyerAddress}, asWho)
		if err := done(res, err); err != nil {
			return err
		}
		var d struct{ Checkout Checkout }
		_ = json.Unmarshal(res.StructuredContent.Data, &d)
		lastCheckout = d.Checkout.ID
		return nil
	})
	// the payment itself happens on the store's own page (the «pay» link checkout.start returns), not on the agent's
	// wire, so DCP has no «complete with payment» row; the store then tells the agent (the last row)
	// the whole way to «ready to pay», as the agent would really do it: the draft three calls, DCP one pipeline
	r.prepTimed(m, proto, opJourney, func() (string, error) { return "", clear() }, func(string) error {
		if rev != "" {
			if err := putLines(); err != nil {
				return err
			}
			return done(c.Call(ctx, s, "checkout.start", map[string]any{"addressId": buyerAddress}, asWho))
		}
		steps, err := c.Pipeline(ctx, s, []oa.Step{
			{ID: "cart", Name: "cart.add", Arguments: mustJSON(map[string]any{"items": []any{map[string]any{"productId": pickA, "quantity": 1}, map[string]any{"productId": pickB, "quantity": 2}}})},
			{ID: "order", Name: "checkout.start", Arguments: mustJSON(map[string]any{"addressId": buyerAddress})},
		}, oa.CallOptions{Identity: who, IdempotencyKey: oa.NewKey()})
		if err != nil {
			return err
		}
		if len(steps) != 2 || steps[1].Result == nil || steps[1].Result.StructuredContent.Status != oa.StatusDone {
			return fmt.Errorf("pipeline stopped: %+v", steps)
		}
		return nil
	})
	order := payOnStore(r, lastCheckout)
	r.repeat(m, proto, "order status", func() error {
		return done(c.Call(ctx, s, "orders.get", map[string]string{"id": order}, asWho))
	})
	if rev == "" {
		r.notify("DCP", "dcp", order)
		// an agent with no endpoint: it listens on its own session and the store's call comes down that
		lctx, stop := context.WithCancel(ctx)
		lm := newMeter(r.dir)
		lc := newClient(lm)
		ls, err := lc.Discover(ctx, doc)
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			_ = lc.Listen(lctx, ls, func(context.Context, string, json.RawMessage) *oa.CallResult {
				return oa.Answer(oa.Done("ack@1", map[string]bool{"received": true}))
			})
		}()
		time.Sleep(500 * time.Millisecond)
		r.notifyOp("DCP", "dcp-listen", order, "store tells an agent that has no endpoint (listen)")
		stop()
	}
}

const opJourney = "whole way to ready-to-pay (2 lines, buyer, address)"

func mustJSON(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// payOnStore completes a DCP checkout through the store's gateway stand-in (the ctl port), like a buyer paying on
// the store's own page; it is not part of any protocol's timing.
func payOnStore(r *runner, checkout string) string {
	resp, err := http.Get(fmt.Sprintf("http://%s:%d/pay?checkout=%s", r.store, portCtl, checkout))
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		log.Fatalf("pay: %s", b)
	}
	return strings.TrimSpace(string(b))
}

// ───── the agent side: webhook receivers and the DCP agent endpoint ─────

func agentSide(ip, storeIP, dir string) {
	cert, err := loadCert(dir)
	if err != nil {
		log.Fatal(err)
	}
	ucpPub := &es256("ucp-business").PublicKey
	m := http.NewServeMux()
	m.HandleFunc("/webhooks/ucp/orders", func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		if q.Header.Get("Webhook-Id") == "" || q.Header.Get("Webhook-Timestamp") == "" {
			http.Error(w, "missing webhook headers", 400)
			return
		}
		if err := VerifyRequest(q, b, ucpPub); err != nil {
			http.Error(w, err.Error(), 401)
			return
		}
		w.WriteHeader(200)
	})
	m.HandleFunc("/agentic_checkout/webhooks/order_events", func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		var ts, v1 string
		for _, part := range strings.Split(q.Header.Get("Merchant-Signature"), ",") {
			k, v, _ := strings.Cut(part, "=")
			if k == "t" {
				ts = v
			} else if k == "v1" {
				v1 = v
			}
		}
		mac := hmac.New(sha256.New, []byte(acpWebhookSecret))
		mac.Write([]byte(ts + "." + string(b)))
		want := hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(want), []byte(v1)) {
			http.Error(w, "invalid_signature", 401)
			return
		}
		writeJSONStatus(w, 200, map[string]any{"received": true, "request_id": q.Header.Get("Request-Id")})
	})
	go func() {
		log.Fatal(listenTLS(&http.Server{Addr: fmt.Sprintf("%s:%d", ip, portAgent), Handler: m}, cert))
	}()
	st := NewStore(1000)
	d := newDCP(st, fmt.Sprintf("https://%s:%d", storeIP, portDCP), fmt.Sprintf("https://%s:%d", ip, portAgentDCP), "")
	log.Fatal(listenTLS(&http.Server{Addr: fmt.Sprintf("%s:%d", ip, portAgentDCP), Handler: d.agentMux()}, cert))
}

// ───── results ─────

func pct(v []int64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	i := int(float64(len(v)-1) * p)
	return float64(v[i]) / 1e6
}

func (r *runner) write(label string) {
	f, _ := os.Create(fmt.Sprintf("%s/raw-%s.csv", r.dir, label))
	fmt.Fprintln(f, "protocol,operation,ns,bytes_in,bytes_out,requests")
	type key struct{ p, o string }
	groups := map[key][]sample{}
	var order []key
	for _, s := range r.out {
		fmt.Fprintf(f, "%q,%q,%d,%d,%d,%d\n", s.proto, s.op, s.ns, s.in, s.out, s.reqs)
		k := key{s.proto, s.op}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], s)
	}
	f.Close()
	sum, _ := os.Create(fmt.Sprintf("%s/summary-%s.md", r.dir, label))
	defer sum.Close()
	fmt.Fprintf(sum, "| Protocol | Operation | p50 ms | p95 ms | p99 ms | bytes on the wire | HTTP requests | store CPU µs |\n|---|---|---|---|---|---|---|---|\n")
	for _, k := range order {
		g := groups[k]
		ns := make([]int64, len(g))
		var in, out, rq int64
		for i, s := range g {
			ns[i] = s.ns
			in += s.in
			out += s.out
			rq += s.reqs
		}
		sort.Slice(ns, func(a, b int) bool { return ns[a] < ns[b] })
		n := int64(len(g))
		cpu := "—"
		if v, ok := r.cpu[k.p+"|"+k.o]; ok {
			cpu = fmt.Sprintf("%.0f", v)
		}
		fmt.Fprintf(sum, "| %s | %s | %.2f | %.2f | %.2f | %d | %.1f | %s |\n", k.p, k.o, pct(ns, .50), pct(ns, .95), pct(ns, .99), (in+out)/n, float64(rq)/float64(n), cpu)
	}
	log.Printf("wrote %s/summary-%s.md (%d samples)", r.dir, label, len(r.out))
}
