// The capacity test (Team Sefid docs/plans/2026-12-12-dcp-stateless.md; Soroush: «تست ظرفیت رو با ۱۰۰ درخواست
// همزمان برو. درخواست‌هارو دقیقا موازی بزن»).
//
//	taskset -c 4,5 ./dcp-bench capacity -dir out -conc 100 -secs 10 -cores 0 -cores4 0-3
//
// Each protocol's store runs alone in its own process (`serve-one`), pinned to one core (then four) with GOMAXPROCS
// set to match, over TLS 1.3. The load comes from this process, pinned elsewhere: exactly `conc` requests in flight at
// every moment, the workers released together behind one barrier, each sending its next request the moment its last
// one is answered. Out: requests a second, p50 and p99, the store's own CPU per request (getrusage inside it) and its
// memory, and the wave time: `conc` requests released at the same instant, until the last is answered.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sefiddev/dcp/go/oa"
	"github.com/sefiddev/dcp/go/oacrypto"
)

const capPort = 8541

// serveOne runs one protocol's store, for the capacity test.
func serveOne(args []string) {
	fs := flag.NewFlagSet("serve-one", flag.ExitOnError)
	proto := fs.String("proto", "dcp", "ucp, ucp-signed, acp, mcp, dcp (the standard road: RFC 9421 over TLS, decision 0257), dcp-sealed (the sealed session with tickets) or dcp-kept (sessions kept, every nonce remembered)")
	dir := fs.String("dir", ".", "the certificate's folder")
	_ = fs.Parse(args)
	st := NewStore(1000)
	cert, err := loadCert(*dir)
	if err != nil {
		log.Fatal(err)
	}
	origin := fmt.Sprintf("https://127.0.0.1:%d", capPort)
	var h http.Handler
	guardLen := func() int { return 0 }
	switch *proto {
	case "ucp":
		h = &ucpServer{st: st, origin: origin, idem: map[string]idemEntry{}}
	case "ucp-signed":
		h = &ucpServer{st: st, origin: origin, signed: true, agentKey: &es256("ucp-agent").PublicKey, idem: map[string]idemEntry{}}
	case "acp":
		h = &acpServer{st: st, origin: origin, token: acpBearer, idem: map[string]idemEntry{}}
	case "mcp":
		h = newMCP(st)
	case "dcp", "dcp-kept", "dcp-sealed":
		d := newDCP(st, origin, "https://127.0.0.1:9441", "")
		if *proto == "dcp-kept" {
			d.business.GuardReads = true // the rule before 2026-12-12: every nonce remembered; the session is kept below (no OA-Tickets)
		}
		h = d.businessMux()
		if g, ok := d.business.Replay.(*oacrypto.MemoryGuard); ok {
			guardLen = g.Len
		}
	default:
		log.Fatal("unknown proto")
	}
	// a paid order, for «order status»
	co, err := st.CreateCheckout([]Want{{ProductID: pickA, Quantity: 1}})
	if err != nil {
		log.Fatal(err)
	}
	if _, err := st.UpdateCheckout(co.ID, buyerEmail, buyerName, buyerAddress); err != nil {
		log.Fatal(err)
	}
	_, order, err := st.Complete(co.ID, testToken)
	if err != nil {
		log.Fatal(err)
	}
	ctl := http.NewServeMux()
	ctl.HandleFunc("/cpu", func(w http.ResponseWriter, _ *http.Request) {
		var ru syscall.Rusage
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
		fmt.Fprintf(w, "%d", ru.Utime.Nano()+ru.Stime.Nano())
	})
	ctl.HandleFunc("/mem", func(w http.ResponseWriter, _ *http.Request) {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		fmt.Fprintf(w, "%d", m.Sys)
	})
	ctl.HandleFunc("/order", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, order.ID) })
	ctl.HandleFunc("/guard", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, guardLen()) })
	go func() { log.Fatal(http.ListenAndServe(fmt.Sprintf("127.0.0.1:%d", capPort+100), ctl)) }()
	srv := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", capPort), Handler: h, TLSConfig: serverTLS(cert)}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

type capResult struct {
	Proto, Op, Cores            string
	Requests, Errors            int64
	RPS, P50, P99, CPUus, MemMB float64
	WaveMS                      float64
	Kept                        int64 // nonces the store remembers at the end of the cell
}

func capacity(args []string) {
	fs := flag.NewFlagSet("capacity", flag.ExitOnError)
	dir := fs.String("dir", "out", "the certificate's folder and where the results go")
	conc := fs.Int("conc", 100, "requests in flight at every moment")
	secs := fs.Int("secs", 10, "seconds measured per cell")
	coresList := fs.String("cores", "0;0-3", "the store's cores, one run per entry (taskset lists, ';' between)")
	protos := fs.String("protos", "dcp,dcp-sealed,dcp-kept,ucp,ucp-signed,acp,mcp", "protocols")
	_ = fs.Parse(args)
	if _, err := makeCert(*dir, []string{"127.0.0.1"}); err != nil {
		log.Fatal(err)
	}
	self, _ := os.Executable()
	var results []capResult
	for _, cores := range strings.Split(*coresList, ";") {
		n := coreCount(cores)
		for _, proto := range strings.Split(*protos, ",") {
			cmd := exec.Command("taskset", "-c", cores, self, "serve-one", "-proto", proto, "-dir", *dir)
			cmd.Env = append(os.Environ(), "GOMAXPROCS="+strconv.Itoa(n))
			cmd.Stderr = os.Stderr
			if err := cmd.Start(); err != nil {
				log.Fatal(err)
			}
			waitUp()
			for _, op := range []string{"product lookup", "order status", "create checkout (2 lines)"} {
				do, ok := capClient(proto, *dir, *conc, op)
				if !ok {
					continue
				}
				r := measure(do, *conc, time.Duration(*secs)*time.Second)
				r.Proto, r.Op, r.Cores = proto, op, fmt.Sprintf("%d", n)
				log.Printf("%-10s %-26s %s core(s): %8.0f req/s  p50 %6.2f ms  p99 %6.2f ms  CPU %5.0f µs/req  %d errors  wave %.1f ms", proto, op, r.Cores, r.RPS, r.P50, r.P99, r.CPUus, r.Errors, r.WaveMS)
				results = append(results, r)
			}
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			time.Sleep(300 * time.Millisecond)
		}
	}
	stamp := time.Now().UTC().Format("20060102-1504")
	raw, _ := json.MarshalIndent(results, "", " ")
	_ = os.WriteFile(filepath.Join(*dir, "capacity-"+stamp+".json"), raw, 0o644)
	md := capReport(results, *conc, *secs)
	_ = os.WriteFile(filepath.Join(*dir, "capacity-"+stamp+".md"), []byte(md), 0o644)
	fmt.Println(md)
}

func coreCount(list string) int {
	n := 0
	for _, part := range strings.Split(list, ",") {
		if a, b, ok := strings.Cut(part, "-"); ok {
			x, _ := strconv.Atoi(a)
			y, _ := strconv.Atoi(b)
			n += y - x + 1
		} else {
			n++
		}
	}
	return n
}

func waitUp() {
	for i := 0; i < 100; i++ {
		if r, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/order", capPort+100)); err == nil {
			r.Body.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	log.Fatal("the store did not come up")
}

func ctlGet(path string) string {
	r, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s", capPort+100, path))
	if err != nil {
		return ""
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

// capClient builds one protocol's client for an op: a function each worker calls, or false when the protocol has no
// such op. One client for all workers, as one agent with many calls at once.
func capClient(proto, dir string, conc int, op string) (func() error, bool) {
	tr := &http.Transport{TLSClientConfig: clientTLS(dir + "/cert.pem"), MaxIdleConnsPerHost: conc + 8, MaxConnsPerHost: conc + 8, ForceAttemptHTTP2: false,
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	hc := &http.Client{Transport: tr, Timeout: 30 * time.Second}
	base := fmt.Sprintf("https://127.0.0.1:%d", capPort)
	order := ctlGet("/order")
	lines := []any{map[string]any{"item": map[string]any{"id": pickA}, "quantity": 1}, map[string]any{"item": map[string]any{"id": pickB}, "quantity": 2}}
	switch proto {
	case "ucp", "ucp-signed":
		var sign func(*http.Request, []byte) error
		if proto == "ucp-signed" {
			key := es256("ucp-agent")
			sign = func(r *http.Request, b []byte) error { return SignRequest(r, b, key, "agent-key-1") }
		}
		hdr := func(write bool) map[string]string {
			h := map[string]string{"UCP-Agent": `profile="https://agent.example/.well-known/ucp"`, "Request-Id": rid()}
			if write {
				h["Idempotency-Key"] = oa.NewKey()
			}
			return h
		}
		switch op {
		case "product lookup":
			return func() error {
				_, err := postJSON(hc, "POST", base+"/ucp/v1/catalog/product", map[string]any{"id": pickA}, hdr(true), sign) // the bench UCP store asks an Idempotency-Key of every POST
				return err
			}, true
		case "order status":
			return func() error {
				_, err := postJSON(hc, "GET", base+"/ucp/v1/orders/"+order, nil, hdr(false), sign)
				return err
			}, true
		default:
			return func() error {
				_, err := postJSON(hc, "POST", base+"/ucp/v1/checkout-sessions", map[string]any{"line_items": lines}, hdr(true), sign)
				return err
			}, true
		}
	case "acp":
		if op != "create checkout (2 lines)" {
			return nil, false // ACP has no catalog and no order read: a feed and webhooks
		}
		items := []any{map[string]any{"id": pickA, "quantity": 1}, map[string]any{"id": pickB, "quantity": 2}}
		return func() error {
			_, err := postJSON(hc, "POST", base+"/checkout_sessions", map[string]any{"line_items": items},
				map[string]string{"Authorization": "Bearer " + acpBearer, "API-Version": "2026-04-17", "Idempotency-Key": oa.NewKey(), "Request-Id": rid()}, nil)
			return err
		}, true
	case "mcp":
		ctx := context.Background()
		c := mcp.NewClient(&mcp.Implementation{Name: "bench-agent", Version: "1.0.0"}, nil)
		cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: base + "/", HTTPClient: hc}, nil)
		if err != nil {
			log.Fatal(err)
		}
		call := func(tool string, a map[string]any) error {
			res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: a})
			if err == nil && res.IsError {
				err = fmt.Errorf("mcp: tool error")
			}
			return err
		}
		switch op {
		case "product lookup":
			return func() error { return call("get_product", map[string]any{"id": pickA}) }, true
		case "order status":
			return func() error { return call("get_order", map[string]any{"id": order}) }, true
		default:
			return func() error {
				return call("create_checkout", map[string]any{"items": []any{map[string]any{"id": pickA, "quantity": 1}, map[string]any{"id": pickB, "quantity": 2}}})
			}, true
		}
	case "dcp", "dcp-kept", "dcp-sealed":
		agentID, _ := oacrypto.IdentityFromSeed(seed("dcp-agent-sign", 64))
		var rt http.RoundTripper = tr
		if proto == "dcp-kept" {
			rt = noTickets{tr} // the agent does not ask for a ticket: the store keeps its session, as before
		}
		c := &oa.Client{Identity: agentID, AgentURL: "https://127.0.0.1:9441" + oa.WellKnown, PQ: "required", Pins: &oa.MemoryPins{}, HTTP: &http.Client{Transport: rt, Timeout: 30 * time.Second}}
		if proto != "dcp" {
			c.Road = "sealed" // the sealed session, as DCP was before decision 0257
		}
		ctx := context.Background()
		s, err := c.Discover(ctx, base+oa.WellKnown)
		if err != nil {
			log.Fatal(err)
		}
		who := &oa.Claims{Phone: "09120000000", Email: buyerEmail, Via: "business"}
		done := func(r *oa.CallResult, err error) error {
			if err != nil {
				return err
			}
			if r.StructuredContent == nil || r.StructuredContent.Status != oa.StatusDone {
				return fmt.Errorf("dcp: not done")
			}
			return nil
		}
		// open the session (and the identity's reference) before the clock starts
		if err := done(c.Call(ctx, s, "orders.get", map[string]string{"id": order}, oa.CallOptions{Identity: who})); err != nil {
			log.Fatal(err)
		}
		switch op {
		case "product lookup":
			return func() error {
				return done(c.Call(ctx, s, "products.get", map[string]string{"id": pickA}, oa.CallOptions{}))
			}, true
		case "order status":
			return func() error {
				return done(c.Call(ctx, s, "orders.get", map[string]string{"id": order}, oa.CallOptions{Identity: who}))
			}, true
		default:
			return func() error {
				return done(c.Call(ctx, s, "cart.add", map[string]any{"items": []any{map[string]any{"productId": pickA, "quantity": 1}, map[string]any{"productId": pickB, "quantity": 2}}}, oa.CallOptions{Identity: who}))
			}, true
		}
	}
	return nil, false
}

type noTickets struct{ base http.RoundTripper }

func (n noTickets) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("OA-Tickets") != "" {
		r = r.Clone(r.Context())
		r.Header.Del("OA-Tickets")
	}
	return n.base.RoundTrip(r)
}

// measure runs exactly conc workers for d after a warm-up, all released by one barrier; then waves of conc requests
// released at the same instant.
func measure(do func() error, conc int, d time.Duration) capResult {
	run := func(d time.Duration, keep bool) (int64, int64, []float64) {
		start := make(chan struct{})
		var wg sync.WaitGroup
		var n, bad atomic.Int64
		lat := make([][]float64, conc)
		var stop atomic.Bool
		for i := 0; i < conc; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				for !stop.Load() {
					t := time.Now()
					if err := do(); err != nil {
						bad.Add(1)
						continue
					}
					n.Add(1)
					if keep {
						lat[i] = append(lat[i], float64(time.Since(t).Microseconds())/1000)
					}
				}
			}(i)
		}
		close(start) // every worker starts at the same instant
		time.Sleep(d)
		stop.Store(true)
		wg.Wait()
		var all []float64
		for _, l := range lat {
			all = append(all, l...)
		}
		return n.Load(), bad.Load(), all
	}
	run(2*time.Second, false) // warm-up: connections, sessions, caches
	cpu0, _ := strconv.ParseInt(ctlGet("/cpu"), 10, 64)
	t0 := time.Now()
	n, bad, lat := run(d, true)
	took := time.Since(t0)
	cpu1, _ := strconv.ParseInt(ctlGet("/cpu"), 10, 64)
	mem, _ := strconv.ParseInt(ctlGet("/mem"), 10, 64)
	kept, _ := strconv.ParseInt(ctlGet("/guard"), 10, 64)
	sort.Float64s(lat)
	q := func(p float64) float64 {
		if len(lat) == 0 {
			return 0
		}
		return lat[min(len(lat)-1, int(p*float64(len(lat))))]
	}
	// waves: conc requests released together behind a barrier, until the last answers; the median of 20
	var waves []float64
	for w := 0; w < 20; w++ {
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < conc; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; _ = do() }()
		}
		t := time.Now()
		close(start)
		wg.Wait()
		waves = append(waves, float64(time.Since(t).Microseconds())/1000)
	}
	sort.Float64s(waves)
	r := capResult{Requests: n, Errors: bad, RPS: float64(n) / took.Seconds(), P50: q(0.50), P99: q(0.99), MemMB: float64(mem) / 1e6, Kept: kept, WaveMS: waves[len(waves)/2]}
	if n > 0 {
		r.CPUus = float64(cpu1-cpu0) / 1000 / float64(n)
	}
	return r
}

var capNames = map[string]string{"dcp": "DCP (tickets)", "dcp-kept": "DCP, session kept, every nonce remembered", "ucp": "UCP REST", "ucp-signed": "UCP REST signed", "acp": "ACP", "mcp": "MCP (official Go SDK)"}

func capReport(rs []capResult, conc, secs int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# DCP capacity: %d requests in flight at every moment\n\n", conc)
	fmt.Fprintf(&b, "Each store alone in its own process over TLS 1.3, pinned to its cores with GOMAXPROCS to match; the load from another process on other cores; %d workers released together behind one barrier, each sending its next request the moment the last is answered; %d s measured after 2 s of warm-up. Each cell: requests a second · p50 / p99 ms · the store's CPU per request · errors. Wave: %d requests released at the same instant, until the last is answered (median of 20).\n\n", conc, secs, conc)
	byCores := map[string][]capResult{}
	var order []string
	for _, r := range rs {
		if _, ok := byCores[r.Cores]; !ok {
			order = append(order, r.Cores)
		}
		byCores[r.Cores] = append(byCores[r.Cores], r)
	}
	for _, c := range order {
		fmt.Fprintf(&b, "## The store on %s core(s)\n\n| | Product lookup | Order status | Create checkout (2 lines) | Memory at the end | Nonces kept |\n|---|---|---|---|---|---|\n", c)
		protos := []string{}
		seen := map[string]bool{}
		for _, r := range byCores[c] {
			if !seen[r.Proto] {
				seen[r.Proto] = true
				protos = append(protos, r.Proto)
			}
		}
		for _, p := range protos {
			fmt.Fprintf(&b, "| %s |", capNames[p])
			var mem float64
			var kept int64
			for _, op := range []string{"product lookup", "order status", "create checkout (2 lines)"} {
				cell := " n/a |"
				for _, r := range byCores[c] {
					if r.Proto == p && r.Op == op {
						cell = fmt.Sprintf(" %.0f/s · %.2f / %.2f ms · %.0f µs · %d · wave %.1f ms |", r.RPS, r.P50, r.P99, r.CPUus, r.Errors, r.WaveMS)
						mem, kept = r.MemMB, r.Kept
					}
				}
				b.WriteString(cell)
			}
			fmt.Fprintf(&b, " %.0f MB | %d |\n", mem, kept)
		}
		b.WriteString("\n")
	}
	return b.String()
}
