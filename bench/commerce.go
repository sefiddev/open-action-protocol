package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sefiddev/dcp/go/oa"
	"github.com/sefiddev/dcp/go/oacrypto"
)

// commerce checks DCP §9.3 end to end on the real WooCommerce host of the lightness test (decision 0256): delivery
// options for the customer's address, the shop's signed quote, an order placed on the quote's terms with the chosen
// delivery as its shipping line, a changed quote refused, and the order read back with its typed totals.
//
//	dcp-bench commerce -base http://127.0.0.1:18600 -dir /opt/dcp-light
func commerce(args []string) {
	fs := flag.NewFlagSet("commerce", flag.ExitOnError)
	base := fs.String("base", "http://127.0.0.1:18600", "the WordPress host")
	dir := fs.String("dir", "/opt/dcp-light", "the host's folder")
	_ = fs.Parse(args)
	ctx := context.Background()
	agentID, _ := oacrypto.IdentityFromSeed(seed("light-agent-sign", 64))
	agentURL := "http://web/agent.json"
	agentSrv := &oa.Server{Doc: oa.Document{Name: "Commerce agent", PQ: "required"}, Identity: agentID, SignKID: "a1"}
	rec := httptest.NewRecorder()
	agentSrv.ServeDiscovery(rec, httptest.NewRequest("GET", "/", nil))
	must(os.WriteFile(filepath.Join(*dir, "html", "agent.json"), rec.Body.Bytes(), 0o644))

	c := &oa.Client{Identity: agentID, AgentURL: agentURL, PQ: "required", Pins: &oa.MemoryPins{}}
	site, err := c.Discover(ctx, *base+oa.WellKnown)
	if err != nil {
		log.Fatal(err)
	}
	who := &oa.Claims{Sub: "2", Via: "business"}
	call := func(name, tool string, args any, o oa.CallOptions) map[string]any {
		r, err := c.Call(ctx, site, tool, args, o)
		if err != nil {
			log.Fatalf("%s: %v", name, err)
		}
		var d map[string]any
		_ = json.Unmarshal(r.StructuredContent.Data, &d)
		fmt.Printf("%-18s %s %s\n", name, r.StructuredContent.Status, short(r.StructuredContent.Data))
		return d
	}
	write := func() oa.CallOptions { return oa.CallOptions{Identity: who, IdempotencyKey: oa.NewKey()} }
	signedRead := oa.CallOptions{Identity: who, Read: true}
	public := oa.CallOptions{Read: true}
	expect := func(what string, ok bool, got any) {
		if !ok {
			log.Fatalf("%s: %v", what, got)
		}
		fmt.Println("  ok:", what)
	}
	found := call("products.search", "products.search", map[string]any{"q": "light", "limit": 3}, public)
	ps := found["products"].([]any)
	pid := ps[0].(map[string]any)["id"].(string)

	batch := call("products.get ids", "products.get", map[string]any{"ids": []string{pid, pid, "999999"}}, public)
	expect("batch get drops duplicates and names what is missing", len(batch["products"].([]any)) == 1 && fmt.Sprint(batch["notFound"]) == "[999999]", batch)
	firstRaw, err := os.ReadFile(filepath.Join(*dir, "html", "first-product.txt"))
	if err != nil {
		log.Fatal("setup.sh writes the first product's id: ", err)
	}
	firstID := strings.TrimSpace(string(firstRaw))
	rel := call("related", "products.related", map[string]any{"id": firstID, "relation": "goes_well_with"}, public)
	expect("goes_well_with gives the cross-sells", len(rel["products"].([]any)) == 2, rel)
	sim := call("related", "products.related", map[string]any{"id": pid, "relation": "similar", "limit": 3}, public)
	expect("similar gives up to the limit", len(sim["products"].([]any)) <= 3, sim)

	call("cart.clear", "cart.clear", map[string]any{"reason": "comparing"}, write())
	call("cart.add", "cart.add", map[string]any{"productId": pid, "quantity": 2}, write())
	cp := call("cart.coupons", "cart.coupons", map[string]any{"codes": []string{"LIGHT10", "old5", "nosuch"}}, write())
	coup, _ := cp["coupons"].(map[string]any)
	expect("one coupon applies, two are warnings", fmt.Sprint(coup["codes"]) == "[light10]" && len(cp["messages"].([]any)) == 2, cp)
	opts := call("delivery.options", "delivery.options", map[string]any{"addressId": "shipping"}, signedRead)
	list, _ := opts["options"].([]any)
	if len(list) == 0 {
		log.Fatal("no delivery options: the host needs a shipping zone (setup.sh adds one)")
	}
	pick := list[0].(map[string]any)["id"].(string)
	qd := call("checkout.quote", "checkout.quote", map[string]any{"addressId": "shipping", "delivery": pick}, write())
	qraw, _ := json.Marshal(qd["quote"])
	q, err := oa.VerifyQuote(site, qraw, time.Now())
	if err != nil {
		log.Fatalf("the shop's quote does not verify: %v", err)
	}
	fmt.Println("quote verified by the agent; total", totalOf(q["totals"]), "coupons", q["coupons"], "consent asked", q["consent"] != nil)
	expect("the quote carries the coupon's discount", hasTotal(q["totals"], "discount") && fmt.Sprint(q["coupons"]) == "[light10]", q["totals"])
	bad := map[string]any{}
	for k, v := range q {
		bad[k] = v
	}
	bad["totals"] = []map[string]any{{"type": "subtotal", "amount": 1}, {"type": "total", "amount": 1}}
	refused := call("start, changed", "checkout.start", map[string]any{"quote": bad}, write())
	expect("a changed quote is refused", refused["error"] == "totals_changed", refused)
	placed := call("start, quote", "checkout.start", map[string]any{"quote": q,
		"consent":     map[string]any{"marketing.email": map[string]any{"granted": true, "source": "buyer"}, "marketing.sms": map[string]any{"granted": true, "source": "buyer"}},
		"attribution": map[string]any{"provider": "sefid", "campaign": "bench"}}, write())
	expect("the order is placed at the quote's total", totalOf(placed["totals"]) == totalOf(q["totals"]), placed)
	again := call("start, again", "checkout.start", map[string]any{"quote": q}, write())
	expect("a used quote is not placed twice", again["error"] == "quote_used", again)
	orders := call("orders.mine", "orders.mine", map[string]any{"limit": 1}, signedRead)
	o := orders["orders"].([]any)[0].(map[string]any)
	fmt.Printf("order %v: statusCode %v, totals %v, permalink %v\n", o["number"], o["statusCode"], o["totals"], o["permalink"] != nil)
	expect("the order has the §9.3 fields", o["statusCode"] != nil && o["totals"] != nil, o)
	if len(os.Args) > 0 && os.Getenv("DCP_ORDER_FILE") != "" {
		must(os.WriteFile(os.Getenv("DCP_ORDER_FILE"), []byte(fmt.Sprint(o["number"])), 0o644))
	}
	fmt.Println("commerce: all checks passed")
}

func hasTotal(v any, kind string) bool {
	b, _ := json.Marshal(v)
	var ts []struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(b, &ts)
	for _, t := range ts {
		if t.Type == kind {
			return true
		}
	}
	return false
}

func totalOf(v any) int64 {
	b, _ := json.Marshal(v)
	var ts []struct {
		Type   string `json:"type"`
		Amount int64  `json:"amount"`
	}
	_ = json.Unmarshal(b, &ts)
	for _, t := range ts {
		if t.Type == "total" {
			return t.Amount
		}
	}
	return -1
}

func short(b []byte) string {
	if len(b) > 160 {
		return string(b[:160]) + "…"
	}
	return string(b)
}
