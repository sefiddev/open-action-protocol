package bridge

import (
	"encoding/json"
	"testing"
)

// decision 0256: the store's typed totals reach UCP and ACP in the lines' own unit, delivery as fulfillment, refunds
// left out; totals that cannot agree with the cart's total are not shown.
func TestMappedTotals(t *testing.T) {
	c := &Checkout{Total: 577400, Totals: []Total{{Type: "subtotal", Amount: 58600000}, {Type: "discount", Amount: -5860000}, {Type: "delivery", Amount: 5000000}, {Type: "amount_refunded", Amount: -100}, {Type: "total", Amount: 57740000}}}
	got, _ := json.Marshal(mappedTotals(c, true))
	want := `[{"amount":586000,"display_text":"Subtotal","type":"subtotal"},{"amount":58600,"display_text":"Discount","type":"discount"},{"amount":50000,"display_text":"Delivery","type":"fulfillment"},{"amount":577400,"display_text":"Total","type":"total"}]`
	if string(got) != want {
		t.Fatalf("ACP totals\n got %s\nwant %s", got, want)
	}
	ucp, _ := json.Marshal(mappedTotals(c, false))
	if string(ucp) != `[{"amount":586000,"type":"subtotal"},{"amount":58600,"type":"discount"},{"amount":50000,"type":"fulfillment"},{"amount":577400,"type":"total"}]` {
		t.Fatalf("UCP totals: %s", ucp)
	}
	if mappedTotals(&Checkout{Total: 100, Totals: []Total{{Type: "total", Amount: 333}}}, true) != nil {
		t.Fatal("totals that do not agree with the cart are not shown")
	}
	if mappedTotals(&Checkout{Total: 100}, false) != nil {
		t.Fatal("no typed totals, nothing mapped")
	}
}
