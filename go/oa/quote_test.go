package oa

import (
	"encoding/json"
	"testing"
	"time"
)

// §9.3: a quote the business sealed is checked by the agent (signature) and by the business (MAC, expiry); a changed
// total, another business's quote, an expired one and one whose key hour is gone are all refused
func TestSignedQuote(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	q, err := w.srv.SealQuote(map[string]any{"id": "q1", "currency": "IRR", "totals": []map[string]any{{"type": "subtotal", "amount": 900}, {"type": "delivery", "amount": 100}, {"type": "total", "amount": 1000}}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(q)
	if _, err := VerifyQuote(w.site, raw, time.Now()); err != nil {
		t.Fatalf("the agent must accept the business's quote: %v", err)
	}
	if _, err := w.srv.OpenQuote(raw); err != nil {
		t.Fatalf("the business must accept its own quote: %v", err)
	}
	// the total changed on the way
	var bad map[string]any
	_ = json.Unmarshal(raw, &bad)
	bad["totals"] = []map[string]any{{"type": "subtotal", "amount": 900}, {"type": "total", "amount": 900}}
	braw, _ := json.Marshal(bad)
	if _, err := VerifyQuote(w.site, braw, time.Now()); err == nil {
		t.Fatal("a changed quote must fail the agent's check")
	}
	if _, err := w.srv.OpenQuote(braw); err == nil {
		t.Fatal("a changed quote must fail the business's check")
	}
	// another business's quote
	other := newWorld(t, true, true, "preferred")
	if _, err := other.srv.OpenQuote(raw); err == nil {
		t.Fatal("another business must not honour this quote")
	}
	// expired
	w.srv.Now = func() time.Time { return time.Now().Add(MaxQuoteLife + time.Minute) }
	if _, err := w.srv.OpenQuote(raw); err == nil {
		t.Fatal("an expired quote must be refused")
	}
	if _, err := VerifyQuote(w.site, raw, time.Now().Add(MaxQuoteLife+time.Minute)); err == nil {
		t.Fatal("the agent must not show an expired quote as valid")
	}
	// a quote asking for a longer life gets the maximum
	w.srv.Now = nil
	long, _ := w.srv.SealQuote(map[string]any{"id": "q2", "expires": time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)})
	if exp, _ := time.Parse(time.RFC3339, long["expires"].(string)); exp.After(time.Now().Add(MaxQuoteLife + time.Second)) {
		t.Fatalf("a quote lives at most %v, got %v", MaxQuoteLife, exp)
	}
}
