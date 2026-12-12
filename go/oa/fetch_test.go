package oa

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// §3.2: special-use addresses, URLs and redirects a fetch refuses
func TestFetchSafety(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.9", "172.16.5.5", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "224.0.0.1", "198.18.0.1"} {
		if !SpecialAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s must be special-use", a)
		}
	}
	for _, a := range []string{"85.198.11.85", "1.1.1.1", "2606:4700:4700::1111"} {
		if SpecialAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s is a public address", a)
		}
	}
	for u, ok := range map[string]bool{
		"https://shop.example/.well-known/open-action.json": true,
		"http://shop.example/doc":                           false,
		"http://127.0.0.1:8080/doc":                         true,
		"https://user:pass@shop.example/doc":                false,
		"ftp://shop.example/doc":                            false,
		"file:///etc/passwd":                                false,
	} {
		if (CheckFetchURL(u) == nil) != ok {
			t.Errorf("%s: want ok=%v", u, ok)
		}
	}
	// a redirect is never followed, even to the same machine
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer ts.Close()
	c := &Client{}
	if _, err := c.Discover(context.Background(), ts.URL+WellKnown); !errors.Is(err, ErrUnsafeURL) {
		t.Fatalf("a redirect must be refused, got %v", err)
	}
}

// §4.9: a flood of handshakes is answered before any cryptography, per agent and in all
func TestHandshakeLimit(t *testing.T) {
	var h handshakes
	now := time.Unix(1_800_000_000, 0)
	l := HandshakeLimit{PerAgent: 3, Total: 5}
	for i := 0; i < 3; i++ {
		if ok, _ := h.allow(l, "a", now); !ok {
			t.Fatal("within the limit")
		}
	}
	if ok, wait := h.allow(l, "a", now); ok || wait <= 0 || wait > 60 {
		t.Fatalf("the fourth from one agent must wait: %v %d", ok, wait)
	}
	h.allow(l, "b", now)
	h.allow(l, "c", now)
	if ok, _ := h.allow(l, "d", now); ok {
		t.Fatal("past the business's total no one gets in")
	}
	if ok, _ := h.allow(l, "a", now.Add(time.Minute)); !ok {
		t.Fatal("a new minute starts again")
	}
}
