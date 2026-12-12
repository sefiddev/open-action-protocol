package oa

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sefiddev/dcp/go/oacrypto"
)

// §3.3: a business changes its key; an agent that pinned the old one follows the rotation the old key signed and
// pins the new one; a new key with no vouching from the pinned one is refused (the owner must confirm)
func TestKeyRotation(t *testing.T) {
	w := newWorld(t, true, true, "preferred")
	ctx := context.Background()
	if _, err := w.client.Call(ctx, w.site, "products.search", map[string]string{"q": "a"}, CallOptions{}); err != nil {
		t.Fatal(err)
	}
	old := w.srv.Identity
	pinned, _ := w.client.Pins.Pin(w.site.URL)
	next, _ := oacrypto.NewIdentity(true)

	// the rotation: the new key signs the document, the old one vouches for it
	d := Document{Name: "Test shop", Endpoint: w.srv.Doc.Endpoint, PQ: "preferred", Keys: Keys{Sign: []Key{{KID: "s2", Alg: next.Public().Alg, Pub: next.Public().Encode()}}}}
	body, err := SignDocumentRotated(d, next, old, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDocument(body, &pinned); err != nil {
		t.Fatalf("a rotation vouched for by the pinned key must be taken: %v", err)
	}
	if _, err := VerifyDocument(body, nil); err != nil {
		t.Fatalf("a first contact reads the rotated document by its own key: %v", err)
	}

	// a new key with no vouching, or vouched for by another key, is a changed key
	plain, _ := SignDocument(d, next, time.Now())
	if _, err := VerifyDocument(plain, &pinned); err == nil {
		t.Fatal("a new key without the pinned key's vouching must be refused")
	}
	stranger, _ := oacrypto.NewIdentity(true)
	forged, _ := SignDocumentRotated(d, next, stranger, time.Now())
	if _, err := VerifyDocument(forged, &pinned); err == nil {
		t.Fatal("a rotation vouched for by another key must be refused")
	}

	// the live path: the business moves to the new key, the client follows and pins it
	w.srv.Identity, w.srv.PreviousIdentity, w.srv.SignKID = next, old, "s2"
	resetDoc(w.srv)
	w.client.mu.Lock()
	delete(w.client.sites, w.site.URL)
	w.client.mu.Unlock()
	site, err := w.client.Discover(ctx, w.site.URL)
	if err != nil {
		t.Fatalf("the client must follow the rotation: %v", err)
	}
	now, _ := w.client.Pins.Pin(site.URL)
	if now.Encode() != next.Public().Encode() {
		t.Fatal("the pin must move to the new key")
	}
	// after the grace period the business drops the old key; the client, pinned to the new one, keeps working
	w.srv.PreviousIdentity = nil
	resetDoc(w.srv)
	w.client.mu.Lock()
	delete(w.client.sites, w.site.URL)
	w.client.mu.Unlock()
	if _, err := w.client.Discover(ctx, w.site.URL); err != nil {
		t.Fatalf("after the grace period: %v", err)
	}
	// and a document signed by the old (now retired) key alone is no longer this business
	w.srv.Identity, w.srv.SignKID = old, "s1"
	resetDoc(w.srv)
	w.client.mu.Lock()
	delete(w.client.sites, w.site.URL)
	w.client.mu.Unlock()
	if _, err := w.client.Discover(ctx, w.site.URL); !errors.Is(err, ErrKeyChanged) {
		t.Fatalf("the retired key must not be taken back silently: %v", err)
	}
}

// resetDoc makes a server build and sign its document again (its keys changed under it, as a restart would).
func resetDoc(s *Server) { s.once = sync.Once{} }
