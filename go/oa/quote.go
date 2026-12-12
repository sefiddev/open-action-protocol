package oa

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/sefiddev/dcp/go/oacrypto"
)

// The signed quote (spec §9.3): the terms a business will charge, signed with its identity key for the agent (and for
// a dispute), with a MAC the business checks itself later in a microsecond, keeping nothing.

// MaxQuoteLife is the longest a quote may be honoured.
const MaxQuoteLife = 30 * time.Minute

// ErrQuote is a quote that is not this business's, was changed, or has expired.
var ErrQuote = errors.New("open action: quote refused")

func quoteWithout(q map[string]any, drop ...string) ([]byte, error) {
	c := make(map[string]any, len(q))
	for k, v := range q {
		c[k] = v
	}
	for _, d := range drop {
		delete(c, d)
	}
	return oacrypto.CanonicalOf(c)
}

// SealQuote makes a quote out of the business's terms: it sets "expires" when absent (now plus MaxQuoteLife, never
// later), then adds "mac" and "sig". The business needs tickets (an identity and DCP in full).
func (s *Server) SealQuote(q map[string]any) (map[string]any, error) {
	s.setup()
	if s.tickets == nil || s.Identity == nil {
		return nil, errors.New("open action: quotes need tickets (§4.8) and an identity")
	}
	now := s.now()
	out := make(map[string]any, len(q)+3)
	for k, v := range q {
		out[k] = v
	}
	delete(out, "sig")
	delete(out, "mac")
	exp, _ := out["expires"].(string)
	if t, err := time.Parse(time.RFC3339, exp); err != nil || t.After(now.Add(MaxQuoteLife)) {
		out["expires"] = now.Add(MaxQuoteLife).UTC().Format(time.RFC3339)
	}
	body, err := quoteWithout(out)
	if err != nil {
		return nil, err
	}
	if out["mac"], err = s.tickets.QuoteMAC(body, now); err != nil {
		return nil, err
	}
	signed, err := quoteWithout(out)
	if err != nil {
		return nil, err
	}
	if out["sig"], err = s.Identity.Sign(oacrypto.PurposeQuote, signed); err != nil {
		return nil, err
	}
	return out, nil
}

// OpenQuote checks a quote this business issued (its MAC, made this hour or the last, and its expiry) and gives it.
func (s *Server) OpenQuote(raw json.RawMessage) (map[string]any, error) {
	s.setup()
	if s.tickets == nil {
		return nil, ErrQuote
	}
	var q map[string]any
	if json.Unmarshal(raw, &q) != nil || q == nil {
		return nil, ErrQuote
	}
	mac, _ := q["mac"].(string)
	body, err := quoteWithout(q, "mac", "sig")
	if err != nil || mac == "" || !s.tickets.CheckQuoteMAC(body, mac, s.now()) {
		return nil, ErrQuote
	}
	exp, _ := q["expires"].(string)
	if t, err := time.Parse(time.RFC3339, exp); err != nil || !s.now().Before(t) {
		return nil, ErrQuote
	}
	return q, nil
}

// VerifyQuote is the agent's check of a quote: the business's signature by the key pinned in its document, and that
// it has not expired.
func VerifyQuote(site *Site, raw json.RawMessage, now time.Time) (map[string]any, error) {
	key, err := site.Doc.SignKey()
	if err != nil {
		return nil, err
	}
	var q map[string]any
	if json.Unmarshal(raw, &q) != nil || q == nil {
		return nil, ErrQuote
	}
	sig, _ := q["sig"].(string)
	body, err := quoteWithout(q, "sig")
	if err != nil || key.Verify(oacrypto.PurposeQuote, body, sig) != nil {
		return nil, ErrQuote
	}
	exp, _ := q["expires"].(string)
	if t, err := time.Parse(time.RFC3339, exp); err != nil || !now.Before(t) {
		return nil, ErrQuote
	}
	return q, nil
}
