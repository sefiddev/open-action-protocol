package oa

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sefiddev/dcp/go/oacrypto"
)

// WellKnown is the discovery document's path (spec §3).
const WellKnown = "/.well-known/open-action.json"

// Key is one published key.
type Key struct {
	KID string `json:"kid"`
	Alg string `json:"alg"`
	Pub string `json:"pub"`
}

// Keys are a party's published keys.
type Keys struct {
	Sign []Key `json:"sign"`
	KEM  []Key `json:"kem,omitempty"`
}

// Document is the discovery document of a business or an agent (spec §3).
type Document struct {
	OpenAction string   `json:"openAction"`
	Name       string   `json:"name"`
	Endpoint   string   `json:"endpoint,omitempty"`
	MCP        []string `json:"mcp,omitempty"`
	PQ         string   `json:"pq"`
	Keys       Keys     `json:"keys"`
	Notices    string   `json:"notices,omitempty"`
	Profiles   []string `json:"profiles,omitempty"`
	// Interventions: in an agent's document, the steps it can carry out with the person; in a business's, the steps
	// it may ask for (§3.4). Well known: signin_code, form, quote, disclosure, continue, payment_page.
	Interventions []string `json:"interventions,omitempty"`
	// DCP is "1" when the business speaks DCP 1.0 in full (the hello, pipelines, …, §13); empty for a business built
	// on the Open Action draft, which every DCP party still talks to. Signed with the rest.
	DCP string `json:"dcp,omitempty"`
	// Rotation is the previous identity key vouching for the new first key, published for at least 7 days after a
	// key change, so every party that pinned the old key moves its pin to the new one (spec §3.3)
	Rotation *Rotation `json:"rotation,omitempty"`
	// Signatures is "rfc9421" when the party takes and makes RFC 9421 HTTP Message Signatures (decision 0257): the
	// standard road, over TLS 1.3, in place of the sealed session. SigningKeys are its keys as JWKs (RFC 7517, 8037),
	// named by their RFC 7638 thumbprints, the way UCP profiles and Web Bot Auth publish keys.
	Signatures  string         `json:"signatures,omitempty"`
	SigningKeys []oacrypto.JWK `json:"signing_keys,omitempty"`
	Issued   string    `json:"issued"`
	Sig      string    `json:"sig,omitempty"`
}

// Rotation is signed by the old key over RotationBytes.
type Rotation struct {
	FromAlg string `json:"fromAlg"`
	From    string `json:"from"`
	Sig     string `json:"sig"`
}

// RotationBytes are what the old key signs: both keys and the document's issue time.
func RotationBytes(from, to oacrypto.PublicIdentity, issued string) ([]byte, error) {
	return oacrypto.CanonicalOf(map[string]string{"fromAlg": from.Alg, "from": from.Encode(), "toAlg": to.Alg, "to": to.Encode(), "issued": issued})
}

// SignKey is the document's first signing key, the one that signs it.
func (d *Document) SignKey() (oacrypto.PublicIdentity, error) {
	if len(d.Keys.Sign) == 0 {
		return oacrypto.PublicIdentity{}, errors.New("open action: document has no sign key")
	}
	k := d.Keys.Sign[0]
	return oacrypto.ParsePublicIdentity(k.Alg, k.Pub)
}

// HybridKeys tells whether the document lists hybrid keys for both signing and sessions.
func (d *Document) HybridKeys() bool {
	sign, kem := false, len(d.Keys.KEM) == 0
	for _, k := range d.Keys.Sign {
		sign = sign || k.Alg == oacrypto.SignHybrid
	}
	for _, k := range d.Keys.KEM {
		kem = kem || k.Alg == oacrypto.KEMHybrid
	}
	return sign && kem
}

// KEMKey is the session key to open a session with: the hybrid one when hybrid is wanted.
func (d *Document) KEMKey(hybrid bool) (string, oacrypto.PublicKEM, error) {
	for _, k := range d.Keys.KEM {
		if hybrid && k.Alg != oacrypto.KEMHybrid {
			continue
		}
		p, err := oacrypto.ParsePublicKEM(k.Alg, k.Pub)
		if err != nil {
			return "", p, err
		}
		return k.KID, p, nil
	}
	return "", oacrypto.PublicKEM{}, errors.New("open action: no usable session key")
}

// SignDocument fills Issued and Sig and returns the published bytes.
func SignDocument(d Document, id *oacrypto.Identity, now time.Time) ([]byte, error) {
	return SignDocumentRotated(d, id, nil, now)
}

// SignDocumentRotated is SignDocument after a key change: prev, the identity before id, vouches for id (spec §3.3).
func SignDocumentRotated(d Document, id, prev *oacrypto.Identity, now time.Time) ([]byte, error) {
	d.OpenAction, d.Sig = "1", ""
	if d.Issued == "" {
		d.Issued = now.UTC().Format(time.RFC3339)
	}
	d.Rotation = nil
	if prev != nil {
		b, err := RotationBytes(prev.Public(), id.Public(), d.Issued)
		if err != nil {
			return nil, err
		}
		sig, err := prev.Sign(oacrypto.PurposeRotation, b)
		if err != nil {
			return nil, err
		}
		d.Rotation = &Rotation{FromAlg: prev.Public().Alg, From: prev.Public().Encode(), Sig: sig}
	}
	body, err := oacrypto.CanonicalOf(d)
	if err != nil {
		return nil, err
	}
	if d.Sig, err = id.Sign(oacrypto.PurposeDiscovery, body); err != nil {
		return nil, err
	}
	return json.Marshal(d)
}

// VerifyDocument reads a published document and checks its signature with its own first sign key. When pinned is
// given (the key kept from first contact), the document must be signed by it: a changed key is accepted only when
// the pinned key signed the new document (spec §3, trust).
func VerifyDocument(body []byte, pinned *oacrypto.PublicIdentity) (*Document, error) {
	var d Document
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("open action: discovery: %w", err)
	}
	if d.OpenAction != "1" {
		return nil, fmt.Errorf("open action: discovery version %q", d.OpenAction)
	}
	signed, err := oacrypto.CanonicalWithout(body, "sig")
	if err != nil {
		return nil, err
	}
	own, err := d.SignKey()
	if err != nil {
		return nil, err
	}
	switch {
	case pinned == nil || samePublic(*pinned, own):
		if err := own.Verify(oacrypto.PurposeDiscovery, signed, d.Sig); err != nil {
			return nil, fmt.Errorf("open action: discovery signature: %w", err)
		}
	case pinned.Verify(oacrypto.PurposeDiscovery, signed, d.Sig) == nil:
		// the key changed and the pinned key signed the new document (the rule before §3.3; still taken)
	default:
		// §3.3: the document is signed by its own new key, and the pinned (old) key vouches for that key
		if err := own.Verify(oacrypto.PurposeDiscovery, signed, d.Sig); err != nil {
			return nil, fmt.Errorf("open action: discovery signature: %w", err)
		}
		r := d.Rotation
		if r == nil || r.FromAlg != pinned.Alg || r.From != pinned.Encode() {
			return nil, errors.New("open action: the key changed and the pinned key does not vouch for the new one")
		}
		b, err := RotationBytes(*pinned, own, d.Issued)
		if err != nil {
			return nil, err
		}
		if err := pinned.Verify(oacrypto.PurposeRotation, b, r.Sig); err != nil {
			return nil, fmt.Errorf("open action: rotation signature: %w", err)
		}
	}
	switch d.PQ {
	case "required", "preferred", "none":
	default:
		return nil, fmt.Errorf("open action: discovery pq %q", d.PQ)
	}
	return &d, nil
}

// Claims is the signed-in person an agent acts for (spec §4.7).
type Claims struct {
	Sub   string `json:"sub,omitempty"`
	Phone string `json:"phone,omitempty"`
	Email string `json:"email,omitempty"`
	Via   string `json:"via,omitempty"` // "business" (the business's own sign-in) or "messenger"
	// Scope is what the person allowed this agent to do at this business (§9.4); empty allows everything (v1)
	Scope []string `json:"scope,omitempty"`
	IAT   int64    `json:"iat"`
	Exp   int64    `json:"exp"`
	Aud   string   `json:"aud"`
	Sig   string   `json:"sig,omitempty"`
}

// SignClaims signs the person's claims for one business host.
func SignClaims(c Claims, agent *oacrypto.Identity, aud string, now time.Time) (json.RawMessage, error) {
	c.Aud, c.IAT, c.Exp, c.Sig = aud, now.Unix(), now.Add(MaxIdentityLife).Unix(), ""
	body, err := oacrypto.CanonicalOf(c)
	if err != nil {
		return nil, err
	}
	if c.Sig, err = agent.Sign(oacrypto.PurposeIdentity, body); err != nil {
		return nil, err
	}
	return json.Marshal(c)
}

// ErrClaims is any identity that does not hold.
var ErrClaims = errors.New("open action: identity refused")

// VerifyClaims checks an identity the agent sent to this business host.
func VerifyClaims(body []byte, agent oacrypto.PublicIdentity, aud string, now time.Time) (*Claims, error) {
	var c Claims
	if err := json.Unmarshal(body, &c); err != nil {
		return nil, ErrClaims
	}
	signed, err := oacrypto.CanonicalWithout(body, "sig")
	if err != nil {
		return nil, ErrClaims
	}
	if agent.Verify(oacrypto.PurposeIdentity, signed, c.Sig) != nil {
		return nil, ErrClaims
	}
	life := time.Duration(c.Exp-c.IAT) * time.Second
	skew := oacrypto.MaxSkew
	if c.Aud != aud || life <= 0 || life > MaxIdentityLife || now.Unix() > c.Exp || now.Add(skew).Unix() < c.IAT {
		return nil, ErrClaims
	}
	if c.Sub == "" && c.Phone == "" && c.Email == "" {
		return nil, ErrClaims
	}
	return &c, nil
}

func samePublic(a, b oacrypto.PublicIdentity) bool { return a.Alg == b.Alg && a.Encode() == b.Encode() }
