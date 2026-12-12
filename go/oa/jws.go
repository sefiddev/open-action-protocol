package oa

// JWS (RFC 7515) with EdDSA (RFC 8037) for the signed objects that travel inside messages: the person's identity an
// agent vouches for, the quotes and receipts a business stands behind (decision 0257). The same form AP2 uses for a
// merchant's authorization, through the maintained go-jose package.

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/sefiddev/dcp/go/oacrypto"
)

// JWS types, in the "typ" header, so one kind is never taken for another.
const (
	TypIdentity = "dcp-identity+jwt"
	TypQuote    = "dcp-quote+jws"
	TypReceipt  = "dcp-receipt+jws"
)

// SignJWS signs payload as a compact JWS of type typ with the identity's Ed25519 key.
func SignJWS(id *oacrypto.Identity, payload []byte, typ string) (string, error) {
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", id.Public().JWK().Kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: id.Ed25519()}, opts)
	if err != nil {
		return "", err
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// VerifyJWS checks a compact JWS of type typ against an Ed25519 key and gives its payload.
func VerifyJWS(compact string, pub ed25519.PublicKey, typ string) ([]byte, error) {
	obj, err := jose.ParseSigned(compact, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil || len(obj.Signatures) != 1 {
		return nil, errors.New("open action: not a JWS")
	}
	if t, _ := obj.Signatures[0].Protected.ExtraHeaders[jose.HeaderType].(string); t != typ {
		return nil, errors.New("open action: JWS of another type")
	}
	return obj.Verify(pub)
}

// jwsOf gives the compact JWS when an identity travels as one (a JSON string), else "".
func jwsOf(meta json.RawMessage) string {
	var s string
	if json.Unmarshal(meta, &s) != nil || !strings.HasPrefix(s, "ey") {
		return ""
	}
	return s
}

// SignClaimsJWS is SignClaims on the standard road: the claims as a compact JWS (a JSON string on the wire).
func SignClaimsJWS(c Claims, agent *oacrypto.Identity, aud string, now time.Time) (json.RawMessage, error) {
	c.Aud, c.IAT, c.Exp, c.Sig = aud, now.Unix(), now.Add(MaxIdentityLife).Unix(), ""
	body, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	jws, err := SignJWS(agent, body, TypIdentity)
	if err != nil {
		return nil, err
	}
	return json.Marshal(jws)
}

// VerifyClaimsJWS checks an identity sent as a JWS by the agent whose key is given, for this business host.
func VerifyClaimsJWS(compact string, agent oacrypto.PublicIdentity, aud string, now time.Time) (*Claims, error) {
	body, err := VerifyJWS(compact, agent.Ed25519(), TypIdentity)
	if err != nil {
		return nil, ErrClaims
	}
	var c Claims
	if json.Unmarshal(body, &c) != nil {
		return nil, ErrClaims
	}
	life := time.Duration(c.Exp-c.IAT) * time.Second
	if c.Aud != aud || life <= 0 || life > MaxIdentityLife || now.Unix() > c.Exp || now.Add(oacrypto.MaxSkew).Unix() < c.IAT {
		return nil, ErrClaims
	}
	if c.Sub == "" && c.Phone == "" && c.Email == "" {
		return nil, ErrClaims
	}
	return &c, nil
}
