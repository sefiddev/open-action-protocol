package oacrypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Context is the ML-DSA context string and the domain-separation prefix of every signed message (spec §4.1, §4.2).
const Context = "io.github.sefiddev/open-action"

// Algorithm names, as they appear in discovery documents (spec §3).
const (
	SignHybrid  = "ed25519+mldsa65"
	SignClassic = "ed25519"
	KEMHybrid   = "x25519+mlkem768"
	KEMClassic  = "x25519"
)

// Purposes a signature may be made for (spec §4.2).
const (
	PurposeDiscovery = "discovery"
	PurposeSession   = "session"
	PurposeIdentity  = "identity"
	PurposeNotice    = "notice"
	PurposeRotation  = "rotation" // the old key vouching for the new one (spec §3.3)
	PurposeQuote     = "quote"    // the terms a business will charge (spec §9.3)
)

var b64 = base64.RawURLEncoding

// Identity is a party's signing key: always Ed25519, and ML-DSA-65 when it is hybrid.
type Identity struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey // nil for a classic-only party
}

// NewIdentity makes a fresh identity; hybrid adds the ML-DSA-65 half.
func NewIdentity(hybrid bool) (*Identity, error) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	id := &Identity{ed: ed}
	if hybrid {
		if id.ml, err = mldsa.GenerateKey(mldsa.MLDSA65()); err != nil {
			return nil, err
		}
	}
	return id, nil
}

// IdentityFromSeed rebuilds an identity from its stored seed (32 bytes classic, 64 bytes hybrid).
func IdentityFromSeed(seed []byte) (*Identity, error) {
	switch len(seed) {
	case 32, 64:
	default:
		return nil, errors.New("oacrypto: identity seed must be 32 or 64 bytes")
	}
	id := &Identity{ed: ed25519.NewKeyFromSeed(seed[:32])}
	if len(seed) == 64 {
		ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[32:])
		if err != nil {
			return nil, err
		}
		id.ml = ml
	}
	return id, nil
}

// Seed is what to keep secret to rebuild this identity.
func (id *Identity) Seed() []byte {
	out := append([]byte{}, id.ed.Seed()...)
	if id.ml != nil {
		out = append(out, id.ml.Bytes()...)
	}
	return out
}

// Hybrid tells whether this identity signs with both halves.
func (id *Identity) Hybrid() bool { return id.ml != nil }

// Public is the identity's public key as published (alg and base64url key).
func (id *Identity) Public() PublicIdentity {
	p := PublicIdentity{Alg: SignClassic, ed: id.ed.Public().(ed25519.PublicKey)}
	if id.ml != nil {
		p.Alg, p.ml = SignHybrid, id.ml.PublicKey()
	}
	return p
}

func signedMessage(purpose string, payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString(Context)
	b.WriteByte('\n')
	b.WriteString(purpose)
	b.WriteByte('\n')
	b.Write(payload)
	return b.Bytes()
}

// Sign signs payload for a purpose: "oa1.<ed25519>.<mldsa65>" when hybrid, "oa1c.<ed25519>" when classic.
func (id *Identity) Sign(purpose string, payload []byte) (string, error) {
	msg := signedMessage(purpose, payload)
	edSig := ed25519.Sign(id.ed, msg)
	if id.ml == nil {
		return "oa1c." + b64.EncodeToString(edSig), nil
	}
	mlSig, err := id.ml.Sign(rand.Reader, msg, &mldsa.Options{Context: Context})
	if err != nil {
		return "", err
	}
	return "oa1." + b64.EncodeToString(edSig) + "." + b64.EncodeToString(mlSig), nil
}

// PublicIdentity is a party's published signing key.
type PublicIdentity struct {
	Alg string
	ed  ed25519.PublicKey
	ml  *mldsa.PublicKey
}

// Hybrid tells whether this key verifies both halves.
func (p PublicIdentity) Hybrid() bool { return p.ml != nil }

// Encode is the key's base64url form: Ed25519 (32 bytes), then ML-DSA-65 (1,952 bytes) when hybrid.
func (p PublicIdentity) Encode() string {
	raw := append([]byte{}, p.ed...)
	if p.ml != nil {
		raw = append(raw, p.ml.Bytes()...)
	}
	return b64.EncodeToString(raw)
}

// ParsePublicIdentity reads a published signing key.
func ParsePublicIdentity(alg, pub string) (PublicIdentity, error) {
	raw, err := b64.DecodeString(pub)
	if err != nil {
		return PublicIdentity{}, fmt.Errorf("oacrypto: sign key: %w", err)
	}
	switch alg {
	case SignClassic:
		if len(raw) != ed25519.PublicKeySize {
			return PublicIdentity{}, errors.New("oacrypto: ed25519 key must be 32 bytes")
		}
		return PublicIdentity{Alg: alg, ed: ed25519.PublicKey(raw)}, nil
	case SignHybrid:
		if len(raw) <= ed25519.PublicKeySize {
			return PublicIdentity{}, errors.New("oacrypto: hybrid sign key too short")
		}
		ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw[ed25519.PublicKeySize:])
		if err != nil {
			return PublicIdentity{}, fmt.Errorf("oacrypto: ml-dsa key: %w", err)
		}
		return PublicIdentity{Alg: alg, ed: ed25519.PublicKey(raw[:ed25519.PublicKeySize]), ml: ml}, nil
	}
	return PublicIdentity{}, fmt.Errorf("oacrypto: unknown sign alg %q", alg)
}

// ErrBadSignature is any signature that does not verify, or a classic signature where a hybrid one is due.
var ErrBadSignature = errors.New("oacrypto: bad signature")

// Verify checks sig over payload for a purpose. A hybrid key accepts only a hybrid signature with both halves valid,
// so a classic signature can never stand in for a hybrid party (spec §4.4).
func (p PublicIdentity) Verify(purpose string, payload []byte, sig string) error {
	msg := signedMessage(purpose, payload)
	parts := strings.Split(sig, ".")
	switch {
	case len(parts) == 2 && parts[0] == "oa1c":
		if p.ml != nil {
			return ErrBadSignature
		}
		edSig, err := b64.DecodeString(parts[1])
		if err != nil || !ed25519.Verify(p.ed, msg, edSig) {
			return ErrBadSignature
		}
		return nil
	case len(parts) == 3 && parts[0] == "oa1":
		if p.ml == nil {
			return ErrBadSignature
		}
		edSig, err1 := b64.DecodeString(parts[1])
		mlSig, err2 := b64.DecodeString(parts[2])
		if err1 != nil || err2 != nil || !ed25519.Verify(p.ed, msg, edSig) {
			return ErrBadSignature
		}
		if mldsa.Verify(p.ml, msg, mlSig, &mldsa.Options{Context: Context}) != nil {
			return ErrBadSignature
		}
		return nil
	}
	return ErrBadSignature
}

// KEMKey is a party's session key pair: always X25519, and ML-KEM-768 when hybrid.
type KEMKey struct {
	x  *ecdh.PrivateKey
	ml *mlkem.DecapsulationKey768
}

// NewKEMKey makes a fresh session key pair.
func NewKEMKey(hybrid bool) (*KEMKey, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	k := &KEMKey{x: x}
	if hybrid {
		if k.ml, err = mlkem.GenerateKey768(); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// KEMKeyFromSeed rebuilds a session key pair (32 bytes classic, 96 bytes hybrid).
func KEMKeyFromSeed(seed []byte) (*KEMKey, error) {
	if len(seed) != 32 && len(seed) != 96 {
		return nil, errors.New("oacrypto: kem seed must be 32 or 96 bytes")
	}
	x, err := ecdh.X25519().NewPrivateKey(seed[:32])
	if err != nil {
		return nil, err
	}
	k := &KEMKey{x: x}
	if len(seed) == 96 {
		if k.ml, err = mlkem.NewDecapsulationKey768(seed[32:]); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// Seed is what to keep secret to rebuild this key pair.
func (k *KEMKey) Seed() []byte {
	out := append([]byte{}, k.x.Bytes()...)
	if k.ml != nil {
		out = append(out, k.ml.Bytes()...)
	}
	return out
}

// Hybrid tells whether this key pair has the ML-KEM-768 half.
func (k *KEMKey) Hybrid() bool { return k.ml != nil }

// Public is the published session key: X25519 (32 bytes), then ML-KEM-768 (1,184 bytes) when hybrid.
func (k *KEMKey) Public() PublicKEM {
	p := PublicKEM{Alg: KEMClassic, x: k.x.PublicKey()}
	if k.ml != nil {
		p.Alg, p.ml = KEMHybrid, k.ml.EncapsulationKey()
	}
	return p
}

// PublicKEM is a party's published session key.
type PublicKEM struct {
	Alg string
	x   *ecdh.PublicKey
	ml  *mlkem.EncapsulationKey768
}

// Hybrid tells whether this session key has the ML-KEM-768 half.
func (p PublicKEM) Hybrid() bool { return p.ml != nil }

// Encode is the key's base64url form.
func (p PublicKEM) Encode() string {
	raw := append([]byte{}, p.x.Bytes()...)
	if p.ml != nil {
		raw = append(raw, p.ml.Bytes()...)
	}
	return b64.EncodeToString(raw)
}

// ParsePublicKEM reads a published session key.
func ParsePublicKEM(alg, pub string) (PublicKEM, error) {
	raw, err := b64.DecodeString(pub)
	if err != nil {
		return PublicKEM{}, fmt.Errorf("oacrypto: kem key: %w", err)
	}
	if len(raw) < 32 {
		return PublicKEM{}, errors.New("oacrypto: kem key too short")
	}
	x, err := ecdh.X25519().NewPublicKey(raw[:32])
	if err != nil {
		return PublicKEM{}, err
	}
	switch alg {
	case KEMClassic:
		if len(raw) != 32 {
			return PublicKEM{}, errors.New("oacrypto: x25519 key must be 32 bytes")
		}
		return PublicKEM{Alg: alg, x: x}, nil
	case KEMHybrid:
		ml, err := mlkem.NewEncapsulationKey768(raw[32:])
		if err != nil {
			return PublicKEM{}, fmt.Errorf("oacrypto: ml-kem key: %w", err)
		}
		return PublicKEM{Alg: alg, x: x, ml: ml}, nil
	}
	return PublicKEM{}, fmt.Errorf("oacrypto: unknown kem alg %q", alg)
}

// Ed25519 is the identity's Ed25519 half: the key the standard road signs with (RFC 9421, JWS; decision 0257).
func (id *Identity) Ed25519() ed25519.PrivateKey { return id.ed }

// Ed25519 is the published key's Ed25519 half.
func (p PublicIdentity) Ed25519() ed25519.PublicKey { return p.ed }

// JWK is a public key as RFC 7517 publishes it.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
}

// JWK is the Ed25519 half as an OKP JWK (RFC 8037), its kid the RFC 7638 thumbprint, as Web Bot Auth names keys.
func (p PublicIdentity) JWK() JWK {
	x := b64.EncodeToString(p.ed)
	return JWK{Kty: "OKP", Crv: "Ed25519", X: x, Kid: Thumbprint(x), Use: "sig", Alg: "EdDSA"}
}

// Thumbprint is the RFC 7638 thumbprint of an Ed25519 OKP key given its base64url x.
func Thumbprint(x string) string {
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return b64.EncodeToString(sum[:])
}

// ParseJWK reads an OKP Ed25519 JWK and checks its kid is its thumbprint.
func ParseJWK(k JWK) (ed25519.PublicKey, error) {
	if k.Kty != "OKP" || k.Crv != "Ed25519" {
		return nil, errors.New("oacrypto: not an Ed25519 key")
	}
	raw, err := b64.DecodeString(k.X)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("oacrypto: bad Ed25519 key")
	}
	if k.Kid != "" && k.Kid != Thumbprint(k.X) {
		return nil, errors.New("oacrypto: kid is not the key's thumbprint")
	}
	return ed25519.PublicKey(raw), nil
}
