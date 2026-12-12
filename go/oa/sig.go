package oa

// The standard road (decision 0257): RFC 9421 HTTP Message Signatures with Ed25519 over TLS 1.3, the profile UCP and
// Web Bot Auth use, in place of DCP's own sealed session. Each request is verified on its own by the caller's public
// key, so a business keeps nothing per agent; a write carries an idempotency key (§13.2) and its signature is
// remembered for the replay window.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	httpsig "github.com/remitly-oss/httpsig-go"
	"github.com/sefiddev/dcp/go/oacrypto"
)

// SigProfile names the road in a discovery document's "signatures".
const SigProfile = "rfc9421"

// SigTag is the signature's tag parameter, so a DCP signature is never taken for another protocol's.
const SigTag = "dcp"

// HeaderSignatureAgent carries the caller's discovery URL, quoted as RFC 8941 asks (Web Bot Auth's header).
const HeaderSignatureAgent = "Signature-Agent"

// SigWindow is how long a signature is good for, and how long a write's signature is remembered.
const SigWindow = 60 * time.Second

// sigFields are what every DCP signature covers: the method, the host, the path, the body through Content-Digest
// (RFC 9530), and who signs.
var sigFields = httpsig.Fields("@method", "@authority", "@path", "content-digest", "signature-agent")

// SignRequest signs req (its body read and put back) as the party whose discovery document is at agentURL.
func SignRequest(req *http.Request, id *oacrypto.Identity, agentURL string) error {
	if id == nil || agentURL == "" {
		return errors.New("open action: signing needs an identity and the signer's discovery URL")
	}
	req.Header.Set(HeaderSignatureAgent, `"`+agentURL+`"`)
	pub := id.Public().JWK()
	return httpsig.Sign(req, httpsig.SigningProfile{
		Algorithm:       httpsig.Algo_ED25519,
		Fields:          sigFields,
		Metadata:        []httpsig.Metadata{httpsig.MetaCreated, httpsig.MetaExpires, httpsig.MetaKeyID, httpsig.MetaTag},
		ExpiresDuration: SigWindow,
	}, httpsig.SigningKey{Key: id.Ed25519(), MetaKeyID: pub.Kid, MetaTag: SigTag})
}

// SignerURL reads the Signature-Agent header: an https URL (http only for localhost), unquoted.
func SignerURL(h http.Header) (string, error) {
	v := strings.TrimSpace(h.Get(HeaderSignatureAgent))
	v = strings.TrimSuffix(strings.TrimPrefix(v, `"`), `"`)
	if !strings.HasPrefix(v, "https://") && !strings.HasPrefix(v, "http://localhost") && !strings.HasPrefix(v, "http://127.0.0.1") {
		return "", errors.New("open action: Signature-Agent must be an https URL")
	}
	return v, nil
}

// KeyLookup finds a signer's public key by its discovery URL and the signature's keyid.
type KeyLookup func(ctx context.Context, signer, keyID string) (oacrypto.PublicIdentity, error)

type keyFetcher struct {
	signer string
	lookup KeyLookup
}

func (k keyFetcher) FetchByKeyID(ctx context.Context, _ http.Header, keyID string) (httpsig.KeySpecer, error) {
	p, err := k.lookup(ctx, k.signer, keyID)
	if err != nil {
		return nil, err
	}
	if p.JWK().Kid != keyID {
		return nil, errors.New("open action: keyid is not the signer's key")
	}
	return httpsig.KeySpec{KeyID: keyID, Algo: httpsig.Algo_ED25519, PubKey: p.Ed25519()}, nil
}

func (k keyFetcher) Fetch(context.Context, http.Header, httpsig.MetadataProvider) (httpsig.KeySpecer, error) {
	return nil, errors.New("open action: a DCP signature names its key")
}

// VerifyRequest checks an RFC 9421 signature on a request whose body was already read; path is the public path when
// a proxy rewrote it. It gives the signer's discovery URL and a digest of the signature for replay records.
func VerifyRequest(ctx context.Context, r *http.Request, body []byte, path string, lookup KeyLookup, now time.Time) (signer, sigID string, err error) {
	signer, err = SignerURL(r.Header)
	if err != nil {
		return "", "", err
	}
	if !strings.Contains(r.Header.Get("Signature-Input"), `tag="`+SigTag+`"`) {
		return "", "", errors.New("open action: not a DCP signature")
	}
	_ = now // the library keeps its own clock (time.Now); the window is SigWindow
	rr := r.Clone(ctx)
	rr.Body = io.NopCloser(bytes.NewReader(body))
	if path != "" {
		rr.URL.Path = path
	}
	if rr.Host == "" {
		rr.Host = r.URL.Host
	}
	res, err := httpsig.Verify(rr, keyFetcher{signer: signer, lookup: lookup}, httpsig.VerifyProfile{
		SignatureLabel:       httpsig.DefaultSignatureLabel,
		AllowedAlgorithms:    []httpsig.Algorithm{httpsig.Algo_ED25519},
		RequiredFields:       sigFields,
		RequiredMetadata:     []httpsig.Metadata{httpsig.MetaCreated, httpsig.MetaExpires, httpsig.MetaKeyID, httpsig.MetaTag},
		DisallowedMetadata:   []httpsig.Metadata{httpsig.MetaAlgorithm},
		CreatedValidDuration: SigWindow,
		ExpiredSkew:          5 * time.Second,
	})
	if err != nil {
		return "", "", fmt.Errorf("open action: signature refused: %w", err)
	}
	if !res.Verified {
		return "", "", errors.New("open action: signature not verified")
	}
	sum := sha256.Sum256([]byte(r.Header.Get("Signature")))
	return signer, hex.EncodeToString(sum[:16]), nil
}
