package oa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/sefiddev/dcp/go/oacrypto"
)

// SignNotice signs a notice with the business's identity (spec §8.2, purpose notice).
func SignNotice(n Notice, id *oacrypto.Identity) ([]byte, error) {
	n.Sig = ""
	body, err := oacrypto.CanonicalOf(n)
	if err != nil {
		return nil, err
	}
	if n.Sig, err = id.Sign(oacrypto.PurposeNotice, body); err != nil {
		return nil, err
	}
	return json.Marshal(n)
}

// ErrNotice is a notice that does not hold. It costs nothing: a notice only ever leads to one read of the feed.
var ErrNotice = errors.New("open action: notice refused")

// VerifyNotice checks a signed notice against the business's pinned key.
func VerifyNotice(body []byte, business oacrypto.PublicIdentity) (*Notice, error) {
	var n Notice
	if err := json.Unmarshal(body, &n); err != nil {
		return nil, ErrNotice
	}
	signed, err := oacrypto.CanonicalWithout(body, "sig")
	if err != nil || business.Verify(oacrypto.PurposeNotice, signed, n.Sig) != nil {
		return nil, ErrNotice
	}
	return &n, nil
}

// Notifier sends change notices to agents, at most one per agent per second, coalesced (spec §8.2).
type Notifier struct {
	Site     string // this business's discovery URL
	Identity *oacrypto.Identity
	HTTP     *http.Client
	Every    time.Duration // default one second
	// Session gives the open session with the agent at a notices URL, when there is one: the notice then goes
	// sealed (about 150 bytes) instead of signed (about 4.5 KB with ML-DSA-65).
	Session func(noticesURL string) *oacrypto.Session
	// Signed sends notices on the standard road: RFC 9421 signed by this business (decision 0257)
	Signed bool

	mu      sync.Mutex
	pending map[string]*Notice // by the agent's notices URL
}

// Moved records that the feed moved to cursor, for an agent's notices URL.
func (n *Notifier) Moved(noticesURL, cursor string, count int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending == nil {
		n.pending = map[string]*Notice{}
	}
	p := n.pending[noticesURL]
	if p == nil {
		p = &Notice{Site: n.Site}
		n.pending[noticesURL] = p
	}
	p.Cursor, p.Count = cursor, p.Count+count
}

// Flush sends what is pending, one notice per agent, and gives how many were sent.
func (n *Notifier) Flush(ctx context.Context) int {
	n.mu.Lock()
	batch := n.pending
	n.pending = nil
	n.mu.Unlock()
	sent := 0
	hc := n.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	for to, notice := range batch {
		req, err := n.request(ctx, to, *notice)
		if err != nil {
			continue
		}
		resp, err := hc.Do(req)
		if err != nil {
			continue // the agent's cursor catches up at its next read; a lost notice never loses a change
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode < 300 {
			sent++
		}
	}
	return sent
}

func (n *Notifier) request(ctx context.Context, to string, notice Notice) (*http.Request, error) {
	if n.Signed {
		// the standard road (decision 0257): the notice signed with RFC 9421 as this business, over TLS
		body, _ := json.Marshal(notice)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		return req, SignRequest(req, n.Identity, n.Site)
	}
	if n.Session != nil {
		if sess := n.Session(to); sess != nil {
			body, _ := json.Marshal(notice)
			u, err := url.Parse(to)
			if err != nil {
				return nil, err
			}
			m, err := sess.Seal(http.MethodPost, u.Path, body, time.Now())
			if err == nil {
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(m.Body))
				if err != nil {
					return nil, err
				}
				req.Header.Set("Content-Type", SealedType)
				req.Header.Set("OA-Session", m.Session)
				req.Header.Set("OA-Nonce", m.Nonce)
				req.Header.Set("OA-Time", strconv.FormatInt(m.Time, 10))
				return req, nil
			}
		}
	}
	body, err := SignNotice(notice, n.Identity)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

// ReceiveNotice reads a notice that reached the agent's notices URL: sealed under one of the client's sessions,
// or signed by the business's pinned key. It gives the site to read the feed of.
func (c *Client) ReceiveNotice(r *http.Request, guard oacrypto.ReplayGuard) (*Notice, *Site, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	if err != nil {
		return nil, nil, ErrNotice
	}
	var n Notice
	if r.Header.Get("Signature-Input") != "" {
		signer, sigID, err := VerifyRequest(r.Context(), r, body, "", func(_ context.Context, site, _ string) (oacrypto.PublicIdentity, error) {
			key, ok := c.pin(site)
			if !ok {
				return oacrypto.PublicIdentity{}, ErrNotice
			}
			return key, nil
		}, c.now())
		if err != nil || json.Unmarshal(body, &n) != nil || n.Site != signer {
			return nil, nil, ErrNotice
		}
		if guard != nil && guard.Seen(signer, sigID, SigWindow) {
			return nil, nil, ErrNotice
		}
	} else if r.Header.Get("Content-Type") == SealedType {
		sid := r.Header.Get("OA-Session")
		c.mu.Lock()
		var sess *oacrypto.Session
		var siteURL string
		for u, s := range c.sessions {
			if s.ID == sid {
				sess, siteURL = s, u
			}
		}
		c.mu.Unlock()
		if sess == nil {
			return nil, nil, ErrNotice
		}
		t, _ := strconv.ParseInt(r.Header.Get("OA-Time"), 10, 64)
		plain, err := sess.Open(http.MethodPost, r.URL.Path, oacrypto.Sealed{Session: sid, Nonce: r.Header.Get("OA-Nonce"), Time: t, Body: body}, guard, c.now())
		if err != nil || json.Unmarshal(plain, &n) != nil || n.Site != siteURL {
			return nil, nil, ErrNotice
		}
	} else {
		if err := json.Unmarshal(body, &n); err != nil {
			return nil, nil, ErrNotice
		}
		key, ok := c.pin(n.Site)
		if !ok {
			return nil, nil, ErrNotice
		}
		got, err := VerifyNotice(body, key)
		if err != nil {
			return nil, nil, err
		}
		n = *got
	}
	c.mu.Lock()
	site := c.sites[n.Site]
	c.mu.Unlock()
	if site == nil {
		return nil, nil, ErrNotice
	}
	return &n, site, nil
}

func (c *Client) pin(site string) (oacrypto.PublicIdentity, bool) {
	if c.Pins != nil {
		return c.Pins.Pin(site)
	}
	return oacrypto.PublicIdentity{}, false
}

// Run flushes every Every until ctx ends.
func (n *Notifier) Run(ctx context.Context) {
	every := n.Every
	if every <= 0 {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.Flush(ctx)
		}
	}
}
