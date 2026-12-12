// Package oa is DCP 1.0 (spec/dcp-1.0.md; published as the Open Action draft) over MCP 2026-07-28: the discovery document, the tool
// meta, the result envelope, cache policy, the change feed, notices, and a server and a client that speak it,
// sealed with the post-quantum-first sessions of package oacrypto.
package oa

import (
	"encoding/json"
	"strings"
	"time"
)

// Version names.
const (
	Extension       = "io.github.sefiddev/open-action"
	CommerceProfile = "io.github.sefiddev/open-action-commerce"
	MCPVersion      = "2026-07-28"
	MetaIdentity    = "io.github.sefiddev/open-action-identity"
	MetaGuest       = "io.github.sefiddev/open-action-guest"
)

// Status of a result (spec §6.1).
const (
	StatusDone    = "done"
	StatusNeeds   = "needs"
	StatusRefused = "refused"
)

// Standard reason codes (spec §6.2); the list only grows.
const (
	ReasonSignin      = "signin"
	ReasonScope       = "scope" // the person has not allowed this kind of step for this agent (§9.4)
	ReasonConfirm     = "confirm"
	ReasonChoice      = "choice"
	ReasonLimited     = "limited"
	ReasonUnavailable = "unavailable"
	ReasonInvalid     = "invalid"
	ReasonBusy        = "busy"
	ReasonConflict    = "conflict"
	ReasonRefused     = "refused"
)

// Cache modes (spec §7.2).
const (
	CacheNone         = "none"
	CacheTTL          = "ttl"
	CacheUntilChanged = "until-changed"
)

// Cache ceilings (spec §7.3).
const (
	MaxTTL          = 7 * 24 * time.Hour
	RecheckChanged  = 24 * time.Hour
	MaxIdentityLife = 300 * time.Second
)

// ToolMeta is _meta["io.github.sefiddev/open-action"] on a tool (spec §5).
type ToolMeta struct {
	When    string `json:"when,omitempty"`
	Confirm string `json:"confirm,omitempty"` // "none" or "yes"
	Signin  string `json:"signin,omitempty"`  // "no" or "yes"
	Public  bool   `json:"public,omitempty"`
	Read    bool   `json:"read,omitempty"` // only reads; its result may be cached
	Out     string `json:"out,omitempty"`
	Lang    string `json:"lang,omitempty"`
	// Key is "required" for a tool that places an order, makes a payment link or changes an address: it is called
	// only with an idempotency key (§13.2)
	Key string `json:"key,omitempty"`
	// Scope is what the person must have allowed the agent for this tool (§9.4): "orders.read", "cart", "addresses",
	// "checkout", or the business's own; identity claims without a scope list allow everything (v1)
	Scope string `json:"scope,omitempty"`
	// MaxAge asks for a sign-in younger than this many seconds for a step worth more (§9.4); 0 for any
	MaxAge int `json:"maxAge,omitempty"`
}

// Reason says why a result is not plainly done, in the business's own words.
type Reason struct {
	Code       string `json:"code"`
	Text       string `json:"text,omitempty"`
	Lang       string `json:"lang,omitempty"`
	Field      string `json:"field,omitempty"`
	RetryAfter int    `json:"retryAfter,omitempty"`
	// Continue is a page of the business where the person can finish what the agent could not (§6.1), https
	Continue string `json:"continue,omitempty"`
	// Severity says whose move it is (§6.1): "recoverable" (the agent's), "requires_buyer_input",
	// "requires_buyer_review" (the person's), or "unrecoverable" (this try is over)
	Severity string `json:"severity,omitempty"`
}

// Cache is the cache policy of a result or a resource.
type Cache struct {
	Mode    string `json:"mode"`
	TTL     int    `json:"ttl,omitempty"` // seconds
	Version string `json:"version,omitempty"`
	Scope   string `json:"scope,omitempty"` // "public" or "private"
}

// Envelope is a tool's structuredContent (spec §6.1).
type Envelope struct {
	OA          string          `json:"oa"`
	Status      string          `json:"status"`
	Type        string          `json:"type,omitempty"`
	Data        json.RawMessage `json:"data,omitempty"`
	Reason      *Reason         `json:"reason,omitempty"`
	Cache       *Cache          `json:"cache,omitempty"`
	NotModified bool            `json:"notModified,omitempty"`
}

func raw(v any) json.RawMessage {
	if v == nil {
		return nil
	}
	if r, ok := v.(json.RawMessage); ok {
		return r
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// Done is a plain success.
func Done(typ string, data any) *Envelope {
	return &Envelope{OA: "1", Status: StatusDone, Type: typ, Data: raw(data)}
}

// Limited is done in part: data says how much.
func Limited(typ string, data any, text string) *Envelope {
	e := Done(typ, data)
	e.Reason = &Reason{Code: ReasonLimited, Text: text}
	return e
}

// Needs says something comes first (signin, confirm or choice); nothing was done.
func Needs(code, text string, data any) *Envelope {
	return &Envelope{OA: "1", Status: StatusNeeds, Data: raw(data), Reason: &Reason{Code: code, Text: text}}
}

// Refused says it will not be done as asked, and why.
func Refused(code, text string) *Envelope {
	return &Envelope{OA: "1", Status: StatusRefused, Reason: &Reason{Code: code, Text: text}}
}

// NotModified answers an ifVersion re-check whose item did not change.
func NotModified() *Envelope { return &Envelope{OA: "1", Status: StatusDone, NotModified: true} }

// WithCache sets the cache policy.
func (e *Envelope) WithCache(c Cache) *Envelope {
	e.Cache = &c
	return e
}

// Lang sets the reason's language.
func (e *Envelope) Lang(lang string) *Envelope {
	if e.Reason != nil {
		e.Reason.Lang = lang
	}
	return e
}

// Text is the plain text MCP clients see (MCP asks a tool with structuredContent to give the same JSON as text):
// the reason in the business's words, then the data as JSON.
func (e *Envelope) Text() string {
	if e.NotModified {
		return "not modified"
	}
	var parts []string
	if e.Reason != nil && e.Reason.Text != "" {
		parts = append(parts, e.Reason.Text)
	}
	if len(e.Data) > 0 && e.Status == StatusDone {
		parts = append(parts, string(e.Data))
	}
	if len(parts) == 0 {
		return e.Status
	}
	return strings.Join(parts, "\n")
}

// Clamp applies the ceilings of spec §7.3 to a policy a business sent: how long the agent may keep the item
// before asking again. Zero means do not keep it.
func (c *Cache) Clamp() time.Duration {
	if c == nil {
		return 0
	}
	switch c.Mode {
	case CacheTTL:
		d := time.Duration(c.TTL) * time.Second
		if d <= 0 {
			return 0
		}
		return min(d, MaxTTL)
	case CacheUntilChanged:
		return RecheckChanged
	}
	return 0
}
