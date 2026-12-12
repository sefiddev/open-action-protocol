package oacrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Session tickets and sealed references (spec §4.8, §4.7.1): a business that keeps nothing per agent.
//
// The session's own state (its id, its two keys, its agent, its expiry) travels with the agent, sealed with
// AES-256-GCM under the business's ticket key for the hour. Ticket keys are random, one per hour, and shared by the
// business's instances as one small record per hour (never one per agent); the store erases each key after
// TicketKeyHours. Once a key is gone, no secret the business still holds opens the tickets it sealed: recorded traffic
// stays closed even if the identity seed leaks later, which is the forward secrecy the hello (§13.1) is built for. TLS
// deployments rotate their ticket keys for the same reason (RFC 8446 §8.1, RFC 5077 §5.5). The same hour key seals a
// verified identity into the reference the business gives back for it.
//
// Until 2026-12-12 the key was derived from the identity seed for each day ("t1."); a leak of the seed would have
// opened every ticket ever sealed. Those tickets are no longer opened: their agents get CodeSessionUnknown once and
// shake hands again.
//
// Wire form: "t2.<hour>.<base64url(nonce ‖ ciphertext)>" for a ticket, "r2.<hour>.<…>" for a reference; <hour> is the
// number of hours since 1970-01-01 UTC. A key is taken for TicketAcceptHours after its hour (a session lives at most a
// day).

// ErrTicket is a ticket or reference that is not this business's, was changed, or is too old.
var ErrTicket = errors.New("oacrypto: ticket refused")

// TicketKeyHours is how long a store keeps a ticket key; TicketAcceptHours how old a ticket's hour may be.
const (
	TicketKeyHours    = 48
	TicketAcceptHours = 25
)

// TicketKeys holds a business's ticket keys: one random 32-byte key per hour, shared by all its instances. Get gives
// the key for an hour; with create it makes a random one when there is none, atomically (the first writer wins and
// every instance then reads that one), and it gives (nil, nil) when there is none and create is false. A store erases
// keys older than TicketKeyHours. Redis (SET NX with an expiry), a database row per hour or WordPress options (one
// add_option per hour) all fit.
type TicketKeys interface {
	Get(hour int64, create bool) ([]byte, error)
}

// MemoryTicketKeys keeps the keys in this process: for one instance (a restart drops them, and agents shake hands
// again once). Several instances share a TicketKeys of their own.
type MemoryTicketKeys struct {
	mu   sync.Mutex
	keys map[int64][]byte
}

func (m *MemoryTicketKeys) Get(hour int64, create bool) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.keys == nil {
		m.keys = map[int64][]byte{}
	}
	if k := m.keys[hour]; k != nil {
		return k, nil
	}
	if !create {
		return nil, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	m.keys[hour] = k
	for h := range m.keys { // erase what has aged out
		if h <= hour-TicketKeyHours {
			delete(m.keys, h)
		}
	}
	return k, nil
}

// TicketHour is the hour a time falls in.
func TicketHour(t time.Time) int64 { return t.UTC().Unix() / 3600 }

type ticketBody struct {
	Agent   string `json:"agent"`
	Expires int64  `json:"exp"`
	ID      string `json:"id,omitempty"`
	Recv    string `json:"recv,omitempty"`
	Send    string `json:"send,omitempty"`
	Claims  string `json:"claims,omitempty"` // a reference: the identity's exact bytes
}

// Tickets seals and opens a business's tickets and references. It keeps the ciphers of the hours it used lately, so a
// busy server reads its key store once an hour, not once a request; a key the store no longer has is dropped here too.
type Tickets struct {
	Keys TicketKeys
	mu   sync.Mutex
	aead map[int64]cipher.AEAD
}

func (t *Tickets) cipher(hour int64, create bool) (cipher.AEAD, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if a := t.aead[hour]; a != nil {
		return a, nil
	}
	if t.Keys == nil {
		return nil, ErrTicket
	}
	k, err := t.Keys.Get(hour, create)
	if err != nil || len(k) != 32 {
		return nil, ErrTicket
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if t.aead == nil {
		t.aead = map[int64]cipher.AEAD{}
	}
	t.aead[hour] = a
	for h := range t.aead { // what the store has erased is erased here too
		if h <= hour-TicketKeyHours {
			delete(t.aead, h)
		}
	}
	return a, nil
}

func (t *Tickets) seal(kind string, b ticketBody, now time.Time) (string, error) {
	hour := TicketHour(now)
	a, err := t.cipher(hour, true)
	if err != nil {
		return "", err
	}
	plain, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	h := strconv.FormatInt(hour, 10)
	return kind + "." + h + "." + b64.EncodeToString(a.Seal(nonce, nonce, plain, []byte("dcp1 "+kind+"\n"+h))), nil
}

func (t *Tickets) open(kind, s string, now time.Time) (ticketBody, error) {
	var b ticketBody
	parts := strings.SplitN(s, ".", 3)
	if len(parts) != 3 || parts[0] != kind || len(s) > 4096 {
		return b, ErrTicket
	}
	hour, err := strconv.ParseInt(parts[1], 10, 64)
	if now := TicketHour(now); err != nil || hour > now || hour < now-TicketAcceptHours {
		return b, ErrTicket
	}
	a, err := t.cipher(hour, false)
	if err != nil {
		return b, ErrTicket
	}
	raw, err := b64.DecodeString(parts[2])
	if err != nil || len(raw) < a.NonceSize()+a.Overhead() {
		return b, ErrTicket
	}
	plain, err := a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], []byte("dcp1 "+kind+"\n"+parts[1]))
	if err != nil || json.Unmarshal(plain, &b) != nil || b.Expires <= now.Unix() {
		return b, ErrTicket
	}
	return b, nil
}

// SealTicket is the session's state for its agent to carry.
func (t *Tickets) SealTicket(st Stored, agent string, now time.Time) (string, error) {
	return t.seal("t2", ticketBody{Agent: agent, Expires: st.Expires, ID: st.ID, Recv: st.Recv, Send: st.Send}, now)
}

// OpenTicket gives back a ticket's session and agent.
func (t *Tickets) OpenTicket(s string, now time.Time) (Stored, string, error) {
	b, err := t.open("t2", s, now)
	if err != nil || b.ID == "" {
		return Stored{}, "", ErrTicket
	}
	return Stored{ID: b.ID, Expires: b.Expires, Send: b.Send, Recv: b.Recv}, b.Agent, nil
}

// SealRef is a verified identity (its exact bytes) sealed for the agent that presented it, until it expires.
func (t *Tickets) SealRef(agent string, claims []byte, exp int64, now time.Time) (string, error) {
	return t.seal("r2", ticketBody{Agent: agent, Expires: exp, Claims: string(claims)}, now)
}

// OpenRef gives back the identity a reference seals, when it was sealed for this agent.
func (t *Tickets) OpenRef(s, agent string, now time.Time) ([]byte, error) {
	b, err := t.open("r2", s, now)
	if err != nil || b.Agent != agent || b.Claims == "" {
		return nil, ErrTicket
	}
	return []byte(b.Claims), nil
}

// QuoteMAC is the business's own check on a quote it issued (spec §9.3): HMAC-SHA256 over the quote's canonical bytes
// with a key derived from the hour's ticket key, so it checks its quote later in a microsecond, with nothing kept and
// no post-quantum signature check. A quote lives at most 30 minutes, so this hour's key and the last one are tried.
func (t *Tickets) QuoteMAC(canonical []byte, now time.Time) (string, error) {
	return t.quoteMAC(canonical, TicketHour(now), true)
}

// CheckQuoteMAC says whether mac is this business's for canonical, made this hour or the last.
func (t *Tickets) CheckQuoteMAC(canonical []byte, mac string, now time.Time) bool {
	h := TicketHour(now)
	for _, hour := range []int64{h, h - 1} {
		if m, err := t.quoteMAC(canonical, hour, false); err == nil && hmac.Equal([]byte(m), []byte(mac)) {
			return true
		}
	}
	return false
}

func (t *Tickets) quoteMAC(canonical []byte, hour int64, create bool) (string, error) {
	if t.Keys == nil {
		return "", ErrTicket
	}
	k, err := t.Keys.Get(hour, create)
	if err != nil || len(k) != 32 {
		return "", ErrTicket
	}
	qk, err := hkdf.Key(sha256.New, k, nil, "dcp1 quote", 32)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, qk)
	m.Write(canonical)
	return strconv.FormatInt(hour, 10) + "." + b64.EncodeToString(m.Sum(nil)), nil
}
