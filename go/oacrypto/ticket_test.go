package oacrypto

import (
	"testing"
	"time"
)

// §4.8: a ticket opens for a day after its hour, older ones and other kinds do not; a reference opens only for its
// agent; a ticket past its session's expiry does not open
func TestTicketHours(t *testing.T) {
	keys := &MemoryTicketKeys{}
	tk := &Tickets{Keys: keys}
	now := time.Date(2026, 12, 12, 23, 59, 0, 0, time.UTC)
	st := Stored{ID: "sid", Expires: now.Add(20 * time.Hour).Unix(), Send: "c2VuZA", Recv: "cmVjdg"}
	s, err := tk.SealTicket(st, "https://agent.example", now)
	if err != nil {
		t.Fatal(err)
	}
	if got, a, err := tk.OpenTicket(s, now.Add(2*time.Minute)); err != nil || got != st || a != "https://agent.example" {
		t.Fatalf("the next hour must open the last hour's ticket: %v %+v %q", err, got, a)
	}
	if _, _, err := tk.OpenTicket(s, now.Add(26*time.Hour)); err == nil {
		t.Fatal("a ticket older than a day must not open")
	}
	if _, _, err := (&Tickets{Keys: keys}).OpenTicket(s, now); err != nil {
		t.Fatal("another instance sharing the key store must open it")
	}
	if _, _, err := (&Tickets{Keys: &MemoryTicketKeys{}}).OpenTicket(s, now); err == nil {
		t.Fatal("a business with other keys must not open it")
	}
	if _, err := tk.OpenRef(s, "https://agent.example", now); err == nil {
		t.Fatal("a ticket is not a reference")
	}
	short := Stored{ID: "sid", Expires: now.Add(time.Minute).Unix()}
	s2, _ := tk.SealTicket(short, "a", now)
	if _, _, err := tk.OpenTicket(s2, now.Add(2*time.Minute)); err == nil {
		t.Fatal("a ticket past its session's expiry must not open")
	}
	r, _ := tk.SealRef("agent-a", []byte(`{"phone":"1"}`), now.Add(5*time.Minute).Unix(), now)
	if b, err := tk.OpenRef(r, "agent-a", now); err != nil || string(b) != `{"phone":"1"}` {
		t.Fatalf("reference: %v %s", err, b)
	}
	if _, err := tk.OpenRef(r, "agent-b", now); err == nil {
		t.Fatal("a reference must open only for its agent")
	}
}

// §4.8 forward secrecy: once the store has erased an hour's key, nothing the business still holds opens that hour's
// tickets, though the ticket's session would still be in date; a fresh Tickets (a restart) cannot open it either
func TestTicketKeysErasedCloseOldTickets(t *testing.T) {
	keys := &MemoryTicketKeys{}
	tk := &Tickets{Keys: keys}
	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	old, err := tk.SealTicket(Stored{ID: "sid", Expires: start.Add(400 * time.Hour).Unix()}, "a", start)
	if err != nil {
		t.Fatal(err)
	}
	// the store moves on: a key made TicketKeyHours later erases the first hour's
	later := start.Add(TicketKeyHours * time.Hour)
	if _, err := keys.Get(TicketHour(later), true); err != nil {
		t.Fatal(err)
	}
	if k, _ := keys.Get(TicketHour(start), false); k != nil {
		t.Fatal("the store must have erased a key older than TicketKeyHours")
	}
	fresh := &Tickets{Keys: keys}
	if _, _, err := fresh.OpenTicket(old, start.Add(time.Hour)); err == nil {
		t.Fatal("a ticket whose hour key is erased must not open")
	}
	// the old derived form is no longer opened at all
	if _, _, err := tk.OpenTicket("t1.20434.AAAA", start); err == nil {
		t.Fatal("a t1 ticket must not open")
	}
}

// a ticket from the future (a clock ahead, or a forged hour) is refused, and one with a hour that has no key is not
// given a new key
func TestTicketFutureAndUnknownHour(t *testing.T) {
	keys := &MemoryTicketKeys{}
	tk := &Tickets{Keys: keys}
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	s, _ := tk.SealTicket(Stored{ID: "sid", Expires: now.Add(30 * time.Hour).Unix()}, "a", now.Add(2*time.Hour))
	if _, _, err := tk.OpenTicket(s, now); err == nil {
		t.Fatal("a ticket sealed in a later hour must not open")
	}
	if _, _, err := tk.OpenTicket("t2.483000.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", now); err == nil {
		t.Fatal("an hour with no key must not open")
	}
	if k, _ := keys.Get(483000, false); k != nil {
		t.Fatal("opening must never create a key")
	}
}

func BenchmarkOpenTicket(b *testing.B) {
	tk := &Tickets{Keys: &MemoryTicketKeys{}}
	now := time.Now()
	s, _ := tk.SealTicket(Stored{ID: "sid", Expires: now.Add(time.Hour).Unix(), Send: "c2VuZA", Recv: "cmVjdg"}, "https://agent.example", now)
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := tk.OpenTicket(s, now); err != nil {
			b.Fatal(err)
		}
	}
}
