// §4.8 tickets under random hourly keys: another instance with the same store opens them, a store without the key
// does not, and once the hour's key is erased nothing opens that hour's tickets (forward secrecy).
import { expect, test } from "bun:test";
import { MemoryTicketKeys, TICKET_KEY_HOURS, Tickets } from "../src/crypto.ts";

const st = { id: "sid", expires: 0, send: "c2VuZA", recv: "cmVjdg" };

test("tickets open on any instance sharing the key store, never elsewhere", async () => {
  const now = Date.UTC(2026, 11, 12, 23, 59) / 1000;
  const keys = new MemoryTicketKeys();
  const a = new Tickets(keys);
  const s = await a.sealTicket({ ...st, expires: now + 20 * 3600 }, "https://agent.example", now);
  expect(s.startsWith("t2.")).toBe(true);
  expect((await new Tickets(keys).openTicket(s, now + 120))?.agent).toBe("https://agent.example");
  expect(await new Tickets(new MemoryTicketKeys()).openTicket(s, now)).toBeNull();
  expect(await a.openTicket(s, now + 26 * 3600)).toBeNull();
  expect(await a.openTicket("t1.20434.AAAA", now)).toBeNull();
  const r = await a.sealRef("agent-a", '{"phone":"1"}', now + 300, now);
  expect(await a.openRef(r, "agent-a", now)).toBe('{"phone":"1"}');
  expect(await a.openRef(r, "agent-b", now)).toBeNull();
});

test("an erased hour key closes that hour's tickets for good", async () => {
  const start = Date.UTC(2026, 11, 12, 10) / 1000;
  const keys = new MemoryTicketKeys();
  const s = await new Tickets(keys).sealTicket({ ...st, expires: start + 400 * 3600 }, "a", start);
  keys.get(Math.floor(start / 3600) + TICKET_KEY_HOURS, true); // the store moves on two days
  expect(keys.get(Math.floor(start / 3600), false)).toBeNull();
  expect(await new Tickets(keys).openTicket(s, start + 3600)).toBeNull();
});
