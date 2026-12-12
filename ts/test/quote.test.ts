// §9.3: a quote the TS business sealed is checked by the agent (signature) and by the business itself (MAC, expiry).
import { expect, test } from "bun:test";
import { Identity, KEMKey, MemoryTicketKeys } from "../src/crypto.ts";
import { OpenActionServer, verifyQuote } from "../src/protocol.ts";

function shop() {
  return new OpenActionServer({
    name: "shop", endpoint: "https://shop.example/oa", host: "shop.example", pq: "preferred",
    identity: Identity.generate(true), signKid: "s1", kems: { k1: KEMKey.generate(true) },
    agents: () => null, sessions: { get: async () => null, put: async () => {} }, replay: { seen: async () => false },
    tools: [], ticketKeys: new MemoryTicketKeys(),
  } as never);
}

test("signed quote", async () => {
  const s = shop();
  const q = await s.sealQuote({ id: "q1", currency: "IRR", totals: [{ type: "subtotal", amount: 900 }, { type: "total", amount: 900 }] });
  const doc = JSON.parse((s as unknown as { docText: string }).docText);
  expect(verifyQuote(doc, q).id).toBe("q1");
  expect(await s.openQuote(q)).not.toBeNull();
  const changed = { ...q, totals: [{ type: "subtotal", amount: 1 }, { type: "total", amount: 1 }] };
  expect(() => verifyQuote(doc, changed)).toThrow();
  expect(await s.openQuote(changed)).toBeNull();
  expect(await shop().openQuote(q)).toBeNull();
  const long = await s.sealQuote({ id: "q2", expires: new Date(Date.now() + 86400_000).toISOString() });
  expect(Date.parse(String(long.expires)) - Date.now()).toBeLessThanOrEqual(1800_000 + 1000);
});
