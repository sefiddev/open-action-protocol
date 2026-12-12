// §3.4 (decision 0256): what an agent can carry out comes from its own signed document.
import { expect, test } from "bun:test";
import { Identity, KEMKey, MemoryTicketKeys } from "../src/crypto.ts";
import { OpenActionServer } from "../src/protocol.ts";

test("agentCan follows the agent's interventions", async () => {
  const id = Identity.generate(false);
  const s = new OpenActionServer({
    name: "shop", endpoint: "https://shop.example/oa", host: "shop.example", pq: "preferred",
    identity: Identity.generate(true), signKid: "s1", kems: { k1: KEMKey.generate(true) },
    agents: (url: string) => (url === "https://agent.example/doc" ? { sign: id.public(), pq: "none", hybrid: false, interventions: ["form", "quote"] } : null),
    sessions: { get: async () => null, put: async () => {} }, replay: { seen: async () => false },
    tools: [], ticketKeys: new MemoryTicketKeys(),
  } as never);
  expect(await s.agentCan("https://agent.example/doc", "quote")).toBe(true);
  expect(await s.agentCan("https://agent.example/doc", "signin_code")).toBe(false);
  expect(await s.agentCan("", "quote")).toBe(false);
});
