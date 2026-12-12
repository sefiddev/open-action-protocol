// An Open Action business made with the TypeScript SDK, for the Go interop test (go test -tags interop ./oa).
// Prints its port, then serves until killed. The agent's key comes from OA_AGENT_PUB / OA_AGENT_ALG.
import { answer, done, Identity, KEMKey, limited, MemoryFeed, MemoryGuard, MemorySessions, needInput, OpenActionServer, PublicIdentity, refused, WELL_KNOWN } from "../ts/src/index.ts";

const feed = new MemoryFeed();
for (let i = 0; i < 5; i++) feed.put("product:1", "v" + i);
feed.put("kb:shipping", "v4");
let port = 0;
const server = () => srv;
const agentURL = "https://agent.example/.well-known/open-action.json";
const hybrid = process.env.OA_HYBRID !== "0";
let srv: OpenActionServer;
const http = Bun.serve({
  port: 0,
  fetch: (req) => (new URL(req.url).pathname === WELL_KNOWN ? server().discovery(req) : server().fetch(req)),
});
port = http.port!;
srv = new OpenActionServer({
  name: "TS shop", interventions: ["signin_code", "form", "quote", "continue"],
  endpoint: `http://127.0.0.1:${port}/oa`,
  host: `127.0.0.1:${port}`,
  identity: Identity.generate(hybrid),
  signKid: "s1",
  kems: { k1: KEMKey.generate(hybrid) },
  agents: (url) => (url === agentURL ? { sign: PublicIdentity.parse(process.env.OA_AGENT_ALG!, process.env.OA_AGENT_PUB!), pq: "preferred", hybrid: process.env.OA_AGENT_ALG === "ed25519+mldsa65" } : null),
  sessions: new MemorySessions(),
  replay: new MemoryGuard(),
  feed,
  knowledge: {
    list: async () => ({ resources: [{ uri: "kb://shipping", name: "Shipping", mimeType: "text/markdown" }] }),
    read: async (uri, ifVersion) => (uri !== "kb://shipping" ? null : ifVersion === "v4" ? { notModified: true } : { contents: [{ uri, mimeType: "text/markdown", text: "Sent in 2 days." }] }),
  },
  tools: [
    { name: "products.search", meta: { public: true, read: true }, handle: (c) => answer(done("product-list@1", { products: [{ id: "1", title: String(c.args.q) }] }, { mode: "ttl", ttl: 60, scope: "public" })) },
    { name: "cart.add", meta: { confirm: "none" }, handle: (c) => answer(Number(c.args.quantity) > 3 ? limited("cart@1", { rev: 2, who: c.identity?.phone ?? c.guest }, "3 added; more needs an inquiry.") : done("cart@1", { rev: 1, who: c.identity?.phone ?? c.guest })) },
    { name: "addresses.add", meta: { signin: "yes" }, handle: (c) => (c.inputs?.postcode ? answer(done("address-list@1", { addresses: [] })) : needInput("postcode", "Postcode?", { type: "object", properties: { postcode: { type: "string" } } })) },
    { name: "orders.list", meta: { signin: "yes" }, handle: () => answer(refused("refused", "No orders yet.")) },
    { name: "boom", meta: {}, handle: () => { throw new Error("db down"); } },
    // DCP 1.0's fast path (§13): a confirmed action (a receipt), and a call that asks the listening agent back (listen)
    // §9.3: the signed quote, and an order that is placed only while the quote's terms hold
    { name: "checkout.quote", meta: { signin: "yes", read: true, key: "required" }, handle: async (c) => answer(done("quote@1", await srv.sealQuote({ id: "q-" + String(c.args.addressId), currency: "IRR", lines: [{ productId: "1", title: "Shahnameh", quantity: 1, price: 900, total: 900 }], totals: [{ type: "subtotal", amount: 900 }, { type: "delivery", amount: 100 }, { type: "total", amount: 1000 }] }))) },
    {
      name: "checkout.start",
      meta: { signin: "yes", confirm: "yes", key: "required", scope: "checkout" },
      handle: async (c) => {
        if (c.args.quote !== undefined && !(await srv.openQuote(c.args.quote))) return answer(refused("totals_changed", "The price changed; here are the new terms."));
        return answer(done("order@1", { id: "o-" + String(c.args.addressId), status: "pending", links: [{ url: "https://shop.example/pay", label: "Pay", kind: "pay" }] }));
      },
    },
    {
      name: "ping.me",
      meta: {},
      handle: (c) => {
        void srv.tell(c.agent ?? "", "agent.hello", { from: "TS shop" }).then((r) => console.error("told:", JSON.stringify(r.structuredContent?.data)));
        return answer(done("", { asked: true }));
      },
    },
  ],
});
console.log(`PORT ${port}`);
