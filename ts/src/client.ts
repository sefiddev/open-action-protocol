// An Open Action agent in TypeScript (spec §3.1, two ways): a business uses it to call another party's endpoint, for
// example a shop telling its assistant that a payment went through. Discovery with pinning, the hybrid handshake,
// sealed calls, MCP's per-request _meta. Same wire as the Go client.
import { signRequest, SIG_PROFILE } from "./sig.ts";
import { Identity, needHybrid, openSession, PublicIdentity, Session, type OpenAnswer, type PQ } from "./crypto.ts";
import { safeFetch } from "./fetch.ts";
import { EXTENSION, MCP_VERSION, META_CLIENT_CAPABILITIES, META_CLIENT_INFO, META_PROTOCOL_VERSION, SEALED_TYPE, hybridKeys, verifyDocument, type CallResult, type DiscoveryDoc } from "./protocol.ts";

export interface Pins {
  get(site: string): Promise<{ alg: string; pub: string } | null> | { alg: string; pub: string } | null;
  set(site: string, key: { alg: string; pub: string }): Promise<void> | void;
}

export class MemoryPins implements Pins {
  private m = new Map<string, { alg: string; pub: string }>();
  get(site: string) {
    return this.m.get(site) ?? null;
  }
  set(site: string, key: { alg: string; pub: string }) {
    if (!this.m.has(site)) this.m.set(site, key);
  }
}

export class RpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(`open action: ${code} ${message}`);
  }
}

interface Site {
  url: string;
  doc: DiscoveryDoc;
  endpoint: URL;
  at: number;
}

export interface ClientOptions {
  identity: Identity;
  agentURL: string; // this party's own discovery document, which the other side pins
  pq?: PQ;
  pins: Pins;
  fetch?: typeof fetch;
  clientName?: string;
  /** "" (default): the standard road (RFC 9421 over TLS, decision 0257) when the business offers it, else the sealed
   *  session; "sealed" keeps the sealed session. */
  road?: "" | "sealed";
}

const MCP_METHODS = new Set(["server/discover", "tools/list", "tools/call", "resources/list", "resources/read"]);

export class OpenActionClient {
  private sites = new Map<string, Site>();
  private sessions = new Map<string, Session>();
  /** §4.8: each site's session ticket, when it gave one */
  private tickets = new Map<string, string>();
  private id = 0;
  private readonly f: typeof fetch;

  constructor(private readonly o: ClientOptions) {
    this.f = o.fetch ?? fetch;
  }

  /** Reads and checks a party's document (pinned key on later contacts); kept for an hour. */
  async discover(docURL: string): Promise<Site> {
    const hit = this.sites.get(docURL);
    if (hit && Date.now() - hit.at < 3_600_000) return hit;
    const r = await safeFetch(this.f, docURL); // §3.2: https, no redirect, no special-use address, a size cap
    if (!r.ok) throw new Error(`open action: discovery HTTP ${r.status}`);
    const text = r.text;
    const pin = await this.o.pins.get(docURL);
    let doc: DiscoveryDoc;
    try {
      doc = verifyDocument(text, pin ? PublicIdentity.parse(pin.alg, pin.pub) : undefined);
    } catch (e) {
      if (pin) throw new Error("open action: the party's key changed; confirm it");
      throw e;
    }
    if (!doc.endpoint) throw new Error("open action: the document has no endpoint");
    const k = doc.keys.sign[0]!;
    // first contact pins the key; a key change the pinned key vouched for (§3.3) moves the pin to the new key
    if (!pin || pin.alg !== k.alg || pin.pub !== k.pub) await this.o.pins.set(docURL, { alg: k.alg, pub: k.pub });
    if (hit && hit.doc.sig !== doc.sig) this.sessions.delete(docURL);
    const site = { url: docURL, doc, endpoint: new URL(doc.endpoint), at: Date.now() };
    this.sites.set(docURL, site);
    return site;
  }

  private request(method: string, params: Record<string, unknown>): string {
    if (MCP_METHODS.has(method)) {
      const meta = (params._meta ?? {}) as Record<string, unknown>;
      params = {
        ...params,
        _meta: {
          ...meta,
          [META_PROTOCOL_VERSION]: MCP_VERSION,
          [META_CLIENT_CAPABILITIES]: { extensions: { [EXTENSION]: { version: "1" } } },
          [META_CLIENT_INFO]: { name: this.o.clientName ?? "open-action-ts", version: "1" },
        },
      };
    }
    return JSON.stringify({ jsonrpc: "2.0", id: ++this.id, method, params });
  }

  private static decode(text: string): unknown {
    const r = JSON.parse(text) as { result?: unknown; error?: { code: number; message: string } };
    if (r.error) throw new RpcError(r.error.code, r.error.message);
    return r.result;
  }

  private async plain(site: Site, method: string, params: Record<string, unknown>): Promise<unknown> {
    const handshake = method === "oa/session.open" || method === "dcp/hello";
    const headers: Record<string, string> = { "content-type": "application/json", "mcp-protocol-version": MCP_VERSION, "mcp-method": method };
    if (handshake) headers["oa-tickets"] = "1"; // §4.8: this client carries its session, so the business keeps none
    const r = await this.f(site.endpoint, { method: "POST", body: this.request(method, params), headers, signal: AbortSignal.timeout(15_000) });
    if (handshake) this.tickets.set(site.url, r.headers.get("oa-ticket") ?? "");
    return OpenActionClient.decode(await r.text());
  }

  private async session(site: Site, fresh: boolean): Promise<Session> {
    const have = this.sessions.get(site.url);
    if (have && !fresh && have.expires - Date.now() / 1000 > 300) return have;
    const hybrid = needHybrid(this.o.pq ?? "preferred", this.o.identity.hybrid, site.doc.pq, hybridKeys(site.doc));
    const kem = (site.doc.keys.kem ?? []).find((k) => !hybrid || k.alg === "x25519+mlkem768");
    if (!kem) throw new Error("open action: no usable session key");
    const open = openSession(this.o.identity, this.o.agentURL, kem.kid, kem, hybrid);
    let ans: OpenAnswer;
    try {
      ans = (await this.plain(site, "oa/session.open", open.request as Record<string, unknown>)) as OpenAnswer;
    } catch (e) {
      this.sites.delete(site.url); // the document may be old (a key rotated); the next call reads it again
      throw e;
    }
    const k = site.doc.keys.sign[0]!;
    const sess = open.finish(ans, PublicIdentity.parse(k.alg, k.pub));
    this.sessions.set(site.url, sess);
    return sess;
  }

  /** Calls a tool on the party's endpoint over a sealed session (opened, or opened again once if the other side forgot it). */
  async call(docURL: string, tool: string, args: Record<string, unknown>, meta: Record<string, unknown> = {}): Promise<CallResult> {
    const site = await this.discover(docURL);
    const body = this.request("tools/call", { name: tool, arguments: args, _meta: meta });
    if (this.o.road !== "sealed" && site.doc.signatures === SIG_PROFILE) {
      const h = await signRequest("POST", site.endpoint, body, this.o.identity, this.o.agentURL, { "content-type": "application/json", "mcp-protocol-version": MCP_VERSION, "mcp-method": "tools/call" });
      const r = await this.f(site.endpoint, { method: "POST", body, headers: h, signal: AbortSignal.timeout(20_000) });
      return OpenActionClient.decode(await r.text()) as CallResult;
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      const sess = await this.session(site, attempt > 0);
      const path = site.endpoint.pathname;
      const m = sess.seal("POST", path, body);
      const sh: Record<string, string> = { "content-type": SEALED_TYPE, "mcp-protocol-version": MCP_VERSION, "oa-session": m.session, "oa-nonce": m.nonce, "oa-time": String(m.time) };
      const tk = this.tickets.get(site.url);
      if (tk) sh["oa-ticket"] = tk;
      const r = await this.f(site.endpoint, { method: "POST", body: m.body, headers: sh, signal: AbortSignal.timeout(20_000) });
      const raw = new Uint8Array(await r.arrayBuffer());
      if (r.headers.get("content-type") !== SEALED_TYPE) {
        try {
          return OpenActionClient.decode(new TextDecoder().decode(raw)) as CallResult;
        } catch (e) {
          if (e instanceof RpcError && e.code === -32011 && attempt === 0) continue;
          throw e;
        }
      }
      const text = await sess.open("POST", path, { session: r.headers.get("oa-session") ?? "", nonce: r.headers.get("oa-nonce") ?? "", time: Number(r.headers.get("oa-time")), body: raw }, null);
      return OpenActionClient.decode(text) as CallResult;
    }
    throw new Error("open action: session refused twice");
  }
}
