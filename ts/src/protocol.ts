// Open Action v1 over MCP 2026-07-28 (spec §3, §5 to §8): discovery, the envelope, identities, the change feed,
// notices, and a business endpoint as a fetch handler (Request → Response), so it mounts in Hono, Bun.serve or
// any runtime with the Fetch API. Same wire as the Go SDK's package oa.
import { sha256 } from "@noble/hashes/sha2.js";
import { canonicalOf, canonicalWithout, checkJSON } from "./canon.ts";
import { jwkOf, SIG_PROFILE, SIG_WINDOW_S, signJWS, TYP_IDENTITY, TYP_RECEIPT, verifyJWS, verifyRequest } from "./sig.ts";
import {
  acceptHello,
  acceptSession,
  b64,
  Identity,
  KEMKey,
  MAX_SKEW_S,
  needHybrid,
  OAError,
  PublicIdentity,
  type HelloRequest,
  type OpenRequest,
  type PQ,
  type ReplayGuard,
  Session,
  REPLAY_WINDOW_S,
  type StoredSession,
  Tickets,
  MemoryTicketKeys,
  type TicketKeys,
  unb64,
} from "./crypto.ts";

export const EXTENSION = "io.github.sefiddev/open-action";
export const COMMERCE = "io.github.sefiddev/open-action-commerce";
export const MCP_VERSION = "2026-07-28";
export const META_IDENTITY = "io.github.sefiddev/open-action-identity";
export const META_GUEST = "io.github.sefiddev/open-action-guest";
export const WELL_KNOWN = "/.well-known/open-action.json";
// DCP 1.0's fast path (spec §13), as the Go SDK's oa/fastpath.go: the hello, idempotency, pipelines, receipts, listen
export const EXTENSION_DCP = "io.github.sefiddev/dcp";
export const META_IDEMPOTENCY = "io.github.sefiddev/dcp-idempotency";
/** Marks a result given again for a key that already ran (§13.2), as HTTP's Idempotent-Replayed. */
export const META_REPLAYED = "io.github.sefiddev/dcp-replayed";
export const META_RECEIPT = "io.github.sefiddev/dcp-receipt";
export const IDEMPOTENCY_LIFE_S = 24 * 3600;
export const MAX_PIPELINE = 16;
export const MAX_LISTEN_S = 25;
export const SEALED_TYPE = "application/oa-sealed";
export const MAX_BODY = 1 << 20;
const MAX_IDENTITY_S = 300;

export const Code = { parse: -32700, invalidRequest: -32600, noMethod: -32601, invalidParams: -32602, internal: -32603, sessionNeeded: -32010, sessionUnknown: -32011, refused: -32012, headerMismatch: -32020, unsupportedVersion: -32022, identityUnknown: -32013, idempotencyConflict: -32014, earlyRefused: -32015, idempotencyRequired: -32016, tooMany: -32017 } as const;

// MCP's own _meta keys (2026-07-28, basic/versioning): every request of MCP's methods carries the first two
export const META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion";
export const META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities";
export const META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo";
export const META_SERVER_INFO = "io.modelcontextprotocol/serverInfo";
/** Older MCP revisions a plain client may still speak (initialize first, no per-request _meta); they reach only plain MCP. */
export const LEGACY_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"];
const MCP_METHODS = new Set(["server/discover", "tools/list", "tools/call", "resources/list", "resources/read"]);

// ---- envelope (spec §6)

export type Status = "done" | "needs" | "refused";
export interface Reason {
  code: string;
  text?: string;
  lang?: string;
  field?: string;
  retryAfter?: number;
  /** §7.1: a page of the business where the person can finish what the agent could not. */
  continue?: string;
  /** §7.1: whose move it is. */
  severity?: "recoverable" | "requires_buyer_input" | "requires_buyer_review" | "unrecoverable";
}
export interface CachePolicy {
  mode: "none" | "ttl" | "until-changed";
  ttl?: number;
  version?: string;
  scope?: "public" | "private";
}
export interface Envelope {
  oa: "1";
  status: Status;
  type?: string;
  data?: unknown;
  reason?: Reason;
  cache?: CachePolicy;
  notModified?: boolean;
}
export interface ToolMeta {
  when?: string;
  confirm?: "none" | "yes";
  signin?: "no" | "yes";
  public?: boolean;
  read?: boolean;
  out?: string;
  lang?: string;
  /** "required" for a tool that places an order, makes a payment link or changes an address: called only with an
   *  idempotency key (§13.2). */
  key?: "required";
  /** §9.4: what the person must have allowed the agent for this tool; claims without a scope list allow everything. */
  scope?: string;
  /** §9.4: a sign-in younger than this many seconds for a step worth more. */
  maxAge?: number;
}
export interface InputRequest {
  method: "elicitation/create";
  params: { mode: "form"; message: string; requestedSchema: unknown };
}
export interface CallResult {
  resultType?: "complete" | "input_required";
  _meta?: Record<string, unknown>;
  content?: { type: "text"; text: string }[];
  structuredContent?: Envelope;
  isError?: boolean;
  inputRequests?: Record<string, InputRequest>;
  requestState?: string;
}

export const done = (type: string, data: unknown, cache?: CachePolicy): Envelope => ({ oa: "1", status: "done", type, data, ...(cache ? { cache } : {}) });
export const limited = (type: string, data: unknown, text: string): Envelope => ({ oa: "1", status: "done", type, data, reason: { code: "limited", text } });
export const needs = (code: "signin" | "confirm" | "choice" | "scope", text: string, data?: unknown): Envelope => ({ oa: "1", status: "needs", reason: { code, text }, ...(data === undefined ? {} : { data }) });
export const refused = (code: string, text: string, extra: Partial<Reason> = {}): Envelope => ({ oa: "1", status: "refused", reason: { code, text, ...extra } });
export const notModified = (): Envelope => ({ oa: "1", status: "done", notModified: true });

/** The plain text MCP clients see (MCP asks a tool with structuredContent to give the same JSON as text). */
export function envelopeText(e: Envelope): string {
  if (e.notModified) return "not modified";
  const parts = [e.reason?.text, e.status === "done" && e.data !== undefined ? JSON.stringify(e.data) : undefined].filter(Boolean);
  return parts.length ? parts.join("\n") : e.status;
}
/** A tools/call result around an envelope, with the plain text MCP clients read. */
export function answer(e: Envelope): CallResult {
  return { resultType: "complete", content: [{ type: "text", text: envelopeText(e) }], structuredContent: e, ...(e.status === "refused" ? { isError: true } : {}) };
}
/** The missing-input answer: a flat form of only the missing fields (spec §6.3). */
export function needInput(key: string, message: string, schema: unknown): CallResult {
  return { resultType: "input_required", inputRequests: { [key]: { method: "elicitation/create", params: { mode: "form", message, requestedSchema: schema } } } };
}

// ---- discovery (spec §3)

export interface Key {
  kid: string;
  alg: string;
  pub: string;
}
export interface DiscoveryDoc {
  openAction: "1";
  name: string;
  endpoint?: string;
  mcp?: string[];
  pq: PQ;
  keys: { sign: Key[]; kem?: Key[] };
  notices?: string;
  profiles?: string[];
  /** §3.4: an agent's steps it can carry out with the person; a business's steps it may ask for. */
  interventions?: string[];
  issued: string;
  /** §3.3: the previous identity key vouching for the new first key, for at least 7 days after a key change. */
  rotation?: { fromAlg: string; from: string; sig: string };
  sig?: string;
  [extra: string]: unknown;
}

/** §9.3: the longest a quote is honoured. */
export const MAX_QUOTE_LIFE_S = 1800;

/** §9.3, the agent's check of a quote: the business's signature by its document's (pinned) key, and not expired. */
export function verifyQuote(doc: DiscoveryDoc, q: unknown): Record<string, unknown> {
  const k = doc.keys.sign[0];
  if (!k || !q || typeof q !== "object") throw new Error("dcp: quote refused");
  const { sig, ...rest } = q as Record<string, unknown>;
  PublicIdentity.parse(k.alg, k.pub).verify("quote", canonicalOf(rest), String(sig ?? ""));
  if (!(Date.parse(String(rest.expires ?? "")) > Date.now())) throw new Error("dcp: quote expired");
  return q as Record<string, unknown>;
}

/** §3.3: what the old key signs when it vouches for the new one. */
export function rotationBytes(from: { alg: string; pub: string }, to: { alg: string; pub: string }, issued: string): string {
  return canonicalOf({ fromAlg: from.alg, from: from.pub, toAlg: to.alg, to: to.pub, issued });
}

export function signDocument(d: Omit<DiscoveryDoc, "openAction" | "issued" | "sig"> & { issued?: string }, id: Identity, prev?: Identity): DiscoveryDoc {
  const doc = { ...d, openAction: "1", issued: d.issued ?? new Date().toISOString().replace(/\.\d+Z$/, "Z") } as DiscoveryDoc;
  delete doc.sig;
  delete doc.rotation;
  if (prev) {
    const from = { alg: prev.public().alg, pub: prev.public().encode() },
      to = { alg: id.public().alg, pub: id.public().encode() };
    doc.rotation = { fromAlg: from.alg, from: from.pub, sig: prev.sign("rotation", rotationBytes(from, to, doc.issued)) };
  }
  return { ...doc, sig: id.sign("discovery", canonicalOf(doc)) };
}

export function verifyDocument(text: string, pinned?: PublicIdentity): DiscoveryDoc {
  const d = JSON.parse(text) as DiscoveryDoc;
  if (d.openAction !== "1") throw new Error("open action: discovery version");
  const first = d.keys?.sign?.[0];
  if (!first) throw new Error("open action: document has no sign key");
  const own = PublicIdentity.parse(first.alg, first.pub);
  const signed = canonicalWithout(d, "sig");
  if (!pinned || (pinned.alg === own.alg && pinned.encode() === own.encode())) own.verify("discovery", signed, String(d.sig ?? ""));
  else {
    let byPinned = true;
    try {
      pinned.verify("discovery", signed, String(d.sig ?? "")); // the rule before §3.3: the pinned key signed the new document
    } catch {
      byPinned = false;
    }
    if (!byPinned) {
      // §3.3: signed by its own new key, and the pinned (old) key vouches for that key
      own.verify("discovery", signed, String(d.sig ?? ""));
      const r = d.rotation;
      if (!r || r.fromAlg !== pinned.alg || r.from !== pinned.encode()) throw new Error("open action: the key changed and the pinned key does not vouch for the new one");
      pinned.verify("rotation", rotationBytes({ alg: pinned.alg, pub: pinned.encode() }, { alg: first.alg, pub: first.pub }, d.issued), r.sig);
    }
  }
  if (!["required", "preferred", "none"].includes(d.pq)) throw new Error("open action: discovery pq");
  return d;
}

/** Whether a document lists hybrid keys for signing and sessions. */
export function hybridKeys(d: DiscoveryDoc): boolean {
  const sign = d.keys.sign.some((k) => k.alg === "ed25519+mldsa65");
  const kem = !d.keys.kem?.length || d.keys.kem.some((k) => k.alg === "x25519+mlkem768");
  return sign && kem;
}

// ---- the person an agent acts for (spec §4.7)

export interface Claims {
  sub?: string;
  phone?: string;
  email?: string;
  via?: "business" | "messenger";
  /** §9.4: what the person allowed this agent to do at this business; absent allows everything (v1). */
  scope?: string[];
  iat: number;
  exp: number;
  aud: string;
  sig?: string;
}

export function verifyClaims(c: Claims, agent: PublicIdentity, aud: string, now = Math.floor(Date.now() / 1000)): Claims {
  agent.verify("identity", canonicalWithout(c as unknown as Record<string, unknown>, "sig"), String(c.sig ?? ""));
  const life = c.exp - c.iat;
  if (c.aud !== aud || life <= 0 || life > MAX_IDENTITY_S || now > c.exp || now + MAX_SKEW_S < c.iat) throw new OAError("bad-signature", "identity refused");
  if (!c.sub && !c.phone && !c.email) throw new OAError("bad-signature", "identity names no one");
  return c;
}

export function signClaims(c: Omit<Claims, "iat" | "exp" | "aud" | "sig">, agent: Identity, aud: string, now = Math.floor(Date.now() / 1000)): Claims {
  const body: Claims = { ...c, aud, iat: now, exp: now + MAX_IDENTITY_S };
  return { ...body, sig: agent.sign("identity", canonicalOf(body)) };
}

// ---- change feed and notices (spec §8)

/** The standard road's identity: the claims as a compact JWS the agent signs (decision 0257). */
export async function signClaimsJWS(c: Omit<Claims, "iat" | "exp" | "aud" | "sig">, agent: Identity, aud: string, now = Math.floor(Date.now() / 1000)): Promise<string> {
  return signJWS(agent, JSON.stringify({ ...c, iat: now, exp: now + MAX_IDENTITY_S, aud }), TYP_IDENTITY);
}

export async function verifyClaimsJWS(jws: string, agent: PublicIdentity, aud: string, now = Math.floor(Date.now() / 1000)): Promise<Claims> {
  const c = JSON.parse(new TextDecoder().decode(await verifyJWS(jws, agent, TYP_IDENTITY))) as Claims;
  const life = c.exp - c.iat;
  if (c.aud !== aud || life <= 0 || life > MAX_IDENTITY_S || now > c.exp || now + MAX_SKEW_S < c.iat) throw new Error("open action: identity refused");
  if (!c.sub && !c.phone && !c.email) throw new Error("open action: identity refused");
  return c;
}

export interface Change {
  id: string;
  version: string;
  op: "upsert" | "delete";
}
export interface ChangesPage {
  changes: Change[];
  cursor: string;
  more: boolean;
}
export interface Feed {
  changes(cursor: string, limit: number): Promise<ChangesPage> | ChangesPage;
}

/** A coalescing in-process feed: each id keeps only its newest change; the cursor is a sequence number. */
export class MemoryFeed implements Feed {
  private seq = 0;
  private byId = new Map<string, Change & { seq: number }>();
  put(id: string, version: string, op: Change["op"] = "upsert"): string {
    this.seq++;
    this.byId.delete(id); // re-inserted at the end, so the map stays in seq order
    this.byId.set(id, { id, version, op, seq: this.seq });
    return String(this.seq);
  }
  cursor(): string {
    return String(this.seq);
  }
  changes(cursor: string, limit: number): ChangesPage {
    const after = Number.parseInt(cursor || "0", 10) || 0;
    const max = limit > 0 && limit <= 1000 ? limit : 1000;
    const page: ChangesPage = { changes: [], cursor: String(after), more: false };
    for (const c of this.byId.values()) {
      if (c.seq <= after) continue;
      if (page.changes.length === max) {
        page.more = true;
        break;
      }
      page.changes.push({ id: c.id, version: c.version, op: c.op });
      page.cursor = String(c.seq);
    }
    return page;
  }
}

export interface Notice {
  site: string;
  cursor: string;
  count: number;
  sig?: string;
}

export function signNotice(n: Omit<Notice, "sig">, id: Identity): Notice {
  const body = { site: n.site, cursor: n.cursor, count: n.count };
  return { ...body, sig: id.sign("notice", canonicalOf(body)) };
}

// ---- the business endpoint

export interface Call {
  name: string;
  args: Record<string, unknown>;
  inputs?: Record<string, unknown>; // by the keys of the InputRequiredResult: {action, content}
  state?: string; // the requestState it came with
  identity?: Claims;
  guest?: string;
  ifVersion?: string;
  agent?: string;
  meta: Record<string, unknown>;
}
export interface Tool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: unknown;
  meta: ToolMeta;
  handle(call: Call): Promise<CallResult> | CallResult;
}
export interface Resource {
  uri: string;
  name: string;
  mimeType?: string;
  _meta?: Record<string, unknown>;
}
export interface Knowledge {
  list(cursor: string): Promise<{ resources: Resource[]; nextCursor?: string }>;
  read(uri: string, ifVersion: string, agent: string): Promise<{ contents?: { uri: string; mimeType?: string; text: string; _meta?: Record<string, unknown> }[]; notModified?: boolean } | null>;
}
export interface AgentInfo {
  sign: PublicIdentity;
  pq: PQ;
  hybrid: boolean;
  notices?: string;
  /** §3.4: the steps the agent's document says it can carry out with the person. */
  interventions?: string[];
}
export interface Sessions {
  put(st: StoredSession, agent: string): Promise<void> | void;
  get(sid: string): Promise<{ st: StoredSession; agent: string } | null> | { st: StoredSession; agent: string } | null;
}
export class MemorySessions implements Sessions {
  m = new Map<string, { st: StoredSession; agent: string }>();
  put(st: StoredSession, agent: string) {
    const now = Date.now() / 1000;
    for (const [k, v] of this.m) if (v.st.expires < now) this.m.delete(k);
    this.m.set(st.id, { st, agent });
  }
  get(sid: string) {
    return this.m.get(sid) ?? null;
  }
}

export interface ServerOptions {
  name: string;
  endpoint: string; // the public URL of the endpoint
  host: string; // this business's host, the aud of identities
  pq?: PQ;
  notices?: string;
  profiles?: string[];
  /** §3.4: the steps this business may ask an agent to carry out with the person (signed in its document). */
  interventions?: string[];
  version?: string;
  identity: Identity;
  /** §3.3: for at least 7 days after a key change, the old identity vouches for the new one in the document. */
  previousIdentity?: Identity;
  signKid: string;
  kems: Record<string, KEMKey>;
  agents: (url: string) => Promise<AgentInfo | null> | AgentInfo | null;
  sessions: Sessions;
  replay: ReplayGuard;
  /** Keep each session here even when its agent carries it as a ticket (§4.8), for a business that seals notices down
   *  its agents' own sessions; by default a ticketed session is kept nowhere. */
  keepSessions?: boolean;
  /** §4.8: the random hourly ticket keys, shared by every instance of this business (one record an hour, never one per
   *  agent); by default kept in this process. */
  ticketKeys?: TicketKeys;
  /** §13.2: keyed calls, shared by every instance so a retry that reaches another runs nothing twice; by default kept
   *  in this process. */
  kept?: Kept;
  /** §4.9: handshakes allowed per agent and in all, per minute, before any cryptography (default 60 and 600). */
  limit?: { perAgent?: number; total?: number };
  tools: Tool[];
  knowledge?: Knowledge;
  feed?: Feed;
  log?: (level: "warn" | "error", msg: string, extra?: Record<string, unknown>) => void;
  /** Browser origins allowed to call (MCP: a present, unknown Origin is refused with 403). */
  allowOrigins?: string[];
  /** "draft": speak only the Open Action draft (no §13); by default the business speaks DCP 1.0 in full. */
  legacy?: "draft";
}

type TicketBox = { want: boolean; out: string };
type RPC = { jsonrpc: "2.0"; id?: unknown; result?: unknown; error?: { code: number; message: string; data?: unknown } };
const rpcErr = (id: unknown, code: number, message: string, data?: unknown): RPC => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message, ...(data === undefined ? {} : { data }) } });
const BAD_REQUEST = new Set<number>([Code.parse, Code.invalidRequest, Code.invalidParams, Code.headerMismatch, Code.unsupportedVersion]);

/** MCP 2026-07-28's per-request rules: the version and the client's capabilities in _meta, the header agreeing. */
function checkMeta(id: unknown, params: Record<string, unknown>, header: string): RPC | null {
  const m = (params._meta ?? {}) as Record<string, unknown>;
  const version = m[META_PROTOCOL_VERSION];
  if (typeof version !== "string" || !version) {
    // an older MCP client (initialize first, no per-request _meta) is served as such
    if (!header || LEGACY_VERSIONS.includes(header)) return null;
    return rpcErr(id, Code.invalidParams, `_meta needs ${META_PROTOCOL_VERSION}`);
  }
  const caps = m[META_CLIENT_CAPABILITIES];
  if (!caps || typeof caps !== "object" || Array.isArray(caps)) return rpcErr(id, Code.invalidParams, `_meta needs ${META_CLIENT_CAPABILITIES}`);
  if (header && header !== version) return rpcErr(id, Code.headerMismatch, "MCP-Protocol-Version differs from _meta");
  if (version !== MCP_VERSION) return rpcErr(id, Code.unsupportedVersion, "unsupported protocol version", { supported: [MCP_VERSION], requested: version });
  return null;
}
const ok = (id: unknown, result: unknown): RPC => ({ jsonrpc: "2.0", id: id ?? null, result });
const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });

export class OpenActionServer {
  readonly doc: DiscoveryDoc;
  private readonly docText: string;
  private readonly tools = new Map<string, Tool>();
  private readonly pq: PQ;

  private readonly tickets: Tickets | null;
  constructor(private readonly o: ServerOptions) {
    this.pq = o.pq ?? "preferred";
    this.tickets = o.legacy === "draft" ? null : new Tickets(o.ticketKeys ?? new MemoryTicketKeys());
    for (const t of o.tools) this.tools.set(t.name, t);
    const kem = Object.keys(o.kems)
      .sort()
      .map((kid) => ({ kid, ...o.kems[kid]!.public() }));
    this.doc = signDocument(
      {
        name: o.name,
        endpoint: o.endpoint,
        mcp: [MCP_VERSION],
        pq: this.pq,
        keys: { sign: [{ kid: o.signKid, alg: o.identity.public().alg, pub: o.identity.public().encode() }], kem },
        ...(o.notices ? { notices: o.notices } : {}),
        ...(o.profiles ? { profiles: o.profiles } : {}),
        ...(o.interventions?.length ? { interventions: o.interventions } : {}),
        // a business that speaks DCP 1.0 in full (§13) says so, signed with the rest; an agent uses §13 only then
        ...(o.legacy === "draft" ? {} : { dcp: "1" }),
        // the standard road (decision 0257): RFC 9421 signatures over TLS, its key as a JWK named by its thumbprint
        signatures: SIG_PROFILE,
        signing_keys: [jwkOf(o.identity.public())],
      },
      o.identity,
      o.previousIdentity,
    );
    this.docText = JSON.stringify(this.doc);
  }

  /** The discovery document to serve at WELL_KNOWN, with its ETag; give the request and an agent that has the
   * document already gets 304 and no body (about 0.3 kB in place of 9 kB; the Go SDK does the same). */
  discovery(req?: Request): Response {
    this.docTag ??= docETag(this.docText);
    const headers = { "content-type": "application/json", "cache-control": "public, max-age=3600", etag: this.docTag };
    if (req && etagMatch(req.headers.get("if-none-match") ?? "", this.docTag)) return new Response(null, { status: 304, headers });
    return new Response(this.docText, { headers });
  }
  private docTag?: string;

  private log(level: "warn" | "error", msg: string, extra?: Record<string, unknown>) {
    this.o.log?.(level, msg, extra);
  }

  /** The endpoint: plain JSON-RPC for discovery, the handshake and public tools; sealed for the rest. */
  async fetch(req: Request): Promise<Response> {
    if (req.method !== "POST") return new Response("POST only", { status: 405, headers: { allow: "POST" } });
    const buf = new Uint8Array(await req.arrayBuffer());
    if (buf.length > MAX_BODY) return new Response("too large", { status: 413 });
    const path = new URL(req.url).pathname;
    const origin = req.headers.get("origin");
    if (origin && !(this.o.allowOrigins ?? []).includes(origin)) return new Response("origin not allowed", { status: 403 });
    if (req.headers.has("signature-input")) {
      // the standard road (decision 0257): RFC 9421 signed, over TLS, answered in plain JSON; nothing kept per agent
      let signer: string, sigId: string;
      try {
        ({ signer, sigId } = await verifyRequest("POST", req.url, req.headers, buf, async (url) => (await this.o.agents(url))?.sign ?? null));
      } catch (e) {
        this.log("warn", "open action: signature refused", { err: String(e) });
        return json(rpcErr(null, Code.refused, "signature refused"), 401);
      }
      const text = new TextDecoder().decode(buf);
      // a write is refused the second time its signature is seen; a read is answered again
      if (!this.readOnly(text) && (await this.o.replay.seen(signer, sigId, SIG_WINDOW_S))) return json(rpcErr(null, Code.refused, "signature already used"), 401);
      return json(await this.handle(text, true, signer, req.headers.get("mcp-protocol-version") ?? "", path));
    }
    if (req.headers.get("content-type") !== SEALED_TYPE) {
      const text = new TextDecoder().decode(buf);
      try {
        const probe = JSON.parse(text);
        if (probe && probe.id === undefined && typeof probe.method === "string" && probe.method.startsWith("notifications/")) return new Response(null, { status: 202 });
      } catch {
        /* the handler answers the parse error */
      }
      const want = req.headers.get("oa-tickets") === "1" && this.tickets !== null; // §4.8: this agent carries its session
      const box = { want, out: "" };
      const out = await this.handle(text, null, "", req.headers.get("mcp-protocol-version") ?? "", path, box);
      const r = json(out, out.error && BAD_REQUEST.has(out.error.code) ? 400 : 200);
      if (box.out) r.headers.set("oa-ticket", box.out);
      return r;
    }
    const sid = req.headers.get("oa-session") ?? "";
    let got: { st: StoredSession; agent: string } | null = null;
    // §4.8: the session the agent carries, opened with today's or yesterday's key; else the one kept here
    const tk = req.headers.get("oa-ticket");
    if (tk && this.tickets) {
      const t = await this.tickets.openTicket(tk);
      if (t && t.st.id === sid) got = t;
    }
    if (!got) got = await this.o.sessions.get(sid);
    let sess: Session;
    try {
      if (!got) throw new Error("unknown");
      sess = Session.load(got.st);
    } catch {
      return json(rpcErr(null, Code.sessionUnknown, "session unknown or expired"));
    }
    let plain: string;
    try {
      const nonce = req.headers.get("oa-nonce") ?? "";
      plain = await sess.open("POST", path, { session: sid, nonce, time: Number(req.headers.get("oa-time")), body: buf }, null);
      // §4.5: a message that changes anything is refused the second time its nonce is seen; one that only reads is
      // answered again (its answer is sealed to the agent; a replay changes nothing), so a store's reads keep no memory
      if (!this.readOnly(plain) && (await this.o.replay.seen(sid, nonce, REPLAY_WINDOW_S))) throw new OAError("replay", "message seen before");
    } catch (e) {
      this.log("warn", "open action: sealed message refused", { err: String(e) });
      return json(rpcErr(null, Code.sessionUnknown, "message refused"));
    }
    const out = await this.handle(plain, sess, got.agent, "", path);
    const m = sess.seal("POST", path, JSON.stringify(out));
    return new Response(m.body, { headers: { "content-type": SEALED_TYPE, "oa-session": m.session, "oa-nonce": m.nonce, "oa-time": String(m.time), "cache-control": "no-store" } });
  }

  private async handle(text: string, sess: Session | null | true, agent: string, header: string, path = "", box?: TicketBox): Promise<RPC> {
    let req: { jsonrpc?: string; id?: unknown; method?: string; params?: Record<string, unknown> };
    try {
      checkJSON(text); // §4.6: refused before anything reads it
      req = JSON.parse(text);
    } catch {
      return rpcErr(null, Code.parse, "parse error");
    }
    if (req.jsonrpc !== "2.0" || !req.method) return rpcErr(req.id, Code.invalidRequest, "invalid request");
    const p = req.params ?? {};
    if (MCP_METHODS.has(req.method)) {
      const bad = checkMeta(req.id, p, header);
      if (bad) return bad;
    }
    const done = (v: object) => ok(req.id, { resultType: "complete", ...v });
    try {
      switch (req.method) {
        case "ping":
          return ok(req.id, {});
        case "initialize": {
          // older MCP revisions begin with initialize; answer in the client's revision when it is one we know
          const asked = String(p.protocolVersion ?? "");
          const v = LEGACY_VERSIONS.includes(asked) || asked === MCP_VERSION ? asked : LEGACY_VERSIONS[0];
          return ok(req.id, {
            protocolVersion: v,
            capabilities: { tools: {}, resources: {}, extensions: this.extensions() },
            serverInfo: { name: this.o.name, version: this.o.version ?? "1" },
          });
        }
        case "server/discover":
          return done({
            supportedVersions: [MCP_VERSION],
            capabilities: { tools: {}, resources: {}, extensions: this.extensions() },
            _meta: { [META_SERVER_INFO]: { name: this.o.name, version: this.o.version ?? "1" } },
            ttlMs: 3_600_000,
            cacheScope: "public",
          });
        case "oa/session.open":
          return await this.sessionOpen(req.id, p as unknown as OpenRequest, box);
        case "dcp/hello":
          if (!this.full) return rpcErr(req.id, Code.noMethod, "method not found");
          return await this.hello(req.id, p, path, box);
        case "dcp/pipeline":
        case "dcp/listen":
          if (!this.full) return rpcErr(req.id, Code.noMethod, "method not found");
          if (!sess) return rpcErr(req.id, Code.sessionNeeded, "this needs a sealed session");
          return req.method === "dcp/listen" ? await this.listenCall(req.id, p, agent) : await this.pipeline(req.id, p, agent, path);
        case "tools/list":
          return done({
            tools: [...this.tools.values()].map((t) => ({
              name: t.name,
              ...(t.title ? { title: t.title } : {}),
              ...(t.description ? { description: t.description } : {}),
              inputSchema: t.inputSchema ?? { type: "object" },
              _meta: { [EXTENSION]: t.meta },
            })),
            ttlMs: 3_600_000,
            cacheScope: "public",
          });
        case "tools/call":
          return await this.call(req.id, p, sess !== null, agent, sess === true);
        case "resources/list":
          if (!this.o.knowledge) return rpcErr(req.id, Code.noMethod, "no knowledge");
          return done(await this.o.knowledge.list(String(p.cursor ?? "")));
        case "resources/read": {
          if (!this.o.knowledge) return rpcErr(req.id, Code.noMethod, "no knowledge");
          const r = await this.o.knowledge.read(String(p.uri ?? ""), ifVersionOf(p._meta), agent);
          return r ? done(r) : rpcErr(req.id, Code.invalidParams, "no such resource");
        }
        case "oa/changes":
          if (!this.o.feed) return rpcErr(req.id, Code.noMethod, "no change feed");
          if (!sess) return rpcErr(req.id, Code.sessionNeeded, "the change feed needs a sealed session");
          return done(await this.o.feed.changes(String(p.cursor ?? ""), Number(p.limit ?? 1000)));
      }
      return rpcErr(req.id, Code.noMethod, "method not found");
    } catch (e) {
      this.log("error", "open action: handler failed", { method: req.method, err: String(e) });
      return rpcErr(req.id, Code.internal, "internal error");
    }
  }

  /** §9.3: a quote out of the business's terms: "expires" (at most 30 minutes ahead), then "mac" and "sig". */
  /** §3.4: whether the calling agent's own document lists an intervention; ask for a step only when it does. */
  async agentCan(agent: string, what: string): Promise<boolean> {
    if (!agent) return false;
    const a = await this.o.agents(agent);
    return !!a?.interventions?.includes(what);
  }

  async sealQuote(q: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!this.tickets) throw new Error("dcp: quotes need tickets (§4.8)");
    const now = Math.floor(Date.now() / 1000);
    const out: Record<string, unknown> = { ...q };
    delete out.sig;
    delete out.mac;
    const max = now + MAX_QUOTE_LIFE_S;
    const exp = Date.parse(String(out.expires ?? "")) / 1000;
    if (!(exp > 0) || exp > max) out.expires = new Date(max * 1000).toISOString().replace(/\.\d+Z$/, "Z");
    out.mac = await this.tickets.quoteMAC(canonicalOf(out), now);
    out.sig = this.o.identity.sign("quote", canonicalOf(out));
    return out;
  }

  /** §9.3: a quote this business issued, checked by its MAC (this hour or the last) and its expiry; null otherwise. */
  async openQuote(q: unknown): Promise<Record<string, unknown> | null> {
    if (!this.tickets || !q || typeof q !== "object") return null;
    const { mac, sig: _sig, ...rest } = q as Record<string, unknown>;
    if (typeof mac !== "string" || !(await this.tickets.checkQuoteMAC(canonicalOf(rest), mac))) return null;
    const exp = Date.parse(String(rest.expires ?? ""));
    return exp > Date.now() ? (q as Record<string, unknown>) : null;
  }

  /** §4.8: the session to its agent as a ticket when it asked for one; kept here too with keepSessions, or when it did not. */
  private async keepSession(session: Session, agent: string, box?: TicketBox): Promise<void> {
    if (box?.want && this.tickets) {
      box.out = await this.tickets.sealTicket(session.store(), agent);
      if (!this.o.keepSessions) return;
    }
    await this.o.sessions.put(session.store(), agent);
  }

  /** §4.5: whether a sealed request only reads (a tool marked read, a pipeline of them, tools/list, resources, ping). */
  private readOnly(plain: string): boolean {
    let r: { method?: string; params?: { name?: string; steps?: { name?: string }[] } };
    try {
      r = JSON.parse(plain);
    } catch {
      return false;
    }
    const read = (n?: string) => !!(n && this.tools.get(n)?.meta.read);
    switch (r?.method) {
      case "tools/list":
      case "resources/list":
      case "resources/read":
      case "ping":
        return true;
      case "tools/call":
        return read(r.params?.name);
      case "dcp/pipeline": {
        const steps = r.params?.steps;
        return Array.isArray(steps) && steps.length > 0 && steps.every((x) => read(x?.name));
      }
    }
    return false;
  }

  private async sessionOpen(id: unknown, open: OpenRequest, box?: TicketBox): Promise<RPC> {
    const kem = this.o.kems[open.kid];
    if (!kem) return rpcErr(id, Code.refused, "unknown kid");
    const wait = this.shakes.allow(String(open.agent ?? ""), this.o.limit);
    if (wait) return { jsonrpc: "2.0", id, error: { code: Code.tooMany, message: "too many handshakes; try again later", data: { retryAfter: wait } } } as RPC; // §4.9
    const a = await this.o.agents(String(open.agent ?? ""));
    if (!a) return rpcErr(id, Code.refused, "unknown agent");
    try {
      const must = needHybrid(this.pq, this.o.identity.hybrid && kem.hybrid, a.pq, a.hybrid);
      const { session, answer } = acceptSession(this.o.identity, kem, open, a.sign, must);
      await this.keepSession(session, open.agent, box);
      return ok(id, answer);
    } catch (e) {
      this.log("warn", "open action: session refused", { agent: open.agent, err: String(e) });
      return rpcErr(id, Code.refused, "session refused");
    }
  }

  private async call(id: unknown, p: Record<string, unknown>, sealed: boolean, agent: string, signed = false): Promise<RPC> {
    let refOut = "";
    const t = this.tools.get(String(p.name ?? ""));
    if (!t) return rpcErr(id, Code.invalidParams, "unknown tool");
    if (!sealed && !t.meta.public) return rpcErr(id, Code.sessionNeeded, "this tool needs a sealed session");
    const meta = (p._meta ?? {}) as Record<string, unknown>;
    const call: Call = {
      name: t.name,
      args: (p.arguments ?? {}) as Record<string, unknown>,
      inputs: p.inputResponses as Record<string, unknown> | undefined,
      state: typeof p.requestState === "string" ? p.requestState : undefined,
      agent: agent || undefined,
      ifVersion: ifVersionOf(meta) || undefined,
      meta,
    };
    if (typeof meta[META_GUEST] === "string") call.guest = meta[META_GUEST] as string;
    if (meta[META_IDENTITY]) {
      if (!sealed) return rpcErr(id, Code.sessionNeeded, "an identity travels only sealed");
      const a = await this.o.agents(agent);
      if (!a) return rpcErr(id, Code.refused, "unknown agent");
      if (typeof meta[META_IDENTITY] === "string") {
        // the standard road (decision 0257): the identity as a JWS the agent signed; nothing is held for it
        try {
          call.identity = await verifyClaimsJWS(meta[META_IDENTITY] as string, a.sign, this.o.host);
        } catch {
          return ok(id, answer(needs("signin", "The sign-in is not valid any more; sign in again.")));
        }
      }
      const idv = meta[META_IDENTITY] as Record<string, unknown>;
      const ref = this.full && this.tickets && idv && typeof idv.ref === "string" && Object.keys(idv).length === 1 ? (idv.ref as string) : "";
      if (call.identity) {
        /* verified as a JWS above */
      } else if (ref) {
        // §4.7.1 with §4.8: the identity this business verified, sealed for this agent; nothing kept here
        const cj = ref.startsWith("r2.") ? await this.tickets!.openRef(ref, agent) : null;
        const held = cj ? (JSON.parse(cj) as Claims) : null;
        if (!held || held.exp <= Math.floor(Date.now() / 1000)) return rpcErr(id, Code.identityUnknown, "identity reference unknown; send the identity");
        call.identity = held;
      } else {
        try {
          call.identity = verifyClaims(idv as unknown as Claims, a.sign, this.o.host);
        } catch {
          return ok(id, answer(needs("signin", "The sign-in is not valid any more; sign in again.")));
        }
        if (this.full && this.tickets) {
          const { sig: _sig, ...cl } = call.identity;
          refOut = await this.tickets.sealRef(agent, JSON.stringify(cl), cl.exp);
        }
      }
    }
    if (t.meta.signin === "yes" && !call.identity) return ok(id, answer(needs("signin", "Sign in first.")));
    if (t.meta.maxAge && call.identity && Math.floor(Date.now() / 1000) - call.identity.iat > t.meta.maxAge) {
      return ok(id, answer(needs("signin", "Sign in again for this step.", { maxAge: t.meta.maxAge })));
    }
    if (t.meta.scope && call.identity?.scope?.length && !call.identity.scope.includes(t.meta.scope)) {
      // §9.4: the person let this agent do less than this; the agent asks them, never widens the scope itself
      return ok(id, answer(needs("scope", "The person has not allowed this step for this agent.", { scope: t.meta.scope })));
    }
    const run = async (): Promise<CallResult> => {
      try {
        const r = await t.handle(call);
        return r.structuredContent && !r.content ? answer(r.structuredContent) : r;
      } catch (e) {
        this.log("error", "open action: tool failed", { tool: t.name, err: String(e) });
        throw e;
      }
    };
    let res: CallResult;
    const key = idempotencyKey(meta);
    // §13.2: a call that places an order, makes a payment link or changes an address is taken only with a key
    if (!key && t.meta.key === "required" && sealed && this.full) return rpcErr(id, Code.idempotencyRequired, "this tool is called only with an idempotency key");
    let replayed = false;
    try {
      if (key && sealed && this.full) {
        // the same key is the same call: it runs once, and a retry gets the first answer (§13.2)
        const kept = await keyedOnce(this.o.kept ?? this.memKept, agent + "\0" + key, argsHash(t.name, call.args), run, (e) => this.log("error", "open action: idempotency store", { err: String(e) }));
        if (kept === "conflict") return rpcErr(id, Code.idempotencyConflict, "this idempotency key was used with another request");
        if (kept === "busy") res = answer(refused("busy", "The same request is still running; try again in a moment.", { retryAfter: 2 }));
        else {
          res = { ...kept.res, _meta: undefined };
          replayed = kept.replayed;
        }
      } else res = await run();
    } catch {
      res = answer(refused("busy", "The shop did not answer; try again in a moment.", { retryAfter: 5 }));
    }
    if (replayed) res = { ...res, _meta: { ...(res._meta ?? {}), [META_REPLAYED]: true } };
    // a receipt for what the person said yes to: the business's signature over the request and its answer (§13.4)
    if (this.full && sealed && t.meta.confirm === "yes" && res.structuredContent?.status === "done") {
      const time = Math.floor(Date.now() / 1000);
      const bytes = receiptBytes(agent, this.o.host, t.name, call.args, res.structuredContent, time);
      // the standard road (decision 0257): the receipt as a JWS over the same bytes
      const rc = signed ? { time, jws: await signJWS(this.o.identity, bytes, TYP_RECEIPT) } : { time, sig: this.o.identity.sign("receipt", bytes) };
      res = { ...res, _meta: { ...(res._meta ?? {}), [META_RECEIPT]: rc } };
    }
    if (refOut) res = { ...res, _meta: { ...(res._meta ?? {}), [META_IDENTITY]: { ref: refOut } } };
    if (res._meta === undefined) delete res._meta;
    // only a DCP client reads a sealed answer, and it reads structuredContent: the text copy MCP asks for plain clients
    // is left out, about half of every read's bytes (spec §4.5; DCP lightness, 2026-12-12)
    if (this.full && sealed) res = { ...res, content: [] };
    return ok(id, { resultType: "complete", ...res });
  }

  // ───── DCP 1.0's fast path (§13) ─────

  private get full(): boolean {
    return this.o.legacy !== "draft";
  }

  private extensions(): Record<string, unknown> {
    const x: Record<string, unknown> = { [EXTENSION]: { version: "1", profiles: this.o.profiles ?? [], pq: this.pq, changes: !!this.o.feed } };
    if (this.full) x[EXTENSION_DCP] = { version: "1.0", hello: true, idempotency: true, pipeline: true, receipts: true, listen: true };
    return x;
  }

  private memKept = new MemoryKept();
  private shakes = new Handshakes();

  /** dcp/hello (§13.1): one round trip to a session, the first call inside it. */
  private async hello(id: unknown, p: Record<string, unknown>, path: string, box?: TicketBox): Promise<RPC> {
    const h = p.hello as HelloRequest | undefined;
    if (!h || typeof h !== "object") return rpcErr(id, Code.invalidParams, "bad dcp/hello");
    const kem = this.o.kems[String(h.kid ?? "")];
    if (!kem) return rpcErr(id, Code.refused, "unknown kid");
    const waitH = this.shakes.allow(String(h.agent ?? ""), this.o.limit);
    if (waitH) return { jsonrpc: "2.0", id, error: { code: Code.tooMany, message: "too many handshakes; try again later", data: { retryAfter: waitH } } } as RPC; // §4.9
    const a = await this.o.agents(String(h.agent ?? ""));
    if (!a) return rpcErr(id, Code.refused, "unknown agent");
    let accepted: ReturnType<typeof acceptHello>;
    try {
      const must = needHybrid(this.pq, this.o.identity.hybrid && kem.hybrid, a.pq, a.hybrid);
      accepted = acceptHello(kem, h, a.sign, must);
    } catch (e) {
      this.log("warn", "dcp: hello refused", { agent: h.agent, err: String(e) });
      return rpcErr(id, Code.refused, "hello refused");
    }
    // a hello is taken once: a resent one (with its early request) is refused inside the clock window, and the clock after
    if (await this.o.replay.seen("hello\0" + h.agent, h.nonce, 2 * MAX_SKEW_S + 60)) return rpcErr(id, Code.refused, "hello already used");
    const { session, early, answer: ans } = accepted;
    await this.keepSession(session, h.agent, box);
    const out: { answer: typeof ans; early?: { nonce: string; time: number; body: string } } = { answer: ans };
    const e = p.early as { nonce?: string; time?: number; body?: string } | undefined;
    if (e && typeof e === "object") {
      let resp: RPC;
      let plain = "";
      try {
        plain = await early.open("POST", path, { session: early.id, nonce: String(e.nonce ?? ""), time: Number(e.time), body: unb64(String(e.body ?? "")) as Uint8Array<ArrayBuffer> }, null);
      } catch {
        plain = "";
      }
      if (!plain) resp = rpcErr(null, Code.earlyRefused, "the early request did not open");
      else if (!this.earlyAllowed(plain)) resp = rpcErr(null, Code.earlyRefused, "only a read or a keyed call may ride the hello; send it in the session");
      else resp = await this.handle(plain, session, h.agent, "", path);
      const m = session.seal("POST", path, JSON.stringify(resp));
      out.early = { nonce: m.nonce, time: m.time, body: b64(m.body) };
    }
    return ok(id, out);
  }

  /** The first flight has no forward secrecy: it carries a call to a tool marked read, or a keyed call (§13.1). */
  private earlyAllowed(plain: string): boolean {
    try {
      const r = JSON.parse(plain) as { method?: string; params?: { name?: string; _meta?: Record<string, unknown> } };
      if (r.method !== "tools/call") return false;
      const t = this.tools.get(String(r.params?.name ?? ""));
      return !!t && (!!t.meta.read || !!idempotencyKey(r.params?._meta ?? {}));
    } catch {
      return false;
    }
  }

  /** dcp/pipeline (§13.3): a chain of calls in one round trip; a step may read an earlier step's result. */
  private async pipeline(id: unknown, p: Record<string, unknown>, agent: string, path: string): Promise<RPC> {
    const steps = p.steps as { id?: string; name?: string; arguments?: unknown }[] | undefined;
    if (!Array.isArray(steps) || steps.length === 0 || steps.length > MAX_PIPELINE) return rpcErr(id, Code.invalidParams, "bad dcp/pipeline");
    const meta = (p._meta ?? {}) as Record<string, unknown>;
    const baseKey = idempotencyKey(meta);
    const data = new Map<string, unknown>();
    const out: { id: string; result?: unknown; error?: unknown }[] = [];
    for (const st of steps) {
      if (!st.id || !st.name) return rpcErr(id, Code.invalidParams, "a step needs an id and a name");
      if (data.has(st.id)) return rpcErr(id, Code.invalidParams, "step ids must differ");
      let args: unknown = st.arguments ?? {};
      try {
        args = resolveFrom(structuredClone(args), data);
      } catch (e) {
        out.push({ id: st.id, error: { code: Code.invalidParams, message: String((e as Error).message) } });
        break;
      }
      const m: Record<string, unknown> = { ...meta };
      // each step is kept under its own key, so a retried pipeline runs nothing twice
      if (baseKey) m[META_IDEMPOTENCY] = baseKey + ":" + st.id;
      const resp = await this.call(id, { name: st.name, arguments: args, _meta: m }, true, agent);
      if (resp.error) {
        out.push({ id: st.id, error: resp.error });
        break;
      }
      const res = resp.result as CallResult;
      out.push({ id: st.id, result: res });
      if (res.structuredContent?.status !== "done") break; // needs something, or refused: the agent decides
      data.set(st.id, res.structuredContent.data ?? null);
    }
    void path;
    return ok(id, { resultType: "complete", steps: out });
  }

  private listen = new Listeners();

  /** Tell asks an agent that listens (one with no endpoint of its own) to run one of its tools, down its own sealed
   * session (§13.5), and waits for the result. */
  tell(agent: string, name: string, args: unknown, timeoutMs = 60_000): Promise<CallResult> {
    return this.listen.tell(agent, name, args, timeoutMs);
  }

  private async listenCall(id: unknown, p: Record<string, unknown>, agent: string): Promise<RPC> {
    const results = Array.isArray(p.results) ? (p.results as { id?: string; result?: CallResult }[]) : [];
    const calls = await this.listen.take(agent, results, Math.min(Number(p.wait ?? 0) || 0, MAX_LISTEN_S));
    return ok(id, { resultType: "complete", calls });
  }
}

function ifVersionOf(meta: unknown): string {
  const m = (meta as Record<string, { ifVersion?: unknown }> | undefined)?.[EXTENSION];
  return typeof m?.ifVersion === "string" ? m.ifVersion : "";
}

/** Sends coalesced notices, at most one per agent per interval (spec §8.2): sealed when a session is open, else signed. */
export class Notifier {
  private pending = new Map<string, { cursor: string; count: number }>();
  constructor(
    private readonly site: string,
    private readonly identity: Identity,
    private readonly sessionFor?: (noticesURL: string) => Session | null | Promise<Session | null>,
  ) {}
  moved(noticesURL: string, cursor: string, count = 1) {
    const p = this.pending.get(noticesURL);
    this.pending.set(noticesURL, { cursor, count: (p?.count ?? 0) + count });
  }
  async flush(): Promise<number> {
    const batch = this.pending;
    this.pending = new Map();
    let sent = 0;
    for (const [to, n] of batch) {
      const notice = { site: this.site, cursor: n.cursor, count: n.count };
      try {
        const sess = this.sessionFor ? await this.sessionFor(to) : null;
        let init: RequestInit;
        if (sess) {
          const m = sess.seal("POST", new URL(to).pathname, JSON.stringify(notice));
          init = { method: "POST", body: m.body, headers: { "content-type": SEALED_TYPE, "oa-session": m.session, "oa-nonce": m.nonce, "oa-time": String(m.time) } };
        } else init = { method: "POST", body: JSON.stringify(signNotice(notice, this.identity)), headers: { "content-type": "application/json" } };
        const r = await fetch(to, { ...init, signal: AbortSignal.timeout(10_000) });
        if (r.ok) sent++;
      } catch {
        // the agent's cursor catches up at its next read; a lost notice never loses a change
      }
    }
    return sent;
  }
}

export { b64, unb64 };

/** A document's strong ETag: the first 16 bytes of its SHA-256, base64url, quoted (as the Go SDK's DocETag). */
export function docETag(text: string): string {
  return `"${b64(sha256(new TextEncoder().encode(text)).subarray(0, 16))}"`;
}

/** Whether an If-None-Match header names tag (RFC 9110 §13.1.2: a list, «*», weak tags compared weakly). */
export function etagMatch(header: string, tag: string): boolean {
  return header.split(",").some((t) => {
    const v = t.trim().replace(/^W\//, "");
    return v === "*" || (v !== "" && v === tag.replace(/^W\//, ""));
  });
}

// ───── §13 helpers ─────

function idempotencyKey(meta: Record<string, unknown>): string {
  const k = meta[META_IDEMPOTENCY];
  return typeof k === "string" && k.length <= 128 ? k : "";
}

function argsHash(name: string, args: unknown): string {
  return b64(sha256(new TextEncoder().encode(name + "\0" + canonicalOf(args ?? {}))));
}

/** The canonical JSON a receipt signs (§13.4): who asked, the host, the tool, the arguments, the answer, the time. */
export function receiptBytes(agent: string, business: string, tool: string, args: unknown, result: Envelope, time: number): Uint8Array {
  return new TextEncoder().encode(canonicalOf({ agent, business, tool, arguments: args ?? {}, result, time }));
}

/** §13.2: where a business keeps its keyed calls, shared by its instances. `claim` marks a key as running with the
 *  request's hash unless the key is known (atomically: Redis SET NX); `get` reads it (result null while it runs);
 *  `put` keeps a finished result; `drop` forgets a run that failed (a failure is never kept). A store that fails makes
 *  the call busy: it is never run without its key. */
export interface Kept {
  claim(key: string, hash: string, ttlS: number): Promise<boolean> | boolean;
  get(key: string): Promise<{ hash: string; result: string | null } | null> | { hash: string; result: string | null } | null;
  put(key: string, hash: string, result: string, ttlS: number): Promise<void> | void;
  drop(key: string): Promise<void> | void;
}

/** Keyed calls in this process: one instance. */
export class MemoryKept implements Kept {
  private m = new Map<string, { hash: string; result: string | null; until: number }>();
  claim(key: string, hash: string, ttlS: number): boolean {
    const now = Date.now();
    const k = this.m.get(key);
    if (k && k.until > now) return false;
    if (this.m.size > 200_000) for (const [id, v] of this.m) if (v.until <= now) this.m.delete(id);
    this.m.set(key, { hash, result: null, until: now + ttlS * 1000 });
    return true;
  }
  get(key: string): { hash: string; result: string | null } | null {
    const k = this.m.get(key);
    return k && k.until > Date.now() ? { hash: k.hash, result: k.result } : null;
  }
  put(key: string, hash: string, result: string, ttlS: number): void {
    this.m.set(key, { hash, result, until: Date.now() + ttlS * 1000 });
  }
  drop(key: string): void {
    this.m.delete(key);
  }
}

/** A keyed call: run once; the same key with another request is a conflict; a retry while the first run goes waits up
 *  to 3 s, then is busy; a failed run is forgotten (the next one runs); a store that fails is busy (fail closed). */
async function keyedOnce(kept: Kept, key: string, hash: string, run: () => Promise<CallResult>, log: (e: unknown) => void): Promise<{ res: CallResult; replayed: boolean } | "conflict" | "busy"> {
  for (let attempt = 0; attempt < 3; attempt++) {
    let claimed: boolean;
    try {
      claimed = await kept.claim(key, hash, IDEMPOTENCY_LIFE_S);
    } catch (e) {
      log(e);
      return "busy";
    }
    if (claimed) {
      let res: CallResult;
      try {
        res = await run();
      } catch (e) {
        await Promise.resolve(kept.drop(key)).catch(() => undefined);
        throw e;
      }
      await Promise.resolve(kept.put(key, hash, JSON.stringify(res), IDEMPOTENCY_LIFE_S)).catch(log);
      return { res, replayed: false };
    }
    const deadline = Date.now() + 3000;
    for (;;) {
      let k: { hash: string; result: string | null } | null;
      try {
        k = await kept.get(key);
      } catch (e) {
        log(e);
        return "busy";
      }
      if (!k) break; // the first run failed and was forgotten: claim it again
      if (k.hash !== hash) return "conflict";
      if (k.result !== null) return { res: JSON.parse(k.result) as CallResult, replayed: true };
      if (Date.now() >= deadline) return "busy";
      await new Promise((r) => setTimeout(r, 25));
    }
  }
  return "busy";
}

/** A JSON Pointer (RFC 6901) in a decoded JSON value. */
function pointer(v: unknown, path: string): { found: boolean; value?: unknown } {
  if (path === "") return { found: true, value: v };
  if (!path.startsWith("/")) return { found: false };
  for (const raw of path.slice(1).split("/")) {
    const tok = raw.replaceAll("~1", "/").replaceAll("~0", "~");
    if (Array.isArray(v)) {
      const i = Number(tok);
      if (!/^\d+$/.test(tok) || i >= v.length) return { found: false };
      v = v[i];
    } else if (v && typeof v === "object" && tok in (v as Record<string, unknown>)) v = (v as Record<string, unknown>)[tok];
    else return { found: false };
  }
  return { found: true, value: v };
}

/** Replaces every {"$from", "path"} by the value it names in an earlier step's data. */
function resolveFrom(v: unknown, data: Map<string, unknown>): unknown {
  if (Array.isArray(v)) return v.map((x) => resolveFrom(x, data));
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o);
    if (keys.length === 2 && typeof o.$from === "string" && typeof o.path === "string") {
      if (!data.has(o.$from)) throw new Error(`dcp: step ${JSON.stringify(o.$from)} has no result to read`);
      const got = pointer(data.get(o.$from), o.path);
      if (!got.found) throw new Error(`dcp: nothing at ${JSON.stringify(o.path)} in step ${JSON.stringify(o.$from)}`);
      return got.value;
    }
    for (const k of keys) o[k] = resolveFrom(o[k], data);
  }
  return v;
}

type Told = { id: string; name: string; arguments: unknown; answer: (r: CallResult) => void };

/** The calls a business wants listening agents to run (§13.5). */
class Listeners {
  private seq = 0;
  private queued = new Map<string, Told[]>();
  private waiting = new Map<string, Told>();
  private wake = new Map<string, () => void>();

  tell(agent: string, name: string, args: unknown, timeoutMs: number): Promise<CallResult> {
    return new Promise((resolve, reject) => {
      const c: Told = { id: "t" + ++this.seq, name, arguments: args ?? {}, answer: resolve };
      this.queued.set(agent, [...(this.queued.get(agent) ?? []), c]);
      this.wake.get(agent)?.();
      setTimeout(() => {
        this.waiting.delete(c.id);
        this.queued.set(agent, (this.queued.get(agent) ?? []).filter((x) => x !== c));
        reject(new Error("dcp: the agent did not listen in time"));
      }, timeoutMs).unref?.();
    });
  }

  async take(agent: string, results: { id?: string; result?: CallResult }[], waitS: number): Promise<{ id: string; name: string; arguments: unknown }[]> {
    for (const r of results) {
      const c = r.id ? this.waiting.get(r.id) : undefined;
      if (c && r.result) {
        this.waiting.delete(c.id);
        c.answer(r.result);
      }
    }
    const grab = () => {
      const q = this.queued.get(agent) ?? [];
      this.queued.delete(agent);
      for (const c of q) this.waiting.set(c.id, c);
      return q.map(({ id, name, arguments: a }) => ({ id, name, arguments: a }));
    };
    let calls = grab();
    if (calls.length === 0 && waitS > 0) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, waitS * 1000);
        this.wake.set(agent, () => {
          clearTimeout(timer);
          resolve();
        });
      });
      this.wake.delete(agent);
      calls = grab();
    }
    return calls;
  }
}

/** §4.9: handshakes this minute, per agent and in all; allow() gives 0, or the seconds to wait. */
class Handshakes {
  private window = 0;
  private total = 0;
  private per = new Map<string, number>();
  allow(agent: string, l: { perAgent?: number; total?: number } = {}): number {
    const now = Math.floor(Date.now() / 1000);
    const w = Math.floor(now / 60);
    if (w !== this.window) {
      this.window = w;
      this.total = 0;
      this.per = new Map();
    }
    const wait = 60 - (now % 60);
    const per = l.perAgent ?? 60,
      total = l.total ?? 600;
    if ((total > 0 && this.total >= total) || (per > 0 && (this.per.get(agent) ?? 0) >= per) || this.per.size > 100_000) return wait;
    this.total++;
    this.per.set(agent, (this.per.get(agent) ?? 0) + 1);
    return 0;
  }
}
