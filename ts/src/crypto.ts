// Open Action security (spec §4): hybrid identities (Ed25519 + ML-DSA-65), hybrid sessions (X25519 + ML-KEM-768,
// HKDF-SHA-384, AES-256-GCM), a downgrade guard and replay protection. Same wire as the Go SDK's oacrypto.
import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { canonicalOf, canonicalWithout } from "./canon.ts";

export const CONTEXT = "io.github.sefiddev/open-action";
export const SIGN_HYBRID = "ed25519+mldsa65";
export const SIGN_CLASSIC = "ed25519";
export const KEM_HYBRID = "x25519+mlkem768";
export const KEM_CLASSIC = "x25519";
export type Purpose = "discovery" | "session" | "identity" | "notice" | "hello" | "receipt" | "rotation" | "quote";
export type PQ = "required" | "preferred" | "none";

export const MAX_SKEW_S = 300;
export const REPLAY_WINDOW_S = 600;
export const SESSION_MAX_AGE_S = 24 * 3600;

const enc = new TextEncoder();
const dec = new TextDecoder();
const ctx = enc.encode(CONTEXT);

export function b64(u: Uint8Array): string {
  return Buffer.from(u).toString("base64url");
}
export function unb64(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("open action: bad base64url");
  return new Uint8Array(Buffer.from(s, "base64url"));
}
function cat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
function signedMessage(purpose: Purpose, payload: Uint8Array): Uint8Array {
  return cat(enc.encode(CONTEXT + "\n" + purpose + "\n"), payload);
}

export class OAError extends Error {
  constructor(
    readonly code: "bad-signature" | "downgrade" | "pq-needed" | "stale" | "replay" | "expired" | "open",
    message: string,
  ) {
    super("open action: " + message);
  }
}

/** A party's signing key: always Ed25519, and ML-DSA-65 when hybrid. */
export class Identity {
  private constructor(
    private readonly edSeed: Uint8Array,
    private readonly mlSeed: Uint8Array | null,
    private readonly mlSecret: Uint8Array | null,
    private readonly mlPublic: Uint8Array | null,
  ) {}

  static generate(hybrid = true): Identity {
    return Identity.fromSeed(randomBytes(hybrid ? 64 : 32));
  }

  /** 32 bytes classic, 64 bytes hybrid: the same seed the Go SDK keeps. */
  static fromSeed(seed: Uint8Array): Identity {
    if (seed.length !== 32 && seed.length !== 64) throw new Error("open action: identity seed must be 32 or 64 bytes");
    if (seed.length === 32) return new Identity(seed, null, null, null);
    const ml = ml_dsa65.keygen(seed.slice(32));
    return new Identity(seed.slice(0, 32), seed.slice(32), ml.secretKey, ml.publicKey);
  }

  seed(): Uint8Array {
    return this.mlSeed ? cat(this.edSeed, this.mlSeed) : this.edSeed;
  }
  get hybrid(): boolean {
    return this.mlSecret !== null;
  }
  public(): PublicIdentity {
    const ed = ed25519.getPublicKey(this.edSeed);
    return new PublicIdentity(this.hybrid ? SIGN_HYBRID : SIGN_CLASSIC, ed, this.mlPublic);
  }
  /** The Ed25519 half, the key the standard road signs with (RFC 9421, JWS; decision 0257). */
  ed25519Seed(): Uint8Array {
    return this.edSeed;
  }
  sign(purpose: Purpose, payload: Uint8Array | string): string {
    const msg = signedMessage(purpose, typeof payload === "string" ? enc.encode(payload) : payload);
    const edSig = ed25519.sign(msg, this.edSeed);
    if (!this.mlSecret) return "oa1c." + b64(edSig);
    return "oa1." + b64(edSig) + "." + b64(ml_dsa65.sign(msg, this.mlSecret, { context: ctx }));
  }
}

export class PublicIdentity {
  constructor(
    readonly alg: string,
    private readonly ed: Uint8Array,
    private readonly ml: Uint8Array | null,
  ) {}
  get hybrid(): boolean {
    return this.ml !== null;
  }
  encode(): string {
    return b64(this.ml ? cat(this.ed, this.ml) : this.ed);
  }
  /** The Ed25519 half (decision 0257). */
  ed25519(): Uint8Array {
    return this.ed;
  }
  static parse(alg: string, pub: string): PublicIdentity {
    const raw = unb64(pub);
    if (alg === SIGN_CLASSIC) {
      if (raw.length !== 32) throw new Error("open action: ed25519 key must be 32 bytes");
      return new PublicIdentity(alg, raw, null);
    }
    if (alg === SIGN_HYBRID) {
      if (raw.length !== 32 + 1952) throw new Error("open action: hybrid sign key has the wrong size");
      return new PublicIdentity(alg, raw.slice(0, 32), raw.slice(32));
    }
    throw new Error(`open action: unknown sign alg ${alg}`);
  }
  /** A hybrid key accepts only a hybrid signature with both halves valid (spec §4.4). */
  verify(purpose: Purpose, payload: Uint8Array | string, sig: string): void {
    const msg = signedMessage(purpose, typeof payload === "string" ? enc.encode(payload) : payload);
    const parts = sig.split(".");
    let good = false;
    try {
      if (parts.length === 2 && parts[0] === "oa1c" && !this.ml) good = ed25519.verify(unb64(parts[1]!), msg, this.ed);
      else if (parts.length === 3 && parts[0] === "oa1" && this.ml)
        good = ed25519.verify(unb64(parts[1]!), msg, this.ed) && ml_dsa65.verify(unb64(parts[2]!), msg, this.ml, { context: ctx });
    } catch {
      good = false;
    }
    if (!good) throw new OAError("bad-signature", "bad signature");
  }
}

/** A party's session key pair: always X25519, and ML-KEM-768 when hybrid. */
export class KEMKey {
  private constructor(
    private readonly x: Uint8Array,
    private readonly mlSeed: Uint8Array | null,
    private readonly mlSecret: Uint8Array | null,
    private readonly mlPublic: Uint8Array | null,
  ) {}
  static generate(hybrid = true): KEMKey {
    return KEMKey.fromSeed(randomBytes(hybrid ? 96 : 32));
  }
  /** 32 bytes classic, 96 bytes hybrid: the same seed the Go SDK keeps. */
  static fromSeed(seed: Uint8Array): KEMKey {
    if (seed.length !== 32 && seed.length !== 96) throw new Error("open action: kem seed must be 32 or 96 bytes");
    if (seed.length === 32) return new KEMKey(seed, null, null, null);
    const ml = ml_kem768.keygen(seed.slice(32));
    return new KEMKey(seed.slice(0, 32), seed.slice(32), ml.secretKey, ml.publicKey);
  }
  seed(): Uint8Array {
    return this.mlSeed ? cat(this.x, this.mlSeed) : this.x;
  }
  get hybrid(): boolean {
    return this.mlSecret !== null;
  }
  public(): { alg: string; pub: string } {
    const x = x25519.getPublicKey(this.x);
    return { alg: this.hybrid ? KEM_HYBRID : KEM_CLASSIC, pub: b64(this.mlPublic ? cat(x, this.mlPublic) : x) };
  }
  /** @internal */ shared(eph: Uint8Array): Uint8Array {
    return x25519.getSharedSecret(this.x, eph);
  }
  /** @internal */ decap(ct: Uint8Array): Uint8Array {
    if (!this.mlSecret) throw new OAError("pq-needed", "no post-quantum key");
    return ml_kem768.decapsulate(ct, this.mlSecret);
  }
}

/** The downgrade guard (spec §4.4): whether this pair must use a hybrid session. */
export function needHybrid(selfPQ: string, selfHybrid: boolean, peerPQ: string, peerHybrid: boolean): boolean {
  const both = selfHybrid && peerHybrid;
  if (selfPQ === "required" || peerPQ === "required") {
    if (!both) throw new OAError("pq-needed", "post-quantum required but a side has no post-quantum key");
    return true;
  }
  return both && selfPQ !== "none" && peerPQ !== "none";
}

export interface OpenRequest {
  agent: string;
  kid: string;
  alg: string;
  x25519: string;
  mlkem?: string;
  nonce: string;
  time: number;
  sig?: string;
  [extra: string]: unknown;
}
export interface OpenAnswer {
  sid: string;
  expires: number;
  sig: string;
}
export interface StoredSession {
  id: string;
  expires: number;
  send: string;
  recv: string;
}

function derive(prk: Uint8Array, transcript: Uint8Array) {
  const info = (label: string) => cat(enc.encode(label), transcript);
  return {
    ab: expand(sha384, prk, info("oa1 a->b"), 32),
    ba: expand(sha384, prk, info("oa1 b->a"), 32),
    sid: b64(expand(sha384, prk, info("oa1 sid"), 16)),
  };
}

const nowS = () => Math.floor(Date.now() / 1000);

/** The business's side of oa/session.open. mustHybrid comes from needHybrid with the agent's discovery values. */
export function acceptSession(self: Identity, kem: KEMKey, req: OpenRequest, agent: PublicIdentity, mustHybrid: boolean, now = nowS()): { session: Session; answer: OpenAnswer } {
  if (Math.abs(now - req.time) > MAX_SKEW_S) throw new OAError("stale", "time too far off");
  const signed = enc.encode(canonicalWithout(req, "sig"));
  agent.verify("session", signed, String(req.sig ?? ""));
  if (req.alg === KEM_CLASSIC && mustHybrid) throw new OAError("downgrade", "classic session refused, both sides can do post-quantum");
  let ikm: Uint8Array;
  try {
    const sx = kem.shared(unb64(req.x25519));
    if (req.alg === KEM_CLASSIC) ikm = sx;
    else if (req.alg === KEM_HYBRID) ikm = cat(sx, kem.decap(unb64(String(req.mlkem ?? ""))));
    else throw new Error("alg");
  } catch (e) {
    if (e instanceof OAError) throw e;
    throw new OAError("open", "handshake does not open");
  }
  const nonce = unb64(req.nonce);
  if (nonce.length !== 32) throw new OAError("open", "bad nonce");
  const transcript = sha384(signed);
  const { ab, ba, sid } = derive(extract(sha384, ikm, nonce), transcript);
  const expires = now + SESSION_MAX_AGE_S;
  const sig = self.sign("session", cat(enc.encode(sid), transcript));
  return { session: new Session(sid, expires, ba, ab), answer: { sid, expires, sig } };
}

/** The agent's side: start a handshake to a business's published session key. */
export function openSession(agent: Identity, agentURL: string, kid: string, peer: { alg: string; pub: string }, hybrid: boolean, now = nowS()) {
  const raw = unb64(peer.pub);
  if (hybrid && peer.alg !== KEM_HYBRID) throw new OAError("pq-needed", "the business has no post-quantum key");
  const eph = x25519.utils.randomSecretKey();
  const sx = x25519.getSharedSecret(eph, raw.slice(0, 32));
  const nonce = randomBytes(32);
  const req: OpenRequest = { agent: agentURL, kid, alg: KEM_CLASSIC, x25519: b64(x25519.getPublicKey(eph)), nonce: b64(nonce), time: now };
  let ikm: Uint8Array = sx;
  if (hybrid) {
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(raw.slice(32));
    req.alg = KEM_HYBRID;
    req.mlkem = b64(cipherText);
    ikm = cat(sx, sharedSecret);
  }
  const signed = enc.encode(canonicalOf(req));
  req.sig = agent.sign("session", signed);
  const transcript = sha384(signed);
  const prk = extract(sha384, ikm, nonce);
  return {
    request: req,
    finish(ans: OpenAnswer, business: PublicIdentity): Session {
      const { ab, ba, sid } = derive(prk, transcript);
      if (ans.sid !== sid) throw new OAError("bad-signature", "session id differs");
      business.verify("session", cat(enc.encode(sid), transcript), ans.sig);
      return new Session(sid, Math.min(ans.expires, nowS() + SESSION_MAX_AGE_S), ab, ba);
    },
  };
}

export interface Sealed {
  session: string;
  nonce: string;
  time: number;
  body: Uint8Array<ArrayBuffer>;
}

/** Remembers (session, nonce) pairs for the replay window; a server with several instances shares one. */
export interface ReplayGuard {
  seen(sid: string, nonce: string, ttlS: number): boolean | Promise<boolean>;
}

export class MemoryGuard implements ReplayGuard {
  private m = new Map<string, number>();
  seen(sid: string, nonce: string, ttlS: number): boolean {
    const now = Date.now();
    if (this.m.size > 100_000) for (const [k, until] of this.m) if (until < now) this.m.delete(k);
    const k = sid + "\0" + nonce;
    const until = this.m.get(k);
    if (until !== undefined && until > now) return true;
    this.m.set(k, now + ttlS * 1000);
    return false;
  }
}

const aad = (sid: string, t: number, method: string, path: string) => enc.encode(`oa1\n${sid}\n${t}\n${method}\n${path}`);

/** A session: one key to send, one to receive (spec §4.5). */
export class Session {
  constructor(
    readonly id: string,
    readonly expires: number,
    private readonly sendKey: Uint8Array,
    private readonly recvKey: Uint8Array,
  ) {}
  store(): StoredSession {
    return { id: this.id, expires: this.expires, send: b64(this.sendKey), recv: b64(this.recvKey) };
  }
  static load(st: StoredSession, now = nowS()): Session {
    if (st.expires <= now) throw new OAError("expired", "session expired");
    const send = unb64(st.send),
      recv = unb64(st.recv);
    if (send.length !== 32 || recv.length !== 32) throw new Error("open action: bad stored session");
    return new Session(st.id, st.expires, send, recv);
  }
  seal(method: string, path: string, plaintext: Uint8Array | string, now = nowS()): Sealed {
    if (now >= this.expires) throw new OAError("expired", "session expired");
    const nonce = randomBytes(12);
    const pt = typeof plaintext === "string" ? enc.encode(plaintext) : plaintext;
    return { session: this.id, nonce: b64(nonce), time: now, body: new Uint8Array(gcm(this.sendKey, nonce, aad(this.id, now, method, path)).encrypt(pt)) };
  }
  async open(method: string, path: string, m: Sealed, guard: ReplayGuard | null, now = nowS()): Promise<string> {
    if (m.session !== this.id) throw new OAError("open", "other session");
    if (now >= this.expires) throw new OAError("expired", "session expired");
    if (Math.abs(now - m.time) > MAX_SKEW_S) throw new OAError("stale", "time too far off");
    let plain: Uint8Array;
    try {
      const nonce = unb64(m.nonce);
      if (nonce.length !== 12) throw new Error("nonce");
      plain = gcm(this.recvKey, nonce, aad(this.id, m.time, method, path)).decrypt(m.body);
    } catch {
      throw new OAError("open", "message does not open");
    }
    // counted only once it opened, so a forged message cannot burn a real nonce
    if (guard && (await guard.seen(this.id, m.nonce, REPLAY_WINDOW_S))) throw new OAError("replay", "message seen before");
    return dec.decode(plain);
  }
}

// ───── the DCP hello (spec §13.1), the business's side; the same derivation as the Go SDK's oacrypto/hello.go ─────
//   secret0 = X25519(S_x, e_x) ‖ ss(ct)   prk0 = Extract(salt = nonce, secret0)   th0 = SHA-384(the signed hello)
//   secret1 = X25519(f, e_x) ‖ ss(ct2)    prk1 = Extract(salt = prk0, secret1)    th1 = SHA-384(th0 ‖ answer's x25519, mlkem, expires)
// k_early comes from prk0 alone (no forward secrecy: the first flight carries only what may be replayed or read later);
// everything else from prk1, and confirm proves the business holds its static key.

export interface HelloRequest {
  agent: string;
  kid: string;
  alg: string;
  x25519: string;
  mlkem?: string;
  ek?: string;
  nonce: string;
  time: number;
  sig?: string;
}
export interface HelloAnswer {
  x25519: string;
  mlkem?: string;
  expires: number;
  sid: string;
  confirm: string;
}

const hexpand = (prk: Uint8Array, label: string, th: Uint8Array, n: number) => expand(sha384, prk, cat(enc.encode(label), th), n);

function earlySession(prk0: Uint8Array, th0: Uint8Array, now: number): Session {
  const k = hexpand(prk0, "dcp1 early", th0, 32);
  const unused = hexpand(prk0, "dcp1 early unused", th0, 32);
  const sid = b64(hexpand(prk0, "dcp1 early sid", th0, 16));
  // the business only receives under the first flight's key; nothing is ever sent back under it
  return new Session(sid, now + 2 * MAX_SKEW_S, unused, k);
}

/** The business's side of dcp/hello: its session, the first flight's one-way session, and the answer. */
export function acceptHello(kem: KEMKey, req: HelloRequest, agent: PublicIdentity, mustHybrid: boolean, now = nowS()): { session: Session; early: Session; answer: HelloAnswer } {
  if (Math.abs(now - req.time) > MAX_SKEW_S) throw new OAError("stale", "time too far off");
  const signed = enc.encode(canonicalWithout(req as unknown as Record<string, unknown>, "sig"));
  agent.verify("hello", signed, String(req.sig ?? ""));
  if (req.alg === KEM_CLASSIC && mustHybrid) throw new OAError("downgrade", "classic hello refused, both sides can do post-quantum");
  let secret0: Uint8Array, secret1: Uint8Array, ct2: Uint8Array | null = null;
  const f = x25519.utils.randomSecretKey();
  try {
    const ex = unb64(req.x25519);
    secret0 = kem.shared(ex);
    secret1 = x25519.getSharedSecret(f, ex);
    if (req.alg === KEM_CLASSIC) {
      if (req.mlkem || req.ek) throw new Error("classic hello with post-quantum parts");
    } else if (req.alg === KEM_HYBRID) {
      secret0 = cat(secret0, kem.decap(unb64(String(req.mlkem ?? ""))));
      const ek = unb64(String(req.ek ?? ""));
      if (ek.length !== 1184) throw new Error("ek");
      const { cipherText, sharedSecret } = ml_kem768.encapsulate(ek);
      secret1 = cat(secret1, sharedSecret);
      ct2 = cipherText;
    } else throw new Error("alg");
  } catch (e) {
    if (e instanceof OAError) throw e;
    throw new OAError("open", "hello does not open");
  }
  const nonce = unb64(req.nonce);
  if (nonce.length !== 32) throw new OAError("open", "bad nonce");
  const th0 = sha384(signed);
  const prk0 = extract(sha384, secret0, nonce);
  const early = earlySession(prk0, th0, now);
  const expires = now + SESSION_MAX_AGE_S;
  const part: { x25519: string; mlkem?: string; expires: number } = { x25519: b64(x25519.getPublicKey(f)), expires };
  if (ct2) part.mlkem = b64(ct2);
  const th1 = sha384(cat(th0, enc.encode(canonicalOf(part))));
  const prk1 = extract(sha384, secret1, prk0);
  const ab = hexpand(prk1, "dcp1 a->b", th1, 32);
  const ba = hexpand(prk1, "dcp1 b->a", th1, 32);
  const confirm = hexpand(prk1, "dcp1 confirm", th1, 32);
  const sid = b64(hexpand(prk1, "dcp1 sid", th1, 16));
  // the business sends with b->a and receives with a->b
  return { session: new Session(sid, expires, ba, ab), early, answer: { ...part, sid, confirm: b64(confirm) } };
}

// ───── session tickets and sealed references (spec §4.8, §4.7.1): a business that keeps nothing per agent ─────
// The same wire form as the Go SDK's oacrypto.Tickets: "t2.<hour>.<base64url(nonce ‖ ciphertext ‖ tag)>", a reference
// "r2.…"; the hour's key is random and kept by a TicketKeys store for TICKET_KEY_HOURS, then erased.
interface TicketBody {
  agent: string;
  exp: number;
  id?: string;
  recv?: string;
  send?: string;
  claims?: string;
}

/** §4.8: a business's ticket keys, one random 32-byte key per hour, shared by all its instances (one record an hour,
 *  never one per agent). `get` gives the key for an hour; with `create` it makes a random one when there is none,
 *  atomically (the first writer wins and every instance then reads that one), and null when there is none. A store
 *  erases keys older than TICKET_KEY_HOURS: once a key is gone no secret the business holds opens that hour's tickets,
 *  so recorded traffic stays closed even if the identity seed leaks later. Redis SET NX with an expiry fits. */
export interface TicketKeys {
  get(hour: number, create: boolean): Promise<Uint8Array | null> | Uint8Array | null;
}

export const TICKET_KEY_HOURS = 48;
export const TICKET_ACCEPT_HOURS = 25;

/** Keys in this process: one instance (a restart makes agents shake hands again once). */
export class MemoryTicketKeys implements TicketKeys {
  private readonly keys = new Map<number, Uint8Array>();
  get(hour: number, create: boolean): Uint8Array | null {
    const k = this.keys.get(hour);
    if (k || !create) return k ?? null;
    const n = randomBytes(32);
    this.keys.set(hour, n);
    for (const h of [...this.keys.keys()]) if (h <= hour - TICKET_KEY_HOURS) this.keys.delete(h);
    return n;
  }
}

/** §4.8 tickets and §4.7.1 sealed references, sealed under the hour's random key: "t2.<hour>.<b64>", "r2.<hour>.<b64>".
 *  (Until 2026-12-12 a key derived from the identity seed for each day, "t1.": no longer opened.) The keys of the hours
 *  used lately stay here, so a busy server reads its store once an hour, not once a request. */
export class Tickets {
  private cache = new Map<number, Uint8Array>();
  constructor(private readonly keys: TicketKeys) {}
  private async key(hour: number, create: boolean): Promise<Uint8Array | null> {
    const hit = this.cache.get(hour);
    if (hit) return hit;
    const k = await this.keys.get(hour, create);
    if (!k || k.length !== 32) return null;
    this.cache.set(hour, k);
    for (const h of [...this.cache.keys()]) if (h <= hour - TICKET_KEY_HOURS) this.cache.delete(h);
    return k;
  }
  private async seal(kind: string, body: TicketBody, now: number): Promise<string> {
    const hour = Math.floor(now / 3600);
    const k = await this.key(hour, true);
    if (!k) throw new Error("dcp: no ticket key");
    const nonce = randomBytes(12);
    const ct = gcm(k, nonce, enc.encode("dcp1 " + kind + "\n" + hour)).encrypt(enc.encode(JSON.stringify(body)));
    return kind + "." + hour + "." + b64(cat(nonce, ct));
  }
  private async open(kind: string, s: string, now: number): Promise<TicketBody | null> {
    const parts = s.split(".");
    if (parts.length !== 3 || parts[0] !== kind || s.length > 4096 || !parts[2] || !/^\d+$/.test(parts[1] ?? "")) return null;
    const hour = Number(parts[1]),
      cur = Math.floor(now / 3600);
    if (hour > cur || hour < cur - TICKET_ACCEPT_HOURS) return null;
    try {
      const k = await this.key(hour, false);
      if (!k) return null;
      const raw = unb64(parts[2]);
      if (raw.length < 28) return null;
      const b = JSON.parse(dec.decode(gcm(k, raw.subarray(0, 12), enc.encode("dcp1 " + kind + "\n" + parts[1])).decrypt(raw.subarray(12)))) as TicketBody;
      return b && typeof b === "object" && Number(b.exp) > now ? b : null;
    } catch {
      return null;
    }
  }
  /** The session's state for its agent to carry. */
  sealTicket(st: StoredSession, agent: string, now = nowS()): Promise<string> {
    return this.seal("t2", { agent, exp: st.expires, id: st.id, recv: st.recv, send: st.send }, now);
  }
  async openTicket(s: string, now = nowS()): Promise<{ st: StoredSession; agent: string } | null> {
    const b = await this.open("t2", s, now);
    if (!b || !b.id) return null;
    return { st: { id: b.id, expires: b.exp, send: b.send ?? "", recv: b.recv ?? "" }, agent: b.agent };
  }
  /** A verified identity (its claims, without the signature) sealed for the agent that presented it. */
  sealRef(agent: string, claimsJson: string, exp: number, now = nowS()): Promise<string> {
    return this.seal("r2", { agent, claims: claimsJson, exp }, now);
  }
  async openRef(s: string, agent: string, now = nowS()): Promise<string | null> {
    const b = await this.open("r2", s, now);
    return b && b.agent === agent && b.claims ? b.claims : null;
  }
  /** §9.3: the business's own check on a quote it issued, keyed by the hour's ticket key ("<hour>.<b64>"). */
  async quoteMAC(canonical: string, now = nowS()): Promise<string> {
    const m = await this.mac(canonical, Math.floor(now / 3600), true);
    if (!m) throw new Error("dcp: no ticket key");
    return m;
  }
  async checkQuoteMAC(canonical: string, mac: string, now = nowS()): Promise<boolean> {
    const h = Math.floor(now / 3600);
    for (const hour of [h, h - 1]) if ((await this.mac(canonical, hour, false)) === mac) return true;
    return false;
  }
  private async mac(canonical: string, hour: number, create: boolean): Promise<string | null> {
    const k = await this.key(hour, create);
    if (!k) return null;
    const qk = expand(sha256, extract(sha256, k, new Uint8Array(32)), enc.encode("dcp1 quote"), 32);
    return hour + "." + b64(hmac(sha256, qk, enc.encode(canonical)));
  }
}
