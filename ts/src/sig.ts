// The standard road (decision 0257): RFC 9421 HTTP Message Signatures with Ed25519 over TLS 1.3, the profile UCP and
// Web Bot Auth use, in place of DCP's own sealed session; and JWS (RFC 7515, EdDSA per RFC 8037) for the signed
// objects inside messages. The same profile as the Go SDK (go/oa/sig.go, go/oa/jws.go).

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { httpbis } from "http-message-signatures";
import { CompactSign, compactVerify, importJWK } from "jose";
import type { Identity, PublicIdentity } from "./crypto.ts";

export const SIG_PROFILE = "rfc9421";
export const SIG_TAG = "dcp";
export const SIG_WINDOW_S = 60;
/** The signature label, as the Go SDK and RFC 9421's own examples name it. */
export const SIG_LABEL = "sig1";
export const TYP_IDENTITY = "dcp-identity+jwt";
export const TYP_QUOTE = "dcp-quote+jws";
export const TYP_RECEIPT = "dcp-receipt+jws";
const FIELDS = ["@method", "@authority", "@path", "content-digest", "signature-agent"];
const PARAMS = ["created", "expires", "keyid", "tag"];
const enc = new TextEncoder();

const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");

export interface JWK {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  kid: string;
  use?: string;
  alg?: string;
}

/** The RFC 7638 thumbprint of an Ed25519 OKP key, the kid Web Bot Auth names keys by. */
export function thumbprint(x: string): string {
  return b64url(sha256(enc.encode(`{"crv":"Ed25519","kty":"OKP","x":"${x}"}`)));
}

export function jwkOf(pub: PublicIdentity): JWK {
  const x = b64url(pub.ed25519());
  return { kty: "OKP", crv: "Ed25519", x, kid: thumbprint(x), use: "sig", alg: "EdDSA" };
}

export function contentDigest(body: Uint8Array | string): string {
  const b = typeof body === "string" ? enc.encode(body) : body;
  return `sha-256=:${Buffer.from(sha256(b)).toString("base64")}:`;
}

/** Signs a request: gives the headers to add (Content-Digest, Signature-Agent, Signature-Input, Signature). */
export async function signRequest(method: string, url: string | URL, body: Uint8Array | string, id: Identity, signerURL: string, headers: Record<string, string> = {}): Promise<Record<string, string>> {
  const kid = jwkOf(id.public()).kid;
  const now = Date.now();
  const h: Record<string, string> = { ...headers, "content-digest": contentDigest(body), "signature-agent": `"${signerURL}"` };
  const seed = id.ed25519Seed();
  const signed = await httpbis.signMessage(
    {
      key: { id: kid, alg: "ed25519", sign: async (data: Buffer) => Buffer.from(ed25519.sign(data, seed)) },
      name: SIG_LABEL,
      fields: FIELDS,
      params: PARAMS,
      paramValues: { created: new Date(now), expires: new Date(now + SIG_WINDOW_S * 1000), tag: SIG_TAG, keyid: kid },
    },
    { method, url: String(url), headers: h },
  );
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(signed.headers)) out[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
  return out;
}

export function signerURL(h: Headers | Record<string, string>): string {
  const raw = (h instanceof Headers ? h.get("signature-agent") : h["signature-agent"]) ?? "";
  const v = raw.trim().replace(/^"|"$/g, "");
  if (!v.startsWith("https://") && !v.startsWith("http://localhost") && !v.startsWith("http://127.0.0.1")) throw new Error("open action: Signature-Agent must be an https URL");
  return v;
}

/** Finds a signer's key by its discovery URL and the signature's keyid. */
export type KeyLookup = (signer: string, keyid: string) => Promise<PublicIdentity | null>;

/** Checks a signed request whose body was read; gives the signer and a digest of the signature for replay records. */
export async function verifyRequest(method: string, url: string, headers: Headers, body: Uint8Array, lookup: KeyLookup): Promise<{ signer: string; sigId: string }> {
  const signer = signerURL(headers);
  if (!(headers.get("signature-input") ?? "").includes(`tag="${SIG_TAG}"`)) throw new Error("open action: not a DCP signature");
  if (headers.get("content-digest") !== contentDigest(body)) throw new Error("open action: the body is not the one signed");
  const h: Record<string, string> = {};
  headers.forEach((v, k) => (h[k.toLowerCase()] = v));
  const ok = await httpbis.verifyMessage(
    {
      keyLookup: async (p) => {
        const kid = String(p.keyid ?? "");
        const pub = await lookup(signer, kid);
        if (!pub || jwkOf(pub).kid !== kid) return null;
        const raw = pub.ed25519();
        return { id: kid, algs: ["ed25519"], verify: async (data: Buffer, sig: Buffer) => ed25519.verify(sig, data, raw) };
      },
      requiredFields: FIELDS,
      requiredParams: PARAMS,
      maxAge: SIG_WINDOW_S,
      tolerance: 5,
    },
    { method, url, headers: h },
  );
  if (!ok) throw new Error("open action: signature refused");
  const sigId = Buffer.from(sha256(enc.encode(headers.get("signature") ?? ""))).subarray(0, 16).toString("hex");
  return { signer, sigId };
}

/** Signs payload as a compact JWS of type typ with the identity's Ed25519 key. */
export async function signJWS(id: Identity, payload: Uint8Array | string, typ: string): Promise<string> {
  const pub = jwkOf(id.public());
  const key = await importJWK({ kty: "OKP", crv: "Ed25519", x: pub.x, d: b64url(id.ed25519Seed()) }, "EdDSA");
  return new CompactSign(typeof payload === "string" ? enc.encode(payload) : payload).setProtectedHeader({ alg: "EdDSA", typ, kid: pub.kid }).sign(key);
}

/** Checks a compact JWS of type typ against a party's key and gives its payload. */
export async function verifyJWS(jws: string, pub: PublicIdentity, typ: string): Promise<Uint8Array> {
  const key = await importJWK({ kty: "OKP", crv: "Ed25519", x: b64url(pub.ed25519()) }, "EdDSA");
  const r = await compactVerify(jws, key, { algorithms: ["EdDSA"] });
  if (r.protectedHeader.typ !== typ) throw new Error("open action: JWS of another type");
  return r.payload;
}
