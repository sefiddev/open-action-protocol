// Fetch safety (spec §3.2), as the Go SDK's oa/fetch.go: a document fetched by a URL someone else chose is fetched only
// over https, never through a redirect, with a timeout and a size cap, and never from a special-use address. The host
// is resolved first and every address it resolves to is checked (a fetch API cannot check the connection itself, so a
// name that changes its answer between the check and the fetch is a narrow gap the Go SDK closes on the socket). A URL
// whose host is literally localhost, 127.0.0.1 or ::1 is local development and allowed.
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

export const MAX_DOCUMENT = 256 * 1024;

function local(h: string): boolean {
  const x = h.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  return x === "localhost" || x === "127.0.0.1" || x === "::1";
}

function v4(a: string): number[] | null {
  const p = a.split(".").map(Number);
  return p.length === 4 && p.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) ? p : null;
}

/** An address no fetched URL may reach (RFC 6890). */
export function specialAddress(addr: string): boolean {
  let a = addr.toLowerCase();
  if (a.startsWith("::ffff:")) a = a.slice(7);
  const p = v4(a);
  if (p) {
    const [x, y] = p as [number, number, number, number];
    return x === 0 || x === 10 || x === 127 || (x === 100 && y >= 64 && y <= 127) || (x === 169 && y === 254) || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 198 && (y === 18 || y === 19)) || x >= 224;
  }
  if (isIP(a) !== 6) return true;
  return a === "::" || a === "::1" || /^f[cd]/.test(a) || /^fe[89ab]/.test(a) || a.startsWith("ff");
}

/** Throws when a URL must not be fetched: not https (or http to the local machine), a user in it, or a host that
 *  resolves to a special-use address. */
export async function checkFetchURL(raw: string): Promise<URL> {
  const u = new URL(raw);
  if (u.username || u.password) throw new Error("dcp: refused to fetch this URL (§3.2)");
  const host = u.hostname;
  if (u.protocol === "http:" && local(host)) return u;
  if (u.protocol !== "https:") throw new Error("dcp: refused to fetch this URL (§3.2)");
  if (local(host)) return u;
  const addrs = isIP(host.replace(/^\[|\]$/g, "")) ? [{ address: host.replace(/^\[|\]$/g, "") }] : await lookup(host, { all: true });
  if (addrs.length === 0 || addrs.some((a) => specialAddress(a.address))) throw new Error("dcp: refused to fetch this URL: it resolves to a special-use address (§3.2)");
  return u;
}

/** A §3.2 fetch: checked URL, no redirect, a timeout, and the body read up to MAX_DOCUMENT bytes. */
export async function safeFetch(f: typeof fetch, raw: string, init: RequestInit = {}, timeoutMs = 10_000): Promise<{ status: number; ok: boolean; headers: Headers; text: string }> {
  await checkFetchURL(raw);
  const r = await f(raw, { ...init, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
  if (r.status >= 300 && r.status < 400 && r.status !== 304) throw new Error("dcp: refused to follow a redirect (§3.2)");
  const reader = r.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (reader)
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > MAX_DOCUMENT) {
        await reader.cancel();
        throw new Error("dcp: a document larger than the cap (§3.2)");
      }
      chunks.push(value);
    }
  const all = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.length;
  }
  return { status: r.status, ok: r.ok, headers: r.headers, text: new TextDecoder().decode(all) };
}
