// §4.6: the shared vectors every SDK runs (conformance/json-vectors.json).
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { canonical } from "../src/canon.ts";

const v = JSON.parse(readFileSync(join(import.meta.dir, "../../conformance/json-vectors.json"), "utf8")) as { cases: { name: string; json: string; ok: boolean; canonical?: string }[] };

for (const c of v.cases)
  test(c.name, () => {
    if (!c.ok) expect(() => canonical(c.json)).toThrow();
    else expect(canonical(c.json)).toBe(c.canonical!);
  });

test("a typical request is checked fast", () => {
  const body = JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "products.search", arguments: { q: "شاهنامه", limit: 10 }, _meta: { "io.github.sefiddev/open-action-guest": "0123456789abcdef0123456789abcdef" } } });
  const t0 = performance.now();
  for (let i = 0; i < 10000; i++) canonical(body);
  expect((performance.now() - t0) / 10000).toBeLessThan(0.05); // ms each, parse and canonical included
});
