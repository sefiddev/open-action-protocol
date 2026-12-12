// §3.3: an old key vouches for the new one; a pinned party follows; a new key with no vouching is refused.
import { expect, test } from "bun:test";
import { Identity } from "../src/crypto.ts";
import { signDocument, verifyDocument } from "../src/protocol.ts";

test("key rotation", () => {
  const old = Identity.generate(true),
    next = Identity.generate(true),
    stranger = Identity.generate(true);
  const base = { name: "shop", endpoint: "https://shop.example/oa", pq: "preferred" as const, keys: { sign: [{ kid: "s2", alg: next.public().alg, pub: next.public().encode() }] } };
  const pinned = old.public();
  const rotated = JSON.stringify(signDocument(base, next, old));
  expect(verifyDocument(rotated, pinned).keys.sign[0]!.kid).toBe("s2");
  expect(verifyDocument(rotated).name).toBe("shop");
  expect(() => verifyDocument(JSON.stringify(signDocument(base, next)), pinned)).toThrow();
  expect(() => verifyDocument(JSON.stringify(signDocument(base, next, stranger)), pinned)).toThrow();
});
