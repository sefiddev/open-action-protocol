// The standard road in TypeScript (decision 0257): RFC 9421 signing and checking, JWS identities, RFC 8037 vectors.
import { expect, test } from "bun:test";
import { Identity, signClaimsJWS, signRequest, thumbprint, verifyClaimsJWS, verifyJWS, verifyRequest, PublicIdentity } from "../src/index.ts";

const me = Identity.generate(false);
const url = "https://agent.example/.well-known/open-action.json";
const lookup = async (signer: string) => (signer === url ? me.public() : null);

test("a signed request verifies, and a changed one does not", async () => {
  const body = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';
  const h = await signRequest("POST", "https://shop.example/dcp", body, me, url, { "content-type": "application/json" });
  const r = await verifyRequest("POST", "https://shop.example/dcp", new Headers(h), new TextEncoder().encode(body), lookup);
  expect(r.signer).toBe(url);
  await expect(verifyRequest("POST", "https://shop.example/dcp", new Headers(h), new TextEncoder().encode('{"x":1}'), lookup)).rejects.toThrow();
  await expect(verifyRequest("POST", "https://other.example/dcp", new Headers(h), new TextEncoder().encode(body), lookup)).rejects.toThrow();
  await expect(verifyRequest("POST", "https://shop.example/dcp", new Headers({ ...h, "signature-agent": '"https://evil.example/x.json"' }), new TextEncoder().encode(body), lookup)).rejects.toThrow();
});

test("an identity JWS is taken only for its own host and agent", async () => {
  const jws = await signClaimsJWS({ phone: "+98912", via: "business" }, me, "shop.example");
  expect((await verifyClaimsJWS(jws, me.public(), "shop.example")).phone).toBe("+98912");
  await expect(verifyClaimsJWS(jws, me.public(), "other.example")).rejects.toThrow();
  await expect(verifyClaimsJWS(jws, Identity.generate(false).public(), "shop.example")).rejects.toThrow();
});

test("RFC 8037: the A.3 thumbprint and the A.4 JWS", async () => {
  const x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
  expect(thumbprint(x)).toBe("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
  const pub = PublicIdentity.parse("ed25519", x);
  const jws = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";
  await expect(verifyJWS(jws, pub, "dcp-quote+jws")).rejects.toThrow(); // no typ: not taken as a DCP object
});
