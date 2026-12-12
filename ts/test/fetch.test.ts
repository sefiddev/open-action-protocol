// §3.2: what a fetch of someone else's URL refuses.
import { expect, test } from "bun:test";
import { checkFetchURL, safeFetch, specialAddress } from "../src/fetch.ts";

test("special-use addresses", () => {
  for (const a of ["127.0.0.1", "10.1.2.3", "192.168.0.9", "172.16.5.5", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "224.0.0.1"]) expect(specialAddress(a)).toBe(true);
  for (const a of ["85.198.11.85", "1.1.1.1", "2606:4700:4700::1111"]) expect(specialAddress(a)).toBe(false);
});

test("urls", async () => {
  await expect(checkFetchURL("http://shop.example/doc")).rejects.toThrow();
  await expect(checkFetchURL("https://user:pw@shop.example/doc")).rejects.toThrow();
  await expect(checkFetchURL("https://169.254.169.254/latest")).rejects.toThrow();
  await expect(checkFetchURL("https://[fc00::1]/x")).rejects.toThrow();
  expect((await checkFetchURL("http://127.0.0.1:9/x")).hostname).toBe("127.0.0.1");
});

test("a redirect is never followed, and a huge body is cut", async () => {
  const srv = Bun.serve({
    port: 0,
    fetch: (r) => (new URL(r.url).pathname === "/big" ? new Response("x".repeat(300 * 1024)) : Response.redirect("http://169.254.169.254/", 302)),
  });
  try {
    await expect(safeFetch(fetch, `http://127.0.0.1:${srv.port}/doc`)).rejects.toThrow(/redirect/);
    await expect(safeFetch(fetch, `http://127.0.0.1:${srv.port}/big`)).rejects.toThrow(/larger/);
  } finally {
    srv.stop(true);
  }
});
