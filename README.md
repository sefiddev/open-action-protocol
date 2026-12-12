<div align="center">

# DCP

### Duplex Commerce Protocol

AI agents and online stores, talking in both directions.<br>
Every message sealed end to end, with post-quantum keys.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![MCP extension](https://img.shields.io/badge/MCP-2026--07--28%20extension-6f42c1)](https://modelcontextprotocol.io/specification/2026-07-28)
[![Post-quantum](https://img.shields.io/badge/post--quantum-ML--KEM--768%20%C2%B7%20ML--DSA--65-0b7285)](#cryptography)
[![SDKs](https://img.shields.io/badge/SDKs-Go%20%C2%B7%20TypeScript%20%C2%B7%20PHP-2ea44f)](#get-started)
[![Outside review: not yet](https://img.shields.io/badge/outside%20review-not%20yet-orange)](SECURITY-REVIEW.md)

[Specification](spec/dcp-1.0.md) · [Get started](#get-started) · [Bridge to UCP and ACP](bridge) · [Security details](#security-details)

</div>

---

An assistant should be able to find a book for you, put it in your cart, show you the final price and place the order. A week later the store should be able to tell that same assistant the parcel has shipped. DCP is the protocol for that conversation: an extension of MCP where either side can start a call, and where nothing in between, not even a proxy that ends TLS, can read or change what they say.

| | **DCP** | UCP | ACP | MCP |
|---|:---:|:---:|:---:|:---:|
| The store can call the agent back | ✅ the same sealed calls, both ways | webhooks | webhooks | only inside an open session |
| …even an agent with no public address | ✅ `dcp/listen` | ❌ | ❌ | while connected |
| Messages encrypted beyond TLS | ✅ every one | ❌ | ❌ | ❌ |
| Post-quantum key exchange and signatures | ✅ hybrid | ❌ | ❌ | ❌ |
| What a proxy that ends TLS can do ([5 tests](#what-a-proxy-in-the-middle-can-do)) | **0 of 5** | 2 to 4 of 5 | 3 to 4 of 5 | 5 of 5 |
| A fake store with a valid certificate is caught | ✅ its key is pinned | ❌ | ❌ | ❌ |
| Forward secrecy of its own | ✅ | TLS only | TLS only | TLS only |
| State the store keeps per agent | none | none | none | a session per client |
| A price promised before you say yes | ✅ signed quote | ✅ AP2 mandate | ❌ | ❌ |
| Signed proof of what was agreed | ✅ every confirmed action | recommended on checkout | ❌ | ❌ |
| You limit what an agent may do, or cut it off | ✅ scopes, `signin.revoke` | ✅ OAuth scopes | ❌ | ❌ |
| A retried order runs once | ✅ | ✅ | ✅ | ❌ |
| Several dependent calls in one round trip | ✅ pipelines | ❌ | ❌ | ❌ |
| Your card stays out of the agent's hands | ✅ you pay on the store's page | ❌ payment handlers | ❌ delegated payment | no payments |
| Product search in the protocol | ✅ | ✅ | ❌ a product feed | ❌ |

<sub>From each protocol's published spec (UCP 2026-08-25, ACP 2026-04-17, MCP 2026-07-28) and from tests in this repository. ❌ means the spec doesn't have it, not that nobody could build it on top.</sub>

> [!NOTE]
> **Where the others are ahead.** UCP and ACP have the large platforms behind them; DCP runs in production between one assistant ([Sefid](https://sefid.dev)) and its stores. They let an agent pay, and DCP doesn't, on purpose. And nobody outside our team has reviewed DCP's cryptography yet.

## Contents

[How it works](#how-it-works) · [What a store offers](#what-a-store-offers) · [Get started](#get-started) · [In this repository](#in-this-repository) · [What we took from UCP and ACP](#what-we-took-from-ucp-and-acp) · [Security details](#security-details) · [The name](#the-name)

## How it works

Each side publishes one signed document with its keys and its endpoint. The first time they meet, each pins the other's key, the way SSH remembers a server. One round trip then opens a session and carries the first call with it. Everything after that is an ordinary MCP `tools/call`, sealed.

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (the assistant)
    participant S as Store
    A->>S: GET /.well-known/open-action.json
    S-->>A: signed document: keys, endpoint, tools
    Note over A: pins the store's key
    A->>S: dcp/hello + the first call, sealed
    S-->>A: answer + session ticket
    A->>S: products.search · cart.add · checkout.quote (sealed)
    S-->>A: results · a signed quote
    A->>S: checkout.start with the quote (idempotency key)
    S-->>A: the order + a signed receipt
    Note over S,A: days later
    S->>A: orders.update · payment.result (sealed, the other way)
```

A few questions people ask about any store protocol, and how DCP answers them:

| Question | DCP's answer |
|---|---|
| How many round trips until the first useful answer? | One. The first call rides inside the handshake (`dcp/hello`). |
| If the store's key leaks next year, can this year's traffic be read? | No. The store adds a fresh key share to every handshake, and both halves are hybrid. |
| A checkout timed out and the agent tried again. How many orders? | One. Orders only run with an idempotency key. |
| Buying is several calls. Why several round trips? | It isn't. A pipeline runs them in order, and a later step can read an earlier one's result. |
| The price changed between «here is your total» and «yes». What is charged? | The store's signed quote, or nothing. The order is placed on those terms or refused with `totals_changed`. |
| You want an agent to read your orders but never buy. Can the store hold it to that? | Yes. The scope travels in your signed identity, and `signin.revoke` cuts one agent off at one store. |
| The agent and the store remember the order differently. Whose log is right? | Neither is needed. The store signed a receipt. |
| The agent is an app on a phone, with no public address. Can the store reach it? | Yes. It listens down its own session (`dcp/listen`). |

## What a store offers

The commerce profile ([§9](spec/dcp-1.0.md)) is a set of tools any store can serve. Each tool says in its metadata whether it is public, needs a signed-in person, needs the person's yes, or needs an idempotency key, so an agent never has to guess.

| | Tools |
|---|---|
| **Catalog** | `products.search` · `products.get` (one, or up to 20 at once) · `products.related` (a substitute for something out of stock, things that go with it, similar) |
| **Cart** | `cart.get` · `cart.add` · `cart.remove` · `cart.clear` · `cart.merge` · `cart.coupons` |
| **Addresses** | `addresses.form` (the store's own countries and regions, as lists) · `addresses.list` · `addresses.add` |
| **Checkout** | `delivery.options` · `checkout.quote` (signed terms) · `checkout.start` (the order, and a link to the store's payment page) |
| **Orders** | `orders.list` · `orders.get`, with typed totals, parcels, refunds and the order's own page |
| **The person** | `signin.start` · `signin.verify` (the store's own sign-in code) · `signin.revoke` |
| **And back** | the store calls the agent with `orders.update`, `payment.result` and notices |

Money is always an integer in the currency's smallest unit. Totals come as typed lines (`subtotal`, `discount`, `delivery`, `tax`, `fee`, `total`), and the agent shows the store's numbers instead of doing its own sums.

## Get started

**Look at any DCP store from a terminal.** It checks the signed document, shows the keys and what the store speaks, and lists its public tools with their rules.

```bash
cd go && go run ./cmd/dcp inspect https://your-store.example
```

`dcp call <url> <tool> '<json>'` calls one public tool.

**Build a store or an agent.** Each SDK has a store (`Server`), an agent (`Client`) and the conformance tests:

| Stack | Where | What it speaks |
|---|---|---|
| Go | [`go/`](go), standard library only | everything |
| TypeScript (Bun or Node) | [`ts/`](ts), `@noble/*` | everything |
| PHP 7.4+, hybrid keys on 8.1+ | [`php/`](php) | everything but `dcp/listen` (a PHP request can't be held open), and it says so in its capabilities |

**On WordPress and WooCommerce,** install [Sefid WP Kit](https://github.com/sefiddev/sefid-wp-kit). Your shop gets its signed document and all the tools above, from WooCommerce's own data, with no code of yours.

**Answer the other protocols too.** Put the [bridge](bridge) in front of a DCP store and it also answers:

| Agents that speak | Where (under the bridge's address for the store) | What they get |
|---|---|---|
| UCP over REST | `/.well-known/ucp`, then `/ucp/v1/…` | catalog search, lookup and product; checkout sessions |
| UCP over MCP | `/ucp/mcp` | UCP's own tools: `search_catalog`, `create_checkout`, … |
| UCP over A2A | `/.well-known/agent-card.json`, then `/a2a` | `message/send` with structured actions |
| ACP | `/checkout_sessions` | checkout sessions, with ACP's bearer and `API-Version` |
| plain MCP | `/mcp` | `search_products`, `get_product`, `create_checkout`, … |

A checkout through the bridge ends where every protocol has a word for it, `requires_escalation` with a `continue_url`: a short page where the buyer types the store's own sign-in code and goes on to the store's payment page. Through the bridge an agent gets its own protocol's protection, not DCP's; the road from the bridge to the store stays sealed.

## In this repository

| | |
|---|---|
| [`spec/dcp-1.0.md`](spec/dcp-1.0.md) | the specification |
| [`spec/schemas/`](spec/schemas) | JSON Schemas for the shared types, with examples that must pass and examples that must fail |
| [`go/`](go) | `oacrypto` (keys, handshakes, sealing, canonical JSON) and `oa` (documents, server and client, pipelines, receipts, listen); `cmd/dcp`, the terminal tool |
| [`ts/`](ts) · [`php/`](php) | the TypeScript and PHP SDKs |
| [`conformance/`](conformance) | vectors made by the Go SDK, and a TypeScript and a PHP store the Go client drives on the wire |
| [`bridge/`](bridge) | the bridge to UCP (REST, MCP, A2A), ACP and plain MCP |
| [`bench/`](bench) | the proxy-in-the-middle tests, a real WooCommerce test host, and their raw results |
| [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md) · [`SECURITY.md`](SECURITY.md) | the package for an outside review · how to report a vulnerability |

## What we took from UCP and ACP

<details>
<summary>On 2026-12-12 we read both specs end to end and brought in what they do well. Credit where it's due.</summary>

<br>

| From | What DCP has now |
|---|---|
| UCP's AP2 mandate | a **signed quote**: the exact lines, delivery, coupons, tax and total, honoured until it expires and used once ([§9.3](spec/dcp-1.0.md)) |
| ACP and UCP checkout | **typed totals**, **delivery options**, **coupons** with a warning for each code that didn't apply, **messages** with a severity, disclosures that must be shown, order **status, parcels and refunds**, **return policies** as data |
| ACP's and UCP's catalog | **batch reads** with `notFound`, and **related products** |
| ACP's idempotency rules | a required key on orders and addresses, a store shared by every instance, a replay marked as one, a running duplicate that waits, a broken store that fails closed ([§13.2](spec/dcp-1.0.md)) |
| UCP's identity linking | **scopes**, **`signin.revoke`** and a fresh sign-in for a step worth more (`maxAge`) ([§9.4](spec/dcp-1.0.md)) |
| ACP's interventions, UCP's capability intersection | **interventions** in both signed documents, so a store never asks for a step the agent can't do, and a **`continue`** page on every dead end ([§3.4](spec/dcp-1.0.md), [§6.1](spec/dcp-1.0.md)) |
| UCP's versioning rules | what counts as additive and what as breaking, an **extension lifecycle**, and names owned by their authors ([§11.1](spec/dcp-1.0.md)) |
| both | **JSON Schemas** and a test over every JSON example in the spec; consent and write-only attribution |

On security we went past both: ticket keys that are random every hour and erased after two days, strict JSON at every entry, rules for fetching someone else's URL, a handshake limit before any post-quantum work, and key rotation the old key vouches for. All of it is below.

We left out payment by the agent (UCP's payment handlers, ACP's delegated payment) and state kept per agent.

</details>

## Security details

This part is for people who check protocols for a living. It says what DCP does, exactly, so you can verify it against the spec and the code, and where we are not sure.

> [!IMPORTANT]
> DCP has had **no outside cryptographic review**. Every security claim here is «by our own tests», never «proven». [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md) lists what a reviewer should look at and the questions we can't answer alone. Please report anything you find privately: [`SECURITY.md`](SECURITY.md).

### Threat model

**Protected against:** anyone between the agent and the store, including a proxy, CDN or load balancer that ends TLS with a certificate the agent trusts (reading, changing, replaying, redirecting); traffic recorded today and decrypted later with a quantum computer; a downgrade to classical keys; a leaked store key opening past sessions; a retried write running twice; a model that was talked into acting beyond what the person allowed.

**Not protected against:** a compromised store or agent server (it holds the keys); a proxy already in place at the very first contact (trust on first use pins it instead of the store); the person's own device; traffic analysis such as sizes and timing.

### Cryptography

| Use | Hybrid (preferred) | Classic (only if one side has no hybrid key) |
|---|---|---|
| Identity signatures | Ed25519 **and** ML-DSA-65 (FIPS 204); both must verify | Ed25519 (RFC 8032) |
| Key agreement | X25519 **and** ML-KEM-768 (FIPS 203), secrets concatenated | X25519 (RFC 7748) |
| Key derivation | HKDF-SHA-384 (RFC 5869) | same |
| Message protection | AES-256-GCM, a key per direction, a random 96-bit nonce per message | same |
| Hash | SHA-384 | same |

If ML-KEM or ML-DSA ever falls, the classical half still holds; if a quantum computer breaks the classical half, the post-quantum half still holds. Go uses only its standard library. TypeScript uses `@noble/*`. PHP uses sodium plus `paragonie/pqcrypto_compat` for the post-quantum half.

### Signatures

```text
sig     = "oa1."  base64url(ed25519_sig) "." base64url(mldsa65_sig)      hybrid
sig     = "oa1c." base64url(ed25519_sig)                                 classic
message = "io.github.sefiddev/open-action\n" purpose "\n" payload
```

The purpose separates every use of a key: `discovery`, `session`, `hello`, `identity`, `notice`, `receipt`, `quote`, `rotation`. The ML-DSA context string is `io.github.sefiddev/open-action`. Payloads are canonical JSON ([below](#canonical-and-strict-json)).

### Opening a session

**`dcp/hello`** ([§13.1](spec/dcp-1.0.md)) is one request. The agent signs it; the store proves itself by key confirmation from its published session key, KEMTLS-style, with no signature of its own in the hello:

```text
secret0 = X25519(e, S_x) ‖ ML-KEM.Decaps(S, ct)          S: the store's published session key
prk0    = HKDF-Extract(salt = nonce, secret0)
th0     = SHA-384(canonical signed hello)
k_early = HKDF-Expand(prk0, "dcp1 early" ‖ th0)          one sealed request rides in the hello

secret1 = X25519(f, e_x) ‖ ML-KEM.Decaps(ek, ct2)        f, ek: fresh for this hello
prk1    = HKDF-Extract(salt = prk0, secret1)
th1     = SHA-384(th0 ‖ canonical {x25519, mlkem, expires} of the answer)
sid, k_a→b, k_b→a, confirm = HKDF-Expand(prk1, "dcp1 sid" | "dcp1 a->b" | "dcp1 b->a" | "dcp1 confirm" ‖ th1)
```

The agent checks `confirm` in constant time before using the session. Every key after the first flight needs `secret1`, whose private halves are gone once the hello is answered, so a later leak of the store's session key opens no past session. The first flight has no forward secrecy, so it may only carry a `read` call or a call with an idempotency key, and a store refuses a hello whose `(agent, nonce)` it has seen within twice the clock window.

**The base handshake** (`oa/session.open`, [§4.3](spec/dcp-1.0.md)) is the older, three-request form: `ikm = x25519 ‖ mlkem`, `prk = HKDF-Extract(nonce, ikm)`, the keys and `sid` expanded with `"oa1 a->b"`, `"oa1 b->a"`, `"oa1 sid"` over `SHA-384(canonical request)`, and the store signs `sid ‖ transcript`. It has no forward secrecy of its own, which is why the hello exists. Sessions live at most 24 hours.

### Sealed messages

```text
OA-Session: <sid>    OA-Nonce: <12 random bytes>    OA-Time: <unix seconds>
Content-Type: application/oa-sealed
body = AES-256-GCM(k_direction, nonce, the JSON-RPC message, aad = "oa1" ‖ sid ‖ time ‖ method ‖ path)
```

A time more than 300 seconds off is refused. A message that changes anything is accepted once per `(sid, nonce)` within 600 seconds. A message that only reads may be answered without remembering its nonce: a replay changes nothing and its answer is sealed to a key only the agent holds (the rule TLS 1.3 gives early data, RFC 8446 §8 and RFC 8470). A tool with any effect must not be marked `read`.

### Session tickets

A store can keep nothing per agent ([§4.8](spec/dcp-1.0.md)). It seals the session (id, both keys, agent, expiry) into a ticket the agent sends back with every request:

```text
OA-Ticket: t2.<hour>.<base64url(nonce ‖ ciphertext ‖ tag)>       AES-256-GCM, aad = "dcp1 t2\n<hour>"
```

The ticket key is a random 256-bit key per hour, shared by the store's instances as one small record an hour, and **erased after 48 hours**. It is never derived from a long-lived secret, so once an hour's key is gone nothing the store still holds opens that hour's tickets. Tickets are accepted up to 25 hours old. One that doesn't open gets `-32011` and the agent shakes hands again. The person's verified identity can come back the same way, sealed and bound to the agent (`r2.<hour>.…`).

### Downgrade, pinning and rotation

- A classic session is allowed only if one side's signed document says `"pq": "none"` or lists no hybrid key. Documents are signed, so nobody can strip a hybrid key on the way. `"pq": "required"` refuses every classic session.
- Each side pins the other's first signing key on first contact. A changed key is taken only when the pinned key vouches for it: the new document carries `rotation`, the old key's signature (purpose `rotation`) over `{from, fromAlg, to, toAlg, issued}`, for at least 7 days ([§3.3](spec/dcp-1.0.md)). Otherwise the owner confirms the new key by hand.

### The person

When an agent acts for a signed-in person, it adds identity claims (`sub` or a verified phone or email, `aud` = the store's host, `iat`, `exp` at most 300 seconds later, optional `scope`), signed by the agent with purpose `identity` ([§4.7](spec/dcp-1.0.md), [§9.4](spec/dcp-1.0.md)). After the first call the store gives back a reference, so the 4.4 kB signature travels once. A tool's `scope` meta is enforced against the claims before the tool runs, and `signin.revoke` makes every identity that agent issued for that person before that moment stop counting. [§14](spec/dcp-1.0.md) requires an agent to keep one-time codes, tickets and identities in its own code, out of any model's context.

### Canonical and strict JSON

Signatures are over RFC 8785 (JCS) canonical JSON. Before anything is canonicalised or acted on, input that two parsers could read differently is refused with `-32700` ([§4.6](spec/dcp-1.0.md)): a key twice in one object (also when one copy is escaped), an integer whose double doesn't print back as the same digits (`9007199254740993`), an unpaired surrogate escape, bytes that aren't UTF-8. The check is one pass over the bytes; in Go it allocates nothing. The cases live in [`conformance/json-vectors.json`](conformance/json-vectors.json) and all three SDKs run them.

### Quotes and receipts

- **Quote** ([§9.3](spec/dcp-1.0.md)): the store signs the terms (purpose `quote`, over the canonical JSON without `sig`), valid at most 30 minutes, and adds `mac = "<hour>." base64url(HMAC-SHA256(HKDF(hour ticket key, info "dcp1 quote"), canonical quote without mac and sig))`, so it can check its own quote later in about a microsecond and keep nothing. The agent verifies the signature against the pinned key and sends the whole quote back with the person's yes.
- **Receipt** ([§13.4](spec/dcp-1.0.md)): when a tool marked `confirm: yes` is done, the store signs (purpose `receipt`) the canonical JSON of the agent, its own host, the tool, the arguments as sent, the result and the time.

### Strangers, floods and fetched URLs

- A handshake costs a post-quantum check and a decapsulation, so the store checks size, key id, clock and the agent's name first, and limits handshakes per agent and in total per minute (60 and 600 in the SDKs, 30 and 120 in the WordPress plugin), counted before any cryptography; past it, `-32017` with `retryAfter` ([§4.9](spec/dcp-1.0.md)).
- Every URL a party fetches because another party named it is `https` only, never follows a redirect, refuses special-use addresses (RFC 6890, cloud metadata included) on the resolved address, has timeouts, and reads at most 256 KiB ([§3.2](spec/dcp-1.0.md)).

### What a proxy in the middle can do

A server that ends TLS between the agent and the store: a CDN, a company proxy, a hacked load balancer. Each protocol at the best its spec names, tried with real calls ([`bench/caps.go`](bench/caps.go), `./dcp-bench caps`), with the same results on macOS and Linux:

| | Read the buyer's email and address | Change the order (2 → 9) | Replay «create checkout» | Replay it with a new idempotency key | Pose as the store |
|---|:---:|:---:|:---:|:---:|:---:|
| UCP REST | ⚠️ yes | ⚠️ yes | blocked | ⚠️ yes | ⚠️ yes |
| UCP REST, signed (RFC 9421) | ⚠️ yes | blocked | blocked | blocked | ⚠️ yes |
| ACP | ⚠️ yes | ⚠️ yes | blocked | ⚠️ yes | ⚠️ yes |
| ACP, signed | ⚠️ yes | blocked | blocked | ⚠️ yes | ⚠️ yes |
| MCP (official Go SDK) | ⚠️ yes | ⚠️ yes | ⚠️ yes | ⚠️ yes | ⚠️ yes |
| **DCP** | **blocked** | **blocked** | **blocked** | **blocked** | **blocked** |

With an honest TLS path all of them are safe from all five; the table is about the case where TLS ends somewhere the agent doesn't control. DCP's tampering test is one flipped bit of the sealed body. Not tested: UCP's recommended response signature on `complete_checkout`, whose keys come from a profile fetched over the same path.

### What we tested

| What | Where | Result |
|---|---|---|
| Hello, session, sealing, pinning, rotation, identity, scopes, quotes, receipts, idempotency | `go test -race ./...` | pass |
| A changed hello, another agent's key, a stale hello, a downgrade, an answer from another key, a changed answer | `go/oa` | all refused |
| A store's endpoint fed any body, sealed or plain | `FuzzServe` | 1.9 million inputs, no panic, no 5xx |
| Opening sealed messages, canonical JSON, strict JSON | `FuzzOpen`, `FuzzCanonical`, `FuzzCheckJSON` | 8.3 and 1.6 million inputs; strict JSON fuzzed until clean after one fix |
| The three SDKs on the same keys, signatures, handshakes, sealed bytes and canonical forms | [`conformance/`](conformance) | TypeScript and PHP pass (PHP 37 of 37) |
| Go against a TypeScript store and a PHP store, on the wire | `go test -tags interop ./oa` | pass, hybrid and classic |
| Every JSON example in the spec, and the schemas | `TestSchemasAndSpecExamples` | pass |
| Known vulnerabilities in dependencies and the toolchain | `govulncheck` on Go 1.27.5 | none |

**Not done yet:** a formal model (Tamarin or ProVerif) of the hello or the base session; a review of `paragonie/pqcrypto_compat`; anyone but us writing tests. The combiner, the hello's authentication, early data, GCM nonce budgets and ticket budgets are open questions in [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md).

**Run it all yourself** (Go 1.27.5 or later):

```bash
cd go && go vet ./... && go test -race ./... && go test -tags interop ./oa
cd go && go test -run '^$' -fuzz FuzzServe -fuzztime 5m ./oa
cd ts && bun install && bun test && bunx tsc --noEmit
cd php && composer install && php tests/vectors.php && php tests/client.php
cd bridge && go test -race ./...
cd bench && go build -o dcp-bench . && ./dcp-bench caps -dir /tmp/caps
```

## The name

We published this as «Open Action» on 2026-12-08 and renamed it DCP two days later. The first identifiers stay as they were (`io.github.sefiddev/open-action`, `/.well-known/open-action.json`, the `oa/…` methods), because that string is also the domain separator of every signature: renaming it would have broken every key already out there. What DCP added is named `dcp/…`, and a store built on the draft works with every DCP agent unchanged. This repository used to be `sefiddev/open-action-protocol`; GitHub forwards the old address.

## License

[Apache-2.0](LICENSE).
