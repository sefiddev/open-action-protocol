<div align="center">

# DCP

### Duplex Commerce Protocol

AI agents and online stores, talking in both directions.<br>
On the same standard security as UCP and Web Bot Auth.

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![MCP extension](https://img.shields.io/badge/MCP-2026--07--28%20extension-6f42c1)](https://modelcontextprotocol.io/specification/2026-07-28)
[![Signatures](https://img.shields.io/badge/RFC%209421-Ed25519-0b7285)](#security-details)
[![TLS](https://img.shields.io/badge/TLS%201.3-X25519MLKEM768-0b7285)](#security-details)
[![SDKs](https://img.shields.io/badge/SDKs-Go%20%C2%B7%20TypeScript%20%C2%B7%20PHP-2ea44f)](#get-started)

[Specification](spec/dcp-1.0.md) · [Get started](#get-started) · [Bridge to UCP and ACP](bridge) · [Security details](#security-details)

</div>

---

An assistant should be able to find a book for you, put it in your cart and place the order. A week later the store should be able to tell that same assistant the parcel has shipped, or that the book you wanted is back in stock. DCP is the protocol for that conversation: an extension of MCP where either side can start a call.

Most of what a store protocol needs, UCP, ACP and MCP already do well, and DCP does it the same way: product search, carts, typed totals, signed quotes, idempotent orders, scopes, standard signatures. The table is only about what DCP adds.

| | **DCP** | UCP | ACP | MCP |
|---|:---:|:---:|:---:|:---:|
| The store calls the agent's own tools, with data (shipped, paid, a message for the buyer, a question back) | ✅ the same calls, both ways | order webhooks | webhooks | only inside an open session |
| …even an agent on a phone with no public address | ✅ `dcp/listen` | ❌ | ❌ | while connected |
| The store tells agents its catalog changed (back in stock, a new price) | ✅ a change feed and small notices | ❌ order events only | ❌ | while connected |
| Every answer says *done*, *needs this*, or *refused*, in the store's own words, with a page to continue on | ✅ one envelope for every tool | per capability | per endpoint | ❌ |
| Several dependent calls in one round trip | ✅ pipelines | ❌ | ❌ | ❌ |
| Your card stays out of the agent's hands | ✅ you pay on the store's page | payment handlers | delegated payment | no payments |

<sub>From each protocol's published spec (UCP 2026-08-25, ACP 2026-04-17, MCP 2026-07-28). ❌ means the spec doesn't have it, not that nobody could build it on top.</sub>

> [!NOTE]
> **Where the others are ahead.** UCP and ACP have the large platforms behind them; DCP runs between one assistant ([Sefid](https://sefid.dev)) and its stores. They let an agent pay, and DCP doesn't, on purpose. And DCP's duplex only helps when the agent speaks DCP too: today's big assistants don't take calls from stores.

## Contents

[How it works](#how-it-works) · [What a store offers](#what-a-store-offers) · [Get started](#get-started) · [In this repository](#in-this-repository) · [Security details](#security-details) · [The name](#the-name)

## How it works

Each side publishes one document with its endpoint and its public key. Every request is signed with RFC 9421 HTTP Message Signatures, the way UCP and Web Bot Auth sign, and travels over TLS 1.3. There is no handshake and no session: the first call is the first round trip, and the store keeps nothing per agent.

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent (the assistant)
    participant S as Store
    A->>S: GET /.well-known/open-action.json
    S-->>A: endpoint, tools, its key as a JWK
    A->>S: products.search · cart.add · checkout.quote (each signed)
    S-->>A: results · a quote as a JWS
    A->>S: checkout.start with the quote (idempotency key)
    S-->>A: the order + a receipt as a JWS
    Note over S,A: days later
    S->>A: orders.update · payment.result · "back in stock" (signed by the store)
```

A few questions about the parts that are DCP's own:

| Question | DCP's answer |
|---|---|
| The book you asked about is back in stock next week. How does your assistant find out? | The store's feed moves and it sends a small signed notice; the assistant reads what changed and tells you. |
| The parcel shipped. Who starts that conversation? | The store, by calling the assistant's `orders.update` tool, signed as itself. |
| The assistant is an app on a phone, with no public address. Can the store reach it? | Yes. The app listens with `dcp/listen` and runs the store's calls as they come. |
| A size ran out between «add to cart» and «pay». How does the agent know what to ask you? | The answer says `needs`, names what is missing in the store's own words, and gives the form or a page to continue on. |
| Buying is several calls. Why several round trips? | It isn't. A pipeline runs them in order, and a later step can read an earlier one's result. |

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

**Look at any DCP store from a terminal.** It reads the document, shows the key and what the store speaks, and lists its public tools with their rules.

```bash
cd go && go run ./cmd/dcp inspect https://your-store.example
```

`dcp call <url> <tool> '<json>'` calls one public tool.

**Build a store or an agent.** Each SDK has a store (`Server`), an agent (`Client`) and the conformance tests:

| Stack | Where | What it speaks |
|---|---|---|
| Go | [`go/`](go): the standard library, `remitly-oss/httpsig-go` (RFC 9421), `go-jose` (JWS) | everything |
| TypeScript (Bun or Node) | [`ts/`](ts): `@noble/*`, `http-message-signatures` (RFC 9421), `jose` (JWS) | everything |
| PHP 7.4+ | [`php/`](php): sodium | everything but `dcp/listen` (a PHP request can't be held open), and it says so in its capabilities |

**On WordPress and WooCommerce,** install [Sefid WP Kit](https://github.com/sefiddev/sefid-wp-kit). Your shop gets its document and all the tools above, from WooCommerce's own data, with no code of yours.

**Answer the other protocols too.** Put the [bridge](bridge) in front of a DCP store and it also answers:

| Agents that speak | Where (under the bridge's address for the store) | What they get |
|---|---|---|
| UCP over REST | `/.well-known/ucp`, then `/ucp/v1/…` | catalog search, lookup and product; checkout sessions |
| UCP over MCP | `/ucp/mcp` | UCP's own tools: `search_catalog`, `create_checkout`, … |
| UCP over A2A | `/.well-known/agent-card.json`, then `/a2a` | `message/send` with structured actions |
| ACP | `/checkout_sessions` | checkout sessions, with ACP's bearer and `API-Version` |
| plain MCP | `/mcp` | `search_products`, `get_product`, `create_checkout`, … |

A checkout through the bridge ends where every protocol has a word for it, `requires_escalation` with a `continue_url`: a short page where the buyer types the store's own sign-in code and goes on to the store's payment page. Each side keeps its own protocol's protection; the road from the bridge to the store is DCP's signed road.

## In this repository

| | |
|---|---|
| [`spec/dcp-1.0.md`](spec/dcp-1.0.md) | the specification |
| [`spec/schemas/`](spec/schemas) | JSON Schemas for the shared types, with examples that must pass and examples that must fail |
| [`go/`](go) | `oa` (documents, server and client, RFC 9421 signing, JWS, pipelines, receipts, listen) and `oacrypto` (keys, strict JSON, and the sealed session of before 2026-12-12); `cmd/dcp`, the terminal tool |
| [`ts/`](ts) · [`php/`](php) | the TypeScript and PHP SDKs |
| [`conformance/`](conformance) | vectors made by the Go SDK, and a TypeScript and a PHP store the Go client drives on the wire |
| [`bridge/`](bridge) | the bridge to UCP (REST, MCP, A2A), ACP and plain MCP |
| [`bench/`](bench) | the capacity and proxy tests, a real WooCommerce test host, and their raw results |
| [`SECURITY.md`](SECURITY.md) · [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md) | how to report a vulnerability · the notes for a reviewer |

## Security details

DCP doesn't invent its own security. It uses the parts the web already reviews and runs, the same ones UCP, Web Bot Auth and AP2 use, so there is nothing new here for a cryptographer to check.

| What | Standard | Same as |
|---|---|---|
| Privacy of every message, post-quantum | **TLS 1.3** with the hybrid **X25519MLKEM768** key exchange (X25519 and ML-KEM-768, FIPS 203); Go's default since 1.24 | Chrome, Cloudflare, every modern browser |
| Who is calling: the agent, or the store calling back | **RFC 9421 HTTP Message Signatures**, Ed25519 | UCP's request signatures, Web Bot Auth |
| The body was not changed | `Content-Digest` (**RFC 9530**, SHA-256), covered by the signature | UCP |
| Where the keys are | the party's document, as **JWKs** (RFC 7517, Ed25519 per RFC 8037), named by their **RFC 7638** thumbprints | UCP profiles, Web Bot Auth key directories |
| The signed-in person, the quote, the receipt | **JWS** (RFC 7515), EdDSA, a `typ` for each kind | AP2's merchant authorization |

**The signature profile.** Every request covers `("@method" "@authority" "@path" "content-digest" "signature-agent")` with the parameters `created`, `expires` (60 seconds later), `keyid` (the key's thumbprint) and `tag="dcp"`, under the label `sig1`. `Signature-Agent` carries the signer's document URL, the header Web Bot Auth uses. A store checks the signature against the key in the agent's document; an agent checks the store's calls and notices against the key in the store's document, the one it first saw.

**Replays.** A signature is good for 60 seconds. A call that changes anything is refused the second time its signature is seen in that window, and orders and addresses also need an idempotency key, so a retry never runs twice. A call that only reads may be answered again: the answer goes back over the same TLS connection to the same agent.

**Nothing kept per agent.** There are no sessions. A store verifies each request on its own with the caller's public key; the only records are the signatures of writes for 60 seconds and the idempotency keys of orders.

**The person.** When an agent acts for someone, it sends their identity as a JWS it signs (`typ: dcp-identity+jwt`): `sub` or a verified phone or email, `aud` = the store's host, `iat`, and `exp` at most 300 seconds later, with an optional `scope`. A tool's scope is enforced before it runs, and `signin.revoke` cuts one agent off at one store. [§14](spec/dcp-1.0.md) asks an agent to keep one-time codes and identities in its own code, out of any model's context.

**Quotes and receipts.** A quote is the store's terms as a JWS (`typ: dcp-quote+jws`), honoured until it expires (at most 30 minutes) and used for one order; the store also adds an HMAC so it can check its own quote later without keeping it. A receipt for a confirmed action is a JWS over what was agreed.

**What we wrote ourselves.** Only glue. Go uses [`remitly-oss/httpsig-go`](https://github.com/remitly-oss/httpsig-go) and [`go-jose`](https://github.com/go-jose/go-jose); TypeScript uses [`http-message-signatures`](https://github.com/dhensby/node-http-message-signatures), [`jose`](https://github.com/panva/jose) and `@noble/curves`. PHP has no mature RFC 9421 library, so the PHP SDK builds the signature base for DCP's one fixed profile itself, on sodium's Ed25519; it passes RFC 9421's own Ed25519 example (Appendix B.2.6) and RFC 8037's JWS example (Appendix A.4), and talks to the Go library on the wire.

**What this does not protect against.** A compromised store or agent server (it holds its own key). A proxy that ends TLS with a certificate you trust can read what passes and pose as the store's answers; it cannot change a signed request, reuse one, or forge a quote, a receipt or the store's calls back, which are all signed. That is the same line UCP's signed requests draw.

**Strict JSON and fetched URLs.** Input that two parsers could read differently is refused before anything acts on it ([§4.6](spec/dcp-1.0.md)): a key twice in one object, an integer a double can't hold exactly, a lone surrogate, bytes that aren't UTF-8. Every URL a party fetches because another party named it is `https` only, never follows a redirect, refuses special-use addresses on the resolved address, and reads at most 256 KiB ([§3.2](spec/dcp-1.0.md)).

**Before 2026-12-12** DCP sealed every message itself, with its own post-quantum handshake. That road still answers during the move, so no store or agent stops working, and it will be retired on a date the spec gives. A party chooses the standard road by publishing `"signatures": "rfc9421"` in its document.

### What we tested

| What | Where | Result |
|---|---|---|
| Signed calls, the person's identity, the change feed, quotes, notices; a replayed write, a changed body, another key, an unknown agent, a swapped `Signature-Agent` | `go test -race ./...` | pass; every tampered case refused |
| A store's endpoint fed any body and any signature headers | `FuzzSigned` | 3.96 million inputs, no 5xx, nothing taken |
| Go against a TypeScript store and a PHP store, and both clients against the Go store, on the wire | `go test -tags interop ./oa`, `bun test`, `php tests/client.php` | pass on the signed road |
| RFC 9421 Appendix B.2.6, RFC 8037 Appendix A.3 and A.4 | `php tests/sig.php`, `go test ./oa` | pass |
| Every JSON example in the spec, and the schemas | `TestSchemasAndSpecExamples` | pass |
| Verifying one signed request in PHP 8.6 | a micro-benchmark | about 27 µs |

**Run it all yourself** (Go 1.27.5 or later):

```bash
cd go && go vet ./... && go test -race ./... && go test -tags interop ./oa
cd go && go test -run '^$' -fuzz FuzzSigned -fuzztime 5m ./oa
cd ts && bun install && bun test && bunx tsc --noEmit
cd php && composer install && php tests/sig.php && php tests/vectors.php && php tests/client.php
cd bridge && go test -race ./...
```

## The name

We published this as «Open Action» on 2026-12-08 and renamed it DCP two days later. The first identifiers stay as they were (`io.github.sefiddev/open-action`, `/.well-known/open-action.json`, the `oa/…` methods), because that string is also the domain separator of every signature: renaming it would have broken every key already out there. What DCP added is named `dcp/…`, and a store built on the draft works with every DCP agent unchanged. This repository used to be `sefiddev/open-action-protocol`; GitHub forwards the old address.

## License

[Apache-2.0](LICENSE).
