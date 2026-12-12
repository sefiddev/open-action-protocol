# DCP, the Duplex Commerce Protocol

**Commerce between AI agents and online stores, in both directions, with every message sealed by post-quantum cryptography.** An open extension of MCP, under Apache-2.0.

- **Both ways.** The agent calls the store, and the store calls the agent back, even an agent with no public address.
- **Sealed.** Beyond TLS, every message is encrypted and authenticated end to end, with keys from a hybrid X25519 + ML-KEM-768 handshake.
- **Post-quantum.** Hybrid key exchange and hybrid signatures (Ed25519 + ML-DSA-65). None of UCP, ACP or MCP names any.
- **Light on a small host.** On a real WooCommerce store with one vCPU, a sealed DCP read costs the host what a plain JSON read costs (about 53 to 59 ms for every protocol: WordPress itself is most of it), and a day of a million store operations costs 16.6 CPU hours, about what plain UCP costs (16.9), against 17.2 for signed UCP and 24.0 for MCP, and leaves half UCP's database rows. [Measured](#lightness-on-a-cheap-woocommerce-host).
- **Nothing kept per agent.** A store hands each agent its session as a sealed ticket and answers reads without remembering them, so any of its servers answers any request with nothing shared between them. With 100 requests in flight, one core answers 21,756 sealed product reads a second: 2.2 times plain MCP, 2.8 times signed UCP. [Measured](#capacity-100-requests-at-once).
- **Built for many calls.** A session and the first call in one round trip; a retried order runs once; several dependent calls in one round trip; a signed receipt for every confirmed order.
- **The best of UCP and ACP, too.** A quote the store signs and honours, typed totals, delivery choices, coupons, return policies, sign-in scopes and revocation, interventions, idempotency rules and JSON Schemas, all brought in on 2026-12-12 as additions that break nothing. [What DCP took](#what-dcp-took-from-ucp-and-acp).
- **Reaches every agent.** Through the [bridge](#reach-every-agent-from-one-dcp-store), one DCP store is also a UCP (REST, MCP and A2A), ACP and plain MCP store.
- **Three SDKs.** Go, TypeScript and PHP (WordPress and WooCommerce), all passing the same conformance vectors and tested against each other on the wire.

*Published as the «Open Action» draft on 2026-12-08 and completed as DCP on 2026-12-10; every identifier of the draft still works ([the name](#the-name)).*

## Contents

- [Where DCP is ahead](#where-dcp-is-ahead)
- [What DCP took from UCP and ACP](#what-dcp-took-from-ucp-and-acp)
- [Where DCP is not ahead](#where-dcp-is-not-ahead)
- [Reach every agent from one DCP store](#reach-every-agent-from-one-dcp-store)
- [Measured](#measured)
- [How DCP works](#how-dcp-works)
- [Get started](#get-started)
- [What is here](#what-is-here)
- [Security and review](#security-and-review)
- [How it was measured](#how-it-was-measured)
- [The name](#the-name) · [Checks](#checks)

## Where DCP is ahead

Each row from the protocols' own published specs (UCP 2026-08-25, ACP 2026-04-17, MCP 2026-07-28) or from a test in this repository; «measured» rows link to the test.

| | DCP | [UCP](https://ucp.dev/latest/specification/overview/) | [ACP](https://github.com/agentic-commerce-protocol/agentic-commerce-protocol) | [MCP](https://modelcontextprotocol.io/specification/2026-07-28) |
|---|---|---|---|---|
| A day of a million store operations on a one-vCPU WooCommerce host ([measured](#lightness-on-a-cheap-woocommerce-host)) | **16.6 CPU hours, 40 thousand rows left** | 16.9 h, 80 thousand rows; signed: 17.2 h | not comparable: its catalog is a feed outside the protocol | 24.0 h: a session opened per conversation |
| Sealed or signed requests one core answers, 100 in flight ([measured](#capacity-100-requests-at-once)) | **21,756 product reads a second**, every message sealed | 7,644 signed (31,035 with nothing signed) | n/a: no catalog in the protocol | 10,046 |
| State a business keeps per agent | **none**: the session is a ticket the agent carries, reads are not remembered ([§4.8](spec/dcp-1.0.md), [§4.5](spec/dcp-1.0.md)) | none, and nothing sealed | none, and nothing sealed | a session per client, by default |
| Post-quantum key exchange and signatures | **yes**: X25519 + ML-KEM-768, Ed25519 + ML-DSA-65 ([§4](spec/dcp-1.0.md)) | none named (ES256, ES384, EdDSA) | none named | none named |
| Messages encrypted beyond TLS | **yes**: every message, AES-256-GCM ([§4.5](spec/dcp-1.0.md)) | no: optional request signatures | no: an optional request signature | no |
| A middlebox that ends TLS ([measured](#what-a-middlebox-can-do)) | **can do 0 of 5 things** | 2 of 5 with signatures on, 4 without | 3 of 5 with its signature on, 4 without | 5 of 5 |
| The store calls the agent | **yes**: the same sealed tool calls, both ways ([§3.1](spec/dcp-1.0.md)) | order webhooks | order webhooks | notifications inside an open session |
| …when the agent has no public address | **yes**: `dcp/listen` ([§13.5](spec/dcp-1.0.md)) | no | no | while its session is open |
| An impostor store with a valid certificate is caught | **yes**: the store's key is pinned ([§3](spec/dcp-1.0.md)) | no | no | no |
| Forward secrecy of its own | **yes**: in the hello ([§13.1](spec/dcp-1.0.md)) | TLS's | TLS's | TLS's |
| Signed proof of what was agreed | **yes**: a post-quantum receipt on every confirmed action ([§13.4](spec/dcp-1.0.md)) | a classical response signature, recommended on `complete_checkout` | no | no |
| Several dependent calls in one round trip | **yes**: pipelines ([§13.3](spec/dcp-1.0.md)) | no | no | no (batching left in 2025-06-18) |
| The buyer's money stays out of the agent's hands | **yes**: the buyer pays on the store's own page | no: payment handlers, AP2 | no: delegated payment | no protocol for it |
| A retried write runs once | yes ([§13.2](spec/dcp-1.0.md)) | yes | yes | no |
| Product search in the protocol | yes ([§9](spec/dcp-1.0.md)) | yes | no: a product feed | no |
| A price the store promises before the yes | **yes**: a post-quantum signed quote, checked by the store with a MAC and nothing kept ([§9.3](spec/dcp-1.0.md)) | yes: an AP2 mandate (classical signatures) | no: totals in a session the store keeps | no |
| The buyer limits what an agent may do, and cuts it off | **yes**: scopes in the signed identity, `signin.revoke` ([§9.4](spec/dcp-1.0.md)) | yes: OAuth scopes in identity linking | no | no |
| A store never sends a step the agent cannot carry out | yes: interventions in both signed documents ([§3.4](spec/dcp-1.0.md)) | yes: capability intersection | yes: interventions | no |

## What DCP took from UCP and ACP

On 2026-12-12 we read both specifications in full (UCP at `6ebfda2`, ACP at `7fdd78d`) and brought into DCP what they do well, as additions to version 1 that break nothing ([§11.1](spec/dcp-1.0.md)). With credit where it came from:

| From | What DCP has now |
|---|---|
| UCP's AP2 mandate | a **signed quote**: the store's exact lines, delivery, coupons, tax and total, signed with its key and honoured until it expires; an order on it is placed on those terms or refused (`totals_changed`), and a quote is used once ([§9.3](spec/dcp-1.0.md)) |
| ACP and UCP checkout | **typed totals** (`total@1`), **delivery options**, **coupons** with a warning for each code that did not apply, **messages** with severity and disclosures that must be shown, order **status, fulfilments and adjustments**, **return policies** as data ([§9.3](spec/dcp-1.0.md)) |
| ACP's catalog and UCP's | **batch reads** with `notFound` and **related products** (substitute, goes well with, similar) |
| ACP's idempotency rules | written rules for a retried write: a required key on orders and addresses, a shared store for several instances, a replay marked, a running duplicate waits, a broken store fails closed ([§13.2](spec/dcp-1.0.md)) |
| UCP's identity linking | **sign-in scopes** (read orders but not buy), **`signin.revoke`** to cut one agent off at one store, and a fresh sign-in for a step worth more (`maxAge`) ([§9.4](spec/dcp-1.0.md)) |
| ACP's interventions and UCP's capability intersection | **interventions** in both signed documents, so a store never sends a step the agent cannot carry out, and **`continue`**, the store's own page, on every dead end ([§3.4](spec/dcp-1.0.md), [§6.1](spec/dcp-1.0.md)) |
| UCP's versioning rules | what is additive and what is breaking, an **extension lifecycle**, and names owned by their authors ([§11.1](spec/dcp-1.0.md)) |
| both | **JSON Schemas** for the shared types and a test that checks every JSON example of the spec ([`spec/schemas`](spec/schemas)); consent and write-only attribution; `SECURITY.md` |

And where we went further than either: **random hourly ticket keys erased after 48 hours** (a key read later opens no recorded traffic, [§4.8](spec/dcp-1.0.md)), **strict JSON** refused at every entry (duplicate keys, inexact integers, lone surrogates; 330 ns with no allocation, [§4.6](spec/dcp-1.0.md)), **fetch safety** for every URL a party fetches ([§3.2](spec/dcp-1.0.md)), a **handshake limit** before any post-quantum work ([§4.9](spec/dcp-1.0.md)), and **key rotation** the old key vouches for ([§3.3](spec/dcp-1.0.md)). Together they cost DCP 1.4% of its reads a second on one core and 3.7% of its order-status calls (same box, same minute, [`bench/results/capacity-20261212-ab-best-of-all.md`](bench/results/capacity-20261212-ab-best-of-all.md)).

What we did not take: payment by the agent (UCP's payment handlers, ACP's delegated payment) and state kept per agent; the buyer pays on the store's own page, and a store keeps nothing per agent.

## Where DCP is not ahead

- **Against plain JSON with nothing sealed.** With 100 requests in flight, UCP with no signatures answers 31,035 reads a second on one core and DCP 21,756: sealing every message costs about 14 µs a request. Against UCP signed, as it recommends, DCP answers 2.8 times as many.
- **A confirmed order costs the host more.** The store signs a post-quantum receipt for every order the buyer said yes to: a checkout made ready to pay is 131.5 ms of the host's CPU, against 91 to 92 for ACP and MCP (UCP takes 145 over its two requests). At 2% of a day's work it is under 0.3 CPU hours in a million operations.
- **The first contact** costs 22.0 kB against 2.8 to 5.0 kB, and 129 ms of the host against 107 for UCP: two post-quantum keys and a hybrid handshake, once per agent and store a day. The document's hourly refresh is a 304 of 737 bytes.
- **CPU on a WordPress host is about a tie with plain UCP.** A day of a million operations is 16.6 CPU hours for DCP and 16.9 for UCP with nothing signed (plugin 3.10.0), inside the 3% by which runs vary; DCP is ahead of signed UCP and MCP, not clearly of UCP with nothing signed. Plain MCP keeps no rows at all, because it has neither replay protection nor idempotency.
- **Adoption.** UCP and ACP have the large platforms behind them. DCP runs in production between one agent (Sefid) and its stores.
- **Payment by the agent.** DCP has none, by design. A protocol that lets the agent pay can finish a purchase without the buyer opening a page.
- **Outside review.** None yet; [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md) says what a reviewer should check and what we tested ourselves.

## Reach every agent from one DCP store

The [bridge](bridge) is a DCP agent towards the store and a UCP, ACP and MCP server towards everyone else. A store that speaks DCP, in either profile (DCP's commerce profile or Sefid's store profile), answers all of these without a line of its own:

| Agents that speak | Find it at (under the bridge's address for the store) | What they get |
|---|---|---|
| UCP over REST | `/.well-known/ucp`, then `/ucp/v1/…` | catalog search, lookup and product; checkout sessions |
| UCP over MCP | `/ucp/mcp` | UCP's own tool names: `search_catalog`, `create_checkout`, … |
| UCP over A2A | `/.well-known/agent-card.json`, then `/a2a` | `message/send` with structured actions; the checkout in a `DataPart` |
| ACP | `/checkout_sessions` | checkout sessions, with ACP's bearer and `API-Version` |
| plain MCP | `/mcp` | `search_products`, `get_product`, `create_checkout`, `update_checkout`, `get_checkout` |
| every door at once | `/` | a list of all of the above |

A checkout ends where every protocol has a word for it: `requires_escalation` with a `continue_url`. On that short page the buyer types the sign-in code the store itself sends, and goes to the store's own payment page. Through the bridge an agent gets its own protocol's protection, not DCP's (the bridge is the TLS end of that side); the road from the bridge to the store stays sealed.

On a real store (Ketab-e Jam, 2026-12-11), every door passed: catalog, a checkout in one call, the buyer's page in Persian, cancel, no sign-in code sent and no order made ([`bridge/README.md`](bridge/README.md)).

## Measured

### Lightness on a cheap WooCommerce host

DCP's aim is a protocol a small shop's host can carry at millions of requests a day, not speed. The test is what each request really costs such a host, and from that, a day of a million: a real WordPress 7.2 and WooCommerce 11.3.2 on PHP 8.5-FPM with **one vCPU and 512 MB**, MariaDB 11.8 on 256 MB, 200 products. DCP goes through the Sefid WooCommerce plugin (3.10.0: tickets with random hourly keys, reads unremembered, the best of UCP and ACP); UCP, ACP and MCP through small WordPress doors over the very same store functions, each at the best its spec allows. Each request's own CPU is read inside PHP, its bytes on the wire (HTTP headers included, no TLS: TLS costs every protocol the same). 200 runs per cell, 60 for a first contact; 0 failed. [How it was measured](#how-it-was-measured).

**One request.** Each cell: the host's CPU · bytes both ways.

| | DCP | UCP REST | UCP REST signed (RFC 9421) | ACP | ACP signed | MCP |
|---|---|---|---|---|---|---|
| First contact: the document, then one product | 129.1 ms · 22.0 kB | 106.7 ms · 2.8 kB | as UCP REST | n/a | n/a | 163.1 ms · 5.0 kB (3 requests) |
| Hourly refresh of the document | 67.3 ms · 737 B (a 304) | 53.4 ms · 1.2 kB | as UCP REST | n/a | n/a | n/a |
| Catalog search, 10 products | 60.1 ms · 8.1 kB | 61.3 ms · 8.5 kB | 60.7 ms · 8.8 kB | n/a (a feed) | n/a | 60.6 ms · 14.2 kB |
| One product | 54.2 ms · 2.4 kB | 53.9 ms · 1.7 kB | 55.8 ms · 2.0 kB | n/a | n/a | 55.6 ms · 2.3 kB |
| Order status | 57.0 ms · 2.6 kB | 57.5 ms · 1.1 kB | 60.5 ms · 1.3 kB | n/a | n/a | 58.0 ms · 2.1 kB |
| A checkout ready to pay (2 lines, buyer, address) | 131.5 ms · 8.2 kB | 145.0 ms · 3.7 kB (2 requests) | 146.9 ms · 4.4 kB (2 requests) | 91.3 ms · 2.1 kB | 92.2 ms · 2.2 kB | 90.8 ms · 2.7 kB |

About 52 ms of every request, whatever the protocol, is WordPress and WooCommerce starting. DCP's sealing, hybrid session and identity add nothing measurable to a read; its post-quantum receipt adds about 41 ms to a confirmed order.

**A day.** The work is store operations by agents in the mix Sefid's agent really asked of a WooCommerce-sized shop over two days (48% catalog search, 12% one product, 38% order status, 2% a checkout); 100 agent identities a day, each opening one DCP session and refreshing the document hourly; 4 operations per conversation (a plain MCP client opens a session for each); the host sized for a peak hour 2.5 times the average, at 70% of its CPU.

| A day of a million store operations | HTTP requests | CPU hours | Bandwidth | vCPUs at the peak hour | Rows kept at the day's end |
|---|---|---|---|---|---|
| DCP | 1.00 million | **16.6** | 5.3 GB | **2.5** | **40 thousand** |
| UCP REST | 1.02 million | 16.9 | 4.8 GB | 2.6 | 80 thousand |
| UCP REST signed | 1.02 million | 17.2 | 5.1 GB | 2.6 | 80 thousand |
| MCP | 1.50 million | 24.0 | 8.6 GB | 3.6 | 0 |

At ten million a day: DCP 24.7 vCPUs at the peak hour, UCP 25.1, UCP signed 25.6, MCP 35.8. One vCPU answers 405 thousand store operations a day with DCP, 398 thousand with UCP, 391 thousand with UCP signed, 280 thousand with MCP. ACP is left out of the day: its catalog is a product feed outside the protocol.

**What made it light (2026-12-12, the same host and day).** The first run found DCP the heaviest but one. Six changes, in all three SDKs where they apply and in the plugin:

| A day of a million | Plugin 3.7.0 | The key made only when signing, no text copy when sealed | 3.8.0: identity by reference, nonces in their own table | 3.9.0: tickets, reads unremembered, one row per keyed chain | 3.10.0: the best of UCP and ACP (decision 0256) |
|---|---|---|---|---|---|
| CPU hours | 21.0 | 17.7 | 16.2 | 16.4 | **16.6** |
| Bandwidth | 10.0 GB | 6.6 GB | 4.8 GB | 5.2 GB | **5.3 GB** |
| Rows left at the day's end | 2.16 million | 2.16 million | 179 thousand | 40 thousand | **40 thousand** |
| Catalog search | 71.8 ms · 14.3 kB | 58.4 ms · 7.7 kB | 59.1 ms · 7.7 kB | 59.2 ms · 8.0 kB | 60.1 ms · 8.1 kB |

1. **The post-quantum signing key** (ML-DSA-65) was made from its seed on every request, about 10 ms of pure PHP on that vCPU; now only when something is signed.
2. **A sealed answer carried its data twice,** as JSON text for plain MCP clients and as structure; only a DCP client reads a sealed answer, so the text copy is gone ([§6.1](spec/dcp-1.0.md)).
3. **The buyer's signed identity was verified on every call** by the PHP SDK; now once, then by reference ([§4.7.1](spec/dcp-1.0.md)), as the Go SDK already did.
4. **Each sealed message's nonce was two rows in WordPress's options table,** kept until WordPress's daily clean-up: two million rows a day at a million requests, on the table every page reads. Now one 20-byte row in its own table, swept after its 11-minute window, and only for writes ([§4.5](spec/dcp-1.0.md)).
5. **The session and the identity were rows too;** now the agent carries the session as a sealed ticket and the identity as a sealed reference ([§4.8](spec/dcp-1.0.md)): no session or identity rows at all.
6. **A keyed checkout of four steps kept four answers;** now one, written after each step, so a chain cut halfway and sent again still runs nothing twice. (The first count here missed these rows and said 59 thousand for 3.8.0; it was 179 thousand.)

The four runs: [`bench/results/light-20261212-0716-plugin-3.7.0.md`](bench/results/light-20261212-0716-plugin-3.7.0.md), [`…-0723-lazy-key-no-text-copy.md`](bench/results/light-20261212-0723-lazy-key-no-text-copy.md), [`…-0734-plugin-3.8.0.md`](bench/results/light-20261212-0734-plugin-3.8.0.md), [`…-0930-plugin-3.9.0.md`](bench/results/light-20261212-0930-plugin-3.9.0.md), [`…-1243-plugin-3.10.0-final.md`](bench/results/light-20261212-1243-plugin-3.10.0-final.md), each beside its raw numbers. The UCP and MCP doors did not change between the 3.9.0 and 3.10.0 runs; their 2 to 3% rise is the box itself, so 3.10.0 costs DCP about nothing on a WordPress host. Runs of the same plugin vary by about 3% in CPU.

### Capacity: 100 requests at once

What one core of a store answers when an agent keeps 100 requests in flight. Each protocol's store from [`bench/`](bench) runs alone in its own process over TLS 1.3, pinned to one core (`taskset`, `GOMAXPROCS=1`); the load comes from another process on two other cores: 100 workers released together behind one barrier, each sending its next request the moment its last one is answered, 10 s measured after 2 s of warm-up. Each cell: requests a second · p50 / p99 · the store's own CPU per request; 0 errors in every cell. The «wave» is 100 requests released at the same instant until the last answers (median of 20) in [the raw report](bench/results/capacity-20261212-0907.md).

| One core | Product lookup | Order status (signed-in) | Create checkout (2 lines) | Memory at the end | Nonces remembered |
|---|---|---|---|---|---|
| **DCP, tickets** | **21,756/s** · 3.95 / 15.13 ms · 44 µs | **17,436/s** · 4.94 / 19.43 ms · 56 µs | **16,920/s** · 4.62 / 21.08 ms · 56 µs | 104 MB | 201,486 (writes only) |
| DCP, session kept, every nonce remembered | 22,591/s · 3.39 / 16.33 ms · 41 µs | 17,786/s · 4.08 / 20.11 ms · 52 µs | 16,852/s · 4.40 / 20.08 ms · 55 µs | 220 MB | 686,642 |
| UCP REST | 31,035/s · 2.38 / 13.71 ms · 30 µs | 31,407/s · 2.28 / 14.74 ms · 29 µs | 18,176/s · 3.68 / 24.92 ms · 51 µs | 1,150 MB | 0 |
| UCP REST signed (RFC 9421) | 7,644/s · 12.95 / 26.98 ms · 131 µs | 7,851/s · 12.67 / 26.36 ms · 127 µs | 6,569/s · 15.04 / 33.58 ms · 152 µs | 342 MB | 0 |
| ACP | n/a | n/a | 18,436/s · 4.08 / 23.68 ms · 52 µs | 714 MB | 0 |
| MCP (official Go SDK) | 10,046/s · 9.49 / 21.45 ms · 99 µs | 7,867/s · 12.31 / 25.82 ms · 127 µs | 5,791/s · 16.08 / 43.85 ms · 173 µs | 92 MB | 0 |

- **Tickets cost nothing and remove the shared store.** DCP with tickets answers as many requests as DCP keeping its sessions in this one process's memory, the best case for a kept session (21,756 against 22,591 reads, 16,920 against 16,852 writes), with half the memory and a third of the nonces; and unlike it, four instances behind a round-robin balancer with nothing shared answer every request of one agent (`TestTicketsFourInstancesNoSharedState`). A kept session on many servers needs a shared store and a network round trip per request; opening a ticket is about a microsecond, and an instance keeps the last 8,192 it opened ready.
- **On four cores** (the load still from two, which also seal DCP's requests and become the limit): DCP 30,049 reads a second, UCP 35,623, UCP signed 15,914, MCP 14,690.
- **At a million sites.** At 44 µs of protocol work a sealed read, a million sites with five million requests a day each (58 million a second on average) spend about 2,550 cores on DCP in all, against about 5,700 for MCP and 7,600 for signed UCP; each site's own work comes on top, as the WooCommerce test above shows.
- The UCP and ACP stores here keep every request's idempotent answer in memory (their specs' rule), hence their memory; MCP's SDK keeps its sessions.

### What a middlebox can do

A server between the agent and the store that ends TLS: a CDN the store uses, a company proxy, a hacked load balancer, anything holding a certificate the agent trusts. Four questions were asked of each protocol by real calls ([`bench/caps.go`](bench/caps.go), `./dcp-bench caps`); the same answers on macOS and Linux.

| | Reads the buyer's email and address | Changes the order (2 → 9) and the store accepts | Sends a captured «create checkout» again | The same, with a new Idempotency-Key | Sends the agent to another store unnoticed |
|---|---|---|---|---|---|
| UCP REST | **yes**: both in plain text | **yes**: the store made 9 | no: the same answer again (Idempotency-Key, HTTP 201) | **yes**: a second checkout (HTTP 201) | **yes**: it answered as the store |
| UCP REST signed (RFC 9421) | **yes**: both in plain text | no: refused (POST https://127.0.0.1:18542/ucp/v1/checkout-sessions: 400 {"code":"digest_misma…) | no: the same answer again (Idempotency-Key, HTTP 201) | no: refused (HTTP 401) | **yes**: it answered as the store |
| ACP | **yes**: both in plain text | **yes**: the store made 9 | no: the same answer again (Idempotency-Key, HTTP 201) | **yes**: a second checkout (HTTP 201) | **yes**: it answered as the store |
| ACP signed (its RECOMMENDED Signature and Timestamp) | **yes**: both in plain text | no: refused (POST https://127.0.0.1:18550/checkout_sessions: 401 {"code":"signature_invalid",…) | no: the same answer again (Idempotency-Key, HTTP 201) | **yes**: a second checkout (HTTP 201) | **yes**: it answered as the store |
| MCP (official Go SDK) | **yes**: both in plain text | **yes**: the store made 9 | **yes**: a second checkout (HTTP 200) | **yes**: a second checkout (HTTP 200) | **yes**: it answered as the store |
| DCP | no: sealed | no: refused (open action: -32012 hello refused) | no: refused, «message refused» (HTTP 200) | no: refused, «message refused» (HTTP 200) | no: open action: the business's key changed; confirm it in the panel |

- **Each protocol at the best its spec names.** UCP with and without its RFC 9421 signatures; ACP with and without its RECOMMENDED `Signature` and `Timestamp` (the algorithm is «out-of-band»; the bench takes HMAC-SHA256 over the timestamp and the canonical body, the strongest reading); MCP as its spec has it, with no idempotency. DCP's tampering is one flipped bit of its sealed body.
- **With an honest TLS path, all of them are safe from all four.** The table is about the case where TLS ends somewhere the agent does not control.
- **DCP's key pin is trust on first use:** a middlebox already there at the very first contact is pinned instead of the store. After that, a key change is taken only when signed by the pinned key or confirmed by the owner ([§3](spec/dcp-1.0.md)).
- **Not tested:** UCP's RECOMMENDED response signature on `complete_checkout`; its keys come from a profile fetched over the same path, so without a pin of its own it would not change the last column.

## How DCP works

Most agent protocols are one-way: the AI asks and the business answers. Commerce is a conversation.

```
        the assistant (agent)                         the store (business)
   ┌──────────────────────────┐   tools/call    ┌──────────────────────────┐
   │ one signed document      │ ──────────────▶ │ one signed document      │
   │ keys + endpoint          │  products.search│ keys + endpoint          │
   │                          │  cart.add       │                          │
   │                          │  checkout.start │                          │
   │                          │ ◀────────────── │                          │
   │                          │   tools/call    │                          │
   │                          │  payment.result │                          │
   │                          │  orders.update  │                          │
   └──────────────────────────┘                 └──────────────────────────┘
        each side pins the other's key once; each direction has its own sealed session
```

Eight questions a careful reader asks of a store protocol, and DCP's answer to each ([§13](spec/dcp-1.0.md), [§9](spec/dcp-1.0.md)):

| The question | DCP's answer |
|---|---|
| How many round trips until the first useful answer? | One: the first call rides inside the handshake (`dcp/hello`). |
| If the store's key leaks next year, can this year's traffic be read? | No: the store adds an ephemeral share, and both halves are hybrid post-quantum. |
| A checkout timed out and the agent retried. How many orders? | One: an idempotency key. |
| A purchase is several calls. Why several round trips? | It is not: a pipeline, where a later step reads an earlier one. |
| The agent and the store disagree about the order. Whose log is right? | Neither is needed: the store signed a receipt. |
| The agent is an app on a phone, with no public address. Can the store reach it? | Yes: it listens down its own session (`dcp/listen`). |
| The price changed between «here is your total» and «yes». What is charged? | The store's signed quote, or nothing: it is placed on the quote's terms or refused with `totals_changed`, and used once. |
| The buyer wants the agent to read orders but never buy. Can the store hold it to that? | Yes: the scope travels in the buyer's signed identity, and `signin.revoke` cuts one agent off at one store. |

## Get started

**Look at a store from a terminal.**

```bash
cd go && go run ./cmd/dcp inspect https://your-store.example
```

It verifies the store's signed document, shows its keys and what it speaks, lists its public tools with their rules, and times each step. `dcp call <url> <tool> '<json>'` calls one public tool.

**Run a store.** Pick the SDK of your stack; each has a store (`Server`), an agent (`Client`) and the conformance tests:

| Stack | Where | Speaks |
|---|---|---|
| Go | [`go/`](go), standard library only | all of DCP |
| TypeScript (Bun or Node) | [`ts/`](ts), `@noble/*` | all of DCP |
| PHP 7.4+ (hybrid on 8.1+ with `paragonie/pqcrypto_compat`) | [`php/`](php); it runs WordPress and WooCommerce stores | all of DCP except `dcp/listen` (a PHP request cannot be held open), said in its capabilities |

**Answer every other protocol too:** put the [bridge](bridge) in front of the store.

## What is here

| | |
|---|---|
| [`spec/dcp-1.0.md`](spec/dcp-1.0.md) | the specification, version 1.0 |
| [`spec/schemas/`](spec/schemas) | JSON Schemas for the shared types, with examples that must pass and examples that must fail |
| [`go/`](go) | Go SDK: `oacrypto` (keys, the handshakes, sealing, canonical JSON) and `oa` (discovery, the envelope, the change feed, notices, server and client, pipelines, receipts, listen); `cmd/dcp`, the terminal tool |
| [`ts/`](ts), [`php/`](php) | TypeScript and PHP SDKs |
| [`conformance/`](conformance) | vectors made by the Go SDK and passed by the other two; a TypeScript store and a PHP store driven by the Go client on the wire |
| [`bridge/`](bridge) | the bridge to UCP (REST, MCP, A2A), ACP and plain MCP |
| [`bench/`](bench) | the lightness test on a real WooCommerce host (`light/`), the middlebox tests, the servers they use and the raw results |
| [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md) | the package for an outside review |
| [`SECURITY.md`](SECURITY.md) | how to report a vulnerability privately |

A store's discovery document carries an ETag in all three SDKs: an agent that has it gets a 304.

## Security and review

DCP has had no outside cryptographic review. [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md) lists what a reviewer should check (the hello's KEMTLS-style authentication, the hybrid combiner, the downgrade guard, canonical JSON across three SDKs), the questions we cannot answer alone, and what we tested: the hello and the base session against changed, stale, downgraded and foreign messages; 1.9 million fuzzed requests at a store's endpoint; the middlebox tests above. Until a reviewer signs off, every security claim here is «by our own tests».

## How it was measured

**Lightness** ([`bench/light.go`](bench/light.go), [`bench/light/`](bench/light))

- **The host:** [`bench/light/setup.sh`](bench/light/setup.sh) builds it on any Linux box with Docker: WordPress (latest) and WooCommerce (latest stable) on PHP-FPM limited to one vCPU and 512 MB, MariaDB on 256 MB, nginx in front, opcache on, 200 products and one customer with a saved address.
- **The doors:** DCP is the Sefid WooCommerce plugin's own endpoint, sessions and all. UCP REST (with and without RFC 9421 ES256 signatures verified by the store), ACP (bearer, `API-Version`, `Idempotency-Key`; signed: HMAC over the timestamp and the canonical body, its strongest reading) and plain MCP (stateless JSON-RPC) are [`bench/light/dcp-light-doors.php`](bench/light/dcp-light-doors.php), a must-use plugin over the very same store functions; each returns its protocol's own shapes built from the same rows, keeps what its spec says to keep (idempotent answers), and does the same store work for a checkout (the cart emptied, two lines, the order from the saved address).
- **The cost of a request** is read inside PHP by [`bench/light/light-prepend.php`](bench/light/light-prepend.php) (PHP's `auto_prepend_file`): `getrusage` at the start and at shutdown, so a long-lived PHP-FPM worker's earlier requests are not counted; also peak memory and database queries. Bytes are counted on the driver's TCP connection, both ways.
- **The driver,** `dcp-bench light`, runs every request type 200 times (first contacts 60, each a new agent) after 20 warm-up requests, one after another, on the same box; the DCP client is this repository's Go SDK.
- **The day** is built from the medians by `lightReport` ([`bench/light_model.go`](bench/light_model.go)); its assumptions are written above the table and in the code. `dcp-bench light-report <raw.json>` makes the report again from a run's raw file.
- **What it does not show:** a host with a page cache or a persistent object cache in front of WordPress changes every column alike; the UCP, ACP and MCP doors are ours, written from their specs, not Google's, Shopify's, OpenAI's or Stripe's code; one machine (the EU test box, 6 cores, the PHP container held to one).
- **Speed is not compared any more** (2026-12-12): a post-quantum protocol is not meant to be faster, and DCP's aim is lightness. The speed runs of 2026-12-10 and 2026-12-11 stay in [`bench/results/`](bench/results); the first had given ACP and plain MCP two requests where their specs allow one, and this page then said «93 ms against 162 ms for UCP, ACP and MCP», which was wrong for ACP and MCP.

**Capacity** ([`bench/capacity.go`](bench/capacity.go), `taskset -c 4,5 ./dcp-bench capacity -dir out -conc 100 -secs 10 -cores "0;0-3"`): each store started alone by `dcp-bench serve-one`, pinned with `taskset` and `GOMAXPROCS`; its own CPU read with `getrusage` inside it before and after each cell; «DCP, session kept» is the same store with an agent that does not ask for a ticket and `GuardReads` on (every nonce remembered, the rule before 2026-12-12). One machine (the EU test box, 6 cores, Linux), shared with other work at low load.

**The middlebox** ([`bench/caps.go`](bench/caps.go), `./dcp-bench caps`): the servers of [`bench/srv_ucp.go`](bench/srv_ucp.go), [`bench/srv_acp.go`](bench/srv_acp.go), [`bench/srv_mcp.go`](bench/srv_mcp.go) (the official Go SDK 1.9.1) and [`bench/srv_dcp.go`](bench/srv_dcp.go), each at the best its spec allows, over TLS 1.3 with a server that ends TLS between the agent and the store; the same answers on macOS and Linux.

## The name

The protocol was published as «Open Action» on 2026-12-08 and became DCP two days later. Its first identifiers (`io.github.sefiddev/open-action`, `/.well-known/open-action.json`, the `oa/…` methods) stay exactly as they were: that string is also the domain-separation context of every signature and of the base handshake, so renaming it would have broken every key already deployed. What DCP added is named `dcp/…`. A store built on the draft works with every DCP agent, unchanged. This repository was `sefiddev/open-action-protocol`; GitHub forwards the old address.

## Checks

```bash
cd go && go vet ./... && go test -race ./... && go test -tags interop ./oa
```

```bash
cd ts && bun install && bun test && bunx tsc --noEmit
```

```bash
cd php && composer install && php tests/vectors.php && php tests/client.php
```

```bash
cd bridge && go test -race ./...
```

License: [Apache-2.0](LICENSE).
