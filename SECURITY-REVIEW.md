# DCP: what an outside security review should look at

> **2026-12-12 (decision 0257):** DCP moved to standard security: TLS 1.3 with hybrid X25519MLKEM768, RFC 9421 HTTP Message Signatures (Ed25519) through maintained libraries, JWKs and JWS (spec §4.0). There is no DCP cryptography left to review on that road. What remains worth a look: the PHP SDK's own RFC 9421 signature base for DCP's fixed profile (`php/src/Sig.php`, tested against RFC 9421 B.2.6 and RFC 8037 A.4 in `php/tests/sig.php`), and the replay rule for reads (spec §4.0). The scope below is the sealed road, kept while parties move and then retired.

DCP has had no outside cryptographic review. This file is the package for one: what to read, what we claim, what we tested ourselves, and the questions we cannot answer alone. Until a reviewer signs off, DCP's security claims are «by our own tests», never «proven».

## Scope, in order of risk

1. **The hello (spec §13.1, `go/oa/fastpath*.go`, `go/oacrypto`).** One round trip with the first call inside. The business is authenticated only by key confirmation from its static ML-KEM-768 + X25519 session key (KEMTLS-style, no business signature in the hello). Forward secrecy from the second flight.
2. **The base session (§4.3) and the downgrade guard (§4.4).** Hybrid combiner by concatenation (`x25519_secret ‖ mlkem_secret`) into HKDF-SHA-384 Extract with the request nonce as salt; the transcript (SHA-384 of the canonical request, which holds the ciphertext and the ephemeral public key) in every Expand.
3. **Sealed messages (§4.5).** AES-256-GCM, per-direction keys, a random 96-bit nonce per message, the session id, time, method and path in the associated data, a replay guard per session.
4. **Trust (§3).** Keys pinned on first contact; a change taken only when signed by the pinned key or confirmed by the owner.
5. **Customer identity (§4.7) and identity by reference (§4.7.1).** Signed claims, 300 s, bound to the business host; a reference bound to the agent's sealed sessions.
6. **Receipts (§13.4).** A hybrid signature over the canonical JSON of the agent, host, tool, arguments, result and time.
7. **Session tickets and sealed references (§4.8, 2026-12-12).** The session's keys sealed with AES-256-GCM under a random 256-bit ticket key for the hour (`t2.<hour>.…`, associated data `"dcp1 t2\n<hour>"`), shared by the business's instances and erased after 48 hours, carried by the agent; a verified identity sealed the same way and bound to the agent (`r2.`). Reads answered without a nonce record (§4.5). Until the same day the key was a day key derived from the identity seed (`t1.`); those tickets are no longer opened.
8. **Canonical JSON (§4.6, RFC 8785).** Every signature depends on it, in three SDKs.
9. **The three SDKs agreeing:** Go (`go/`), TypeScript (`ts/`), PHP (`php/`, hybrid only on PHP 8.1+ with `paragonie/pqcrypto_compat`).

## Questions we want answered

- **Combiner.** Is concatenation into HKDF-Extract, with the ciphertext bound only through the transcript in Expand, enough given ML-KEM's binding properties (implicit rejection; MAL-BIND-K-CT does not hold for ML-KEM on its own)? Should we move to X-Wing or bind the ciphertext and public keys inside the combiner itself?
- **The hello's authentication.** With no business signature, is key confirmation from the static KEM key, checked in constant time before the early answer is used, enough against unknown-key-share and identity-misbinding? Is the agent's identity bound to the business's key in `th0`?
- **Early data.** The first flight has no forward secrecy and is replay-protected only by `(agent, nonce)` within twice the clock window. We limit it to `read` tools or calls with an idempotency key. Is that the right rule?
- **Downgrade.** Classic sessions are allowed only when one side's signed document says `pq: none` or has no hybrid key. Does trust on first use leave a downgrade path we missed?
- **GCM nonces.** Random 96-bit nonces under one key for up to 24 hours: what message budget should a session enforce?
- **Canonical JSON across SDKs.** Any input where Go, TypeScript and PHP disagree is a signature bypass or a denial of service. The vectors hold 10 canonical cases; what classes are missing?
- **Tickets.** The ticket key is now its own random secret per hour, erased after 48 hours (it was derived from the identity seed until 2026-12-12). An hour key opens that hour's sessions for as long as it exists: is 48 hours of retention (tickets are accepted up to 25 hours old) the right trade? Random 96-bit nonces under one hour key for every ticket of a busy business: what ticket budget per hour?
- **Replayed reads.** A sealed read is answered again within the clock window with no nonce record (§4.5, as RFC 8470 allows safe requests in early data). Is anything learned from a replay of a sealed read (its answer's size, timing, an effect a tool marked `read` should not have)?
- **Side channels.** None assessed: constant-time comparisons are used where we know to, nothing more.

## What we tested ourselves (2026-12-11, with additions of 2026-12-12)

| What | Where | Result |
|---|---|---|
| Unit and end-to-end tests of the hello, session, sealing, pinning, rotation, identity, receipts | `go test ./...` in `go/` | pass |
| A changed hello, another agent's key, a stale hello, a downgrade, an answer from another key, a changed answer | `go/oa` tests (§13.1) | all refused |
| Fuzzing a business's endpoint with any body, sealed or plain | `FuzzServe` in `go/oa`, 60 s | 1.9 million inputs, no panic, no 5xx |
| Fuzzing sealed-message opening and canonical JSON | `FuzzOpen`, `FuzzCanonical` in `go/oacrypto`, 30 s each | 8.3 million and 1.6 million inputs, pass |
| The three SDKs on the same keys, signatures, handshakes, sealed messages, canonical forms and ETags | `conformance/vectors.json`; `bun test` in `ts/`, `php tests/vectors.php` | TypeScript and PHP pass (PHP 37 of 37) |
| A TLS-ending middlebox against DCP and the others: read, change, replay (twice), redirect | `bench/caps.go`, README «What a proxy in the middle can do» | DCP refused all 5; UCP, ACP and MCP let 2 to 5 through |
| Strict JSON at every entry (duplicate keys, inexact integers, lone surrogates, bad UTF-8), the same cases in three SDKs | `FuzzCheckJSON` in `go/oacrypto`; `conformance/json-vectors.json` | one panic found by the fuzzer and fixed, then clean; 12 of 12 in Go, TypeScript and PHP |
| Random hourly ticket keys: erased keys close old tickets, unknown and future hours refused | `TestTicketKeysErasedCloseOldTickets`, `TestTicketFutureAndUnknownHour` | pass |
| Sign-in scopes, `maxAge`, key rotation and signed quotes across the three SDKs | `TestSigninScope`, `TestKeyRotation`, `TestSignedQuote`; interop with TypeScript and PHP | pass |

## What is not done

- No formal model (Tamarin or ProVerif) of the hello or the base session.
- No review of the PHP post-quantum library we depend on (`paragonie/pqcrypto_compat`).
- One company wrote the spec, the SDKs, the tests and the benchmark.
- Trust on first use: a middlebox present at the very first contact is pinned instead of the business.

## How to run everything

Build with Go 1.27.5 or later: 1.27.4 and earlier carry GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http` (found by `govulncheck` on 2026-12-11; Sefid's own service moved to 1.27.5 the same day).

```bash
cd go && go test -race ./... && go test -run '^$' -fuzz FuzzServe -fuzztime 5m ./oa
cd ../ts && bun install && bun test
cd ../php && composer install && php tests/vectors.php && php tests/client.php
cd ../bench && go build -o dcp-bench . && ./dcp-bench caps -dir /tmp/caps
```

## Who could review it

A cryptographer with published work on hybrid KEM combiners or KEM-based authenticated key exchange, or a firm that reviews protocols (for example NCC Group's cryptography services, Trail of Bits, Cure53). Contacting one is a decision for the owner; nothing has been sent.
