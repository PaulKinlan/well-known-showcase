# /.well-known/ Showcase

An archive of **every known RFC 8615 `/.well-known/` URI** — what each one is, the threat it
addresses, how it works — with the twist that **this server actually serves most of them live**.
Point `curl` at any endpoint and you get the real thing.

Live at **https://well-known-showcase.kinlan-test.workers.dev** (Cloudflare Workers).

## What's here

- **63 deep-dive explainer pages** (`/specs/<slug>`): the famous URIs (security.txt, webfinger,
  openid-configuration, jwks.json, acme-challenge, mta-sts, apple-app-site-association,
  assetlinks.json, gpc.json, change-password…) and the interesting new ones (tdmrep.json,
  agent-card.json, webauthn, oauth-protected-resource, sbom, api-catalog…).
- **All 101 IANA-registered well-known URIs (+ 16 de-facto)** catalogued (`/registry/<suffix>`),
  fetched from the IANA registry on 2026-08-05 — including the ones the registry already retired
  (related-website-set.json, privacy-sandbox-attestations.json, tpcd).
- **The de-facto URIs IANA misses**: jwks.json, oidc-registration, apple-app-site-association,
  autoconfig/autodiscover, dns-query, openpgpkey, lnurlp, wac, aarc.
- **62 endpoints** served from this host, each labelled honestly:

| Label         | Count | Meaning                                                                                                                                                                                                                                     |
| ------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **live**      | 15    | Spec-accurate for real: genuine security.txt, genuine signed Ed25519 JWT (did-configuration), real JWK Set, working WebFinger, working NodeInfo, real DoH DNS relay, real GPC/TDMRep/DNT declarations, real SBOM, real Linkset API catalog. |
| **demo**      | 44    | Format-valid responses with illustrative values, labelled as demos in-band (e.g. the LNURL callback returns an honest "no Lightning node attached" error).                                                                                  |
| **reference** | 4     | Documented only — serving them would require real infrastructure or real auth flows we don't run (EST, HOBA, OSLC, open-resource-discovery).                                                                                                |

**The honesty rule:** nothing is faked as something it isn't. A demo never claims to be a live
service; where an endpoint needs real infrastructure (a CA, a mail server, a Lightning node, a
homeserver, a Solid server) the response says so in-band and the explainer says so in a "Honesty
notes" section.

## The one-key demo

At boot the server generates a single Ed25519 keypair (the private key never leaves the process).
One key, three interoperable formats:

- `/.well-known/jwks.json` — the public JWK (RFC 7517)
- `/.well-known/did.json` — `did:web:<host>` verification method (JSON Web Key 2020)
- `/.well-known/did-configuration.json` — a **real signed JWT** domain-linkage credential (DIF Well
  Known DID Configuration), verifiable against the JWK in the other two files.

## Run it locally

```sh
npm install
npm run dev            # local Cloudflare Workers runtime via Wrangler
npm run test           # Vitest suite inside workerd (Workers KV + Static Assets)
npm run gate           # typecheck + full Vitest suite
```

Local Deno commands (`deno task serve`, `deno task gate`) also remain supported via `server.ts`. No
third-party runtime dependencies — Web Platform APIs only (dev/test tooling uses Wrangler,
TypeScript, and Vitest).

## Deploy

Deployed to Cloudflare Workers (`wrangler.jsonc`) with:

- **Workers Static Assets** (`ASSETS` binding serving `./public`)
- **Workers KV** (`ACCOUNT_KV` binding for the `/.well-known/change-password` demo)
- **Observability** (Workers Logs and Traces enabled)

```sh
npm run types          # regenerate worker-configuration.d.ts from wrangler.jsonc
npm run gate           # typecheck + tests
npm run deploy         # deploy via wrangler
```

## Architecture

```
src/worker.ts        — Cloudflare Workers entrypoint (ASSETS + ACCOUNT_KV + isolate Ed25519 keys)
server.ts            — local Deno adapter around lib/app.ts
lib/app.ts           — runtime-agnostic Web Standard router (/, /specs/*, /registry/*, /.well-known/*, /account/password)
lib/registry.ts      — 63 deep-dive specs (what / threat / how / honesty notes)
lib/iana.ts          — the 101-entry IANA registry (+ 16 de-facto) + de-facto URIs
lib/endpoints.ts     — 62 endpoint handlers, each labelled live|demo
lib/account.ts       — salted SHA-256 demo account backed by Workers KV (or injected AccountStore)
lib/html.ts          — server-rendered pages (no client framework)
lib/keys.ts          — isolate-scoped Ed25519 keypair + JWT signing
public/styles.css    — single stylesheet, light + dark (served via Workers Static Assets)
tests/worker.test.ts — full Vitest + @cloudflare/vitest-pool-workers test suite
tests/server_test.ts — end-to-end Deno smoke tests
```

The explainer pages render their live-demo panel by **self-fetching the actual endpoint** through
the real routing layer, so what you see in the panel is byte-for-byte what `curl` gets.

## Why

RFC 8615 turned `/.well-known/` into a tiny but universal convention: "if you need the world to find
something about this origin, put it here." That convention now carries security reporting, identity
discovery, passkey scope, AI-mining policy and agent cards. This archive is a map of it.

## License

Apache-2.0. © 2026 Paul Kinlan.
