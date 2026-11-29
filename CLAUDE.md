# CLAUDE.md — well-known-showcase operator manual

This is a Cloudflare Workers server (with a local Deno adapter in `server.ts`) that is
simultaneously:

1. an **archive** of every known RFC 8615 `/.well-known/` URI, and
2. a **live host** that actually serves most of those endpoints.

## Project shape

| Path                   | Role                                                                                                                                                                                                                                   |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/worker.ts`        | Cloudflare Workers entrypoint (`wrangler.jsonc`). Wires `ASSETS` static assets, `ACCOUNT_KV` Workers KV, and lazy isolate-scoped Ed25519 keys into `lib/app.ts`.                                                                       |
| `lib/app.ts`           | Runtime-agnostic Web Standard router for `/`, `/specs/*`, `/registry/*`, `/.well-known/*`, `/account/password`, `/public/*`, and supporting resources.                                                                                 |
| `server.ts`            | Local Deno adapter over `lib/app.ts`. Binds `PORT`/`HOST` (defaults 8787 / 0.0.0.0).                                                                                                                                                   |
| `lib/registry.ts`      | The 63 deep-dive specs. Each has: slug, uri(s), standard + URL, registrar + IANA status, category, summary, what, threat, how (bullets), notes (honesty), demoKind (`live`/`demo`/`reference`), demoPath/demoFetch for the demo panel. |
| `lib/iana.ts`          | The full IANA Well-Known URIs registry (101 entries + 16 de-facto, fetched 2026-08-05) + de-facto URIs. One row per suffix: standard, status, controller, date, one-line summary, optional deepDive slug.                              |
| `lib/endpoints.ts`     | 62 handlers registered in `ENDPOINTS`, keyed by the IANA suffix (longest-match dispatch, so `matrix/client` wins over `matrix`). `serveWellKnown()` dispatches.                                                                        |
| `lib/account.ts`       | Demo account for `/.well-known/change-password`, storing salted SHA-256 hashes in Cloudflare Workers KV (`ACCOUNT_KV`) via `AccountStore`.                                                                                             |
| `lib/html.ts`          | Server-rendered HTML. The demo panel on each explainer page **dispatches the real endpoint in-process** through the real routing layer (no network self-fetch) and pretty-prints it.                                                   |
| `lib/keys.ts`          | One Ed25519 keypair per isolate; `signJwt()` for the did-configuration JWT.                                                                                                                                                            |
| `public/styles.css`    | Single stylesheet, light + dark, warm off-white + indigo (served via Workers Static Assets).                                                                                                                                           |
| `tests/worker.test.ts` | Comprehensive Vitest + `@cloudflare/vitest-pool-workers` suite inside `workerd` covering all 62 endpoints, 63 spec pages, Ed25519 JWT verification, static assets, and Workers KV account flow.                                        |
| `tests/server_test.ts` | Deno e2e smoke tests (spawns `server.ts` on 8799).                                                                                                                                                                                     |

## The three labels (non-negotiable)

- **live** — spec-accurate for real. Currently: security.txt, jwks.json, did.json,
  did-configuration.json, gpc.json, webfinger, nodeinfo, dnt, tdmrep.json, webauthn, sbom,
  api-catalog, host-meta(+.json), hosting-provider, dns-query (real relay to Cloudflare's public
  resolver).
- **demo** — format-valid, illustrative values, labelled. When the endpoint implies infrastructure
  that doesn't exist, it says so in-band (e.g. LNURL callback →
  `{"status":"ERROR","reason":"no Lightning node attached"}`).
- **reference** — documented only (EST, HOBA, OSLC, openid-federation, uma2-configuration,
  gnap-as-rs, idp-proxy, csvm, void, resourcesync, scitt-keys, open-resource-discovery, webweaver,
  dnt-policy.txt, privacy-sandbox-attestations, related-website-set.json…).

Never add a fourth label. Never move an endpoint from demo to live without real infrastructure
behind it.

## Operational notes

- **Key rotation**: restarting the deploy rotates the keypair; JWKS `kid` is stable
  (`well-known-showcase-demo-1`) but `x` changes. Any consumer verifying the did-configuration JWT
  must re-fetch the JWKS — the JWT is only valid for the key that signed it, which is exactly the
  point of the format.
- **dns-query** relays to `https://cloudflare-dns.com/dns-query`. If upstream changes or the relay
  is abused, gate it behind an allowlist or drop it (it's one handler).
- **Demo panels dispatch in-process** through the real routing layer (`serveWellKnown`/
  `serveSupporting` with a synthetic Request). A network self-fetch to the deployment's own domain
  returns 508 LOOP_DETECTED on Deno Deploy's edge, so the panels never `fetch()` themselves. Keep
  `cache-control: no-store` on endpoints for direct client queries.
- **The IANA registry drifts.** When entries are added/deprecated, update `lib/iana.ts` and
  re-record the fetch date in the file header and in `README.md`.

## Tasks

- `npm run dev` — local Cloudflare Workers dev via Wrangler
- `npm run types` — regenerate `worker-configuration.d.ts` from `wrangler.jsonc`
- `npm run gate` — `tsc --noEmit` + full Vitest Workers test suite (run before every commit)
- `npm run deploy` — deploy to Cloudflare Workers (`well-known-showcase`)
- `deno task gate` — Deno fmt/lint/check/test for the local Deno adapter (`server.ts`)

## Deploy

Deploys to Cloudflare Workers via `wrangler deploy` (`wrangler.jsonc`, Worker `well-known-showcase`,
KV namespace `well-known-showcase-kv` bound as `ACCOUNT_KV`, static assets `./public` bound as
`ASSETS`).
