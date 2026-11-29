# CLAUDE.md

Operator guide for `well-known-showcase` (live at `https://well-known.page`).

## Project layout

| Path | Role |
| --- | --- |
| `src/worker.ts` | Cloudflare Workers entrypoint (`wrangler.jsonc`). Wires `ASSETS`, `ACCOUNT_KV`, and lazy isolate Ed25519 keys into `lib/app.ts`. |
| `lib/app.ts` | Router for `/`, `/specs/*`, `/inspect`, `/registry/*`, `/.well-known/*`, `/account/password`, `/public/*`, and supporting files (`/llms.txt`, `/sbom.json`, `/nodeinfo/2.1`, `/demo/*`). |
| `lib/endpoints.ts` | 92 `/.well-known/*` handlers keyed by suffix (longest-prefix dispatch). |
| `lib/inspect.ts` | SSRF-hardened live domain inspector (`GET /inspect?domain=...`, optional `&format=json`). |
| `lib/registry.ts` + `lib/specs/*.ts` | 93 deep-dive specs with `fetchedBy`, `expectedContentType`, `redirectsAllowed`, `what`, `why`, `how`, `gotchas`, `caveats`, `related`, and optional `interactive` forms. |
| `lib/iana.ts` | 107 IANA Well-Known URI entries (synced `2026-10-26`) + 30 de-facto entries. |
| `lib/enrich.ts` | Explanations for non-deep-dive IANA entries plus curated live deployment links (`WILD`). |
| `lib/html.ts` | Server-rendered HTML templates and in-process response panels. |
| `lib/keys.ts` | Isolate-scoped Ed25519 keypair, RFC 7638 thumbprint, JWT signer, and raw byte signer (for RFC 9421). |
| `lib/account.ts` | Salted SHA-256 demo account backed by Cloudflare Workers KV (`ACCOUNT_KV`). |
| `public/styles.css` + `public/app.js` | Light/dark stylesheet and small progressive enhancement script (copy buttons + filtering). |
| `scripts/check-iana.mjs` | Checks `lib/iana.ts` against the live IANA XML registry (`npm run check:iana`). |
| `tests/worker.test.ts` | Vitest + `@cloudflare/vitest-pool-workers` suite running inside `workerd`. |

## Endpoint modes

Keep exactly three modes (`DemoKind`):

- **`live`** (20 specs): real data describing `well-known.page`.
- **`demo`** (69 specs): spec-valid responses with accurate `Content-Type` headers and placeholder values where no external service runs here.
- **`reference`** (4 specs): documented only (`est`, `hoba`, `oslc`, `open-resource-discovery`).

## Editorial rules

- Write plain, direct developer prose.
- Lead with what fetches the file and what fails in production (MIME types, redirect rules, subdomains, trailing newlines).
- Avoid em-dashes and LLM filler phrases.

## Commands

- `npm run dev`: local Cloudflare Workers dev via Wrangler
- `npm run types`: regenerate `worker-configuration.d.ts` from `wrangler.jsonc`
- `npm run gate`: `tsc --noEmit` + full Vitest `workerd` test suite
- `npm run check:iana`: check for new or updated IANA Well-Known URIs
- `npm run deploy`: deploy to Cloudflare Workers (`well-known-showcase`)
