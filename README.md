# /.well-known/ Showcase

An archive of **RFC 8615 `/.well-known/` URIs** — what each specification defines, the threat it
addresses, and how it works — served live on **Cloudflare Workers**. Point `curl` at any served
endpoint and you get the real response directly from the host.

Live at **https://well-known-showcase.kinlan-test.workers.dev**

## Overview

- **63 deep-dive explainer pages** (`/specs/<slug>`) covering core web standards (`security.txt`,
  `webfinger`, `openid-configuration`, `jwks.json`, `acme-challenge`, `mta-sts.txt`,
  `apple-app-site-association`, `assetlinks.json`, `gpc.json`, `change-password`) alongside newer
  and emerging specifications (`tdmrep.json`, `agent-card.json`, `webauthn`,
  `oauth-protected-resource`, `sbom`, `api-catalog`, `did-configuration.json`, `scitt-keys`).
- **101 IANA-registered URIs + 16 de-facto URIs** catalogued (`/registry/<suffix>`), snapshotted
  from the IANA Well-Known URIs registry on 2026-08-05 — including retired entries
  (`related-website-set.json`, `privacy-sandbox-attestations.json`, `tpcd`) and widely deployed
  non-IANA paths (`jwks.json`, `oidc-registration`, `apple-app-site-association`,
  `autoconfig`/`autodiscover`, `dns-query`, `openpgpkey`, `lnurlp`, `wac`, `aarc`).
- **62 live HTTP handlers** served under `/.well-known/`, each classified under one of three
  honesty labels:

| Label | Spec Count | Meaning |
| --- | --- | --- |
| **live** | 15 | Spec-accurate responses: `security.txt`, Ed25519 `jwks.json`, `did.json`, signed `did-configuration.json` JWT, WebFinger, NodeInfo, DoH DNS relay (`dns-query`), GPC/TDMRep/DNT declarations, WebAuthn origins, SPDX SBOM, Linkset `api-catalog`, `host-meta` (+ `.json`), and `hosting-provider`. |
| **demo** | 44 | Format-valid responses with accurate media types and illustrative values, clearly labelled in-band (for example, the LNURL callback returns an explicit `"no Lightning node attached"` error). |
| **reference** | 4 | Documented only — serving them would require real backing infrastructure or live auth flows (`est`, `hoba`, `oslc`, `open-resource-discovery`). |

**The honesty rule:** nothing is faked as a real service. Where a standard requires real
infrastructure (a CA, mail server, Lightning node, Matrix homeserver, or Solid pod), the response
states so in-band and the explainer documents it in its **Honesty notes** section.

## The One-Key Ed25519 Demo

Each Cloudflare Workers isolate lazily generates a single Web Crypto **Ed25519** keypair on first
request (the private key never leaves the isolate). That one key powers three interoperable
endpoints whose hostnames adapt dynamically to the incoming request origin:

- `/.well-known/jwks.json` — public JWK Set (RFC 7517, `kty: "OKP"`, `crv: "Ed25519"`)
- `/.well-known/did.json` — `did:web:<host>` DID document (`JsonWebKey2020`)
- `/.well-known/did-configuration.json` — signed EdDSA JWT domain-linkage credential (DIF Well-Known
  DID Configuration), cryptographically verifiable against the public JWK from the other two
  endpoints

## Key Routes

| Route | Description |
| --- | --- |
| `GET /` | Main archive grouped by category, plus the full IANA and de-facto tables |
| `GET /specs` | Flat explorer index of all 63 deep-dive specs |
| `GET /specs/<slug>` | Deep-dive explainer (what it is, threat model, mechanics, honesty notes, in-process live demo panel) |
| `GET /registry/<suffix>` | Auto-generated reference page for any of the 101 IANA or 16 de-facto suffixes |
| `GET /.well-known/<suffix>` | Live or format-demo endpoint (62 registered handlers, longest-prefix dispatch, `Cache-Control: no-store`, CORS enabled) |
| `GET / POST /account/password` | End-to-end `/.well-known/change-password` demo backed by Workers KV (`ACCOUNT_KV`) with salted SHA-256 hashing |
| `GET /nodeinfo/2.1`, `/sbom.json`, `/funding.json`, `/demo/*` | Supporting resources linked by live well-known endpoints |
| `GET /public/styles.css` | Light/dark stylesheet served through Workers Static Assets (`ASSETS`) |

Try it against the live deployment:

```sh
curl -i https://well-known-showcase.kinlan-test.workers.dev/.well-known/security.txt
curl -s https://well-known-showcase.kinlan-test.workers.dev/.well-known/jwks.json
curl -s https://well-known-showcase.kinlan-test.workers.dev/.well-known/hosting-provider
curl -s "https://well-known-showcase.kinlan-test.workers.dev/.well-known/webfinger?resource=acct:demo@well-known-showcase.kinlan-test.workers.dev"
```

## Architecture

Zero third-party runtime dependencies — pure TypeScript on Web Platform APIs (`fetch`, `Request`,
`Response`, `URL`, Web Crypto `SubtleCrypto`) running on **Cloudflare Workers**.

- **Workers Static Assets (`ASSETS`)** serves `./public` (including `public/styles.css`) via the
  Worker binding with cache and security headers.
- **Workers KV (`ACCOUNT_KV`)** persists the salted SHA-256 password hash for the
  `/.well-known/change-password` demo (`/account/password`), with an in-memory `AccountStore` helper
  available for isolated unit testing.
- **In-process demo panels:** explainer pages render their live preview by dispatching a synthetic
  `Request` directly through `serveWellKnown()` / `serveSupporting()`, guaranteeing the displayed
  status, media type, and body match external `curl` requests without an extra network round-trip.
- **Observability:** Workers Logs and Traces are enabled in `wrangler.jsonc`.

```text
src/worker.ts        — Cloudflare Workers entrypoint (ASSETS, ACCOUNT_KV, lazy isolate Ed25519 keys)
lib/app.ts           — Web Standard router (/, /specs/*, /registry/*, /.well-known/*, /account/password)
lib/endpoints.ts     — 62 /.well-known/ endpoint handlers with longest-match dispatch
lib/registry.ts      — 63 deep-dive specifications (what, threat, how, honesty notes)
lib/iana.ts          — 101 IANA Well-Known URI entries + 16 de-facto entries (fetched 2026-08-05)
lib/enrich.ts        — Extended registry summaries and real-world deployment examples
lib/html.ts          — Server-rendered HTML and in-process demo panel renderer
lib/account.ts       — Salted SHA-256 change-password demo backed by Workers KV
lib/keys.ts          — Isolate-scoped Ed25519 keypair generation and EdDSA JWT signing
lib/supporting.ts    — Supporting JSON/text endpoints (/nodeinfo/2.1, /sbom.json, /funding.json, /demo/*)
public/styles.css    — Single light/dark stylesheet served via Workers Static Assets
tests/worker.test.ts — Vitest + @cloudflare/vitest-pool-workers suite running inside workerd
```

## Local Development, Testing, and Deployment

Requires Node.js 22+.

```sh
npm install
npm run dev          # run locally in Wrangler (workerd + local KV + Static Assets)
npm run types        # regenerate worker-configuration.d.ts from wrangler.jsonc
npm run typecheck    # TypeScript check for Worker source and test suite
npm test             # run the full Vitest workerd suite (endpoints, specs, JWT crypto, KV flow)
npm run gate         # typecheck + full test suite
```

### Deploy to Cloudflare Workers

Configuration lives in [`wrangler.jsonc`](wrangler.jsonc) (`ASSETS` static assets binding for
`./public` and `ACCOUNT_KV` Workers KV namespace):

```sh
npm run types
npm run gate
npm run deploy
```

## License

Apache-2.0. © 2026 Paul Kinlan.
