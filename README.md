# well-known.page

A field guide to **RFC 8615 `/.well-known/` URIs**, with live HTTP endpoints and a domain inspector running on **Cloudflare Workers**.

Live at **https://well-known.page**

## What is here

- **93 deep-dive spec guides** (`/specs/<slug>`) covering core web standards (`security.txt`, `webfinger`, `openid-configuration`, `jwks.json`, `acme-challenge`, `mta-sts.txt`, `apple-app-site-association`, `assetlinks.json`, `change-password`, `gpc.json`), browser and passkey specs (`webauthn`, `passkey-endpoints`, `web-identity`, `traffic-advice`, `appspecific/com.chrome.devtools.json`), privacy and identity specs (`openid-credential-issuer`, `jwt-vc-issuer`, `ssf-configuration`, `authzen-configuration`, `oauth-client`, `private-token-issuer-directory`, `ohttp-gateway`, `atproto-did`), and AI/agent standards (`http-message-signatures-directory`, `agent-skills/index.json`, `search`, `ucp`, `mcp/server-card.json`, `agent-card.json`, `tdmrep.json`, `oauth-protected-resource`).
- **107 IANA-registered URIs + 30 de-facto URIs** (`/registry/<suffix>`), synced against the official IANA Well-Known URIs XML registry (`2026-10-26`). Run `npm run check:iana` to detect upstream drift.
- **92 served `/.well-known/` handlers** plus root `/llms.txt`, grouped under three labels:

| Label | Spec Count | Meaning |
| --- | --- | --- |
| **Live** | 20 | Real metadata for `well-known.page`: `security.txt`, `jwks.json`, `did.json`, signed `did-configuration.json`, RFC 9421 self-signed `http-message-signatures-directory`, `agent-skills/index.json` + `SKILL.md` (live SHA-256 digest), `search` (`GET` and `QUERY`), `traffic-advice`, `time`, `webfinger`, `nodeinfo`, `host-meta` (+ `.json`), `webauthn`, `gpc.json`, `dnt`, `tdmrep.json`, SPDX `sbom`, `api-catalog`, `hosting-provider`, and `dns-query` DoH relay. |
| **Example** | 69 | Spec-valid responses with accurate `Content-Type` headers and placeholder values where no backing infrastructure (CA, mail server, Lightning node, wallet, IdP) runs here. |
| **Reference** | 4 | Documented without a handler (`est`, `hoba`, `oslc`, `open-resource-discovery`). |

- **Live Domain Inspector** (`/inspect?domain=<hostname>`, JSON via `&format=json`): probes 20 high-signal `/.well-known/` paths over HTTPS with `redirect: "manual"`, flagging forbidden redirects, wrong MIME types (`traffic-advice`, `webfinger`, `http-message-signatures-directory`), missing CORS, SPA HTML soft-404 catch-alls, and trailing newlines on `atproto-did`.

## One Ed25519 Key Across Five Endpoints

Each Cloudflare Workers isolate lazily generates a single Web Crypto **Ed25519** keypair on first request (the private key stays inside the isolate). That keypair backs five interoperable cryptographic endpoints whose hostnames adapt to the incoming request origin:

- `/.well-known/jwks.json`: RFC 7517 public JWK Set (`kty: "OKP"`, `crv: "Ed25519"`)
- `/.well-known/did.json`: `did:web:<host>` DID document (`JsonWebKey2020`, `jws-2020/v1` context)
- `/.well-known/did-configuration.json`: signed EdDSA `DomainLinkageCredential` JWT
- `/.well-known/http-message-signatures-directory`: Web Bot Auth directory (`application/http-message-signatures-directory+json`) with live RFC 9421 `Signature-Input` and `Signature` headers
- `/.well-known/openid-federation`: signed EdDSA Entity Statement JWT (`application/entity-statement+jwt`)

## Quick `curl` Examples

```sh
curl -i https://well-known.page/.well-known/security.txt
curl -i https://well-known.page/.well-known/http-message-signatures-directory
curl -s "https://well-known.page/.well-known/search?q=passkey"
curl -s -X QUERY -H "Accept: text/markdown" -d "oauth" https://well-known.page/.well-known/search
curl -s "https://well-known.page/.well-known/webfinger?resource=acct:demo@well-known.page"
curl -s "https://well-known.page/inspect?domain=well-known.page&format=json"
```

## Architecture

Zero third-party runtime dependencies. Pure TypeScript on Web Platform APIs (`fetch`, `Request`, `Response`, `URL`, `SubtleCrypto`) running on Cloudflare Workers.

```text
src/worker.ts            Cloudflare Workers entrypoint (ASSETS, ACCOUNT_KV, isolate Ed25519 keys)
lib/app.ts               Web Standard router (/, /specs/*, /inspect, /registry/*, /.well-known/*, /account/password)
lib/endpoints.ts         92 /.well-known/ handlers with longest-prefix dispatch
lib/inspect.ts           SSRF-hardened live domain inspector (20 probes, redirect/MIME/CORS checks)
lib/registry.ts          Category definitions and composed deep-dive registry (93 specs)
lib/specs/*.ts           Spec data split by category (security, identity, platform, email-privacy, discovery, agents-deprecated)
lib/iana.ts              107 IANA entries (2026-10-26) + 30 de-facto entries
lib/enrich.ts            Additional registry explanations and real-world deployment links
lib/html.ts              Server-rendered HTML and in-process response panel dispatcher
lib/account.ts           Salted SHA-256 change-password demo backed by Workers KV
lib/keys.ts              Isolate-scoped Ed25519 keypair, RFC 7638 thumbprint, and JWT/raw signing
lib/supporting.ts        /llms.txt, /nodeinfo/2.1, /sbom.json, /funding.json, /demo/*
public/styles.css        Light/dark stylesheet served via Workers Static Assets
public/app.js            Copy buttons and client-side search/filter (progressive enhancement)
scripts/check-iana.mjs   Drift checker comparing lib/iana.ts against live IANA XML
tests/worker.test.ts     Vitest + @cloudflare/vitest-pool-workers suite running in workerd
```

## Development, Testing, and Deployment

Requires Node.js 22+.

```sh
npm install
npm run dev          # run locally in Wrangler (workerd + local KV + Static Assets)
npm run types        # regenerate worker-configuration.d.ts from wrangler.jsonc
npm run typecheck    # TypeScript check for Worker source and test suite
npm test             # run Vitest suite inside workerd
npm run gate         # typecheck + full test suite
npm run check:iana   # diff lib/iana.ts against the live IANA XML registry
npm run deploy       # deploy to Cloudflare Workers
```

## License

Apache-2.0. Copyright 2026 Paul Kinlan.
