# AGENTS.md

Short instructions for working on `well-known-showcase` (`https://well-known.page`). See `CLAUDE.md` for full details.

## Rules

- Keep three endpoint modes only: `live`, `demo`, `reference`. Never present placeholder data as an active external service.
- Use exact spec media types (`application/jrd+json`, `application/trafficadvice+json`, `application/http-message-signatures-directory+json`, `application/entity-statement+jwt`, `application/ohttp-keys`, `application/private-token-issuer-directory`, `application/linkset+json; profile="..."`, `application/spdx+json`, `application/link-format`, `application/dns-message`, `text/turtle`, `application/xrd+xml`).
- Keep `lib/iana.ts` synced with the official IANA Well-Known URIs XML registry (`npm run check:iana`).
- Write plain, direct developer copy. No em-dash aphorisms, no meta-preaching, no agent disclosures in public UI copy.
- Always run `npm run gate` before committing or deploying.

## Adding a spec

1. Add the `Spec` record to the matching category module under `lib/specs/*.ts`.
2. Add the handler to `lib/endpoints.ts` (unless `reference`) and register it in `ENDPOINTS`.
3. Add or update its row in `lib/iana.ts` (`IANA` or `DEFACTO`) with `deepDive: "<slug>"`.
4. Extend `tests/worker.test.ts` covering status, `Content-Type`, and format invariants.
5. Run `npm run gate` and deploy with `npm run deploy`.
