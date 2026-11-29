/**
 * Comprehensive Cloudflare Workers runtime test suite for well-known.page.
 *
 * Runs inside workerd via @cloudflare/vitest-pool-workers with Workers KV
 * (ACCOUNT_KV) and Workers Static Assets (ASSETS) bindings.
 */

import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { createMemoryAccountStore } from "../lib/account.ts";
import { handleRequest } from "../lib/app.ts";
import { ENDPOINTS } from "../lib/endpoints.ts";
import { DEFACTO, IANA, IANA_FETCHED_DATE } from "../lib/iana.ts";
import { validateDomain } from "../lib/inspect.ts";
import { createDemoKeys } from "../lib/keys.ts";
import { SPECS } from "../lib/registry.ts";

const ORIGIN = "https://well-known-showcase.kinlan-test.workers.dev";
const HOST = "well-known-showcase.kinlan-test.workers.dev";

function get(path: string, init?: RequestInit): Promise<Response> {
  return SELF.fetch(`${ORIGIN}${path}`, init);
}

function b64urlToBytes(s: string): Uint8Array {
  const pad = s + "=".repeat((4 - (s.length % 4)) % 4);
  return Uint8Array.from(atob(pad.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}

function b64ToBytes(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}

describe("core pages, static assets, editorial hygiene, and security headers", () => {
  it("renders index with updated copy, Cloudflare Workers footer, dynamic host, and security headers", async () => {
    const res = await get("/");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toMatch(/text\/html/);
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("referrer-policy")).toBe("strict-origin-when-cross-origin");
    expect(res.headers.get("x-frame-options")).toBe("DENY");

    const html = await res.text();
    expect(html).toContain('name="color-scheme" content="light dark"');
    expect(html).toContain("All Specs");
    expect(html).toContain("Inspector");
    expect(html).toContain("Cloudflare Workers");
    expect(html).toContain(`curl -i ${ORIGIN}/.well-known/security.txt`);
    expect(html).toContain(IANA_FETCHED_DATE);
    expect(html).not.toContain("Built by an agent");
    expect(html).not.toContain("Nothing here is faked");
    expect(html).not.toContain("Explorers");
    expect(html).not.toContain("—");
  });

  it("enforces plain developer copy with zero LLM tropes or em-dashes across all specs", () => {
    const bannedPatterns = [
      /Built by an agent/i,
      /agent-built/i,
      /Nothing here is faked/i,
      /Honesty notes/i,
      /The threat it addresses/i,
      /brand[- ]new/i,
      /only (useful|trustworthy|meaningful) if/i,
      /AI-crawling era/i,
      /With the rise of/i,
      /modern rethink/i,
    ];

    for (const spec of SPECS) {
      const fields = [
        spec.summary,
        spec.fetchedBy,
        spec.what,
        spec.why,
        ...spec.how,
        ...(spec.gotchas ?? []),
        ...(spec.caveats ?? []),
        spec.demoLabel ?? "",
      ];
      const joined = fields.join("\n");
      expect(joined, `em-dash found in spec "${spec.slug}"`).not.toContain("—");
      for (const re of bannedPatterns) {
        expect(joined, `banned phrase ${re} found in spec "${spec.slug}"`).not.toMatch(re);
      }
    }
  });

  it("renders /specs index and serves static assets via ASSETS", async () => {
    const res = await get("/specs");
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain(`${SPECS.length} specs`);
    for (const spec of SPECS) {
      expect(html).toContain(`/specs/${spec.slug}`);
    }

    const cssRes = await get("/public/styles.css");
    expect(cssRes.status).toBe(200);
    expect(cssRes.headers.get("content-type")).toMatch(/text\/css/);
    const css = await cssRes.text();
    expect(css).toContain("color-scheme: light dark");
    expect(css).not.toContain("--border");
    expect(css).not.toContain("--card-bg");

    const jsRes = await get("/public/app.js");
    expect(jsRes.status).toBe(200);
    expect(jsRes.headers.get("content-type")).toMatch(/javascript/);

    const missing = await get("/public/does-not-exist.css");
    expect(missing.status).toBe(404);
  });

  it("serves root /llms.txt and returns 404 for unknown routes", async () => {
    const llms = await get("/llms.txt");
    expect(llms.status).toBe(200);
    expect(llms.headers.get("content-type")).toMatch(/text\/markdown/);
    const body = await llms.text();
    expect(body).toContain("# well-known.page");
    expect(body).toContain(`${ORIGIN}/.well-known/search`);

    expect((await get("/not-a-real-route")).status).toBe(404);
    expect((await get("/.well-known/no-such-uri-xyz")).status).toBe(404);
  });
});

describe("cryptographic Ed25519 key consistency across 5 endpoints", () => {
  it("verifies jwks.json, did.json, did-configuration.json, openid-federation JWT, RFC 9421 signatures, and ACME thumbprint", async () => {
    const jwksRes = await get("/.well-known/jwks.json");
    expect(jwksRes.status).toBe(200);
    const jwks = (await jwksRes.json()) as { keys: Array<JsonWebKey & { kid: string }> };
    expect(jwks.keys).toHaveLength(1);
    const jwk = jwks.keys[0];
    expect(jwk.kty).toBe("OKP");
    expect(jwk.crv).toBe("Ed25519");

    const verifyKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "Ed25519" },
      false,
      ["verify"],
    );

    // 1. did.json uses jws-2020/v1 context and matches public JWK
    const didRes = await get("/.well-known/did.json");
    expect(didRes.status).toBe(200);
    const did = (await didRes.json()) as {
      "@context": string[];
      id: string;
      verificationMethod: Array<{ type: string; publicKeyJwk: JsonWebKey }>;
    };
    expect(did["@context"]).toContain("https://w3id.org/security/suites/jws-2020/v1");
    expect(did.id).toBe(`did:web:${HOST}`);
    expect(did.verificationMethod[0].publicKeyJwk.x).toBe(jwk.x);

    // 2. did-configuration.json signed EdDSA JWT verifies against jwks.json
    const didConf = (await (await get("/.well-known/did-configuration.json")).json()) as {
      linked_dids: string[];
    };
    const dcParts = didConf.linked_dids[0].split(".");
    expect(dcParts).toHaveLength(3);
    const dcValid = await crypto.subtle.verify(
      { name: "Ed25519" },
      verifyKey,
      b64urlToBytes(dcParts[2]),
      new TextEncoder().encode(`${dcParts[0]}.${dcParts[1]}`),
    );
    expect(dcValid).toBe(true);

    // 3. openid-federation returns signed application/entity-statement+jwt verifiable with jwks.json
    const fedRes = await get("/.well-known/openid-federation");
    expect(fedRes.status).toBe(200);
    expect(fedRes.headers.get("content-type")).toBe("application/entity-statement+jwt");
    const fedJwt = (await fedRes.text()).trim();
    const fedParts = fedJwt.split(".");
    expect(fedParts).toHaveLength(3);
    const fedHeader = JSON.parse(new TextDecoder().decode(b64urlToBytes(fedParts[0]))) as {
      typ: string;
      alg: string;
    };
    expect(fedHeader.typ).toBe("entity-statement+jwt");
    expect(fedHeader.alg).toBe("EdDSA");
    const fedPayload = JSON.parse(new TextDecoder().decode(b64urlToBytes(fedParts[1]))) as {
      iss: string;
      sub: string;
    };
    expect(fedPayload.iss).toBe(ORIGIN);
    expect(fedPayload.sub).toBe(ORIGIN);
    const fedValid = await crypto.subtle.verify(
      { name: "Ed25519" },
      verifyKey,
      b64urlToBytes(fedParts[2]),
      new TextEncoder().encode(`${fedParts[0]}.${fedParts[1]}`),
    );
    expect(fedValid).toBe(true);

    // 4. http-message-signatures-directory publishes the same JWK and valid RFC 9421 self-signature
    const dirRes = await get("/.well-known/http-message-signatures-directory");
    expect(dirRes.status).toBe(200);
    expect(dirRes.headers.get("content-type")).toBe(
      "application/http-message-signatures-directory+json",
    );
    const sigInput = dirRes.headers.get("signature-input") ?? "";
    const sigHeader = dirRes.headers.get("signature") ?? "";
    expect(sigInput).toMatch(/^sig1=\("@authority"\);/);
    const sigParams = sigInput.replace(/^sig1=/, "");
    const sigB64Match = /^sig1=:([A-Za-z0-9+/=]+):$/.exec(sigHeader);
    expect(sigB64Match).not.toBeNull();
    const sigBase = `"@authority": ${HOST}\n"@signature-params": ${sigParams}`;
    const rfc9421Valid = await crypto.subtle.verify(
      { name: "Ed25519" },
      verifyKey,
      b64ToBytes(sigB64Match![1]),
      new TextEncoder().encode(sigBase),
    );
    expect(rfc9421Valid).toBe(true);
    const dirBody = (await dirRes.json()) as { keys: JsonWebKey[] };
    expect(dirBody.keys[0].x).toBe(jwk.x);

    // 5. acme-challenge uses the exact RFC 7638 thumbprint of jwks.json
    const thumbBytes = new Uint8Array(
      await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x })),
      ),
    );
    const expectedThumb = btoa(String.fromCharCode(...thumbBytes))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const acmeRes = await get("/.well-known/acme-challenge/my-order-token");
    expect(acmeRes.status).toBe(200);
    expect(await acmeRes.text()).toBe(`my-order-token.${expectedThumb}`);
  });
});

describe("all 92 /.well-known/ handlers", () => {
  const endpointCases: Array<{
    key: string;
    path: string;
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    status: number;
    contentType?: RegExp;
    cors?: boolean;
    check: (body: string, res: Response, bytes: Uint8Array) => void;
  }> = [
    // security
    {
      key: "security.txt",
      path: "/.well-known/security.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => {
        expect(b).toContain("Contact:");
        expect(b).toContain("Expires:");
        expect(b).toContain(`Canonical: ${ORIGIN}/.well-known/security.txt`);
      },
    },
    {
      key: "acme-challenge",
      path: "/.well-known/acme-challenge/demo-token",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toMatch(/^demo-token\.[A-Za-z0-9_-]{43}$/),
    },
    {
      key: "mta-sts.txt",
      path: "/.well-known/mta-sts.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => {
        expect(b).toContain("version: STSv1");
        expect(b).toContain(`mx: mail.${HOST}\n`);
        expect(b).not.toContain(`${HOST}.`);
      },
    },
    {
      key: "keybase.txt",
      path: "/.well-known/keybase.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("KEYBASE SALTPACK"),
    },
    {
      key: "pki-validation",
      path: "/.well-known/pki-validation/demo-validation.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("example-ca.invalid"),
    },
    {
      key: "openpgpkey",
      path: "/.well-known/openpgpkey/policy",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => {
        expect(b).toContain("protocol-version: 1");
        expect(b).not.toContain("openpgp4fpr:");
      },
    },
    {
      key: "posh",
      path: "/.well-known/posh/xmpp-client.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(Array.isArray(j.fingerprints)).toBe(true);
        expect(typeof j.fingerprints[0]["sha-256"]).toBe("string");
        expect(j.expires).toBe(86400);
      },
    },
    {
      key: "ssh-known-hosts",
      path: "/.well-known/ssh-known-hosts",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("ssh-ed25519"),
    },
    {
      key: "tor-relay",
      path: "/.well-known/tor-relay/rsa-fingerprint",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toBe("no-tor-relay\n"),
    },
    {
      key: "probing.txt",
      path: "/.well-known/probing.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => {
        expect(b).toContain(`Canonical: ${ORIGIN}/.well-known/probing.txt`);
        expect(b).toContain("Description:");
      },
    },
    {
      key: "scitt-keys",
      path: "/.well-known/scitt-keys",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).keys[0].crv).toBe("Ed25519"),
    },
    {
      key: "ssf-configuration",
      path: "/.well-known/ssf-configuration",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.jwks_uri).toBe(`${ORIGIN}/.well-known/jwks.json`);
        expect(j.delivery_methods_supported.length).toBeGreaterThan(0);
      },
    },
    {
      key: "tea",
      path: "/.well-known/tea",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).schemaVersion).toBe(1),
    },
    {
      key: "webhook-authorized-senders.json",
      path: "/.well-known/webhook-authorized-senders.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).authorized_senders).toHaveLength(1),
    },
    // identity
    {
      key: "webfinger",
      path: `/.well-known/webfinger?resource=acct:demo@${HOST}`,
      status: 200,
      contentType: /application\/jrd\+json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.subject).toBe(`acct:demo@${HOST}`);
        expect(j.links.some((l: { rel: string; type: string }) =>
          l.rel === "self" && l.type === "application/activity+json"
        )).toBe(true);
      },
    },
    {
      key: "openid-configuration",
      path: "/.well-known/openid-configuration",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).jwks_uri).toBe(`${ORIGIN}/.well-known/jwks.json`),
    },
    {
      key: "jwks.json",
      path: "/.well-known/jwks.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).keys[0].crv).toBe("Ed25519"),
    },
    {
      key: "oauth-authorization-server",
      path: "/.well-known/oauth-authorization-server",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).issuer).toBe(ORIGIN),
    },
    {
      key: "oauth-protected-resource",
      path: "/.well-known/oauth-protected-resource",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.authorization_servers).toEqual([ORIGIN]);
        expect(j.resource_metadata).toBeUndefined();
        expect(j.bearer_methods_supported).toEqual(["header"]);
      },
    },
    {
      key: "oidc-registration",
      path: "/.well-known/oidc-registration",
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/cb"], client_name: "test" }),
      status: 201,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(typeof JSON.parse(b).client_id).toBe("string"),
    },
    {
      key: "did.json",
      path: "/.well-known/did.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).id).toBe(`did:web:${HOST}`),
    },
    {
      key: "did-configuration.json",
      path: "/.well-known/did-configuration.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).linked_dids[0].split(".")).toHaveLength(3),
    },
    {
      key: "openid-federation",
      path: "/.well-known/openid-federation",
      status: 200,
      contentType: /application\/entity-statement\+jwt/,
      cors: true,
      check: (b) => expect(b.trim().split(".")).toHaveLength(3),
    },
    {
      key: "openid-credential-issuer",
      path: "/.well-known/openid-credential-issuer",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).credential_issuer).toBe(ORIGIN),
    },
    {
      key: "jwt-vc-issuer",
      path: "/.well-known/jwt-vc-issuer",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).jwks_uri).toBe(`${ORIGIN}/.well-known/jwks.json`),
    },
    {
      key: "authzen-configuration",
      path: "/.well-known/authzen-configuration",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).policy_decision_point).toBe(ORIGIN),
    },
    {
      key: "oauth-client",
      path: "/.well-known/oauth-client",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).client_id).toBe(`${ORIGIN}/.well-known/oauth-client`),
    },
    {
      key: "atproto-did",
      path: "/.well-known/atproto-did",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => {
        expect(b).toBe(`did:web:${HOST}`);
        expect(b.endsWith("\n")).toBe(false);
      },
    },
    {
      key: "discord",
      path: "/.well-known/discord",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toMatch(/^dh=[0-9a-f]+$/),
    },
    {
      key: "aarc",
      path: "/.well-known/aarc",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).service).toBe(HOST),
    },
    {
      key: "wac",
      path: "/.well-known/wac",
      status: 200,
      contentType: /text\/turtle/,
      cors: true,
      check: (b) => expect(b).toContain("acl:Authorization"),
    },
    {
      key: "nodeinfo",
      path: "/.well-known/nodeinfo",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).links[0].href).toBe(`${ORIGIN}/nodeinfo/2.1`),
    },
    {
      key: "matrix/client",
      path: "/.well-known/matrix/client",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b)["m.homeserver"].base_url).toBe(ORIGIN),
    },
    {
      key: "matrix/server",
      path: "/.well-known/matrix/server",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b)["m.server"]).toBe(`${HOST}:8448`),
    },
    {
      key: "nostr.json",
      path: "/.well-known/nostr.json?name=demo",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).names.demo).toMatch(/^[0-9a-f]{64}$/),
    },
    {
      key: "lnurlp",
      path: "/.well-known/lnurlp/demo",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).tag).toBe("payRequest"),
    },
    {
      key: "host-meta",
      path: "/.well-known/host-meta",
      status: 200,
      contentType: /application\/xrd\+xml/,
      cors: true,
      check: (b) => expect(b).toContain(`${ORIGIN}/.well-known/webfinger`),
    },
    {
      key: "host-meta.json",
      path: "/.well-known/host-meta.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).links[0].rel).toBe("lrdd"),
    },
    {
      key: "uma2-configuration",
      path: "/.well-known/uma2-configuration",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(b).toContain("permission_endpoint"),
    },
    {
      key: "gnap-as-rs",
      path: "/.well-known/gnap-as-rs",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.introspection_endpoint).toContain("/demo/gnap/introspect");
        expect(j.key_proofs_supported).toContain("httpsig");
      },
    },
    {
      key: "idp-proxy",
      path: "/.well-known/idp-proxy/demo",
      status: 200,
      contentType: /application\/javascript/,
      cors: true,
      check: (b) => expect(b).toContain("rtcIdentityProvider.register"),
    },
    {
      key: "webweaver.json",
      path: "/.well-known/webweaver.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).type).toBe("WebWeaver"),
    },
    // platform
    {
      key: "change-password",
      path: "/.well-known/change-password",
      status: 302,
      check: (_b, r) => expect(r.headers.get("location")).toBe("/account/password"),
    },
    {
      key: "apple-app-site-association",
      path: "/.well-known/apple-app-site-association",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(Array.isArray(j.applinks.details[0].appIDs)).toBe(true);
        expect(Array.isArray(j.applinks.details[0].components)).toBe(true);
      },
    },
    {
      key: "apple-developer-merchantid-domain-association",
      path: "/.well-known/apple-developer-merchantid-domain-association",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b.trim()).toMatch(/^[0-9a-f]+$/),
    },
    {
      key: "assetlinks.json",
      path: "/.well-known/assetlinks.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const arr = JSON.parse(b);
        expect(arr).toHaveLength(1);
        expect(arr[0].target.namespace).toBe("android_app");
      },
    },
    {
      key: "webauthn",
      path: "/.well-known/webauthn",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).origins).toEqual([ORIGIN]),
    },
    {
      key: "web-identity",
      path: "/.well-known/web-identity",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).provider_urls).toEqual([`${ORIGIN}/demo/fedcm/config.json`]),
    },
    {
      key: "passkey-endpoints",
      path: "/.well-known/passkey-endpoints",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).enroll).toBe(`${ORIGIN}/account/password`),
    },
    {
      key: "traffic-advice",
      path: "/.well-known/traffic-advice",
      status: 200,
      contentType: /^application\/trafficadvice\+json$/,
      cors: true,
      check: (b) => expect(JSON.parse(b)[0].user_agent).toBe("prefetch-proxy"),
    },
    {
      key: "appspecific",
      path: "/.well-known/appspecific/com.chrome.devtools.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).workspace.uuid).toMatch(/^[0-9a-f-]{36}$/),
    },
    {
      key: "manifest.webmanifest",
      path: "/.well-known/manifest.webmanifest",
      status: 200,
      contentType: /application\/manifest\+json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).update_manifest_url).toBe(`${ORIGIN}/demo/iwa/update-manifest.json`),
    },
    {
      key: "web-app-origin-association",
      path: "/.well-known/web-app-origin-association",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b)[`${ORIGIN}/`]).toEqual({ scope: "/" }),
    },
    {
      key: "microsoft-identity-association.json",
      path: "/.well-known/microsoft-identity-association.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).associatedApplications).toHaveLength(1),
    },
    // email
    {
      key: "autoconfig",
      path: "/.well-known/autoconfig/mail/config-v1.1.xml",
      status: 200,
      contentType: /text\/xml/,
      cors: true,
      check: (b) => expect(b).toContain(`<domain>${HOST}</domain>`),
    },
    {
      key: "autodiscover",
      path: "/.well-known/autodiscover/autodiscover.xml",
      status: 200,
      contentType: /text\/xml/,
      cors: true,
      check: (b) => expect(b).toContain(`<Server>mail.${HOST}</Server>`),
    },
    // privacy
    {
      key: "gpc.json",
      path: "/.well-known/gpc.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).gpc).toBe(true),
    },
    {
      key: "dnt",
      path: "/.well-known/dnt/",
      status: 200,
      contentType: /application\/tracking-status\+json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).tracking).toBe("N"),
    },
    {
      key: "dnt-policy.txt",
      path: "/.well-known/dnt-policy.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("EFF DNT Policy"),
    },
    {
      key: "private-token-issuer-directory",
      path: "/.well-known/private-token-issuer-directory",
      status: 200,
      contentType: /^application\/private-token-issuer-directory$/,
      cors: true,
      check: (b) => expect(JSON.parse(b)["token-keys"][0]["token-type"]).toBe(2),
    },
    {
      key: "ohttp-gateway",
      path: "/.well-known/ohttp-gateway",
      status: 200,
      contentType: /^application\/ohttp-keys$/,
      cors: true,
      check: (_b, _r, bytes) => {
        expect(bytes.length).toBe(47);
        expect(bytes[0]).toBe(0x00);
        expect(bytes[1]).toBe(0x2d);
        expect(bytes[2]).toBe(0x01);
        expect(bytes[3]).toBe(0x00);
        expect(bytes[4]).toBe(0x20); // X25519 KEM
      },
    },
    // discovery
    {
      key: "caldav",
      path: "/.well-known/caldav",
      status: 302,
      check: (_b, r) => expect(r.headers.get("location")).toBe(`${ORIGIN}/demo/dav/caldav/`),
    },
    {
      key: "carddav",
      path: "/.well-known/carddav",
      status: 302,
      check: (_b, r) => expect(r.headers.get("location")).toBe(`${ORIGIN}/demo/dav/carddav/`),
    },
    {
      key: "jmap",
      path: "/.well-known/jmap",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).apiUrl).toBe(`${ORIGIN}/demo/jmap`),
    },
    {
      key: "csaf",
      path: "/.well-known/csaf/provider-metadata.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.metadata_version).toBe("2.0");
        expect(j.list_on_CSAF_aggregators).toBe(false);
        expect(j.mirror_on_CSAF_aggregators).toBe(false);
      },
    },
    {
      key: "sbom",
      path: "/.well-known/sbom",
      status: 200,
      contentType: /application\/spdx\+json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.spdxVersion).toBe("SPDX-2.3");
        expect(JSON.stringify(j)).not.toContain("agent-built");
      },
    },
    {
      key: "api-catalog",
      path: "/.well-known/api-catalog",
      status: 200,
      contentType: /application\/linkset\+json; profile="https:\/\/www\.rfc-editor\.org\/info\/rfc9727"/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        const items = j.linkset[0].item as Array<{ href: string; type?: string }>;
        expect(items.length).toBeGreaterThan(70);
        // Must exclude unserved reference specs
        expect(items.some((i) => i.href.endsWith("/.well-known/est/"))).toBe(false);
        // Must label security.txt as text/plain, not application/json
        const sec = items.find((i) => i.href.endsWith("/.well-known/security.txt"));
        expect(sec?.type).toBe("text/plain");
      },
    },
    {
      key: "terraform.json",
      path: "/.well-known/terraform.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(typeof j["modules.v1"]).toBe("string");
        expect(typeof j["providers.v1"]).toBe("string");
      },
    },
    {
      key: "resourcesync",
      path: "/.well-known/resourcesync",
      status: 200,
      contentType: /application\/xml/,
      cors: true,
      check: (b) => expect(b).toContain("openarchives.org/rs/terms"),
    },
    {
      key: "csvm",
      path: "/.well-known/csvm",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => {
        expect(b).toContain("{+url}-metadata.json");
        expect(b).toContain("csv-metadata.json");
      },
    },
    {
      key: "void",
      path: "/.well-known/void",
      status: 200,
      contentType: /text\/turtle/,
      cors: true,
      check: (b) => expect(b).toContain("void:Dataset"),
    },
    {
      key: "dns-query",
      path: "/.well-known/dns-query",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("DNS-over-HTTPS (RFC 8484)"),
    },
    {
      key: "hosting-provider",
      path: "/.well-known/hosting-provider",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toBe("https://cloudflare.com\n"),
    },
    {
      key: "mercure",
      path: "/.well-known/mercure?topic=https://example.com/1",
      status: 200,
      contentType: /text\/event-stream/,
      cors: true,
      check: (b) => expect(b).toContain("data: {"),
    },
    {
      key: "funding-manifest-urls",
      path: "/.well-known/funding-manifest-urls",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toBe(`${ORIGIN}/funding.json\n`),
    },
    {
      key: "trust.txt",
      path: "/.well-known/trust.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => {
        expect(b).toContain(`control=${ORIGIN}`);
        expect(b).toContain("contact=");
      },
    },
    {
      key: "time",
      path: "/.well-known/time",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b, r) => {
        expect(b.trim()).toMatch(/^\d{4}-\d{2}-\d{2}T/);
        expect(r.headers.get("date")).toBeTruthy();
      },
    },
    {
      key: "pay",
      path: "/.well-known/pay",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).id).toBe(`${ORIGIN}/.well-known/pay`),
    },
    {
      key: "xregistry",
      path: "/.well-known/xregistry",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).self).toBe(`${ORIGIN}/.well-known/xregistry`),
    },
    {
      key: "core",
      path: "/.well-known/core",
      status: 200,
      contentType: /application\/link-format/,
      cors: true,
      check: (b) => expect(b).toContain("</.well-known/time>;rt=\"clock\""),
    },
    {
      key: "broadband-labels",
      path: "/.well-known/broadband-labels",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).typicalDownloadMbps).toBe(940),
    },
    {
      key: "stellar.toml",
      path: "/.well-known/stellar.toml",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("[DOCUMENTATION]"),
    },
    {
      key: "brave-rewards-verification.txt",
      path: "/.well-known/brave-rewards-verification.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain(`Domain: ${HOST}`),
    },
    // agents
    {
      key: "tdmrep.json",
      path: "/.well-known/tdmrep.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b)[0]["tdm-reservation"]).toBe(0),
    },
    {
      key: "agent-card.json",
      path: "/.well-known/agent-card.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.defaultInputModes).toEqual(["text/plain"]);
        expect(j.skills).toHaveLength(1);
        expect(j.supportedInterfaces).toHaveLength(1);
      },
    },
    {
      key: "http-message-signatures-directory",
      path: "/.well-known/http-message-signatures-directory",
      status: 200,
      contentType: /^application\/http-message-signatures-directory\+json$/,
      cors: true,
      check: (b, r) => {
        expect(JSON.parse(b).keys).toHaveLength(1);
        expect(r.headers.get("signature-input")).toBeTruthy();
        expect(r.headers.get("signature")).toBeTruthy();
      },
    },
    {
      key: "agent-skills",
      path: "/.well-known/agent-skills/index.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.skills[0].name).toBe("well-known-lookup");
        expect(j.skills[0].digest).toMatch(/^sha256:[0-9a-f]{64}$/);
      },
    },
    {
      key: "ucp",
      path: "/.well-known/ucp",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.ucp.version).toMatch(/^\d{4}-\d{2}-\d{2}$/);
        expect(j.keys[0].crv).toBe("Ed25519");
      },
    },
    {
      key: "mcp/server-card.json",
      path: "/.well-known/mcp/server-card.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).remotes[0].type).toBe("streamable-http"),
    },
    {
      key: "search",
      path: "/.well-known/search?q=passkey",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.query).toBe("passkey");
        expect(j.results.length).toBeGreaterThan(0);
      },
    },
    // deprecated
    {
      key: "related-website-set.json",
      path: "/.well-known/related-website-set.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).primary).toBe(ORIGIN),
    },
    {
      key: "privacy-sandbox-attestations.json",
      path: "/.well-known/privacy-sandbox-attestations.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.privacy_sandbox_api_attestations.enrollment_site).toBe(ORIGIN);
      },
    },
  ];

  it("covers every single registered handler in ENDPOINTS (92 handlers)", () => {
    const tested = new Set(endpointCases.map((c) => c.key));
    const registered = Object.keys(ENDPOINTS);
    expect(registered).toHaveLength(92);
    for (const key of registered) {
      expect(tested.has(key), `missing test case for ENDPOINTS["${key}"]`).toBe(true);
    }
  });

  for (const c of endpointCases) {
    it(`serves /.well-known/${c.key} accurately`, async () => {
      const res = await get(c.path, {
        method: c.method ?? "GET",
        headers: c.headers,
        body: c.body,
        redirect: "manual",
      });
      expect(res.status).toBe(c.status);
      if (c.contentType) {
        expect(res.headers.get("content-type") ?? "").toMatch(c.contentType);
      }
      if (c.cors) {
        expect(res.headers.get("access-control-allow-origin")).toBe("*");
      }
      expect(res.headers.get("cache-control")).toBe("no-store");
      const bytes = new Uint8Array(await res.arrayBuffer());
      const body = new TextDecoder().decode(bytes);
      c.check(body, res, bytes);
    });
  }

  it("verifies agent-skills SHA-256 digest matches SKILL.md bytes", async () => {
    const idx = (await (await get("/.well-known/agent-skills/index.json")).json()) as {
      skills: Array<{ url: string; digest: string }>;
    };
    const skillRes = await get("/.well-known/agent-skills/well-known-lookup/SKILL.md");
    expect(skillRes.status).toBe(200);
    expect(skillRes.headers.get("content-type")).toMatch(/text\/markdown/);
    const skillBytes = new Uint8Array(await skillRes.arrayBuffer());
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", skillBytes));
    const hex = Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join("");
    expect(idx.skills[0].digest).toBe(`sha256:${hex}`);
  });

  it("supports GET, HTTP QUERY, Markdown negotiation, and 405 on /.well-known/search", async () => {
    const mdRes = await get("/.well-known/search?q=webfinger", {
      headers: { accept: "text/markdown" },
    });
    expect(mdRes.status).toBe(200);
    expect(mdRes.headers.get("content-type")).toMatch(/text\/markdown/);
    expect(await mdRes.text()).toContain("WebFinger");

    // Local workerd 2025-06-17 rejects non-standard methods in new Request(),
    // so exercise the HTTP QUERY handler path directly through handleRequest.
    const keys = await createDemoKeys();
    const deps = {
      getKeys: () => Promise.resolve(keys),
      accountStore: createMemoryAccountStore(),
      serveStatic: () => Promise.resolve(null),
    };
    const fakeQueryJsonReq = {
      method: "QUERY",
      url: `${ORIGIN}/.well-known/search`,
      headers: new Headers({ "content-type": "application/json" }),
      text: () => Promise.resolve(JSON.stringify({ query: "fedcm" })),
    } as unknown as Request;
    const queryJson = await handleRequest(fakeQueryJsonReq, deps);
    expect(queryJson.status).toBe(200);
    const parsed = (await queryJson.json()) as { results: Array<{ uri: string }> };
    expect(parsed.results.some((r) => r.uri === "/.well-known/web-identity")).toBe(true);

    const fakeQueryTextReq = {
      method: "QUERY",
      url: `${ORIGIN}/.well-known/search`,
      headers: new Headers({ "content-type": "text/plain", accept: "text/markdown" }),
      text: () => Promise.resolve("ohttp"),
    } as unknown as Request;
    const queryText = await handleRequest(fakeQueryTextReq, deps);
    expect(queryText.status).toBe(200);
    expect(await queryText.text()).toContain("ohttp-gateway");

    const postSearch = await get("/.well-known/search", { method: "POST" });
    expect(postSearch.status).toBe(405);
    expect(postSearch.headers.get("allow")).toBe("GET, QUERY");
  });

  it("enforces dynamic invariants on webfinger, nostr, appspecific, lnurlp, and oidc-registration", async () => {
    // webfinger
    expect((await get("/.well-known/webfinger")).status).toBe(400);
    expect((await get(`/.well-known/webfinger?resource=acct:nobody@${HOST}`)).status).toBe(404);
    const filteredWf = (await (
      await get(`/.well-known/webfinger?resource=acct:demo@${HOST}&rel=self`)
    ).json()) as { links: Array<{ rel: string }> };
    expect(filteredWf.links).toHaveLength(1);
    expect(filteredWf.links[0].rel).toBe("self");

    // nostr ?name= filter
    const nostrEmpty = (await (await get("/.well-known/nostr.json?name=nobody")).json()) as {
      names: Record<string, string>;
    };
    expect(Object.keys(nostrEmpty.names)).toHaveLength(0);

    // appspecific
    expect((await get("/.well-known/appspecific")).status).toBe(200);
    expect((await get("/.well-known/appspecific/com.example.wellknownshowcase.json")).status).toBe(200);
    expect((await get("/.well-known/appspecific/other.json")).status).toBe(404);

    // lnurlp callback honest error
    const cbRes = await get("/.well-known/lnurlp/demo/callback");
    expect(cbRes.status).toBe(200);
    expect((await cbRes.json() as { status: string }).status).toBe("ERROR");
    expect((await get("/.well-known/lnurlp/nobody")).status).toBe(404);

    // oidc-registration
    const getReg = await get("/.well-known/oidc-registration");
    expect(getReg.status).toBe(405);
    expect(getReg.headers.get("allow")).toBe("POST");
    expect(
      (await get("/.well-known/oidc-registration", { method: "POST", body: "{bad" })).status,
    ).toBe(400);

    // dns-query method check
    const putDns = await get("/.well-known/dns-query", { method: "PUT" });
    expect(putDns.status).toBe(405);
    expect(putDns.headers.get("allow")).toBe("GET, POST");
  });
});

describe("all 93 spec pages, supporting resources, and registry integrity", () => {
  it("keeps IANA (107) and DEFACTO (30) disjoint with valid deepDive links", () => {
    expect(IANA).toHaveLength(107);
    expect(DEFACTO).toHaveLength(30);
    const ianaSuffixes = new Set(IANA.map((e) => e.suffix));
    for (const d of DEFACTO) {
      expect(ianaSuffixes.has(d.suffix), `duplicate suffix "${d.suffix}" in DEFACTO`).toBe(false);
    }
    const specSlugs = new Set(SPECS.map((s) => s.slug));
    for (const e of [...IANA, ...DEFACTO]) {
      if (e.deepDive) {
        expect(specSlugs.has(e.deepDive), `dangling deepDive "${e.deepDive}" on "${e.suffix}"`).toBe(
          true,
        );
      }
    }
  });

  it("renders all 93 spec pages cleanly with zero 404 demo panels on served specs", async () => {
    expect(SPECS).toHaveLength(93);
    for (const s of SPECS) {
      const res = await get(`/specs/${s.slug}`);
      expect(res.status, `spec page /specs/${s.slug}`).toBe(200);
      const html = await res.text();
      expect(html, `Why it exists on /specs/${s.slug}`).toContain("Why it exists");
      expect(html, `Fetched by on /specs/${s.slug}`).toContain("Fetched by");
      expect(html).not.toContain("dispatch failed");
      if (s.demoKind !== "reference") {
        expect(html, `non-reference spec /specs/${s.slug} rendered HTTP 404 panel`).not.toContain(
          ">HTTP 404<",
        );
      }
    }

    // Verify fixed WILD sections render for gpc.json and tdmrep.json
    expect(await (await get("/specs/gpc-json")).text()).toContain("In the wild");
    expect(await (await get("/specs/tdmrep-json")).text()).toContain("In the wild");

    // Verify decoded previews on binary / JWT panels
    expect(await (await get("/specs/ohttp-gateway")).text()).toContain("DHKEM(X25519");
    expect(await (await get("/specs/openid-federation")).text()).toContain("Decoded JWT Payload");

    // Verify interactive ?try= query works in-process
    const wfTry = await (await get(`/specs/webfinger?try=acct:nobody@${HOST}`)).text();
    expect(wfTry).toContain("HTTP 404");
    const searchTry = await (await get("/specs/search?try=apple")).text();
    expect(searchTry).toContain("apple-app-site-association");
  });

  it("renders accurate IANA vs de-facto badges on /registry/<suffix>", async () => {
    const secHtml = await (await get("/registry/security.txt")).text();
    expect(secHtml).toContain("IANA: permanent");
    expect(secHtml).toContain("RFC 9116");

    const jwksHtml = await (await get("/registry/jwks.json")).text();
    expect(jwksHtml).toContain("de-facto");
    expect(jwksHtml).not.toContain("IANA: de-facto");
    expect(jwksHtml).toContain("Not registered in the IANA Well-Known URIs registry");
  });

  it("serves supporting resources cleanly", async () => {
    const ni = (await (await get("/nodeinfo/2.1")).json()) as {
      deepDiveSpecs?: number;
      metadata: { deepDiveSpecs: number; ianaUrisCatalogued: number };
    };
    expect(ni.metadata.deepDiveSpecs).toBe(SPECS.length);
    expect(ni.metadata.ianaUrisCatalogued).toBe(IANA.length);

    const fedcm = (await (await get("/demo/fedcm/config.json")).json()) as {
      accounts_endpoint: string;
    };
    expect(fedcm.accounts_endpoint).toBe("/demo/fedcm/accounts");
    expect((await get("/demo/ucp/v1")).status).toBe(200);
    expect((await get("/demo/mcp")).status).toBe(200);
  });
});

describe("Live Domain Inspector (/inspect) and SSRF hardening", () => {
  it("rejects IPs, localhost, internal TLDs, ports, schemes, and malformed hostnames", () => {
    const bad = [
      "",
      "127.0.0.1",
      "169.254.169.254",
      "10.0.0.1",
      "2130706433",
      "0x7f000001",
      "[::1]",
      "::1",
      "localhost",
      "sub.localhost",
      "printer.local",
      "metadata.google.internal",
      "service.home.arpa",
      "https://example.com",
      "example.com:8443",
      "example.com/path",
      "user@example.com",
      "singlelabel",
    ];
    for (const input of bad) {
      expect(validateDomain(input).ok, `expected "${input}" to be rejected`).toBe(false);
    }

    expect(validateDomain("GitHub.COM.")).toEqual({ ok: true, domain: "github.com" });
    expect(validateDomain("well-known.page")).toEqual({ ok: true, domain: "well-known.page" });
  });

  it("returns 400 for blocked domains and runs in-process for self-host inspection", async () => {
    const badRes = await get("/inspect?domain=127.0.0.1&format=json");
    expect(badRes.status).toBe(400);

    const selfJsonRes = await get(`/inspect?domain=${HOST}&format=json`);
    expect(selfJsonRes.status).toBe(200);
    const report = (await selfJsonRes.json()) as {
      domain: string;
      inProcess: boolean;
      totalProbed: number;
      foundCount: number;
      warningCount: number;
    };
    expect(report.domain).toBe(HOST);
    expect(report.inProcess).toBe(true);
    expect(report.totalProbed).toBe(20);
    expect(report.foundCount).toBe(20);
    expect(report.warningCount).toBe(0);

    const selfHtmlRes = await get(`/inspect?domain=${HOST}`);
    expect(selfHtmlRes.status).toBe(200);
    const html = await selfHtmlRes.text();
    expect(html).toContain("PASS");
    expect(html).toContain("/.well-known/traffic-advice");
  });

  it("flags forbidden redirects, MIME mismatches, SPA HTML catch-alls, trailing newlines, and enforces rate limits", async () => {
    const keys = await createDemoKeys();
    const mockFetch: typeof fetch = async (input) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
      if (url.pathname === "/.well-known/security.txt") {
        return new Response("<!doctype html><html><body>SPA</body></html>", {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      }
      if (url.pathname === "/.well-known/web-identity") {
        return new Response(null, {
          status: 302,
          headers: { location: "https://other.example/.well-known/web-identity" },
        });
      }
      if (url.pathname === "/.well-known/traffic-advice") {
        return new Response(JSON.stringify([{ user_agent: "prefetch-proxy" }]), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.pathname === "/.well-known/atproto-did") {
        return new Response("did:plc:abc123\n", {
          status: 200,
          headers: { "content-type": "text/plain" },
        });
      }
      return new Response("Not Found", { status: 404 });
    };

    const res = await handleRequest(new Request(`${ORIGIN}/inspect?domain=mock.example&format=json`), {
      getKeys: () => Promise.resolve(keys),
      accountStore: createMemoryAccountStore(),
      serveStatic: () => Promise.resolve(null),
      inspectFetch: mockFetch,
      allowInspect: () => true,
    });
    expect(res.status).toBe(200);
    const report = (await res.json()) as {
      results: Array<{ id: string; outcome: string; warnings: string[] }>;
    };
    const byId = new Map(report.results.map((r) => [r.id, r]));

    expect(byId.get("security.txt")?.outcome).toBe("warn");
    expect(byId.get("security.txt")?.warnings.join(" ")).toContain("SPA");

    expect(byId.get("web-identity")?.outcome).toBe("warn");
    expect(byId.get("web-identity")?.warnings.join(" ")).toContain("forbids redirects");

    expect(byId.get("traffic-advice")?.outcome).toBe("warn");
    expect(byId.get("traffic-advice")?.warnings.join(" ")).toContain("application/trafficadvice+json");

    expect(byId.get("atproto-did")?.outcome).toBe("warn");
    expect(byId.get("atproto-did")?.warnings.join(" ")).toContain("trailing newline");

    // Rate limit 429 check
    const limited = await handleRequest(
      new Request(`${ORIGIN}/inspect?domain=mock.example&format=json`),
      {
        getKeys: () => Promise.resolve(keys),
        accountStore: createMemoryAccountStore(),
        serveStatic: () => Promise.resolve(null),
        inspectFetch: mockFetch,
        allowInspect: () => false,
      },
    );
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBe("60");
  });
});

describe("change-password demo flow backed by Workers KV", () => {
  it("persists salted SHA-256 hashes in Workers KV and resets cleanly", async () => {
    expect(await env.ACCOUNT_KV.get("demo:account:v1")).toBeNull();

    const page = await get("/account/password");
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain("demo-pass");
    expect(html).toContain("Cloudflare Workers KV");
    expect(html).not.toContain("—");

    const good = await get("/account/password", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "current=demo-pass&next=supersecret&confirm=supersecret",
      redirect: "manual",
    });
    expect(good.status).toBe(303);
    expect(good.headers.get("location")).toBe("/account/password?changed=ok");

    const reset = await get("/account/password?reset=1", {
      method: "POST",
      redirect: "manual",
    });
    expect(reset.status).toBe(303);
    expect(reset.headers.get("location")).toBe("/account/password?reset=ok");
  });
});
