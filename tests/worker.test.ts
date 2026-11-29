/**
 * Comprehensive Cloudflare Workers runtime test suite for well-known-showcase.
 *
 * Runs inside workerd via @cloudflare/vitest-pool-workers with real Workers KV
 * (ACCOUNT_KV) and Workers Static Assets (ASSETS) bindings.
 */

import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { ENDPOINTS } from "../lib/endpoints.ts";
import { DEFACTO, IANA } from "../lib/iana.ts";
import { SPECS } from "../lib/registry.ts";

const ORIGIN = "https://well-known-showcase.kinlan-test.workers.dev";
const HOST = "well-known-showcase.kinlan-test.workers.dev";

function get(path: string, init?: RequestInit): Promise<Response> {
  return SELF.fetch(`${ORIGIN}${path}`, init);
}

describe("core pages, static assets, and security headers", () => {
  it("renders index with specs, Cloudflare Workers footer, dynamic host, and security headers", async () => {
    const res = await get("/");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toMatch(/text\/html/);
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("referrer-policy")).toBe("strict-origin-when-cross-origin");
    expect(res.headers.get("x-frame-options")).toBe("DENY");

    const html = await res.text();
    expect(html).toContain("security.txt");
    expect(html).toContain("/.well-known/");
    expect(html).toContain("Cloudflare Workers");
    expect(html).toContain(`curl ${ORIGIN}/.well-known/security.txt`);
    expect(html).toContain(`acct:demo@${HOST}`);
  });

  it("renders /specs explorer index", async () => {
    const res = await get("/specs");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toMatch(/text\/html/);
    const html = await res.text();
    expect(html).toContain(`${SPECS.length} specs`);
    for (const spec of SPECS) {
      expect(html).toContain(`/specs/${spec.slug}`);
    }
  });

  it("serves public/styles.css via Workers Static Assets binding", async () => {
    const res = await get("/public/styles.css");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toMatch(/text\/css/);
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    const css = await res.text();
    expect(css).toContain(":root");
    expect(css.length).toBeGreaterThan(1000);

    // Direct asset route also serves from Cloudflare Static Assets
    const directRes = await get("/styles.css");
    expect(directRes.status).toBe(200);
    expect(directRes.headers.get("content-type")).toMatch(/text\/css/);

    const missing = await get("/public/does-not-exist.css");
    expect(missing.status).toBe(404);
  });

  it("returns honest 404s for unknown paths and unknown well-known URIs", async () => {
    const page404 = await get("/not-a-real-route");
    expect(page404.status).toBe(404);
    expect(page404.headers.get("content-type")).toMatch(/text\/html/);

    const wk404 = await get("/.well-known/no-such-uri-xyz");
    expect(wk404.status).toBe(404);
    expect(wk404.headers.get("content-type")).toMatch(/text\/plain/);
  });
});

describe("cryptographic Ed25519 one-key demo and dynamic host resolution", () => {
  it("serves consistent JWK, did:web, and cryptographically verifiable did-configuration JWT", async () => {
    const jwksRes = await get("/.well-known/jwks.json");
    expect(jwksRes.status).toBe(200);
    expect(jwksRes.headers.get("access-control-allow-origin")).toBe("*");
    const jwks = (await jwksRes.json()) as { keys: Array<JsonWebKey & { kid: string }> };
    expect(jwks.keys).toHaveLength(1);
    const jwk = jwks.keys[0];
    expect(jwk.kty).toBe("OKP");
    expect(jwk.crv).toBe("Ed25519");
    expect(jwk.kid).toBe("well-known-showcase-demo-1");

    const didRes = await get("/.well-known/did.json");
    expect(didRes.status).toBe(200);
    const did = (await didRes.json()) as {
      id: string;
      verificationMethod: Array<{ publicKeyJwk: JsonWebKey }>;
      service: Array<{ serviceEndpoint: string }>;
    };
    expect(did.id).toBe(`did:web:${HOST}`);
    expect(did.verificationMethod[0].publicKeyJwk.x).toBe(jwk.x);
    expect(did.service[0].serviceEndpoint).toBe(ORIGIN);

    const didConfRes = await get("/.well-known/did-configuration.json");
    expect(didConfRes.status).toBe(200);
    const didConf = (await didConfRes.json()) as { linked_dids: string[] };
    expect(didConf.linked_dids).toHaveLength(1);

    const jwt = didConf.linked_dids[0];
    const parts = jwt.split(".");
    expect(parts).toHaveLength(3);

    // Verify JWT payload matches the dynamic request origin & host
    const pad = (s: string) => s + "=".repeat((4 - (s.length % 4)) % 4);
    const b64urlToBytes = (s: string) =>
      Uint8Array.from(atob(pad(s).replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

    const payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(parts[1]))) as {
      iss: string;
      sub: string;
      vc: { credentialSubject: { id: string; origin: string } };
    };
    expect(payload.iss).toBe(`did:web:${HOST}`);
    expect(payload.sub).toBe(`did:web:${HOST}`);
    expect(payload.vc.credentialSubject.origin).toBe(ORIGIN);

    // Verify the Ed25519 signature against the public JWK served at /.well-known/jwks.json
    const verifyKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const signature = b64urlToBytes(parts[2]);
    const valid = await crypto.subtle.verify(
      { name: "Ed25519" },
      verifyKey,
      signature,
      signingInput,
    );
    expect(valid).toBe(true);
  });

  it("adapts self-referencing URLs to arbitrary incoming hostnames", async () => {
    const customOrigin = "https://custom.example.org";
    const secRes = await SELF.fetch(`${customOrigin}/.well-known/security.txt`);
    expect(secRes.status).toBe(200);
    expect(await secRes.text()).toContain(`Canonical: ${customOrigin}/.well-known/security.txt`);

    const didRes = await SELF.fetch(`${customOrigin}/.well-known/did.json`);
    const did = (await didRes.json()) as { id: string };
    expect(did.id).toBe("did:web:custom.example.org");
  });
});

describe("all 62 /.well-known/ endpoints", () => {
  const endpointCases: Array<{
    key: string;
    path: string;
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    status: number;
    contentType?: RegExp;
    cors?: boolean;
    check: (body: string, res: Response) => void;
  }> = [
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
      key: "change-password",
      path: "/.well-known/change-password",
      status: 302,
      check: (_b, r) => expect(r.headers.get("location")).toBe("/account/password"),
    },
    {
      key: "openid-configuration",
      path: "/.well-known/openid-configuration",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.issuer).toBe(ORIGIN);
        expect(j.jwks_uri).toBe(`${ORIGIN}/.well-known/jwks.json`);
        expect(j._demo_note).toContain(HOST);
      },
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
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.issuer).toBe(ORIGIN);
        expect(j._demo_note).toContain(HOST);
      },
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
        expect(j._demo_note).toContain(HOST);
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
      check: (b) => {
        const j = JSON.parse(b);
        expect(typeof j.client_id).toBe("string");
        expect(j.client_id.length).toBeGreaterThan(0);
        expect(j._demo_note).toContain(HOST);
      },
    },
    {
      key: "acme-challenge",
      path: "/.well-known/acme-challenge/demo-token",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toMatch(/^demo-token\.[0-9a-f]+$/),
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
      key: "nodeinfo",
      path: "/.well-known/nodeinfo",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).links[0].href).toBe(`${ORIGIN}/nodeinfo/2.1`),
    },
    {
      key: "webfinger",
      path: `/.well-known/webfinger?resource=acct:demo@${HOST}`,
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).subject).toBe(`acct:demo@${HOST}`),
    },
    {
      key: "mta-sts.txt",
      path: "/.well-known/mta-sts.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => {
        expect(b).toContain("version: STSv1");
        expect(b).toContain(`mx: ${HOST}.`);
      },
    },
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
    {
      key: "apple-app-site-association",
      path: "/.well-known/apple-app-site-association",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b)._demo_note).toContain("Apple AASA"),
    },
    {
      key: "assetlinks.json",
      path: "/.well-known/assetlinks.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b)[0].target.namespace).toBe("android_app"),
    },
    {
      key: "gpc.json",
      path: "/.well-known/gpc.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).gpc).toBe(true),
    },
    {
      key: "appspecific",
      path: "/.well-known/appspecific/com.example.wellknownshowcase.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).app).toBe("com.example.wellknownshowcase"),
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
      path: "/.well-known/nostr.json",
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
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.tag).toBe("payRequest");
        expect(j.callback).toBe(`${ORIGIN}/.well-known/lnurlp/demo/callback`);
      },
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
      key: "aarc",
      path: "/.well-known/aarc",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).service).toBe(HOST),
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
      key: "dns-query",
      path: "/.well-known/dns-query",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("DNS-over-HTTPS (RFC 8484)"),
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
      key: "tdmrep.json",
      path: "/.well-known/tdmrep.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b)[0]["tdm-reservation"]).toBe(0),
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
      key: "sbom",
      path: "/.well-known/sbom",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).sbom).toEqual([`${ORIGIN}/sbom.json`]),
    },
    {
      key: "api-catalog",
      path: "/.well-known/api-catalog",
      status: 200,
      contentType: /application\/linkset\+json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.linkset[0].anchor).toBe(ORIGIN);
        expect(j.linkset[0].item.length).toBeGreaterThan(5);
      },
    },
    {
      key: "agent-card.json",
      path: "/.well-known/agent-card.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).url).toBe(ORIGIN),
    },
    {
      key: "terraform.json",
      path: "/.well-known/terraform.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b)._demo_note).toContain(HOST),
    },
    {
      key: "mercure",
      path: "/.well-known/mercure",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).mercure.publishUrl).toBe(`${ORIGIN}/demo/mercure/publish`),
    },
    {
      key: "trust.txt",
      path: "/.well-known/trust.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("demo trust.txt"),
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
      key: "funding-manifest-urls",
      path: "/.well-known/funding-manifest-urls",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).funding_manifest_urls).toEqual([`${ORIGIN}/funding.json`]),
    },
    {
      key: "uma2-configuration",
      path: "/.well-known/uma2-configuration",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        expect(b).toContain("permission_endpoint");
        expect(b).toContain("_demo_note");
      },
    },
    {
      key: "openid-federation",
      path: "/.well-known/openid-federation",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.iss).toBe(ORIGIN);
        expect(j.jwks.keys).toHaveLength(1);
        expect(j._demo_note).toContain(HOST);
      },
    },
    {
      key: "gnap-as-rs",
      path: "/.well-known/gnap-as-rs",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        expect(b).toContain("grant_request_endpoint");
        expect(b).toContain("_demo_note");
      },
    },
    {
      key: "idp-proxy",
      path: "/.well-known/idp-proxy",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        expect(b).toContain('"services"');
        expect(b).toContain("_demo_note");
      },
    },
    {
      key: "related-website-set.json",
      path: "/.well-known/related-website-set.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.primary).toBe(ORIGIN);
        expect(j._demo_note).toContain("deprecated");
      },
    },
    {
      key: "privacy-sandbox-attestations.json",
      path: "/.well-known/privacy-sandbox-attestations.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b)[0]).toContain("attestation"),
    },
    {
      key: "resourcesync",
      path: "/.well-known/resourcesync",
      status: 200,
      contentType: /application\/xml/,
      cors: true,
      check: (b) => {
        expect(b).toContain("<urlset");
        expect(b).toContain("openarchives.org/rs/terms");
      },
    },
    {
      key: "csvm",
      path: "/.well-known/csvm",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        expect(b).toContain("csvw");
        expect(b).toContain("tableSchema");
      },
    },
    {
      key: "void",
      path: "/.well-known/void",
      status: 200,
      contentType: /text\/turtle/,
      cors: true,
      check: (b) => {
        expect(b).toContain("void:Dataset");
        expect(b).toContain("@prefix");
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
      key: "webweaver.json",
      path: "/.well-known/webweaver.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        expect(b).toContain("WebWeaver");
        expect(b).toContain("_demo_note");
      },
    },
    {
      key: "dnt-policy.txt",
      path: "/.well-known/dnt-policy.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("Demo DNT policy"),
    },
    {
      key: "manifest.webmanifest",
      path: "/.well-known/manifest.webmanifest",
      status: 200,
      contentType: /application\/manifest\+json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j.version).toBe("0.1.0");
        expect(j.update_manifest_url).toBe(`${ORIGIN}/demo/iwa/update-manifest.json`);
        expect(j._demo_note).toContain(HOST);
      },
    },
    {
      key: "web-app-origin-association",
      path: "/.well-known/web-app-origin-association",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => {
        const j = JSON.parse(b);
        expect(j[`${ORIGIN}/`]).toEqual({ scope: "/" });
        expect(j._demo_note).toContain(HOST);
      },
    },
    {
      key: "pki-validation",
      path: "/.well-known/pki-validation/demo-validation.txt",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("demo-validation-value"),
    },
    {
      key: "posh",
      path: "/.well-known/posh/demo.json",
      status: 200,
      contentType: /application\/json/,
      cors: true,
      check: (b) => expect(JSON.parse(b).subject).toBe(`demo.${HOST}`),
    },
    {
      key: "openpgpkey",
      path: "/.well-known/openpgpkey/policy",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("openpgp4fpr:"),
    },
    {
      key: "ssh-known-hosts",
      path: "/.well-known/ssh-known-hosts",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toContain("ssh-known-hosts"),
    },
    {
      key: "tor-relay",
      path: "/.well-known/tor-relay/rsa-fingerprint",
      status: 200,
      contentType: /text\/plain/,
      cors: true,
      check: (b) => expect(b).toBe("no-tor-relay\n"),
    },
  ];

  it("covers every single registered handler in ENDPOINTS", () => {
    const tested = new Set(endpointCases.map((c) => c.key));
    const registered = Object.keys(ENDPOINTS);
    expect(registered).toHaveLength(62);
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
      const body = await res.text();
      c.check(body, res);
    });
  }

  it("enforces honesty and error invariants on dynamic endpoints", async () => {
    // webfinger errors
    expect((await get("/.well-known/webfinger")).status).toBe(400);
    expect((await get(`/.well-known/webfinger?resource=acct:nobody@${HOST}`)).status).toBe(404);
    expect((await get("/.well-known/webfinger?resource=acct:demo@other.example")).status).toBe(404);

    // appspecific root & 404
    expect((await get("/.well-known/appspecific")).status).toBe(200);
    expect((await get("/.well-known/appspecific/other.json")).status).toBe(404);

    // lnurlp callback honest error & unknown user 404
    const cbRes = await get("/.well-known/lnurlp/demo/callback");
    expect(cbRes.status).toBe(200);
    expect((await cbRes.json() as { status: string }).status).toBe("ERROR");
    expect((await get("/.well-known/lnurlp/nobody")).status).toBe(404);

    // oidc-registration method & body validation
    const getReg = await get("/.well-known/oidc-registration");
    expect(getReg.status).toBe(405);
    expect(getReg.headers.get("allow")).toBe("POST");
    const badJson = await get("/.well-known/oidc-registration", {
      method: "POST",
      body: "{not-json",
    });
    expect(badJson.status).toBe(400);

    // dns-query method check and real DoH relay
    const putDns = await get("/.well-known/dns-query", { method: "PUT" });
    expect(putDns.status).toBe(405);
    expect(putDns.headers.get("allow")).toBe("GET, POST");

    const dnsQuery = new Uint8Array([
      0x12,
      0x34,
      0x01,
      0x00,
      0x00,
      0x01,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x00,
      0x07,
      ...new TextEncoder().encode("example"),
      0x03,
      ...new TextEncoder().encode("com"),
      0x00,
      0x00,
      0x01,
      0x00,
      0x01,
    ]);
    const dnsParam = btoa(String.fromCharCode(...dnsQuery))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const dohRes = await get(`/.well-known/dns-query?dns=${dnsParam}`);
    expect(dohRes.status).toBe(200);
    expect(dohRes.headers.get("content-type") ?? "").toMatch(/dns-message/);
    const dohBytes = new Uint8Array(await dohRes.arrayBuffer());
    expect(dohBytes.length).toBeGreaterThan(12);
  });
});

describe("supporting resources, all 63 spec pages, and registry pages", () => {
  it("serves all supporting endpoints with dynamic origin", async () => {
    const ni = (await (await get("/nodeinfo/2.1")).json()) as {
      version: string;
      software: { name: string };
    };
    expect(ni.version).toBe("2.1");
    expect(ni.software.name).toBe("well-known-showcase");

    const sbom = (await (await get("/sbom.json")).json()) as {
      spdxVersion: string;
      documentNamespace: string;
    };
    expect(sbom.spdxVersion).toBe("SPDX-2.3");
    expect(sbom.documentNamespace).toBe(`${ORIGIN}/sbom.json`);

    const funding = (await (await get("/funding.json")).json()) as { version: number };
    expect(funding.version).toBe(0);

    const profile = (await (await get("/demo/profile.json")).json()) as { id: string };
    expect(profile.id).toBe(`${ORIGIN}/demo/profile.json`);

    expect((await get("/demo/dav/caldav/")).status).toBe(200);
    expect((await get("/demo/dav/carddav/")).status).toBe(200);
  });

  it("renders all 63 deep-dive spec pages with threat sections and in-process panels", async () => {
    expect(SPECS).toHaveLength(63);
    for (const s of SPECS) {
      // Skip live external network call inside dns-query demo panel during isolated unit test
      // if upstream is unreachable; still assert page renders 200 cleanly.
      const res = await get(`/specs/${s.slug}`);
      expect(res.status, `spec page /specs/${s.slug}`).toBe(200);
      const html = await res.text();
      expect(html, `threat section on /specs/${s.slug}`).toContain("The threat it addresses");
      expect(html).not.toContain("Loop Detected");
      expect(html).not.toContain("dispatch failed");
    }

    const dnsPage = await (await get("/specs/dns-query")).text();
    expect(dnsPage).toContain("binary DNS message");
  });

  it("renders IANA and de-facto registry pages and 404s unknown suffixes", async () => {
    const sec = await get("/registry/security.txt");
    expect(sec.status).toBe(200);
    expect(await sec.text()).toContain("RFC 9116");

    for (const e of IANA.slice(0, 10)) {
      const r = await get(`/registry/${e.suffix}`);
      expect(r.status, `/registry/${e.suffix}`).toBe(200);
    }
    for (const e of DEFACTO.slice(0, 5)) {
      const r = await get(`/registry/${e.suffix}`);
      expect(r.status, `/registry/${e.suffix}`).toBe(200);
    }

    const unknownSpec = await get("/specs/no-such-spec");
    expect(unknownSpec.status).toBe(404);
  });
});

describe("change-password demo flow backed by Workers KV", () => {
  it("handles null KV reads, password validation, KV persistence, and reset end to end", async () => {
    // Fresh Workers KV namespace returns null before first visit
    expect(await env.ACCOUNT_KV.get("demo:account:v1")).toBeNull();

    // /.well-known/change-password redirects to /account/password
    const cp = await get("/.well-known/change-password", { redirect: "manual" });
    expect(cp.status).toBe(302);
    expect(cp.headers.get("location")).toBe("/account/password");

    // First GET initializes the account in Workers KV and displays backend label
    const page = await get("/account/password");
    expect(page.status).toBe(200);
    expect(page.headers.get("cache-control")).toBe("no-store");
    const html = await page.text();
    expect(html).toContain("demo-pass");
    expect(html).toContain("Cloudflare Workers KV");

    // Verify salted hash is stored in ACCOUNT_KV (never plaintext password)
    const rawStored = await env.ACCOUNT_KV.get("demo:account:v1");
    expect(rawStored).not.toBeNull();
    expect(rawStored).not.toContain("demo-pass");

    // Wrong current password rejected
    const bad = await get("/account/password", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "current=wrong&next=supersecret&confirm=supersecret",
    });
    expect(bad.status).toBe(200);
    expect(await bad.text()).toContain("doesn&#39;t match");

    // Short new password rejected
    const shortPw = await get("/account/password", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "current=demo-pass&next=short&confirm=short",
    });
    expect(shortPw.status).toBe(200);
    expect(await shortPw.text()).toContain("at least 8 characters");

    // Mismatched confirmation rejected
    const mismatch = await get("/account/password", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "current=demo-pass&next=supersecret&confirm=differentpw",
    });
    expect(mismatch.status).toBe(200);
    expect(await mismatch.text()).toContain("don&#39;t match");

    // Valid password change persists to Workers KV and redirects 303
    const good = await get("/account/password", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "current=demo-pass&next=supersecret&confirm=supersecret",
      redirect: "manual",
    });
    expect(good.status).toBe(303);
    expect(good.headers.get("location")).toBe("/account/password?changed=ok");

    const changedPage = await get("/account/password?changed=ok");
    expect(await changedPage.text()).toContain("Password changed");

    // Old password now fails; new password succeeds
    const old = await get("/account/password", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "current=demo-pass&next=whatever123&confirm=whatever123",
    });
    expect(await old.text()).toContain("doesn&#39;t match");

    const again = await get("/account/password", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "current=supersecret&next=whatever123&confirm=whatever123",
      redirect: "manual",
    });
    expect(again.status).toBe(303);
    expect(again.headers.get("location")).toBe("/account/password?changed=ok");

    // Reset returns the demo to demo-pass
    const reset = await get("/account/password?reset=1", {
      method: "POST",
      redirect: "manual",
    });
    expect(reset.status).toBe(303);
    expect(reset.headers.get("location")).toBe("/account/password?reset=ok");

    const afterReset = await get("/account/password", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: "current=demo-pass&next=verified123&confirm=verified123",
      redirect: "manual",
    });
    expect(afterReset.status).toBe(303);
  });
});
