/**
 * HTTP handlers for /.well-known/* endpoints served by well-known.page.
 *
 * Handlers fall into two served modes:
 *  - live: real data describing this host (security.txt, jwks.json, did.json,
 *    did-configuration.json, http-message-signatures-directory, agent-skills,
 *    search, traffic-advice, time, webfinger, nodeinfo, host-meta, host-meta.json,
 *    gpc.json, dnt, tdmrep.json, webauthn, sbom, api-catalog, hosting-provider,
 *    dns-query relay).
 *  - demo: spec-valid example responses with placeholder identifiers where a real
 *    service (CA, mail server, Lightning node, wallet, IdP) does not run here.
 */

import { DEFACTO, IANA } from "./iana.ts";
import { b64, type DemoKeys, didForHost, signJwt } from "./keys.ts";
import { buildSbom, PROJECT_VERSION } from "./supporting.ts";
import type { Spec } from "./types.ts";

export interface EndpointCtx {
  origin: string;
  host: string;
  keys: DemoKeys;
  specs: Spec[];
}

type Handler = (req: Request, ctx: EndpointCtx) => Response | Promise<Response>;

// ---------------------------------------------------------------- helpers

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": "*",
      "cache-control": "no-store",
      ...headers,
    },
  });
}

function text(
  body: string,
  contentType: string,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": contentType,
      "access-control-allow-origin": "*",
      "cache-control": "no-store",
      ...extraHeaders,
    },
  });
}

function redirect(location: string, status = 302): Response {
  return new Response(null, {
    status,
    headers: {
      location,
      "cache-control": "no-store",
    },
  });
}

const enc = (value: string) => value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function hexBytes(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// ------------------------------------------------------------- security

const securityTxt: Handler = (_req, { origin }) => {
  const body = [
    "# security.txt (RFC 9116)",
    "# https://www.rfc-editor.org/rfc/rfc9116",
    "",
    "Contact: https://github.com/PaulKinlan/well-known-showcase/issues",
    "Expires: 2027-11-29T00:00:00.000Z",
    "Preferred-Languages: en",
    `Canonical: ${origin}/.well-known/security.txt`,
    "Policy: https://github.com/PaulKinlan/well-known-showcase/security/policy",
    "",
  ].join("\n");
  return text(body, "text/plain; charset=utf-8");
};

const acmeChallenge: Handler = (req, { keys }) => {
  const url = new URL(req.url);
  const rawToken = url.pathname.replace(/^\/\.well-known\/acme-challenge\/?/, "");
  if (!rawToken) {
    return text(
      "ACME http-01 challenge endpoint (RFC 8555 Section 8.3).\n" +
        "Request /.well-known/acme-challenge/<token> to receive <token>.<jwk-thumbprint>\n" +
        "computed from this host's Ed25519 key.\n",
      "text/plain; charset=utf-8",
    );
  }
  const token = rawToken.split("/")[0];
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(token)) {
    return text("invalid ACME token syntax\n", "text/plain; charset=utf-8", 400);
  }
  return text(`${token}.${keys.thumbprint}`, "text/plain; charset=utf-8");
};

const mtaSts: Handler = (_req, { host }) =>
  text(
    "version: STSv1\n" +
      "mode: testing\n" +
      `mx: mail.${host}\n` +
      "max_age: 86400\n",
    "text/plain; charset=utf-8",
  );

const keybaseTxt: Handler = () =>
  text(
    "# keybase.txt format example\n" +
      "# Run `keybase prove domain` to generate a real saltpack-signed proof block.\n" +
      "# No Keybase account is bound to this host.\n" +
      "\n" +
      "=====BEGIN KEYBASE SALTPACK SIGNED MESSAGE=====\n" +
      "placeholder-no-keybase-identity-claimed\n" +
      "=====END KEYBASE SALTPACK SIGNED MESSAGE=====\n",
    "text/plain; charset=utf-8",
  );

const pkiValidation: Handler = (req) => {
  const url = new URL(req.url);
  const file = url.pathname.replace(/^\/\.well-known\/pki-validation\/?/, "");
  if (!file) {
    return text(
      "File-based domain control validation (CA/Browser Forum BR 3.2.2.4.6).\n" +
        "Request /.well-known/pki-validation/demo-validation.txt for an example token.\n",
      "text/plain; charset=utf-8",
    );
  }
  return text(
    "6f4a2c9e8b1d3a7f5e0c2b4a9d8e7f6a\n" +
      "example-ca.invalid\n",
    "text/plain; charset=utf-8",
  );
};

const openpgpkeyPolicy: Handler = (req) => {
  const url = new URL(req.url);
  const sub = url.pathname.replace(/^\/\.well-known\/openpgpkey\/?/, "");
  if (sub === "policy" || sub.endsWith("/policy")) {
    // Per draft-koch-openpgp-webkey-service, the policy file is empty or
    // contains optional flags such as `protocol-version: 1`.
    return text("protocol-version: 1\n", "text/plain; charset=utf-8");
  }
  return text(
    "# OpenPGP Web Key Directory (draft-koch-openpgp-webkey-service)\n" +
      "# Policy file: /.well-known/openpgpkey/policy\n" +
      "# Public keys live at /.well-known/openpgpkey/hu/<zbase32(sha1(local-part))>\n",
    "text/plain; charset=utf-8",
  );
};

const posh: Handler = (req) => {
  const url = new URL(req.url);
  const file = url.pathname.replace(/^\/\.well-known\/posh\/?/, "");
  if (!file || !file.endsWith(".json")) {
    return text(
      "PKIX Over Secure HTTP (RFC 7711).\n" +
        "Request /.well-known/posh/xmpp-client.json for a valid RFC 7711 fingerprint document.\n",
      "text/plain; charset=utf-8",
    );
  }
  // RFC 7711 Section 3.2: fingerprints array + expires (seconds)
  return json({
    fingerprints: [
      {
        "sha-256": "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
      },
    ],
    expires: 86400,
  });
};

const sshKnownHosts: Handler = () =>
  text(
    "# /.well-known/ssh-known-hosts (C2SP) example\n" +
      "# Format: <hostname> <key-type> <base64-key>\n" +
      "# No SSH server runs on this host.\n" +
      "ssh.example.invalid ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePlaceholderKeyMaterialNotARealHostKey\n",
    "text/plain; charset=utf-8",
  );

const torRelay: Handler = () => text("no-tor-relay\n", "text/plain; charset=utf-8");

const probingTxt: Handler = (_req, { origin }) =>
  text(
    [
      "# RFC 9511 Attribution of Internet Probes (example)",
      `Canonical: ${origin}/.well-known/probing.txt`,
      "Contact: https://github.com/PaulKinlan/well-known-showcase/issues",
      "Expires: 2027-11-29T00:00:00Z",
      "Preferred-Languages: en",
      "Description: Example RFC 9511 file. This host does not conduct active network probes.",
      "",
    ].join("\n"),
    "text/plain; charset=utf-8",
  );

const scittKeys: Handler = (_req, { keys }) =>
  json({
    keys: [keys.publicJwk],
  });

const ssfConfiguration: Handler = (_req, { origin }) =>
  json({
    spec_version: "1_0-ID3",
    issuer: origin,
    jwks_uri: `${origin}/.well-known/jwks.json`,
    delivery_methods_supported: [
      "https://schemas.openid.net/secevent/risc/delivery-method/push",
      "https://schemas.openid.net/secevent/risc/delivery-method/poll",
    ],
    configuration_endpoint: `${origin}/demo/ssf/stream`,
    status_endpoint: `${origin}/demo/ssf/status`,
    add_subject_endpoint: `${origin}/demo/ssf/subjects:add`,
    remove_subject_endpoint: `${origin}/demo/ssf/subjects:remove`,
    verification_endpoint: `${origin}/demo/ssf/verify`,
    critical_subject_members: ["email"],
  });

const tea: Handler = (_req, { origin }) =>
  json({
    schemaVersion: 1,
    endpoints: [
      {
        url: `${origin}/demo/tea/v0`,
        versions: ["0.2.0-beta.2"],
        priority: 1,
      },
    ],
  });

const webhookAuthorizedSenders: Handler = (_req, { origin, keys }) =>
  json({
    version: "1.0",
    issuer: origin,
    authorized_senders: [
      {
        id: `${origin}/demo/webhooks/sender`,
        jwks_uri: `${origin}/.well-known/jwks.json`,
        kid: keys.kid,
      },
    ],
  });

// ------------------------------------------------------------- identity

const webfinger: Handler = (req, { origin, host }) => {
  const url = new URL(req.url);
  const resource = url.searchParams.get("resource") ?? "";
  const match = /^acct:([^@]+)@(.+)$/.exec(resource);
  if (!match) {
    return json(
      {
        error: `resource parameter must be an acct: URI, e.g. ?resource=acct:demo@${host}`,
      },
      400,
    );
  }
  const [, user, domain] = match;
  if (domain.toLowerCase() !== host.toLowerCase()) {
    return json({ error: `no account on domain '${domain}'` }, 404);
  }
  if (user !== "demo") {
    return json({ error: `account '${user}@${host}' not found` }, 404);
  }
  const allLinks = [
    {
      rel: "http://webfinger.net/rel/profile-page",
      type: "text/html",
      href: `${origin}/specs/webfinger`,
    },
    {
      rel: "self",
      type: "application/activity+json",
      href: `${origin}/demo/profile.json`,
    },
  ];
  const relFilters = url.searchParams.getAll("rel");
  const links = relFilters.length
    ? allLinks.filter((l) => relFilters.includes(l.rel))
    : allLinks;

  return json(
    {
      subject: `acct:demo@${host}`,
      aliases: [`${origin}/specs/webfinger`],
      links,
    },
    200,
    { "content-type": "application/jrd+json; charset=utf-8" },
  );
};

const openidConfiguration: Handler = (_req, { origin }) =>
  json({
    issuer: origin,
    authorization_endpoint: `${origin}/demo/oauth/authorize`,
    token_endpoint: `${origin}/demo/oauth/token`,
    jwks_uri: `${origin}/.well-known/jwks.json`,
    registration_endpoint: `${origin}/.well-known/oidc-registration`,
    response_types_supported: ["code", "id_token"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["EdDSA"],
    scopes_supported: ["openid", "profile"],
    claims_supported: ["sub", "iss", "aud", "exp", "iat"],
    grant_types_supported: ["authorization_code", "implicit"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_basic"],
  });

const jwksJson: Handler = (_req, { keys }) => json({ keys: [keys.publicJwk] });

const oauthAuthorizationServer: Handler = (_req, { origin }) =>
  json({
    issuer: origin,
    authorization_endpoint: `${origin}/demo/oauth/authorize`,
    token_endpoint: `${origin}/demo/oauth/token`,
    jwks_uri: `${origin}/.well-known/jwks.json`,
    registration_endpoint: `${origin}/.well-known/oidc-registration`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_basic"],
    code_challenge_methods_supported: ["S256"],
  });

const oauthProtectedResource: Handler = (_req, { origin }) =>
  json({
    resource: `${origin}/demo/protected-resource`,
    authorization_servers: [origin],
    jwks_uri: `${origin}/.well-known/jwks.json`,
    scopes_supported: ["read"],
    bearer_methods_supported: ["header"],
    resource_documentation: `${origin}/specs/oauth-protected-resource`,
  });

const oidcRegistration: Handler = async (req) => {
  if (req.method !== "POST") {
    return json(
      { error: "only POST is supported on the client registration endpoint" },
      405,
      { allow: "POST" },
    );
  }
  let request: unknown;
  try {
    request = await req.json();
  } catch {
    return json({ error: "request body must be JSON (application/json)" }, 400);
  }
  const body = (request ?? {}) as Record<string, unknown>;
  const clientId = crypto.randomUUID();
  return json(
    {
      client_id: clientId,
      client_secret: `example-${crypto.randomUUID().replace(/-/g, "")}`,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      client_secret_expires_at: 0,
      redirect_uris: Array.isArray(body.redirect_uris) ? body.redirect_uris : [],
      token_endpoint_auth_method: body.token_endpoint_auth_method ?? "client_secret_basic",
      grant_types: Array.isArray(body.grant_types) ? body.grant_types : ["authorization_code"],
      response_types: Array.isArray(body.response_types) ? body.response_types : ["code"],
      client_name: body.client_name ?? "example-client",
    },
    201,
  );
};

const didJson: Handler = (_req, { origin, host, keys }) => {
  const did = didForHost(host);
  return json({
    "@context": [
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/suites/jws-2020/v1",
    ],
    id: did,
    verificationMethod: [{
      id: `${did}#${keys.kid}`,
      type: "JsonWebKey2020",
      controller: did,
      publicKeyJwk: keys.publicJwk,
    }],
    authentication: [`${did}#${keys.kid}`],
    assertionMethod: [`${did}#${keys.kid}`],
    service: [{
      id: `${did}#well-known-showcase`,
      type: "LinkedDomains",
      serviceEndpoint: origin,
    }],
  });
};

const didConfiguration: Handler = async (_req, { origin, host, keys }) => {
  const did = didForHost(host);
  const now = Math.floor(Date.now() / 1000);
  const jwt = await signJwt(keys, { alg: "EdDSA", kid: keys.kid, typ: "JWT" }, {
    sub: did,
    iss: did,
    nbf: now,
    jti: `urn:uuid:${crypto.randomUUID()}`,
    exp: now + 60 * 60 * 24 * 30,
    vc: {
      "@context": [
        "https://www.w3.org/2018/credentials/v1",
        "https://identity.foundation/.well-known/contexts/did-configuration-v0.0.jsonld",
      ],
      id: `${origin}/.well-known/did-configuration.json`,
      type: ["VerifiableCredential", "DomainLinkageCredential"],
      issuer: did,
      issuanceDate: new Date().toISOString(),
      credentialSubject: {
        id: did,
        origin,
      },
    },
  });
  return json({
    "@context": "https://identity.foundation/.well-known/contexts/did-configuration-v0.0.jsonld",
    linked_dids: [jwt],
  });
};

const openidFederation: Handler = async (_req, { origin, keys }) => {
  const now = Math.floor(Date.now() / 1000);
  const jwt = await signJwt(
    keys,
    { alg: "EdDSA", kid: keys.kid, typ: "entity-statement+jwt" },
    {
      iss: origin,
      sub: origin,
      iat: now,
      exp: now + 86400,
      jwks: { keys: [keys.publicJwk] },
      metadata: {
        federation_entity: {
          organization_name: "well-known.page (example entity)",
          homepage_uri: origin,
        },
      },
      authority_hints: [],
    },
  );
  return text(jwt, "application/entity-statement+jwt");
};

const openidCredentialIssuer: Handler = (_req, { origin }) =>
  json({
    credential_issuer: origin,
    credential_endpoint: `${origin}/demo/vci/credential`,
    nonce_endpoint: `${origin}/demo/vci/nonce`,
    credential_configurations_supported: {
      ExampleBadge: {
        format: "dc+sd-jwt",
        vct: `${origin}/demo/vci/badge`,
        cryptographic_binding_methods_supported: ["jwk"],
        credential_signing_alg_values_supported: ["EdDSA"],
      },
    },
  });

const jwtVcIssuer: Handler = (_req, { origin }) =>
  json({
    issuer: origin,
    jwks_uri: `${origin}/.well-known/jwks.json`,
  });

const authzenConfiguration: Handler = (_req, { origin }) =>
  json({
    policy_decision_point: origin,
    access_evaluation_endpoint: `${origin}/demo/authzen/access/v1/evaluation`,
    access_evaluations_endpoint: `${origin}/demo/authzen/access/v1/evaluations`,
    search_subject_endpoint: `${origin}/demo/authzen/access/v1/search/subject`,
    search_resource_endpoint: `${origin}/demo/authzen/access/v1/search/resource`,
  });

const oauthClient: Handler = (_req, { origin }) =>
  json({
    client_id: `${origin}/.well-known/oauth-client`,
    client_name: "well-known.page (example OAuth client)",
    client_uri: origin,
    redirect_uris: [`${origin}/demo/oauth/callback`],
    grant_types: ["authorization_code"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
    dpop_bound_access_tokens: true,
  });

const atprotoDid: Handler = (_req, { host }) =>
  // Strictly no trailing newline: some ATProto handle validators reject trailing \n.
  text(didForHost(host), "text/plain; charset=utf-8");

const discord: Handler = () =>
  text("dh=0000000000000000000000000000000000000000", "text/plain; charset=utf-8");

const aarc: Handler = (_req, { origin, host }) =>
  json({
    service: host,
    organization: "AARC example collaboration (not active)",
    idp_hint_protocol: "https://aarc-community.org/guidelines/aarc-g049/",
    discovery_endpoints: [
      `${origin}/.well-known/openid-configuration`,
      `${origin}/.well-known/webfinger`,
    ],
  });

const wac: Handler = (_req, { origin }) => {
  const ttl = [
    "# Web Access Control ACL (Solid) example for /.well-known/wac",
    "@prefix acl: <http://www.w3.org/ns/auth/acl#>.",
    "@prefix foaf: <http://xmlns.com/foaf/0.1/>.",
    "",
    "<#owner> a acl:Authorization;",
    `    acl:agent <${origin}/demo/profile/card#me>;`,
    "    acl:accessTo <./>;",
    "    acl:default <./>;",
    "    acl:mode acl:Read, acl:Write, acl:Control.",
    "",
  ].join("\n");
  return text(ttl, "text/turtle; charset=utf-8");
};

const nodeinfoLinks: Handler = (_req, { origin }) =>
  json({
    links: [{
      rel: "http://nodeinfo.diaspora.software/ns/schema/2.1",
      href: `${origin}/nodeinfo/2.1`,
    }],
  });

const matrixClient: Handler = (_req, { origin }) => json({ "m.homeserver": { base_url: origin } });

const matrixServer: Handler = (_req, { host }) => json({ "m.server": `${host}:8448` });

const nostrJson: Handler = (req) => {
  const name = new URL(req.url).searchParams.get("name");
  const allNames: Record<string, string> = {
    demo: "00000000000000000000000000000000000000000000000000000000000000de",
  };
  if (name !== null) {
    const pubkey = allNames[name.toLowerCase()];
    return json({
      names: pubkey ? { [name.toLowerCase()]: pubkey } : {},
      relays: {},
    });
  }
  return json({
    names: allNames,
    relays: {},
  });
};

const lnurlp: Handler = (req, { origin, host }) => {
  const url = new URL(req.url);
  if (url.pathname.endsWith("/demo/callback")) {
    return json({
      status: "ERROR",
      reason: "No Lightning node is attached to this host. This endpoint only demonstrates LNURL-pay.",
    });
  }
  const user = url.pathname.split("/").pop() ?? "";
  if (user !== "demo") {
    return json({ status: "ERROR", reason: `no LNURL-pay address '${user}@${host}'` }, 404);
  }
  return json({
    callback: `${origin}/.well-known/lnurlp/demo/callback`,
    maxSendable: 1_000_000,
    minSendable: 1_000,
    metadata: JSON.stringify([
      ["text/plain", "Example LNURL-pay metadata (no Lightning node attached)"],
    ]),
    tag: "payRequest",
    commentAllowed: 0,
  });
};

const hostMeta: Handler = (_req, { origin }) =>
  text(
    `<?xml version="1.0" encoding="UTF-8"?>
<XRD xmlns="http://docs.oasis-open.org/ns/xri/xrd-1.0">
  <Link rel="lrdd" template="${origin}/.well-known/webfinger?resource={uri}"/>
</XRD>
`,
    "application/xrd+xml; charset=utf-8",
  );

const hostMetaJson: Handler = (_req, { origin }) =>
  json({
    links: [{
      rel: "lrdd",
      template: `${origin}/.well-known/webfinger?resource={uri}`,
    }],
  });

const uma2Configuration: Handler = (_req, { origin }) =>
  json({
    issuer: origin,
    authorization_endpoint: `${origin}/demo/uma/authorize`,
    token_endpoint: `${origin}/demo/uma/token`,
    permission_endpoint: `${origin}/demo/uma/permission`,
    introspection_endpoint: `${origin}/demo/uma/introspect`,
    resource_registration_endpoint: `${origin}/demo/uma/resource`,
    rpt_endpoints: [`${origin}/demo/uma/rpt`],
    grant_types_supported: [
      "authorization_code",
      "urn:ietf:params:oauth:grant-type:uma-ticket",
    ],
    token_endpoint_auth_methods_supported: ["client_secret_basic"],
  });

const gnapAsRs: Handler = (_req, { origin }) =>
  json({
    introspection_endpoint: `${origin}/demo/gnap/introspect`,
    resource_registration_endpoint: `${origin}/demo/gnap/resources`,
    key_proofs_supported: ["httpsig", "mtls", "jwsd"],
  });

const idpProxy: Handler = (req, { host }) => {
  const url = new URL(req.url);
  const proto = url.pathname.replace(/^\/\.well-known\/idp-proxy\/?/, "");
  if (!proto) {
    return text(
      "// RFC 8827 WebRTC Identity Provider Proxy\n" +
        "// Browsers load /.well-known/idp-proxy/<protocol> as JavaScript inside a sandboxed realm.\n" +
        "// Try /.well-known/idp-proxy/demo for a stub proxy script.\n",
      "application/javascript; charset=utf-8",
    );
  }
  return text(
    `// RFC 8827 WebRTC IdP proxy stub for ${host} (protocol: ${proto})\n` +
      `// No identity assertion service runs on this host.\n` +
      `const idp = {\n` +
      `  generateAssertion() { return Promise.reject(new Error("example stub only")); },\n` +
      `  validateAssertion() { return Promise.reject(new Error("example stub only")); },\n` +
      `};\n` +
      `if (typeof rtcIdentityProvider !== "undefined") rtcIdentityProvider.register(idp);\n`,
    "application/javascript; charset=utf-8",
  );
};

const webweaverJson: Handler = (_req, { origin }) =>
  json({
    id: origin,
    type: "WebWeaver",
    title: "well-known.page (example)",
    endpoint: `${origin}/demo/webweaver/`,
  });

// ------------------------------------------------------------- platform

const changePassword: Handler = () => redirect("/account/password", 302);

const appleAppSiteAssociation: Handler = () =>
  json({
    applinks: {
      details: [
        {
          appIDs: ["TEAMID1234.com.example.wellknownpage"],
          components: [
            {
              "/": "/specs/*",
              comment: "Match spec explainer routes",
            },
          ],
        },
      ],
    },
    webcredentials: {
      apps: ["TEAMID1234.com.example.wellknownpage"],
    },
    appclips: {
      apps: ["TEAMID1234.com.example.wellknownpage.Clip"],
    },
  });

const applePayDomainAssociation: Handler = () =>
  text(
    "7b2276657273696f6e223a312c226e6f7465223a226578616d706c652d6f6e6c792d6e6f742d612d7265616c2d6170706c652d7061792d6d65726368616e74227d\n",
    "text/plain; charset=utf-8",
  );

const assetlinks: Handler = () =>
  json([
    {
      relation: ["delegate_permission/common.handle_all_urls"],
      target: {
        namespace: "android_app",
        package_name: "com.example.wellknownpage",
        sha256_cert_fingerprints: [
          "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00",
        ],
      },
    },
  ]);

const webauthn: Handler = (_req, { origin }) => json({ origins: [origin] });

const webIdentity: Handler = (_req, { origin }) =>
  json({
    provider_urls: [`${origin}/demo/fedcm/config.json`],
    accounts_endpoint: `${origin}/demo/fedcm/accounts`,
    login_url: `${origin}/account/password`,
  });

const passkeyEndpoints: Handler = (_req, { origin }) =>
  json({
    enroll: `${origin}/account/password`,
    manage: `${origin}/account/password`,
  });

const trafficAdvice: Handler = () =>
  json(
    [
      {
        user_agent: "prefetch-proxy",
        google_prefetch_proxy_eap: {
          fraction: 1.0,
        },
      },
    ],
    200,
    { "content-type": "application/trafficadvice+json" },
  );

const appspecific: Handler = (req) => {
  const url = new URL(req.url);
  const file = url.pathname.replace(/^\/\.well-known\/appspecific\/?/, "");
  if (!file) {
    return text(
      "Reverse-DNS namespace for application-specific files (/.well-known/appspecific/).\n" +
        "Examples on this host:\n" +
        "  /.well-known/appspecific/com.chrome.devtools.json\n" +
        "  /.well-known/appspecific/com.example.wellknownshowcase.json\n",
      "text/plain; charset=utf-8",
    );
  }
  if (file === "com.chrome.devtools.json") {
    return json({
      workspace: {
        root: "/path/to/local/well-known-showcase",
        uuid: "00000000-0000-4000-8000-000000000000",
      },
    });
  }
  if (file === "com.example.wellknownshowcase.json") {
    return json({
      app: "com.example.wellknownshowcase",
      purpose: "Example reverse-DNS file under /.well-known/appspecific/",
      version: PROJECT_VERSION,
    });
  }
  return json({ error: `no appspecific file '${file}' on this host` }, 404);
};

const manifestWebmanifest: Handler = (_req, { origin }) =>
  json(
    {
      name: "well-known.page (IWA example)",
      short_name: "well-known",
      id: `${origin}/`,
      start_url: "/",
      scope: "/",
      display: "standalone",
      version: PROJECT_VERSION,
      update_manifest_url: `${origin}/demo/iwa/update-manifest.json`,
      permissions_policy: {},
      icons: [],
    },
    200,
    { "content-type": "application/manifest+json; charset=utf-8" },
  );

const webAppOriginAssociation: Handler = (_req, { origin }) =>
  json({
    [`${origin}/`]: {
      scope: "/",
    },
  });

const microsoftIdentityAssociation: Handler = () =>
  json({
    associatedApplications: [
      {
        applicationId: "00000000-0000-4000-8000-000000000000",
      },
    ],
  });

// ------------------------------------------------------------- email

const autoconfig: Handler = (_req, { host }) => {
  const xml = `<?xml version="1.0"?>
<clientConfig version="1.1">
  <emailProvider id="${enc(host)}">
    <domain>${enc(host)}</domain>
    <displayName>well-known.page (example mail config)</displayName>
    <displayShortName>well-known</displayShortName>
    <incomingServer type="imap">
      <hostname>mail.${enc(host)}</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>mail.${enc(host)}</hostname>
      <port>465</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%EMAILADDRESS%</username>
    </outgoingServer>
  </emailProvider>
</clientConfig>
`;
  return text(xml, "text/xml; charset=utf-8");
};

const autodiscover: Handler = (_req, { host }) => {
  const xml = `<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/2010/Autodiscover">
  <Response xmlns="http://schemas.microsoft.com/exchange/2010/Autodiscover">
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <Protocol>
        <Type>IMAP</Type>
        <Server>mail.${enc(host)}</Server>
        <Port>993</Port>
        <LoginName>${enc(host)}</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <AuthRequired>on</AuthRequired>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type>
        <Server>mail.${enc(host)}</Server>
        <Port>465</Port>
        <LoginName>${enc(host)}</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
      </Protocol>
    </Account>
  </Response>
</Autodiscover>
`;
  return text(xml, "text/xml; charset=utf-8");
};

// ------------------------------------------------------------- privacy

const gpcJson: Handler = () => json({ gpc: true, lastUpdate: "2026-11-29" });

const dnt: Handler = () =>
  text(
    JSON.stringify({ tracking: "N" }, null, 2) + "\n",
    "application/tracking-status+json; charset=utf-8",
  );

const dntPolicyTxt: Handler = () =>
  text(
    "Example DNT Policy (abridged EFF DNT Policy format).\n" +
      "Real deployments serve the full commitment text at /.well-known/dnt-policy.txt.\n" +
      "See https://www.eff.org/dnt-policy for the canonical template.\n",
    "text/plain; charset=utf-8",
  );

const privateTokenIssuerDirectory: Handler = (_req, { origin }) =>
  json(
    {
      "issuer-request-uri": `${origin}/demo/privacy-pass/token-request`,
      "token-keys": [
        {
          "token-type": 2,
          "token-key":
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0ExamplePlaceholderRSA2048SPKIKeyForPrivacyPassFormatDemoOnly",
          "not-before": 1767225600,
        },
      ],
    },
    200,
    { "content-type": "application/private-token-issuer-directory" },
  );

/**
 * Structurally valid RFC 9458 Section 3.1/3.2 application/ohttp-keys payload:
 *  - 2-byte KeyConfig length: 0x002d (45 bytes)
 *  - 1-byte Key Identifier: 0x01
 *  - 2-byte KEM ID: 0x0020 (DHKEM X25519 HKDF-SHA256)
 *  - 32-byte X25519 example public key (RFC 9458 Appendix A test vector)
 *  - 2-byte Symmetric Algorithms length: 0x0008 (two 4-byte suites)
 *    - Suite 1: KDF 0x0001 (HKDF-SHA256), AEAD 0x0001 (AES-128-GCM)
 *    - Suite 2: KDF 0x0001 (HKDF-SHA256), AEAD 0x0003 (ChaCha20Poly1305)
 */
const OHTTP_EXAMPLE_KEY_CONFIG = new Uint8Array([
  0x00, 0x2d,
  0x01,
  0x00, 0x20,
  0x31, 0xe0, 0xd0, 0x38, 0x62, 0x7b, 0x3d, 0x89,
  0x57, 0x4b, 0x39, 0x22, 0x08, 0x2d, 0x91, 0x45,
  0x6e, 0x3a, 0x19, 0x4f, 0x77, 0xc1, 0x9a, 0x2b,
  0x11, 0x82, 0x44, 0x7d, 0x0c, 0x55, 0x61, 0x39,
  0x00, 0x08,
  0x00, 0x01, 0x00, 0x01,
  0x00, 0x01, 0x00, 0x03,
]);

const ohttpGateway: Handler = () =>
  new Response(OHTTP_EXAMPLE_KEY_CONFIG, {
    status: 200,
    headers: {
      "content-type": "application/ohttp-keys",
      "access-control-allow-origin": "*",
      "cache-control": "no-store",
    },
  });

// ------------------------------------------------------------- discovery

const caldav: Handler = (_req, { origin }) => redirect(`${origin}/demo/dav/caldav/`, 302);
const carddav: Handler = (_req, { origin }) => redirect(`${origin}/demo/dav/carddav/`, 302);

const jmap: Handler = (_req, { origin, host }) =>
  json({
    capabilities: {
      "urn:ietf:params:jmap:core": {
        maxSizeUpload: 50_000_000,
        maxConcurrentUpload: 4,
        maxSizeRequest: 10_000_000,
        maxConcurrentRequests: 4,
        maxCallsInRequest: 16,
        maxObjectsInGet: 500,
        maxObjectsInSet: 500,
        collationAlgorithms: [],
      },
    },
    accounts: {},
    primaryAccounts: {},
    username: `demo@${host}`,
    apiUrl: `${origin}/demo/jmap`,
    downloadUrl: `${origin}/demo/jmap/download/{accountId}/{blobId}/{name}?accept={type}`,
    uploadUrl: `${origin}/demo/jmap/upload/{accountId}`,
    eventSourceUrl: `${origin}/demo/jmap/events`,
    state: "example-state-0",
  });

const csaf: Handler = (_req, { origin }) =>
  json({
    canonical_url: `${origin}/.well-known/csaf/provider-metadata.json`,
    distributions: [
      {
        directory_url: `${origin}/demo/csaf/`,
      },
    ],
    last_updated: "2026-11-29T00:00:00Z",
    list_on_CSAF_aggregators: false,
    metadata_version: "2.0",
    mirror_on_CSAF_aggregators: false,
    publisher: {
      category: "other",
      contact_details: "https://github.com/PaulKinlan/well-known-showcase/issues",
      name: "well-known.page (example)",
      namespace: origin,
    },
    role: "csaf_publisher",
  });

const sbom: Handler = (_req, { origin }) =>
  json(buildSbom(origin), 200, { "content-type": "application/spdx+json; charset=utf-8" });

const apiCatalog: Handler = (_req, { origin, specs }) => {
  const items = specs
    .filter((s) => s.demoKind !== "reference")
    .map((s) => {
      const rawUri = typeof s.uri === "string" ? s.uri : s.uri[0];
      const href = (s.demoPath ?? rawUri).replace("__HOST__", new URL(origin).host);
      const entry: Record<string, unknown> = {
        href: new URL(href, origin).toString(),
        "service-doc": [{ href: `${origin}/specs/${s.slug}`, type: "text/html" }],
      };
      if (s.expectedContentType && !s.expectedContentType.startsWith("302")) {
        entry.type = s.expectedContentType.split(";")[0].trim();
      }
      return entry;
    });
  return new Response(
    JSON.stringify(
      {
        linkset: [
          {
            anchor: origin,
            "service-doc": [{ href: `${origin}/specs`, type: "text/html" }],
            item: items,
          },
        ],
      },
      null,
      2,
    ),
    {
      headers: {
        "content-type":
          'application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727"',
        "access-control-allow-origin": "*",
        "cache-control": "no-store",
      },
    },
  );
};

const terraformJson: Handler = () =>
  json({
    "modules.v1": "/demo/terraform/modules/v1/",
    "providers.v1": "/demo/terraform/providers/v1/",
  });

const resourcesync: Handler = (_req, { origin }) =>
  text(
    '<?xml version="1.0" encoding="UTF-8"?>\n' +
      '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" ' +
      'xmlns:rs="http://www.openarchives.org/rs/terms/">\n' +
      `  <rs:md capability="description"/>\n` +
      `  <rs:ln rel="describedby" href="${origin}/specs/resourcesync"/>\n` +
      "  <url>\n" +
      `    <loc>${origin}/demo/resourcesync/capabilitylist.xml</loc>\n` +
      `    <rs:md capability="capabilitylist"/>\n` +
      "  </url>\n" +
      "</urlset>\n",
    "application/xml; charset=utf-8",
  );

const csvm: Handler = () =>
  // W3C Tabular Data on the Web Section 5.3: text/plain list of RFC 6570 URI templates.
  text("{+url}-metadata.json\ncsv-metadata.json\n", "text/plain; charset=utf-8");

const voidDemo: Handler = (_req, { origin, host }) =>
  text(
    "@prefix void: <http://rdfs.org/ns/void#> .\n" +
      "@prefix dcterms: <http://purl.org/dc/terms/> .\n" +
      `<${origin}/demo/void/dataset> a void:Dataset ;\n` +
      `  dcterms:title "well-known.page example dataset" ;\n` +
      `  dcterms:description "Example VoID dataset metadata for ${host}" ;\n` +
      `  void:uriLookupEndpoint <${origin}/demo/void/lookup> .\n`,
    "text/turtle; charset=utf-8",
  );

const dnsQuery: Handler = async (req) => {
  if (req.method !== "GET" && req.method !== "POST") {
    return json({ error: "use GET ?dns=<base64url> or POST application/dns-message" }, 405, {
      allow: "GET, POST",
    });
  }
  const url = new URL(req.url);
  const dnsParam = url.searchParams.get("dns");
  const body = req.method === "POST" ? await req.arrayBuffer() : null;
  if (!dnsParam && !body) {
    return text(
      "DNS-over-HTTPS (RFC 8484) relay.\n" +
        "Send GET ?dns=<base64url-encoded DNS message> or POST application/dns-message.\n" +
        "Queries are relayed to https://cloudflare-dns.com/dns-query.\n",
      "text/plain; charset=utf-8",
    );
  }
  const target = new URL("https://cloudflare-dns.com/dns-query");
  if (dnsParam) {
    target.searchParams.set("dns", dnsParam);
  }
  try {
    const upstream = await fetch(target, {
      method: req.method,
      headers: {
        accept: "application/dns-message",
        ...(body ? { "content-type": "application/dns-message" } : {}),
      },
      body: body ?? undefined,
    });
    return new Response(upstream.body, {
      status: upstream.status,
      headers: {
        "content-type": "application/dns-message",
        "access-control-allow-origin": "*",
        "cache-control": "no-store",
      },
    });
  } catch {
    return text("upstream DNS resolver unreachable", "text/plain; charset=utf-8", 502);
  }
};

const hostingProvider: Handler = () =>
  text("https://cloudflare.com\n", "text/plain; charset=utf-8");

const mercure: Handler = (req, { origin }) => {
  const accept = req.headers.get("accept") ?? "";
  const topic = new URL(req.url).searchParams.get("topic");
  if (accept.includes("text/event-stream") || topic) {
    return text(
      `: Mercure hub example stream (topic=${topic ?? "none"})\n` +
        `data: {"example":true,"hub":"${origin}/.well-known/mercure","note":"No live Mercure hub runs on this host."}\n\n`,
      "text/event-stream; charset=utf-8",
    );
  }
  return json({
    hub: `${origin}/.well-known/mercure`,
    subscribe_example: `${origin}/.well-known/mercure?topic=https://example.com/books/1`,
    note: "In production, /.well-known/mercure is the hub HTTP endpoint itself (SSE GET with ?topic= and form POST to publish).",
  });
};

const fundingManifestUrls: Handler = (_req, { origin }) =>
  text(`${origin}/funding.json\n`, "text/plain; charset=utf-8");

const trustTxt: Handler = (_req, { origin }) =>
  text(
    [
      "# trust.txt (JournalList.net) format example",
      `control=${origin}`,
      "contact=https://github.com/PaulKinlan/well-known-showcase/issues",
      "",
    ].join("\n"),
    "text/plain; charset=utf-8",
  );

const timeEndpoint: Handler = () => {
  const now = new Date();
  return text(`${now.toISOString()}\n`, "text/plain; charset=utf-8", 200, {
    date: now.toUTCString(),
  });
};

const pay: Handler = (_req, { origin }) =>
  json({
    id: `${origin}/.well-known/pay`,
    publicName: "well-known.page (example, no wallet attached)",
    assetCode: "USD",
    assetScale: 2,
    authServer: `${origin}/demo/gnap`,
    resourceServer: `${origin}/demo/open-payments`,
  });

const xregistry: Handler = (_req, { origin }) =>
  json({
    specversion: "1.0-rc2",
    registryid: "well-known-showcase",
    self: `${origin}/.well-known/xregistry`,
    xid: "/",
    epoch: 1,
    name: "well-known.page example xRegistry",
    modelurl: `${origin}/demo/xregistry/model`,
    capabilitiesurl: `${origin}/demo/xregistry/capabilities`,
  });

const core: Handler = () =>
  text(
    '</.well-known/time>;rt="clock";ct=0,' +
      '</.well-known/api-catalog>;rt="api-catalog";ct=50,' +
      '</.well-known/security.txt>;rt="security-contact";ct=0\n',
    "application/link-format; charset=utf-8",
  );

const broadbandLabels: Handler = (_req, { origin }) =>
  json({
    "@context": "https://schema.org",
    providerName: "Example ISP (format sample)",
    planName: "Example Fiber 1000",
    uniquePlanIdentifier: "F000000000000000000000000",
    monthlyPriceUsd: 70.0,
    typicalDownloadMbps: 940,
    typicalUploadMbps: 880,
    typicalLatencyMs: 9,
    dataIncludedGb: "unlimited",
    privacyPolicyUrl: `${origin}/specs/broadband-labels`,
  });

const stellarToml: Handler = (_req, { origin }) =>
  text(
    [
      'VERSION="2.2.0"',
      'NETWORK_PASSPHRASE="Public Global Stellar Network ; September 2015"',
      "",
      "[DOCUMENTATION]",
      'ORG_NAME="well-known.page (example)"',
      `ORG_URL="${origin}"`,
      'ORG_DESCRIPTION="Format example for Stellar SEP-0001. No Stellar anchor or validator operates here."',
      "",
    ].join("\n"),
    "text/plain; charset=utf-8",
  );

const braveRewardsVerification: Handler = (_req, { host }) =>
  text(
    `This is a Brave Rewards publisher verification file.\n\n` +
      `Domain: ${host}\n` +
      `Token: 0000000000000000000000000000000000000000000000000000000000000000\n`,
    "text/plain; charset=utf-8",
  );

// ------------------------------------------------------------- agents

const tdmrep: Handler = () =>
  json([
    {
      location: "/",
      "tdm-reservation": 0,
    },
  ]);

const agentCard: Handler = (_req, { origin }) =>
  json({
    name: "well-known.page",
    description:
      "Example A2A Agent Card for well-known.page. This host is a reference archive, not an interactive agent.",
    url: origin,
    version: PROJECT_VERSION,
    provider: {
      organization: "Paul Kinlan",
      url: "https://paul.kinlan.me",
    },
    documentationUrl: `${origin}/specs`,
    supportedInterfaces: [
      {
        url: `${origin}/.well-known/search`,
        protocolBinding: "HTTP+JSON",
      },
    ],
    capabilities: {
      streaming: false,
      pushNotifications: false,
      stateTransitionHistory: false,
    },
    defaultInputModes: ["text/plain"],
    defaultOutputModes: ["text/plain"],
    skills: [
      {
        id: "well-known-search",
        name: "Search well-known URI catalog",
        description:
          "Look up RFC 8615 well-known URIs, expected Content-Types, and IANA registration metadata.",
        tags: ["well-known", "rfc8615", "iana", "http"],
        examples: ["passkey", "security.txt", "webfinger"],
      },
    ],
  });

const httpMessageSignaturesDirectory: Handler = async (_req, { host, keys }) => {
  const now = Math.floor(Date.now() / 1000);
  const nonce = crypto.randomUUID().replace(/-/g, "");
  const sigParams =
    `("@authority");alg="ed25519";created=${now};expires=${now + 300};keyid="${keys.thumbprint}";nonce="${nonce}";tag="http-message-signatures-directory"`;
  const sigBase = `"@authority": ${host}\n"@signature-params": ${sigParams}`;
  const sigBytes = await keys.signBytes(sigBase);

  return json(
    { keys: [keys.publicJwk] },
    200,
    {
      "content-type": "application/http-message-signatures-directory+json",
      "signature-input": `sig1=${sigParams}`,
      signature: `sig1=:${b64(sigBytes)}:`,
    },
  );
};

function buildWellKnownSkillMd(origin: string): string {
  return [
    "---",
    "name: well-known-lookup",
    "description: Look up RFC 8615 /.well-known/ specifications, expected Content-Types, live examples, and inspect domains via well-known.page.",
    "---",
    "",
    "# well-known-lookup",
    "",
    `Use ${origin} to check /.well-known/ URI standards, exact MIME types, and live domain configurations.`,
    "",
    "## Endpoints",
    "",
    `1. Search specs and the IANA registry: GET ${origin}/.well-known/search?q=<keyword> (or HTTP QUERY with JSON body {"query":"<keyword>"}). Pass Accept: text/markdown for compact Markdown.`,
    `2. Inspect a live domain: GET ${origin}/inspect?domain=<hostname>&format=json to probe common /.well-known/ endpoints and check status codes, redirects, Content-Type headers, and CORS.`,
    `3. List all served endpoints: GET ${origin}/.well-known/api-catalog.`,
    `4. Read full spec explainers: GET ${origin}/specs/<slug>.`,
    "",
  ].join("\n");
}

const agentSkills: Handler = async (req, { origin }) => {
  const url = new URL(req.url);
  const sub = url.pathname.replace(/^\/\.well-known\/agent-skills\/?/, "");
  const skillMd = buildWellKnownSkillMd(origin);

  if (sub === "well-known-lookup/SKILL.md") {
    return text(skillMd, "text/markdown; charset=utf-8");
  }
  if (sub === "" || sub === "index.json") {
    const digestBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(skillMd));
    const digest = `sha256:${hexBytes(new Uint8Array(digestBuf))}`;
    return json({
      $schema: "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
      skills: [
        {
          name: "well-known-lookup",
          type: "skill-md",
          description:
            "Look up RFC 8615 /.well-known/ specifications, expected Content-Types, live examples, and inspect domains via well-known.page.",
          url: `${origin}/.well-known/agent-skills/well-known-lookup/SKILL.md`,
          digest,
        },
      ],
    });
  }
  return json({ error: `unknown agent-skills resource '${sub}'` }, 404);
};

const ucp: Handler = (_req, { origin, keys }) =>
  json({
    ucp: {
      version: "2026-08-25",
      services: {
        "dev.ucp.shopping": [
          {
            version: "2026-08-25",
            spec: "https://ucp.dev/2026-08-25/specification/overview",
            transport: "rest",
            endpoint: `${origin}/demo/ucp/v1`,
          },
        ],
      },
      capabilities: {
        "dev.ucp.shopping.checkout": [
          {
            version: "2026-08-25",
            spec: "https://ucp.dev/2026-08-25/specification/shopping/checkout",
          },
        ],
      },
    },
    keys: [keys.publicJwk],
  });

const mcpServerCard: Handler = (_req, { origin }) =>
  json({
    $schema: "https://static.modelcontextprotocol.io/schemas/server-card/v1.json",
    name: "page.well-known/archive",
    version: PROJECT_VERSION,
    description:
      "Example MCP Server Card (SEP-1649). No live MCP transport is hosted at /demo/mcp.",
    remotes: [
      {
        type: "streamable-http",
        url: `${origin}/demo/mcp`,
      },
    ],
  });

const searchEndpoint: Handler = async (req, { origin, specs }) => {
  if (req.method !== "GET" && req.method !== "QUERY") {
    return json({ error: "use GET ?q=<term> or QUERY with a text or JSON body" }, 405, {
      allow: "GET, QUERY",
    });
  }

  const url = new URL(req.url);
  let query = (url.searchParams.get("q") ?? url.searchParams.get("query") ?? "").trim();

  if (req.method === "QUERY" && !query) {
    const raw = (await req.text()).trim();
    if (raw) {
      const ct = req.headers.get("content-type") ?? "";
      if (ct.includes("json") || raw.startsWith("{")) {
        try {
          const parsed = JSON.parse(raw) as { q?: unknown; query?: unknown };
          query = String(parsed.query ?? parsed.q ?? "").trim();
        } catch {
          return json({ error: "invalid JSON body for QUERY request" }, 400);
        }
      } else {
        query = raw;
      }
    }
  }

  const normalized = query.toLowerCase();
  interface SearchHit {
    kind: "spec" | "iana" | "defacto";
    title: string;
    uri: string;
    url: string;
    status: string;
    snippet: string;
  }

  const hits: SearchHit[] = [];
  const seenUris = new Set<string>();

  const matches = (haystack: string): boolean => {
    if (!normalized) return true;
    return normalized.split(/\s+/).every((term) => haystack.includes(term));
  };

  for (const s of specs) {
    const uriText = Array.isArray(s.uri) ? s.uri.join(" ") : s.uri;
    const hay = `${s.name} ${s.slug} ${uriText} ${s.standard} ${s.category} ${s.summary} ${s.fetchedBy}`.toLowerCase();
    if (matches(hay)) {
      const primaryUri = Array.isArray(s.uri) ? s.uri[0] : s.uri;
      seenUris.add(primaryUri);
      hits.push({
        kind: "spec",
        title: s.name,
        uri: primaryUri,
        url: `${origin}/specs/${s.slug}`,
        status: s.demoKind,
        snippet: s.summary,
      });
    }
  }

  if (normalized) {
    for (const entry of IANA) {
      if (seenUris.has(entry.uri)) continue;
      const hay = `${entry.suffix} ${entry.uri} ${entry.standard} ${entry.org} ${entry.summary}`.toLowerCase();
      if (matches(hay)) {
        seenUris.add(entry.uri);
        hits.push({
          kind: "iana",
          title: entry.suffix,
          uri: entry.uri,
          url: entry.deepDive ? `${origin}/specs/${entry.deepDive}` : `${origin}/registry/${entry.suffix}`,
          status: entry.status,
          snippet: entry.summary,
        });
      }
    }
    for (const entry of DEFACTO) {
      if (seenUris.has(entry.uri)) continue;
      const hay = `${entry.suffix} ${entry.uri} ${entry.standard} ${entry.org} ${entry.summary}`.toLowerCase();
      if (matches(hay)) {
        seenUris.add(entry.uri);
        hits.push({
          kind: "defacto",
          title: entry.suffix,
          uri: entry.uri,
          url: entry.deepDive ? `${origin}/specs/${entry.deepDive}` : `${origin}/registry/${entry.suffix}`,
          status: "de-facto",
          snippet: entry.summary,
        });
      }
    }
  }

  const limitParam = Number(url.searchParams.get("limit") ?? "20");
  const limit = Number.isFinite(limitParam) ? Math.min(Math.max(Math.trunc(limitParam), 1), 50) : 20;
  const results = hits.slice(0, limit);

  const accept = req.headers.get("accept") ?? "";
  if (accept.includes("text/markdown")) {
    const md = [
      `# Search results${query ? ` for "${query}"` : ""}`,
      "",
      `Found ${hits.length} match${hits.length === 1 ? "" : "es"} (showing ${results.length}).`,
      "",
      ...results.map((r) => `- **[${r.title}](${r.url})** (\`${r.uri}\`, ${r.status}): ${r.snippet}`),
      "",
    ].join("\n");
    return text(md, "text/markdown; charset=utf-8");
  }

  return json({
    query,
    totalMatches: hits.length,
    results,
  });
};

// ------------------------------------------------------------- deprecated

const relatedWebsiteSetJson: Handler = (_req, { origin }) =>
  json({
    primary: origin,
    associatedSites: ["https://member1.example", "https://member2.example"],
    serviceSites: [],
  });

const privacySandboxAttestations: Handler = (_req, { origin }) =>
  json({
    privacy_sandbox_api_attestations: {
      version: "2",
      enrollment_site: origin,
      platform_attestations: [
        {
          platform: "privacy_sandbox",
          attestations: {
            topics: {
              ServiceNotUsedForIdentifyingUserAcrossSites: true,
            },
            protected_audience: {
              ServiceNotUsedForIdentifyingUserAcrossSites: true,
            },
            attribution_reporting: {
              ServiceNotUsedForIdentifyingUserAcrossSites: true,
            },
          },
        },
      ],
    },
  });

// ------------------------------------------------------------------- dispatch

export const ENDPOINTS: Record<string, Handler> = {
  // security
  "security.txt": securityTxt,
  "acme-challenge": acmeChallenge,
  "mta-sts.txt": mtaSts,
  "keybase.txt": keybaseTxt,
  "pki-validation": pkiValidation,
  "openpgpkey": openpgpkeyPolicy,
  "posh": posh,
  "ssh-known-hosts": sshKnownHosts,
  "tor-relay": torRelay,
  "probing.txt": probingTxt,
  "scitt-keys": scittKeys,
  "ssf-configuration": ssfConfiguration,
  "tea": tea,
  "webhook-authorized-senders.json": webhookAuthorizedSenders,
  // identity
  "webfinger": webfinger,
  "openid-configuration": openidConfiguration,
  "jwks.json": jwksJson,
  "oauth-authorization-server": oauthAuthorizationServer,
  "oauth-protected-resource": oauthProtectedResource,
  "oidc-registration": oidcRegistration,
  "did.json": didJson,
  "did-configuration.json": didConfiguration,
  "openid-federation": openidFederation,
  "openid-credential-issuer": openidCredentialIssuer,
  "jwt-vc-issuer": jwtVcIssuer,
  "authzen-configuration": authzenConfiguration,
  "oauth-client": oauthClient,
  "atproto-did": atprotoDid,
  "discord": discord,
  "aarc": aarc,
  "wac": wac,
  "nodeinfo": nodeinfoLinks,
  "matrix/client": matrixClient,
  "matrix/server": matrixServer,
  "nostr.json": nostrJson,
  "lnurlp": lnurlp,
  "host-meta": hostMeta,
  "host-meta.json": hostMetaJson,
  "uma2-configuration": uma2Configuration,
  "gnap-as-rs": gnapAsRs,
  "idp-proxy": idpProxy,
  "webweaver.json": webweaverJson,
  // platform
  "change-password": changePassword,
  "apple-app-site-association": appleAppSiteAssociation,
  "apple-developer-merchantid-domain-association": applePayDomainAssociation,
  "assetlinks.json": assetlinks,
  "webauthn": webauthn,
  "web-identity": webIdentity,
  "passkey-endpoints": passkeyEndpoints,
  "traffic-advice": trafficAdvice,
  "appspecific": appspecific,
  "manifest.webmanifest": manifestWebmanifest,
  "web-app-origin-association": webAppOriginAssociation,
  "microsoft-identity-association.json": microsoftIdentityAssociation,
  // email
  "autoconfig": autoconfig,
  "autodiscover": autodiscover,
  // privacy
  "gpc.json": gpcJson,
  "dnt": dnt,
  "dnt-policy.txt": dntPolicyTxt,
  "private-token-issuer-directory": privateTokenIssuerDirectory,
  "ohttp-gateway": ohttpGateway,
  // discovery
  "caldav": caldav,
  "carddav": carddav,
  "jmap": jmap,
  "csaf": csaf,
  "sbom": sbom,
  "api-catalog": apiCatalog,
  "terraform.json": terraformJson,
  "resourcesync": resourcesync,
  "csvm": csvm,
  "void": voidDemo,
  "dns-query": dnsQuery,
  "hosting-provider": hostingProvider,
  "mercure": mercure,
  "funding-manifest-urls": fundingManifestUrls,
  "trust.txt": trustTxt,
  "time": timeEndpoint,
  "pay": pay,
  "xregistry": xregistry,
  "core": core,
  "broadband-labels": broadbandLabels,
  "stellar.toml": stellarToml,
  "brave-rewards-verification.txt": braveRewardsVerification,
  // agents
  "tdmrep.json": tdmrep,
  "agent-card.json": agentCard,
  "http-message-signatures-directory": httpMessageSignaturesDirectory,
  "agent-skills": agentSkills,
  "ucp": ucp,
  "mcp/server-card.json": mcpServerCard,
  "search": searchEndpoint,
  // deprecated
  "related-website-set.json": relatedWebsiteSetJson,
  "privacy-sandbox-attestations.json": privacySandboxAttestations,
};

const SORTED_SUFFIXES = Object.keys(ENDPOINTS).sort((a, b) => b.length - a.length);

/** Serve a /.well-known/<path> request if a handler exists. */
export function serveWellKnown(
  pathname: string,
  req: Request,
  ctx: EndpointCtx,
): Response | Promise<Response> | null {
  const rest = pathname.replace(/^\/\.well-known\//, "");
  for (const suffix of SORTED_SUFFIXES) {
    if (rest === suffix || rest.startsWith(suffix + "/")) {
      return ENDPOINTS[suffix](req, ctx);
    }
  }
  return null;
}
