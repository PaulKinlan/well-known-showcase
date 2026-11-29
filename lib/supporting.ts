/**
 * Supporting (non-well-known) resources linked by well-known endpoints and
 * root discovery conventions: /llms.txt, /nodeinfo/2.1, /sbom.json,
 * /funding.json, /demo/profile.json, /demo/fedcm/config.json, /demo/ucp/v1,
 * /demo/mcp, /demo/dav/*.
 */

import { DEFACTO, IANA } from "./iana.ts";
import { SPECS } from "./registry.ts";

export const PROJECT_VERSION = "0.2.0";

export function jsonResponse(
  value: unknown,
  contentType = "application/json; charset=utf-8",
): Response {
  return new Response(JSON.stringify(value, null, 2), {
    headers: {
      "content-type": contentType,
      "access-control-allow-origin": "*",
      "cache-control": "no-store",
    },
  });
}

export function buildSbom(origin: string): Record<string, unknown> {
  return {
    spdxVersion: "SPDX-2.3",
    dataLicense: "CC0-1.0",
    SPDXID: "SPDXRef-DOCUMENT",
    name: "well-known-showcase",
    documentNamespace: `${origin}/sbom.json`,
    creationInfo: {
      created: new Date().toISOString().slice(0, 10) + "T00:00:00Z",
      creators: ["Tool: well-known-showcase"],
    },
    packages: [{
      name: "well-known-showcase",
      versionInfo: PROJECT_VERSION,
      SPDXID: "SPDXRef-Package-well-known-showcase",
      downloadLocation: "https://github.com/PaulKinlan/well-known-showcase",
      licenseConcluded: "Apache-2.0",
      copyrightText: "Copyright 2026 Paul Kinlan",
    }],
    comment:
      "Zero third-party runtime dependencies. Runs on Cloudflare Workers using Web Platform APIs only.",
  };
}

function buildLlmsTxt(origin: string): string {
  const liveSpecs = SPECS.filter((s) => s.demoKind === "live");
  const lines = [
    "# well-known.page",
    "",
    "> Field guide to RFC 8615 /.well-known/ URIs with live HTTP endpoints, IANA registry coverage, and a live domain inspector.",
    "",
    `Note: /llms.txt lives at the origin root (like /robots.txt), not under /.well-known/.`,
    "",
    "## Key Endpoints",
    "",
    `- [Site Search API (GET or QUERY)](${origin}/.well-known/search?q=passkey): Search all ${SPECS.length} documented specs, ${IANA.length} IANA entries, and ${DEFACTO.length} de-facto paths. Send Accept: text/markdown for Markdown output.`,
    `- [Agent Skills Index](${origin}/.well-known/agent-skills/index.json): Discoverable SKILL.md bundle with SHA-256 integrity digest.`,
    `- [API Catalog (RFC 9727)](${origin}/.well-known/api-catalog): Machine-readable linkset of served endpoints.`,
    `- [Domain Inspector (JSON)](${origin}/inspect?domain=well-known.page&format=json): Probe a domain's /.well-known/ files and check status codes, redirects, Content-Type headers, and CORS.`,
    `- [All Specs Index](${origin}/specs): Complete list of ${SPECS.length} documented specifications.`,
    "",
    "## Live Endpoints Served by This Host",
    "",
    ...liveSpecs.map((s) => {
      const u = typeof s.uri === "string" ? s.uri : s.uri[0];
      return `- [${s.name}](${origin}${u}) (${s.standard}): ${s.summary}`;
    }),
    "",
  ];
  return lines.join("\n");
}

export function serveSupporting(pathname: string, origin: string): Response | null {
  switch (pathname) {
    case "/llms.txt":
      return new Response(buildLlmsTxt(origin), {
        headers: {
          "content-type": "text/markdown; charset=utf-8",
          "access-control-allow-origin": "*",
          "cache-control": "public, max-age=300",
        },
      });
    case "/nodeinfo/2.1":
      return jsonResponse({
        version: "2.1",
        software: { name: "well-known-showcase", version: PROJECT_VERSION },
        protocols: [],
        services: { inbound: [], outbound: [] },
        openRegistrations: false,
        usage: { users: { total: 0 }, localPosts: 0 },
        metadata: {
          purpose: "Reference archive of RFC 8615 well-known URIs with live endpoints",
          deepDiveSpecs: SPECS.length,
          ianaUrisCatalogued: IANA.length,
        },
      });
    case "/sbom.json":
      return jsonResponse(buildSbom(origin), "application/spdx+json; charset=utf-8");
    case "/funding.json":
      return jsonResponse({
        version: "v1.0.0",
        entity: {
          type: "individual",
          role: "owner",
          name: "Paul Kinlan",
          email: "paulkinlan@example.invalid",
          description: "Example funding.json manifest linked from /.well-known/funding-manifest-urls.",
          webpageUrl: { url: origin },
        },
        projects: [],
        funding: {
          channels: [],
          plans: [],
        },
      });
    case "/demo/profile.json":
      return jsonResponse(
        {
          "@context": "https://www.w3.org/ns/activitystreams",
          id: `${origin}/demo/profile.json`,
          type: "Person",
          preferredUsername: "demo",
          name: "demo (well-known.page)",
          url: `${origin}/specs/webfinger`,
          summary: "Example ActivityStreams profile linked by the WebFinger endpoint.",
        },
        "application/activity+json; charset=utf-8",
      );
    case "/demo/fedcm/config.json":
      return jsonResponse({
        accounts_endpoint: "/demo/fedcm/accounts",
        client_metadata_endpoint: "/demo/fedcm/client_metadata",
        id_assertion_endpoint: "/demo/fedcm/id_assertion",
        login_url: "/account/password",
        branding: {
          background_color: "#2b4c7e",
          color: "#ffffff",
        },
      });
    case "/demo/ucp/v1":
      return jsonResponse({
        status: "example",
        message: "Example UCP transport target. No storefront or checkout runs on this host.",
      });
    case "/demo/mcp":
      return jsonResponse({
        status: "example",
        message: "Example MCP endpoint target referenced by /.well-known/mcp/server-card.json. No MCP server runs at this URL.",
      });
    case "/demo/dav/caldav/":
      return new Response("Example CalDAV service root. No calendar server runs on this host.\n", {
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
    case "/demo/dav/carddav/":
      return new Response("Example CardDAV service root. No address-book server runs on this host.\n", {
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
    default:
      return null;
  }
}
