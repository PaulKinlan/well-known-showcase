/**
 * SSRF-hardened live domain inspector for /.well-known/* endpoints.
 *
 * Probes a curated set of 20 high-signal well-known paths in parallel over
 * HTTPS with redirect: "manual", a 3-second timeout, and a 16 KiB body cap.
 * When inspecting the Worker's own host, probes dispatch in-process through
 * serveWellKnown() to avoid network self-fetch loops.
 */

import { type EndpointCtx, serveWellKnown } from "./endpoints.ts";
import type { DemoKeys } from "./keys.ts";
import type { Spec } from "./types.ts";

export type ProbeStatus = "pass" | "warn" | "missing" | "error";

export interface ProbeResult {
  id: string;
  path: string;
  specSlug: string;
  outcome: ProbeStatus;
  httpStatus: number | null;
  contentType: string;
  location: string | null;
  cors: string | null;
  summary: string;
  warnings: string[];
  preview: string;
  durationMs: number;
}

export interface InspectReport {
  domain: string;
  checkedAt: string;
  inProcess: boolean;
  totalProbed: number;
  foundCount: number;
  warningCount: number;
  results: ProbeResult[];
}

export interface InspectOptions {
  selfHost: string;
  selfOrigin: string;
  keys: DemoKeys;
  specs: Spec[];
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

const MAX_BODY_BYTES = 128 * 1024;
const PREVIEW_CHARS = 480;
const USER_AGENT = "well-known.page-inspector/1.0 (+https://well-known.page/inspect)";

const BLOCKED_TLDS = new Set([
  "localhost",
  "local",
  "internal",
  "arpa",
  "localdomain",
  "lan",
  "home",
  "corp",
  "intranet",
  "invalid",
  "test",
]);

/**
 * Strictly validate that the user supplied a public DNS hostname (no scheme,
 * no path, no port, no raw IPv4/IPv6 literal, no localhost or internal TLDs).
 */
export function validateDomain(
  raw: string,
): { ok: true; domain: string } | { ok: false; error: string } {
  const trimmed = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!trimmed) {
    return { ok: false, error: "Enter a domain name such as github.com or well-known.page." };
  }
  if (trimmed.length > 253) {
    return { ok: false, error: "Domain name exceeds 253 characters." };
  }
  if (/[:/?#@[\]\s_\\]/.test(trimmed)) {
    return {
      ok: false,
      error: "Enter a bare hostname only (no https://, paths, ports, or IPv6 brackets).",
    };
  }
  // Reject IPv4 literals, numeric hostnames, and hex/octal IP tricks.
  if (/^\d+(?:\.\d+)*$/.test(trimmed) || /^0x[0-9a-f]+$/i.test(trimmed)) {
    return { ok: false, error: "IP addresses are not allowed. Enter a public DNS hostname." };
  }
  const labels = trimmed.split(".");
  if (labels.length < 2) {
    return { ok: false, error: "Enter a full domain with a TLD (for example example.com)." };
  }
  const labelRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  for (const label of labels) {
    if (!labelRe.test(label)) {
      return { ok: false, error: `Invalid DNS label "${label}".` };
    }
  }
  const tld = labels[labels.length - 1];
  if (BLOCKED_TLDS.has(tld) || labels.includes("localhost")) {
    return { ok: false, error: `Reserved or private hostname ".${tld}" is not allowed.` };
  }
  if (!/^[a-z]{2,63}$/.test(tld) && !/^xn--[a-z0-9-]{2,59}$/.test(tld)) {
    return { ok: false, error: `Invalid top-level domain ".${tld}".` };
  }
  return { ok: true, domain: trimmed };
}

interface ProbeSpec {
  id: string;
  specSlug: string;
  pathFor: (domain: string) => string;
  redirects: "allowed" | "expected" | "forbidden";
  expectJson?: boolean;
  expectMime?: RegExp;
  expectMimeLabel?: string;
  requireCors?: boolean;
  validateBody?: (body: string, ct: string, status: number) => { summary?: string; warnings: string[] };
}

function isHtmlFallback(ct: string, body: string): boolean {
  const lowCt = ct.toLowerCase();
  if (lowCt.includes("text/html") || lowCt.includes("application/xhtml")) return true;
  const head = body.trimStart().slice(0, 40).toLowerCase();
  return head.startsWith("<!doctype html") || head.startsWith("<html");
}

function parseJsonSafe(body: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(body) };
  } catch {
    return { ok: false };
  }
}

export const INSPECT_PROBES: ProbeSpec[] = [
  {
    id: "security.txt",
    specSlug: "security-txt",
    pathFor: () => "/.well-known/security.txt",
    redirects: "allowed",
    expectMime: /text\/plain/i,
    expectMimeLabel: "text/plain",
    validateBody(body) {
      const warnings: string[] = [];
      if (!/^Contact:/mi.test(body)) warnings.push("Missing required Contact: field.");
      if (!/^Expires:/mi.test(body)) warnings.push("Missing required Expires: field (RFC 9116).");
      return { summary: "Valid security.txt", warnings };
    },
  },
  {
    id: "change-password",
    specSlug: "change-password",
    pathFor: () => "/.well-known/change-password",
    redirects: "expected",
  },
  {
    id: "openid-configuration",
    specSlug: "openid-configuration",
    pathFor: () => "/.well-known/openid-configuration",
    redirects: "allowed",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const obj = parsed.value as Record<string, unknown>;
      const warnings: string[] = [];
      if (typeof obj.issuer !== "string") warnings.push("Missing issuer field.");
      if (typeof obj.jwks_uri !== "string") warnings.push("Missing jwks_uri field.");
      return {
        summary: typeof obj.issuer === "string" ? `Issuer: ${obj.issuer}` : "OIDC discovery document",
        warnings,
      };
    },
  },
  {
    id: "oauth-authorization-server",
    specSlug: "oauth-authorization-server",
    pathFor: () => "/.well-known/oauth-authorization-server",
    redirects: "allowed",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const obj = parsed.value as Record<string, unknown>;
      const warnings: string[] = [];
      if (typeof obj.issuer !== "string") warnings.push("Missing issuer field.");
      return {
        summary: typeof obj.issuer === "string" ? `Issuer: ${obj.issuer}` : "OAuth AS metadata",
        warnings,
      };
    },
  },
  {
    id: "oauth-protected-resource",
    specSlug: "oauth-protected-resource",
    pathFor: () => "/.well-known/oauth-protected-resource",
    redirects: "allowed",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const obj = parsed.value as Record<string, unknown>;
      const warnings: string[] = [];
      if (typeof obj.resource !== "string") warnings.push("Missing resource field.");
      if (!Array.isArray(obj.authorization_servers)) {
        warnings.push("Missing authorization_servers array.");
      }
      return { summary: "RFC 9728 protected resource metadata", warnings };
    },
  },
  {
    id: "jwks.json",
    specSlug: "jwks-json",
    pathFor: () => "/.well-known/jwks.json",
    redirects: "allowed",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const keys = (parsed.value as { keys?: unknown }).keys;
      if (!Array.isArray(keys)) {
        return { warnings: ["Expected a top-level keys array."] };
      }
      return { summary: `${keys.length} public key${keys.length === 1 ? "" : "s"} published`, warnings: [] };
    },
  },
  {
    id: "webfinger",
    specSlug: "webfinger",
    pathFor: (domain) => `/.well-known/webfinger?resource=acct:demo@${domain}`,
    redirects: "allowed",
    expectJson: true,
    expectMime: /application\/jrd\+json/i,
    expectMimeLabel: "application/jrd+json",
    requireCors: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JRD JSON."] };
      }
      const obj = parsed.value as Record<string, unknown>;
      const warnings: string[] = [];
      if (typeof obj.subject !== "string") warnings.push("Missing subject field in JRD.");
      return {
        summary: typeof obj.subject === "string" ? `Resolved ${obj.subject}` : "JRD document",
        warnings,
      };
    },
  },
  {
    id: "apple-app-site-association",
    specSlug: "apple-app-site-association",
    pathFor: () => "/.well-known/apple-app-site-association",
    redirects: "forbidden",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const obj = parsed.value as Record<string, unknown>;
      const sections = ["applinks", "webcredentials", "appclips"].filter((k) => k in obj);
      return {
        summary: sections.length ? `Sections: ${sections.join(", ")}` : "JSON AASA file",
        warnings: sections.length ? [] : ["No applinks, webcredentials, or appclips keys found."],
      };
    },
  },
  {
    id: "apple-developer-merchantid-domain-association",
    specSlug: "apple-pay-domain-association",
    pathFor: () => "/.well-known/apple-developer-merchantid-domain-association",
    redirects: "forbidden",
    validateBody(body) {
      const trimmed = body.trim();
      const warnings: string[] = [];
      if (!trimmed) warnings.push("Empty response body.");
      if (trimmed && !/^[0-9a-fA-F\s]+$/.test(trimmed)) {
        warnings.push("Apple Pay verification files are normally hex-encoded CMS blobs.");
      }
      return { summary: `Verification blob (${trimmed.length} chars)`, warnings };
    },
  },
  {
    id: "assetlinks.json",
    specSlug: "assetlinks-json",
    pathFor: () => "/.well-known/assetlinks.json",
    redirects: "forbidden",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || !Array.isArray(parsed.value)) {
        return { warnings: ["Expected a top-level JSON array of statement objects."] };
      }
      return {
        summary: `${parsed.value.length} statement${parsed.value.length === 1 ? "" : "s"}`,
        warnings: [],
      };
    },
  },
  {
    id: "webauthn",
    specSlug: "webauthn",
    pathFor: () => "/.well-known/webauthn",
    redirects: "forbidden",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const origins = (parsed.value as { origins?: unknown }).origins;
      if (!Array.isArray(origins)) {
        return { warnings: ["Expected an origins array."] };
      }
      return { summary: `${origins.length} related origin${origins.length === 1 ? "" : "s"}`, warnings: [] };
    },
  },
  {
    id: "web-identity",
    specSlug: "web-identity",
    pathFor: () => "/.well-known/web-identity",
    redirects: "forbidden",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const urls = (parsed.value as { provider_urls?: unknown }).provider_urls;
      if (!Array.isArray(urls)) {
        return { warnings: ["Missing provider_urls array."] };
      }
      return { summary: `${urls.length} FedCM provider URL${urls.length === 1 ? "" : "s"}`, warnings: [] };
    },
  },
  {
    id: "passkey-endpoints",
    specSlug: "passkey-endpoints",
    pathFor: () => "/.well-known/passkey-endpoints",
    redirects: "forbidden",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const obj = parsed.value as Record<string, unknown>;
      const found = ["enroll", "manage"].filter((k) => typeof obj[k] === "string");
      return {
        summary: found.length ? `Endpoints: ${found.join(", ")}` : "Empty passkey-endpoints object",
        warnings: found.length ? [] : ["Neither enroll nor manage URL is set."],
      };
    },
  },
  {
    id: "traffic-advice",
    specSlug: "traffic-advice",
    pathFor: () => "/.well-known/traffic-advice",
    redirects: "allowed",
    expectJson: true,
    expectMime: /application\/trafficadvice\+json/i,
    expectMimeLabel: "application/trafficadvice+json",
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || !Array.isArray(parsed.value)) {
        return { warnings: ["Expected a top-level JSON array of traffic advice rules."] };
      }
      return { summary: `${parsed.value.length} prefetch proxy rule${parsed.value.length === 1 ? "" : "s"}`, warnings: [] };
    },
  },
  {
    id: "gpc.json",
    specSlug: "gpc-json",
    pathFor: () => "/.well-known/gpc.json",
    redirects: "allowed",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const gpc = (parsed.value as { gpc?: unknown }).gpc;
      if (typeof gpc !== "boolean") {
        return { warnings: ["gpc field must be a JSON boolean (true or false)."] };
      }
      return { summary: `gpc: ${gpc}`, warnings: [] };
    },
  },
  {
    id: "tdmrep.json",
    specSlug: "tdmrep-json",
    pathFor: () => "/.well-known/tdmrep.json",
    redirects: "allowed",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || !Array.isArray(parsed.value)) {
        return { warnings: ["Expected a top-level JSON array of TDMRep rules."] };
      }
      return { summary: `${parsed.value.length} TDM rule${parsed.value.length === 1 ? "" : "s"}`, warnings: [] };
    },
  },
  {
    id: "agent-card.json",
    specSlug: "agent-card-json",
    pathFor: () => "/.well-known/agent-card.json",
    redirects: "allowed",
    expectJson: true,
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const name = (parsed.value as { name?: unknown }).name;
      return {
        summary: typeof name === "string" ? `Agent: ${name}` : "A2A Agent Card JSON",
        warnings: typeof name === "string" ? [] : ["Missing name field."],
      };
    },
  },
  {
    id: "http-message-signatures-directory",
    specSlug: "http-message-signatures-directory",
    pathFor: () => "/.well-known/http-message-signatures-directory",
    redirects: "allowed",
    expectJson: true,
    expectMime: /application\/http-message-signatures-directory\+json/i,
    expectMimeLabel: "application/http-message-signatures-directory+json",
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const keys = (parsed.value as { keys?: unknown }).keys;
      return {
        summary: Array.isArray(keys) ? `${keys.length} signing key${keys.length === 1 ? "" : "s"}` : "Signature directory",
        warnings: Array.isArray(keys) ? [] : ["Missing keys array."],
      };
    },
  },
  {
    id: "api-catalog",
    specSlug: "api-catalog",
    pathFor: () => "/.well-known/api-catalog",
    redirects: "allowed",
    expectJson: true,
    expectMime: /application\/linkset\+json/i,
    expectMimeLabel: "application/linkset+json",
    validateBody(body) {
      const parsed = parseJsonSafe(body);
      if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
        return { warnings: ["Response body is not valid JSON."] };
      }
      const ls = (parsed.value as { linkset?: unknown }).linkset;
      return {
        summary: Array.isArray(ls) ? `Linkset (${ls.length} anchor${ls.length === 1 ? "" : "s"})` : "API catalog",
        warnings: Array.isArray(ls) ? [] : ["Missing linkset array."],
      };
    },
  },
  {
    id: "atproto-did",
    specSlug: "atproto-did",
    pathFor: () => "/.well-known/atproto-did",
    redirects: "allowed",
    expectMime: /text\/plain/i,
    expectMimeLabel: "text/plain",
    validateBody(body) {
      const warnings: string[] = [];
      if (/\r|\n/.test(body)) {
        warnings.push("Contains trailing newline; strict ATProto validators expect no newline.");
      }
      const trimmed = body.trim();
      if (!trimmed.startsWith("did:")) {
        warnings.push("Body does not start with did:.");
      }
      return { summary: trimmed.startsWith("did:") ? trimmed : "Non-DID response", warnings };
    },
  },
];

async function readCappedText(
  res: Response,
  maxBytes: number,
): Promise<{ text: string; truncated: boolean }> {
  if (!res.body) return { text: "", truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - total;
      if (value.byteLength <= remaining) {
        chunks.push(value);
        total += value.byteLength;
      } else {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        truncated = true;
        break;
      }
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { text: new TextDecoder().decode(combined), truncated };
}

async function runSingleProbe(
  probe: ProbeSpec,
  domain: string,
  opts: InspectOptions,
  inProcess: boolean,
): Promise<ProbeResult> {
  const path = probe.pathFor(domain);
  const started = Date.now();
  const targetUrl = inProcess ? new URL(path, opts.selfOrigin) : new URL(`https://${domain}${path}`);

  let res: Response | null = null;
  try {
    if (inProcess) {
      const ctx: EndpointCtx = {
        origin: opts.selfOrigin,
        host: targetUrl.host,
        keys: opts.keys,
        specs: opts.specs,
      };
      const req = new Request(targetUrl, {
        method: "GET",
        headers: { accept: "*/*" },
      });
      res = await serveWellKnown(targetUrl.pathname, req, ctx);
      if (!res) {
        return {
          id: probe.id,
          path,
          specSlug: probe.specSlug,
          outcome: "missing",
          httpStatus: 404,
          contentType: "",
          location: null,
          cors: null,
          summary: "Not served",
          warnings: [],
          preview: "",
          durationMs: Date.now() - started,
        };
      }
    } else {
      const fetcher = opts.fetchFn ?? fetch;
      res = await fetcher(targetUrl.toString(), {
        method: "GET",
        redirect: "manual",
        headers: {
          "user-agent": USER_AGENT,
          accept: "*/*",
        },
        signal: AbortSignal.timeout(opts.timeoutMs ?? 3000),
      });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      id: probe.id,
      path,
      specSlug: probe.specSlug,
      outcome: "error",
      httpStatus: null,
      contentType: "",
      location: null,
      cors: null,
      summary: msg.toLowerCase().includes("abort") || msg.toLowerCase().includes("timeout")
        ? "Timed out after 3s"
        : `Fetch error: ${msg.slice(0, 120)}`,
      warnings: [],
      preview: "",
      durationMs: Date.now() - started,
    };
  }

  const durationMs = Date.now() - started;
  const status = res.status;
  const ct = res.headers.get("content-type") ?? "";
  const location = res.headers.get("location");
  const cors = res.headers.get("access-control-allow-origin");
  const warnings: string[] = [];

  // Redirect handling
  if (status >= 300 && status < 400) {
    await res.body?.cancel().catch(() => {});
    if (probe.redirects === "expected") {
      return {
        id: probe.id,
        path,
        specSlug: probe.specSlug,
        outcome: "pass",
        httpStatus: status,
        contentType: ct,
        location,
        cors,
        summary: location ? `Redirects to ${location}` : `HTTP ${status} redirect`,
        warnings: location ? [] : ["Redirect response has no Location header."],
        preview: location ? `Location: ${location}` : "",
        durationMs,
      };
    }
    if (probe.redirects === "forbidden") {
      return {
        id: probe.id,
        path,
        specSlug: probe.specSlug,
        outcome: "warn",
        httpStatus: status,
        contentType: ct,
        location,
        cors,
        summary: location ? `Redirected to ${location}` : `HTTP ${status} redirect`,
        warnings: ["Spec forbids redirects on this path; clients will ignore or reject this file."],
        preview: location ? `Location: ${location}` : "",
        durationMs,
      };
    }
    return {
      id: probe.id,
      path,
      specSlug: probe.specSlug,
      outcome: "warn",
      httpStatus: status,
      contentType: ct,
      location,
      cors,
      summary: location ? `Redirects to ${location}` : `HTTP ${status} redirect`,
      warnings: ["Returned a redirect (inspector uses redirect: manual and did not follow it)."],
      preview: location ? `Location: ${location}` : "",
      durationMs,
    };
  }

  // 404 / 410 / 403 / 400 handling
  if (status === 404 || status === 410) {
    await res.body?.cancel().catch(() => {});
    // Special case: WebFinger 404 with jrd+json means the endpoint IS active, just no acct:demo
    if (probe.id === "webfinger" && /jrd\+json/i.test(ct)) {
      return {
        id: probe.id,
        path,
        specSlug: probe.specSlug,
        outcome: "pass",
        httpStatus: status,
        contentType: ct,
        location,
        cors,
        summary: "WebFinger active (acct:demo not found, returned 404 JRD)",
        warnings: [],
        preview: "",
        durationMs,
      };
    }
    return {
      id: probe.id,
      path,
      specSlug: probe.specSlug,
      outcome: "missing",
      httpStatus: status,
      contentType: ct,
      location,
      cors,
      summary: `HTTP ${status}`,
      warnings: [],
      preview: "",
      durationMs,
    };
  }

  if (status >= 400) {
    await res.body?.cancel().catch(() => {});
    return {
      id: probe.id,
      path,
      specSlug: probe.specSlug,
      outcome: status === 400 && probe.id === "webfinger" ? "pass" : "missing",
      httpStatus: status,
      contentType: ct,
      location,
      cors,
      summary: status === 400 && probe.id === "webfinger"
        ? "WebFinger endpoint responded HTTP 400"
        : `HTTP ${status}`,
      warnings: status === 403 ? ["Blocked with HTTP 403 (check WAF or bot rules)."] : [],
      preview: "",
      durationMs,
    };
  }

  // 2xx response: inspect headers and body
  const { text: body, truncated } = await readCappedText(res, MAX_BODY_BYTES);
  const preview = body.length > PREVIEW_CHARS ? body.slice(0, PREVIEW_CHARS) + "\n..." : body;

  // Catch SPA soft-404 HTML responses
  if (probe.redirects !== "expected" && isHtmlFallback(ct, body)) {
    return {
      id: probe.id,
      path,
      specSlug: probe.specSlug,
      outcome: "warn",
      httpStatus: status,
      contentType: ct,
      location,
      cors,
      summary: "Returned HTML with HTTP 200",
      warnings: ["Returned text/html on a well-known path (common SPA catch-all misconfiguration)."],
      preview,
      durationMs,
    };
  }

  if (probe.expectMime && !probe.expectMime.test(ct)) {
    warnings.push(
      `Expected Content-Type matching ${probe.expectMimeLabel ?? probe.expectMime.source}, got "${ct || "(empty)"}".`,
    );
  } else if (probe.expectJson && !/json/i.test(ct)) {
    warnings.push(`Expected a JSON Content-Type, got "${ct || "(empty)"}".`);
  }

  if (probe.requireCors && !cors) {
    warnings.push("Missing Access-Control-Allow-Origin header (browser clients require CORS).");
  }

  let summary = `HTTP ${status}`;
  if (truncated) {
    warnings.push("Response exceeded 128 KiB inspection limit; body validation skipped.");
  } else if (probe.validateBody) {
    const check = probe.validateBody(body, ct, status);
    if (check.summary) summary = check.summary;
    warnings.push(...check.warnings);
  }

  return {
    id: probe.id,
    path,
    specSlug: probe.specSlug,
    outcome: warnings.length > 0 ? "warn" : "pass",
    httpStatus: status,
    contentType: ct,
    location,
    cors,
    summary,
    warnings,
    preview,
    durationMs,
  };
}

export async function inspectDomain(
  domain: string,
  opts: InspectOptions,
): Promise<InspectReport> {
  const inProcess = domain.toLowerCase() === opts.selfHost.toLowerCase();
  const settled = await Promise.all(
    INSPECT_PROBES.map((probe) => runSingleProbe(probe, domain, opts, inProcess)),
  );
  const foundCount = settled.filter((r) => r.outcome === "pass" || r.outcome === "warn").length;
  const warningCount = settled.filter((r) => r.outcome === "warn").length;
  return {
    domain,
    checkedAt: new Date().toISOString(),
    inProcess,
    totalProbed: settled.length,
    foundCount,
    warningCount,
    results: settled,
  };
}

/**
 * Lightweight isolate-scoped fixed-window rate limiter for external /inspect calls.
 */
export function createInspectRateLimiter(maxPerWindow = 20, windowMs = 60_000) {
  const buckets = new Map<string, { count: number; resetAt: number }>();
  return function allow(key: string): boolean {
    const now = Date.now();
    if (buckets.size > 1000) {
      for (const [k, v] of buckets) {
        if (v.resetAt <= now) buckets.delete(k);
      }
    }
    const existing = buckets.get(key);
    if (!existing || existing.resetAt <= now) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      return true;
    }
    if (existing.count >= maxPerWindow) {
      return false;
    }
    existing.count += 1;
    return true;
  };
}
