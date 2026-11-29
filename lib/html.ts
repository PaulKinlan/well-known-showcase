/**
 * Server-rendered HTML templates for well-known.page.
 *
 * Spec response panels dispatch directly into serveWellKnown() / serveSupporting()
 * in-process (no network self-fetch) so status codes, headers, and bodies match
 * external curl requests exactly.
 */

import { type EndpointCtx, serveWellKnown } from "./endpoints.ts";
import { EXPLAIN, WILD } from "./enrich.ts";
import { DEFACTO, IANA, IANA_FETCHED_DATE } from "./iana.ts";
import { inspectDomain, type InspectReport, type ProbeResult, validateDomain } from "./inspect.ts";
import { b64, b64url, type DemoKeys } from "./keys.ts";
import { CATEGORIES, specBySlug, SPECS } from "./registry.ts";
import { serveSupporting } from "./supporting.ts";
import type { Spec } from "./types.ts";

const esc = (value: string): string => value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function shell(
  title: string,
  body: string,
  navActive: "home" | "specs" | "inspect" | "other" = "other",
  description =
    "A field guide to RFC 8615 /.well-known/ URIs: IANA registry coverage, production gotchas, live endpoints, and a domain inspector.",
): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${esc(title)} | well-known.page</title>
<meta name="description" content="${esc(description)}">
<link rel="stylesheet" href="/public/styles.css">
<link rel="icon" href="data:image/svg+xml,${
    encodeURIComponent(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" rx="18" fill="#1d4ed8"/><text x="50" y="68" font-size="52" text-anchor="middle" fill="#fff" font-family="monospace">.w</text></svg>',
    )
  }">
</head>
<body>
<header class="site-header">
  <a class="brand" href="/"><span class="brand-mark">/.well-known/</span><span class="brand-name">well-known.page</span></a>
  <nav aria-label="Main navigation">
    <a href="/" class="${navActive === "home" ? "active" : ""}">Archive</a>
    <a href="/specs" class="${navActive === "specs" ? "active" : ""}">All Specs</a>
    <a href="/inspect" class="${navActive === "inspect" ? "active" : ""}">Inspector</a>
    <a href="https://github.com/PaulKinlan/well-known-showcase">GitHub</a>
  </nav>
</header>
<main>${body}</main>
<footer>
  <p><code>well-known.page</code> runs on Cloudflare Workers (<a href="https://github.com/PaulKinlan/well-known-showcase">source on GitHub</a>) with <strong>${SPECS.length} documented specs</strong> and <strong>${IANA.length} IANA-registered URIs</strong> (synced ${IANA_FETCHED_DATE}).</p>
  <p class="fineprint"><strong>Live</strong> endpoints describe this host for real. <strong>Example</strong> endpoints serve spec-valid payloads with placeholder values. <strong>Reference</strong> entries are documented without a handler. Also available: <a href="/llms.txt">/llms.txt</a> and <a href="/.well-known/api-catalog">/.well-known/api-catalog</a>.</p>
</footer>
<script src="/public/app.js" defer></script>
</body>
</html>`;
}

const LABELS: Record<string, { label: string; short: string; cls: string; text: string }> = {
  live: {
    label: "Live",
    short: "Live",
    cls: "badge-live",
    text: "Real response describing this host.",
  },
  demo: {
    label: "Example",
    short: "Example",
    cls: "badge-demo",
    text: "Spec-valid example payload with placeholder values.",
  },
  reference: {
    label: "Reference",
    short: "Reference",
    cls: "badge-ref",
    text: "Documented only; not served on this host.",
  },
};

function badge(kind: string): string {
  const l = LABELS[kind] ?? LABELS.reference;
  return `<span class="badge ${l.cls}" title="${esc(l.text)}">${esc(l.label)}</span>`;
}

function registrarBadge(spec: Spec): string {
  if (spec.registrar === "iana" && spec.ianaStatus) {
    const dead = spec.ianaStatus === "deprecated" || spec.ianaStatus === "obsoleted";
    return `<span class="badge badge-iana ${dead ? "badge-iana-dead" : ""}">IANA: ${
      esc(spec.ianaStatus)
    }</span>`;
  }
  if (spec.registrar === "defacto") return `<span class="badge badge-iana">de-facto</span>`;
  if (spec.registrar === "w3c") return `<span class="badge badge-iana">W3C</span>`;
  return `<span class="badge badge-iana">community</span>`;
}

function uriList(spec: Spec): string {
  const uris = Array.isArray(spec.uri) ? spec.uri : [spec.uri];
  return uris.map((u) => `<code class="uri">${esc(u)}</code>`).join(" ");
}

function shorten(url: string): string {
  return url.replace(/^https?:\/\//, "").replace(/\/$/, "");
}

// ------------------------------------------------------------------- index

export function renderIndex(origin: string): string {
  const byCategory = new Map<string, Spec[]>();
  for (const s of SPECS) {
    if (!byCategory.has(s.category)) byCategory.set(s.category, []);
    byCategory.get(s.category)!.push(s);
  }
  const live = SPECS.filter((s) => s.demoKind === "live").length;
  const demo = SPECS.filter((s) => s.demoKind === "demo").length;
  const host = new URL(origin).host;

  const categoryNav = [...byCategory.keys()]
    .filter((cat) => cat !== "reference")
    .map((cat) => `<a class="pill-link" href="#${esc(cat)}">${esc(CATEGORIES[cat].label)}</a>`)
    .join("");

  const categorySections = [...byCategory.entries()]
    .filter(([cat]) => cat !== "reference")
    .map(([cat, specs]) => {
      const meta = CATEGORIES[cat];
      const extraNote = cat === "agents"
        ? `<p class="fineprint">Looking for <code>/llms.txt</code> or <code>/robots.txt</code>? Both conventions live at the origin root rather than under <code>/.well-known/</code>. This site serves a live <a href="/llms.txt">/llms.txt</a> at the root.</p>`
        : "";
      return `<section class="category" data-category-section="${esc(cat)}">
        <h2 id="${esc(cat)}">${esc(meta.label)} <span class="count-tag">${specs.length}</span></h2>
        <p class="category-blurb">${esc(meta.blurb)}</p>
        ${extraNote}
        <div class="card-grid">
          ${
        specs.map((s) => {
          const uriText = Array.isArray(s.uri) ? s.uri.join(" ") : s.uri;
          const searchHay =
            `${s.name} ${s.slug} ${uriText} ${s.standard} ${s.summary} ${s.fetchedBy}`.toLowerCase();
          return `<a class="card" href="/specs/${s.slug}" data-spec-card data-kind="${esc(s.demoKind)}" data-search="${esc(searchHay)}">
            <div class="card-top">${badge(s.demoKind)} ${registrarBadge(s)}</div>
            <h3>${esc(s.name)}</h3>
            <p class="card-uri">${uriList(s)}</p>
            <p>${esc(s.summary)}</p>
          </a>`;
        }).join("\n")
      }
        </div>
      </section>`;
    }).join("\n");

  return shell(
    "Archive",
    `
    <section class="hero">
      <h1>A field guide to <code>/.well-known/</code>, with live endpoints you can <code>curl</code></h1>
      <p class="lede">Browsers, crawlers, mail servers, mobile OSes, and AI agents all probe fixed paths under <code>/.well-known/</code> (RFC 8615) before asking a human where things live. This site documents the IANA registry alongside widely used de-facto paths, calls out the headers and redirect quirks that break in production, and serves working responses directly from <code>${esc(host)}</code>.</p>
      <div class="hero-stats">
        <div><strong>${SPECS.length}</strong><span>deep-dive specs</span></div>
        <div><strong>${live}</strong><span>live endpoints</span></div>
        <div><strong>${demo}</strong><span>example payloads</span></div>
        <div><strong>${IANA.length}</strong><span>IANA entries (${IANA_FETCHED_DATE})</span></div>
      </div>
      <div class="hero-actions">
        <a class="btn" href="/inspect">Inspect a live domain</a>
        <a class="btn btn-secondary" href="/specs">Browse all ${SPECS.length} specs</a>
        <a class="btn btn-secondary" href="#registry">IANA registry table</a>
      </div>
      <div class="tryit">
        <p class="tryit-label">Quick checks from your terminal:</p>
        <div class="curl-row">
          <code>curl -i ${esc(origin)}/.well-known/security.txt</code>
          <button type="button" class="copy-btn" data-copy="curl -i ${esc(origin)}/.well-known/security.txt">Copy</button>
        </div>
        <div class="curl-row">
          <code>curl -s "${esc(origin)}/.well-known/search?q=passkey"</code>
          <button type="button" class="copy-btn" data-copy='curl -s "${esc(origin)}/.well-known/search?q=passkey"'>Copy</button>
        </div>
        <div class="curl-row">
          <code>curl -i ${esc(origin)}/.well-known/http-message-signatures-directory</code>
          <button type="button" class="copy-btn" data-copy="curl -i ${esc(origin)}/.well-known/http-message-signatures-directory">Copy</button>
        </div>
      </div>
    </section>

    <section class="legend-strip" aria-label="Endpoint labels">
      <span>${badge("live")} Real metadata for this host</span>
      <span>${badge("demo")} Valid syntax, placeholder values</span>
      <span>${badge("reference")} Documented only, not served</span>
    </section>

    <section class="filter-bar" data-filter-root>
      <label class="filter-search">
        <span class="sr-only">Filter specs</span>
        <input type="search" placeholder="Filter ${SPECS.length} specs by path, RFC, client, or keyword (e.g. passkey, apple, jwks, 9728)..." data-filter-input>
      </label>
      <div class="filter-pills" role="group" aria-label="Filter by endpoint status">
        <button type="button" class="filter-pill active" data-filter-kind="all">All</button>
        <button type="button" class="filter-pill" data-filter-kind="live">Live (${live})</button>
        <button type="button" class="filter-pill" data-filter-kind="demo">Example (${demo})</button>
        <button type="button" class="filter-pill" data-filter-kind="reference">Reference (${
      SPECS.length - live - demo
    })</button>
      </div>
      <div class="category-jumps" aria-label="Jump to category">
        ${categoryNav}
        <a class="pill-link" href="#registry">IANA Registry</a>
        <a class="pill-link" href="#defacto">De-facto</a>
      </div>
      <p class="fineprint filter-status" data-filter-status hidden></p>
    </section>

    ${categorySections}

    <section class="category">
      <h2 id="registry">Full IANA Well-Known URIs Registry <span class="count-tag">${IANA.length}</span></h2>
      <p class="category-blurb">All ${IANA.length} entries from the official IANA Well-Known URIs registry (synced ${IANA_FETCHED_DATE}). Every suffix has its own reference page under <code>/registry/&lt;suffix&gt;</code>.</p>
      <details class="table-wrap">
        <summary>Browse and filter all ${IANA.length} IANA entries</summary>
        <div class="table-controls" data-iana-filter>
          <input type="search" placeholder="Filter IANA suffixes, RFCs, or controllers..." data-iana-input aria-label="Filter IANA registry">
          <select data-iana-status aria-label="Filter by IANA status">
            <option value="all">All statuses</option>
            <option value="permanent">permanent</option>
            <option value="provisional">provisional</option>
            <option value="deprecated">deprecated</option>
            <option value="obsoleted">obsoleted</option>
          </select>
        </div>
        <div class="table-scroll">
          <table>
            <thead><tr><th>URI</th><th>Standard</th><th>Status</th><th>Controller</th><th>Registered</th><th>Guide</th></tr></thead>
            <tbody>
              ${
      IANA.map((e) => {
        const hay = `${e.suffix} ${e.uri} ${e.standard} ${e.org} ${e.summary}`.toLowerCase();
        return `<tr data-iana-row data-status="${esc(e.status)}" data-search="${esc(hay)}">
                <td><a href="/registry/${esc(e.suffix)}"><code>${esc(e.uri)}</code></a></td>
                <td>${esc(e.standard)}</td>
                <td><span class="status-text status-${esc(e.status)}">${esc(e.status)}</span></td>
                <td>${esc(e.org)}</td>
                <td>${esc(e.registered)}</td>
                <td>${
          e.deepDive
            ? `<a class="mini-link" href="/specs/${esc(e.deepDive)}">Explainer &rarr;</a>`
            : ""
        }</td>
              </tr>`;
      }).join("\n")
    }
            </tbody>
          </table>
        </div>
      </details>
    </section>

    <section class="category">
      <h2 id="defacto">De-facto Well-Known URIs <span class="count-tag">${DEFACTO.length}</span></h2>
      <p class="category-blurb">Widely deployed paths standardized outside the IANA registry by Apple, Microsoft, OpenID, W3C groups, Bluesky, Cloudflare, and payment protocols.</p>
      <div class="card-grid">
        ${
      DEFACTO.map((e) => {
        const deep = e.deepDive ? SPECS.find((s) => s.slug === e.deepDive) : undefined;
        const href = deep ? `/specs/${deep.slug}` : `/registry/${esc(e.suffix)}`;
        return `<a class="card" href="${href}">
            <div class="card-top">${deep ? badge(deep.demoKind) : badge("reference")} <span class="badge badge-iana">de-facto</span></div>
            <h3>${esc(e.suffix)}</h3>
            <p class="card-uri"><code>${esc(e.uri)}</code></p>
            <p>${esc(e.summary)}</p>
          </a>`;
      }).join("\n")
    }
      </div>
    </section>
  `,
    "home",
  );
}

// ---------------------------------------------------------------- spec helpers

/** Build a standard RFC 1035 wire-format DNS A-record query for a validated domain. */
export function buildDnsAQuery(domain: string): Uint8Array {
  const labels = domain.toLowerCase().replace(/\.$/, "").split(".");
  const qnameBytes: number[] = [];
  for (const label of labels) {
    const encoded = new TextEncoder().encode(label);
    qnameBytes.push(encoded.length, ...encoded);
  }
  qnameBytes.push(0); // root label
  // Header: ID 0x1234, RD=1 (0x0100), QDCOUNT=1, AN/NS/AR=0
  const header = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
  // QTYPE=A (1), QCLASS=IN (1)
  const trailer = [0x00, 0x01, 0x00, 0x01];
  return new Uint8Array([...header, ...qnameBytes, ...trailer]);
}

function formatHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(" ");
}

function decodeOhttpKeys(bytes: Uint8Array): string {
  const lines = [
    `(binary application/ohttp-keys, ${bytes.length} bytes)`,
    `hex: ${formatHex(bytes)}`,
    `base64: ${b64(bytes)}`,
  ];
  if (bytes.length >= 9) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const configLen = view.getUint16(0);
    const keyId = bytes[2];
    const kemId = view.getUint16(3);
    const kemName = kemId === 0x0020 ? "DHKEM(X25519, HKDF-SHA256)" : `0x${kemId.toString(16)}`;
    lines.push(
      "",
      "Decoded KeyConfig[0]:",
      `  length: ${configLen} bytes`,
      `  key_id: ${keyId}`,
      `  kem_id: 0x${kemId.toString(16).padStart(4, "0")} (${kemName})`,
    );
    const pubLen = kemId === 0x0020 ? 32 : 0;
    if (pubLen > 0 && bytes.length >= 5 + pubLen + 2) {
      const suitesLen = view.getUint16(5 + pubLen);
      const suites: string[] = [];
      for (let off = 7 + pubLen; off + 4 <= Math.min(bytes.length, 7 + pubLen + suitesLen); off += 4) {
        const kdf = view.getUint16(off);
        const aead = view.getUint16(off + 2);
        const kdfName = kdf === 0x0001 ? "HKDF-SHA256" : `0x${kdf.toString(16)}`;
        const aeadName = aead === 0x0001
          ? "AES-128-GCM"
          : aead === 0x0003
          ? "ChaCha20Poly1305"
          : `0x${aead.toString(16)}`;
        suites.push(`${kdfName} + ${aeadName}`);
      }
      if (suites.length) {
        lines.push(`  cipher_suites: ${suites.join(", ")}`);
      }
    }
  }
  return lines.join("\n");
}

function decodeJwtPreview(jwt: string): string {
  const parts = jwt.trim().split(".");
  if (parts.length !== 3) return jwt;
  const decodePart = (segment: string) => {
    const padded = segment + "=".repeat((4 - (segment.length % 4)) % 4);
    const raw = atob(padded.replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
    return JSON.stringify(JSON.parse(new TextDecoder().decode(bytes)), null, 2);
  };
  try {
    return `${jwt.trim()}\n\n--- Decoded JWT Header ---\n${decodePart(parts[0])}\n\n--- Decoded JWT Payload ---\n${decodePart(parts[1])}`;
  } catch {
    return jwt;
  }
}

function prettyJson(body: string): string {
  try {
    return JSON.stringify(JSON.parse(body), null, 2);
  } catch {
    return body;
  }
}

function buildCurlCommand(
  origin: string,
  path: string,
  fetchOpts: { method?: string; body?: string; headers?: Record<string, string> },
): string {
  const fullUrl = new URL(path, origin).toString();
  const method = fetchOpts.method ?? "GET";
  const parts = ["curl -i"];
  if (method !== "GET") {
    parts.push(`-X ${method}`);
  }
  for (const [k, v] of Object.entries(fetchOpts.headers ?? {})) {
    parts.push(`-H '${k}: ${v}'`);
  }
  if (fetchOpts.body) {
    parts.push(`-d '${fetchOpts.body}'`);
  }
  parts.push(`"${fullUrl}"`);
  return parts.join(" ");
}

function resolveInteractivePath(
  spec: Spec,
  rawInput: string | null,
  host: string,
): { path: string; inputValue: string; error?: string } | null {
  const inter = spec.interactive;
  if (!inter) return null;
  const defaultVal = inter.defaultValue.replace("__HOST__", host);
  const inputValue = (rawInput ?? defaultVal).trim();

  switch (inter.kind) {
    case "webfinger":
      return {
        path: `/.well-known/webfinger?resource=${encodeURIComponent(inputValue)}`,
        inputValue,
      };
    case "acme":
      return {
        path: `/.well-known/acme-challenge/${encodeURIComponent(inputValue || "demo-token")}`,
        inputValue: inputValue || "demo-token",
      };
    case "search":
      return {
        path: `/.well-known/search?q=${encodeURIComponent(inputValue)}`,
        inputValue,
      };
    case "nostr":
      return {
        path: `/.well-known/nostr.json?name=${encodeURIComponent(inputValue)}`,
        inputValue,
      };
    case "appspecific":
      return {
        path: `/.well-known/appspecific/${encodeURIComponent(inputValue || "com.chrome.devtools.json")}`,
        inputValue: inputValue || "com.chrome.devtools.json",
      };
    case "dns": {
      const check = validateDomain(inputValue || "example.com");
      if (!check.ok) {
        return {
          path: "/.well-known/dns-query?dns=EjQBAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE",
          inputValue,
          error: check.error,
        };
      }
      const queryBytes = buildDnsAQuery(check.domain);
      return {
        path: `/.well-known/dns-query?dns=${b64url(queryBytes)}`,
        inputValue: check.domain,
      };
    }
  }
}

async function demoPanel(
  spec: Spec,
  origin: string,
  keys: DemoKeys,
  tryParam: string | null,
): Promise<string> {
  if (spec.demoKind === "reference") {
    return `<div class="panel panel-ref"><p>Reference only. No endpoint is served at this path on <code>${
      esc(new URL(origin).host)
    }</code>.</p></div>`;
  }

  const host = new URL(origin).host;
  const defaultPath = typeof spec.uri === "string" ? spec.uri : (spec.uri[0] ?? "/");
  const interactiveResolved = resolveInteractivePath(spec, tryParam, host);
  const path = interactiveResolved
    ? interactiveResolved.path
    : (spec.demoPath ?? defaultPath).replace("__HOST__", host);
  const fetchOpts = spec.demoFetch ?? {};
  const label = spec.demoLabel ?? LABELS[spec.demoKind].text;

  const target = new URL(path, origin);
  const ctx: EndpointCtx = {
    origin,
    host: target.host,
    keys,
    specs: SPECS,
  };
  const req = new Request(target, {
    method: fetchOpts.method ?? "GET",
    headers: {
      accept: "application/json, text/plain, application/xml, text/xml, text/turtle, */*",
      ...(fetchOpts.headers ?? {}),
    },
    body: fetchOpts.body,
  });

  let res: Response | null = null;
  try {
    if (target.pathname.startsWith("/.well-known/")) {
      res = await serveWellKnown(target.pathname, req, ctx);
    }
    if (!res) res = serveSupporting(target.pathname, origin);
  } catch (err) {
    res = new Response(`(in-process dispatch failed: ${String(err)})`, { status: 500 });
  }
  if (!res) res = new Response("404: no endpoint at this path", { status: 404 });

  const bytes = new Uint8Array(await res.arrayBuffer());
  const ct = res.headers.get("content-type") ?? "";
  let textBody: string;
  if (ct.includes("dns-message")) {
    textBody = `(binary DNS message, ${bytes.length} bytes)\nbase64: ${b64(bytes)}\nhex: ${
      formatHex(bytes.subarray(0, 96))
    }${bytes.length > 96 ? " ..." : ""}`;
  } else if (ct.includes("ohttp-keys")) {
    textBody = decodeOhttpKeys(bytes);
  } else if (ct.includes("entity-statement+jwt")) {
    textBody = decodeJwtPreview(new TextDecoder().decode(bytes));
  } else {
    textBody = new TextDecoder().decode(bytes);
  }

  const truncated = textBody.length > 6000 ? textBody.slice(0, 6000) + "\n... (truncated)" : textBody;
  const isJson = ct.includes("json");
  const pretty = isJson ? prettyJson(truncated) : truncated;

  const headerRows: Array<[string, string]> = [];
  const headerKeys = [
    "content-type",
    "location",
    "cache-control",
    "access-control-allow-origin",
    "date",
    "signature-input",
    "signature",
  ];
  for (const hk of headerKeys) {
    const val = res.headers.get(hk);
    if (val) headerRows.push([hk, val]);
  }

  const curlCmd = buildCurlCommand(origin, path, fetchOpts);
  const heading = spec.demoKind === "live" ? "Live response" : "Example response";
  const statusCls = res.status >= 400
    ? "http-status-err"
    : res.status >= 300
    ? "http-status-redir"
    : "http-status-ok";

  const interactiveForm = spec.interactive && interactiveResolved
    ? `<form method="get" action="/specs/${esc(spec.slug)}#try-it" class="try-form">
        <label>
          <span>${esc(spec.interactive.label)}</span>
          <div class="try-form-row">
            <input type="text" name="try" value="${esc(interactiveResolved.inputValue)}" placeholder="${
      esc(spec.interactive.placeholder)
    }">
            <button type="submit" class="btn">Run</button>
          </div>
        </label>
        ${
      interactiveResolved.error
        ? `<p class="flash flash-err">${esc(interactiveResolved.error)}</p>`
        : ""
    }
        ${
      spec.interactive.presets?.length
        ? `<div class="preset-row">${
          spec.interactive.presets.map((p) => {
            const val = p.value.replace("__HOST__", host);
            return `<a class="pill-link" href="/specs/${esc(spec.slug)}?try=${
              encodeURIComponent(val)
            }#try-it">${esc(p.label.replace("<host>", host))}</a>`;
          }).join("")
        }</div>`
        : ""
    }
      </form>`
    : "";

  return `${interactiveForm}<div class="panel">
    <div class="panel-head">
      <div>
        <h3>${esc(heading)}</h3>
        <p class="fineprint">${esc(label)}</p>
      </div>
      <div class="panel-actions">
        <span class="http-status ${statusCls}">HTTP ${res.status}</span>
        ${
    (fetchOpts.method ?? "GET") === "GET"
      ? `<a class="btn" href="${esc(path)}" target="_blank" rel="noopener">Open ${esc(path)} &#8599;</a>`
      : ""
  }
      </div>
    </div>
    <div class="curl-bar">
      <code>${esc(curlCmd)}</code>
      <button type="button" class="copy-btn" data-copy="${esc(curlCmd)}">Copy</button>
    </div>
    <div class="panel-headers">
      ${
    headerRows.map(([k, v]) =>
      `<div class="header-line"><span class="header-name">${esc(k)}:</span> <code>${esc(v)}</code></div>`
    ).join("")
  }
    </div>
    <pre class="response ${isJson ? "response-json" : ""}"><code>${esc(pretty)}</code></pre>
  </div>`;
}

// ---------------------------------------------------------------- spec page

export async function renderSpec(
  spec: Spec,
  origin: string,
  keys: DemoKeys,
  tryParam: string | null = null,
): Promise<string> {
  const demo = await demoPanel(spec, origin, keys, tryParam);
  const uris = Array.isArray(spec.uri) ? spec.uri : [spec.uri];
  const redirectLabel = spec.redirectsAllowed === "no"
    ? "Forbidden (clients reject redirects)"
    : spec.redirectsAllowed === "avoid"
    ? "Avoid (direct 200 recommended)"
    : spec.redirectsAllowed === "yes"
    ? "Allowed"
    : "See specification";
  const registryLabel = spec.registrar === "iana"
    ? `IANA (${spec.ianaStatus ?? "registered"})`
    : spec.registrar === "defacto"
    ? "De-facto (outside IANA)"
    : "Community convention";

  const relatedSpecs = (spec.related ?? [])
    .map((slug) => specBySlug(slug))
    .filter((s): s is Spec => Boolean(s));

  return shell(
    `${spec.name} (${spec.standard})`,
    `
    <article class="spec">
      <nav class="crumbs" aria-label="Breadcrumb"><a href="/">Archive</a> &rsaquo; <a href="/#${
      esc(spec.category)
    }">${esc(CATEGORIES[spec.category].label)}</a> &rsaquo; ${esc(spec.name)}</nav>
      <header class="spec-head">
        <h1>${esc(spec.name)}</h1>
        <div class="spec-badges">${badge(spec.demoKind)} ${registrarBadge(spec)}</div>
        <p class="spec-uris">${uris.map((u) => `<code class="uri">${esc(u)}</code>`).join(" ")}</p>
        <p class="spec-standard">Standard: <a href="${esc(spec.standardUrl)}" rel="noopener">${
      esc(spec.standard)
    }</a></p>
        <p class="spec-summary">${esc(spec.summary)}</p>
        <dl class="spec-meta">
          <div><dt>Fetched by</dt><dd>${esc(spec.fetchedBy)}</dd></div>
          <div><dt>Content-Type</dt><dd><code>${esc(spec.expectedContentType ?? "See specification")}</code></dd></div>
          <div><dt>Redirects</dt><dd>${esc(redirectLabel)}</dd></div>
          <div><dt>Registry</dt><dd>${esc(registryLabel)}</dd></div>
        </dl>
      </header>
      <section>
        <h2>What it is</h2>
        <p>${esc(spec.what)}</p>
      </section>
      <section>
        <h2>Why it exists</h2>
        <p>${esc(spec.why)}</p>
      </section>
      <section>
        <h2>How it works</h2>
        <ul>${spec.how.map((h) => `<li>${esc(h)}</li>`).join("\n")}</ul>
      </section>
      ${
      spec.gotchas?.length
        ? `<section>
        <h2>Common gotchas</h2>
        <ul class="gotcha-list">${spec.gotchas.map((g) => `<li>${esc(g)}</li>`).join("\n")}</ul>
      </section>`
        : ""
    }
      ${
      spec.caveats?.length
        ? `<section>
        <h2>About this endpoint</h2>
        <ul>${spec.caveats.map((c) => `<li>${esc(c)}</li>`).join("\n")}</ul>
      </section>`
        : ""
    }
      ${wildSection(spec)}
      <section id="try-it">
        <h2>Try it</h2>
        ${demo}
      </section>
      ${
      relatedSpecs.length
        ? `<section>
        <h2>Related specs</h2>
        <div class="related-links">
          ${
          relatedSpecs.map((r) =>
            `<a class="related-chip" href="/specs/${esc(r.slug)}"><span>${esc(r.name)}</span> <code>${
              esc(Array.isArray(r.uri) ? r.uri[0] : r.uri)
            }</code></a>`
          ).join("\n")
        }
        </div>
      </section>`
        : ""
    }
    </article>
  `,
    "specs",
    `${spec.name}: ${spec.summary}`,
  );
}

export function renderSpecsIndex(): string {
  const live = SPECS.filter((s) => s.demoKind === "live").length;
  const demo = SPECS.filter((s) => s.demoKind === "demo").length;
  return shell(
    "All Specs",
    `
    <h1>All documented specifications</h1>
    <p class="lede">${SPECS.length} specs covering IANA-registered and widely deployed de-facto <code>/.well-known/</code> paths. Filter by keyword, category, or endpoint mode.</p>
    <section class="filter-bar" data-filter-list>
      <label class="filter-search">
        <span class="sr-only">Filter all specs</span>
        <input type="search" placeholder="Search by path, spec name, RFC number, or client..." data-list-input>
      </label>
      <div class="filter-pills" role="group" aria-label="Filter by mode">
        <button type="button" class="filter-pill active" data-list-kind="all">All (${SPECS.length})</button>
        <button type="button" class="filter-pill" data-list-kind="live">Live (${live})</button>
        <button type="button" class="filter-pill" data-list-kind="demo">Example (${demo})</button>
        <button type="button" class="filter-pill" data-list-kind="reference">Reference (${
      SPECS.length - live - demo
    })</button>
      </div>
      <p class="fineprint filter-status" data-list-status hidden></p>
    </section>
    <div class="index-list">
      ${
      SPECS.map((s) => {
        const uriText = Array.isArray(s.uri) ? s.uri.join(" ") : s.uri;
        const hay = `${s.name} ${s.slug} ${uriText} ${s.standard} ${s.category} ${s.summary}`.toLowerCase();
        return `<a class="index-row" href="/specs/${s.slug}" data-list-row data-kind="${esc(s.demoKind)}" data-search="${esc(hay)}">
          <span class="index-name">${esc(s.name)}<span class="index-sub">${esc(s.standard)}</span></span>
          <span class="index-uri">${uriList(s)}</span>
          <span class="index-badge">${badge(s.demoKind)}</span>
        </a>`;
      }).join("\n")
    }
    </div>
  `,
    "specs",
  );
}

// ------------------------------------------------------------ reference page

export function renderRegistryEntry(
  suffix: string,
  _origin: string,
): string {
  const ianaEntry = IANA.find((e) => e.suffix === suffix);
  const defactoEntry = ianaEntry ? undefined : DEFACTO.find((e) => e.suffix === suffix);
  const entry = ianaEntry ?? defactoEntry;
  if (!entry) return renderNotFound(suffix);

  const isIana = Boolean(ianaEntry);
  const deep = entry.deepDive ? SPECS.find((s) => s.slug === entry.deepDive) : undefined;
  const explain = EXPLAIN[entry.suffix] ?? entry.summary;
  const wild = WILD[entry.suffix];
  const registryUrl = "https://www.iana.org/assignments/well-known-uris/well-known-uris.xhtml";
  const badgeHtml = isIana
    ? `<span class="badge badge-iana ${
      entry.status === "deprecated" || entry.status === "obsoleted" ? "badge-iana-dead" : ""
    }">IANA: ${esc(entry.status)}</span>`
    : `<span class="badge badge-iana">de-facto</span>`;

  return shell(
    `${entry.suffix} (registry entry)`,
    `
    <article class="spec">
      <nav class="crumbs" aria-label="Breadcrumb"><a href="/">Archive</a> &rsaquo; <a href="/#${
      isIana ? "registry" : "defacto"
    }">${isIana ? "IANA registry" : "De-facto URIs"}</a> &rsaquo; ${esc(entry.suffix)}</nav>
      <header class="spec-head">
        <h1><code>${esc(entry.uri)}</code></h1>
        <div class="spec-badges">${badgeHtml}${deep ? ` ${badge(deep.demoKind)}` : ""}</div>
        <p class="spec-standard">Specification: <a href="${esc(entry.url)}" rel="noopener">${
      esc(entry.standard)
    }</a></p>
        <p class="spec-standard">${isIana ? "Change controller" : "Maintainer"}: ${esc(entry.org)}${
      entry.registered && entry.registered !== "-" ? ` | Registered: ${esc(entry.registered)}` : ""
    }</p>
        <p class="spec-summary">${esc(entry.summary)}</p>
      </header>
      <section>
        <h2>What it is</h2>
        <p>${esc(explain)}</p>
      </section>
      <section>
        <h2>Registration</h2>
        <ul>
          ${
      isIana
        ? `<li>Status in the IANA Well-Known URIs registry: <strong>${esc(entry.status)}</strong> (RFC 8615).</li>
          <li>Change controller: ${esc(entry.org)}.</li>
          <li>Registered: ${esc(entry.registered)}.</li>
          <li><a href="${registryUrl}" rel="noopener">Official IANA Well-Known URIs registry</a></li>`
        : `<li>Not registered in the IANA Well-Known URIs registry; tracked here as a widely deployed de-facto convention.</li>
          <li>Maintainer / ecosystem: ${esc(entry.org)}.</li>`
    }
        </ul>
      </section>
      ${
      wild
        ? `<section>
        <h2>In the wild</h2>
        <ul class="wild-list">${
          wild.map((w) =>
            `<li><a href="${esc(w.url)}" rel="noopener">${esc(w.label)}</a> <code>${
              esc(shorten(w.url))
            }</code></li>`
          ).join("\n")
        }</ul>
      </section>`
        : ""
    }
      ${
      deep
        ? `<section><h2>Full explainer</h2><p>Read the full guide and live response panel for <a href="/specs/${deep.slug}">${
          esc(deep.name)
        }</a>.</p></section>`
        : `<section><p>This path is not served on this host. Follow the specification link above for deployment details.</p></section>`
    }
    </article>
  `,
    "other",
  );
}

function wildSection(spec: Spec): string {
  const uri = typeof spec.uri === "string" ? spec.uri : spec.uri[0];
  const suffix = uri.replace(/^\/\.well-known\//, "").split("/")[0];
  const wild = WILD[suffix];
  if (!wild) return "";
  return `<section>
    <h2>In the wild</h2>
    <ul class="wild-list">${
    wild.map((w) =>
      `<li><a href="${esc(w.url)}" rel="noopener">${esc(w.label)}</a> <code>${
        esc(shorten(w.url))
      }</code></li>`
    ).join("\n")
  }</ul>
  </section>`;
}

// ------------------------------------------------------------ domain inspector

function outcomeBadge(outcome: ProbeResult["outcome"]): string {
  switch (outcome) {
    case "pass":
      return `<span class="badge badge-live">PASS</span>`;
    case "warn":
      return `<span class="badge badge-demo">WARN</span>`;
    case "missing":
      return `<span class="badge badge-ref">404</span>`;
    case "error":
      return `<span class="badge badge-err">ERROR</span>`;
  }
}

export function renderInspectPage(
  origin: string,
  rawDomain: string,
  report: InspectReport | null,
  error: string | null,
): string {
  const host = new URL(origin).host;
  const presets = [host, "github.com", "mastodon.social", "cloudflare.com", "apple.com"];
  const uniquePresets = [...new Set(presets)];

  const reportHtml = report
    ? `<section class="inspect-summary">
        <div class="inspect-summary-head">
          <div>
            <h2>Results for <code>${esc(report.domain)}</code></h2>
            <p class="fineprint">Checked ${report.totalProbed} paths at ${esc(report.checkedAt.slice(0, 19).replace("T", " "))} UTC${
      report.inProcess ? " (dispatched in-process on this Worker)" : " over HTTPS with redirect: manual"
    }.</p>
          </div>
          <a class="btn btn-secondary" href="/inspect?domain=${encodeURIComponent(report.domain)}&amp;format=json">View JSON</a>
        </div>
        <div class="hero-stats">
          <div><strong>${report.foundCount}</strong><span>found</span></div>
          <div><strong>${report.warningCount}</strong><span>with warnings</span></div>
          <div><strong>${report.totalProbed - report.foundCount}</strong><span>missing or error</span></div>
        </div>
        <div class="inspect-list">
          ${
      report.results.map((r) => `
            <div class="inspect-row inspect-${esc(r.outcome)}">
              <div class="inspect-row-main">
                <div class="inspect-row-title">
                  ${outcomeBadge(r.outcome)}
                  <a href="/specs/${esc(r.specSlug)}"><code>${esc(r.path)}</code></a>
                  <span class="inspect-status">${r.httpStatus ? `HTTP ${r.httpStatus}` : "No response"}</span>
                  <span class="fineprint">${r.durationMs}ms</span>
                </div>
                <p class="inspect-detail">${esc(r.summary)}${
        r.contentType ? ` &middot; <code>${esc(r.contentType)}</code>` : ""
      }${r.cors ? ` &middot; <code>CORS: ${esc(r.cors)}</code>` : ""}</p>
                ${
        r.warnings.length
          ? `<ul class="inspect-warnings">${
            r.warnings.map((w) => `<li>${esc(w)}</li>`).join("")
          }</ul>`
          : ""
      }
                ${
        r.preview
          ? `<details class="inspect-preview"><summary>Response preview</summary><pre><code>${
            esc(r.preview)
          }</code></pre></details>`
          : ""
      }
              </div>
            </div>`).join("\n")
    }
        </div>
      </section>`
    : "";

  return shell(
    report ? `Inspect ${report.domain}` : "Domain Inspector",
    `
    <section class="hero">
      <h1>Live <code>/.well-known/</code> Domain Inspector</h1>
      <p class="lede">Enter any public domain to probe 20 common <code>/.well-known/</code> paths in parallel over HTTPS. The inspector uses <code>redirect: manual</code> to catch forbidden redirects, flags wrong <code>Content-Type</code> headers (such as <code>traffic-advice</code> and <code>webfinger</code>), spots SPA HTML soft-404 fallbacks, and checks trailing newlines on <code>atproto-did</code>.</p>
      <form method="get" action="/inspect" class="inspect-form">
        <label for="domain-input" class="sr-only">Domain name</label>
        <input id="domain-input" type="text" name="domain" value="${esc(rawDomain)}" placeholder="example.com" autocomplete="off" spellcheck="false" required>
        <button type="submit" class="btn">Inspect domain</button>
      </form>
      <div class="preset-row">
        <span class="fineprint">Try:</span>
        ${
      uniquePresets.map((d) =>
        `<a class="pill-link" href="/inspect?domain=${encodeURIComponent(d)}">${esc(d)}</a>`
      ).join("")
    }
      </div>
      ${error ? `<p class="flash flash-err">${esc(error)}</p>` : ""}
    </section>
    ${reportHtml}
  `,
    "inspect",
    "Inspect any public domain's /.well-known/ files for status codes, redirects, Content-Type headers, and CORS.",
  );
}

// ------------------------------------------------------------------- 404

export function renderNotFound(what: string): string {
  return shell(
    "Not found",
    `
    <section class="hero">
      <h1>404: <code>${esc(what)}</code> is not here</h1>
      <p class="lede">That path does not match a page or well-known endpoint on this host. <a href="/">Back to the archive.</a></p>
    </section>
  `,
    "other",
  );
}

export { inspectDomain, validateDomain };
