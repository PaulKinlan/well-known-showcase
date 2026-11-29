/**
 * Server-rendered HTML for the archive: page shell, index, deep-dive explainer
 * pages and auto-generated reference pages. No client-side framework — the
 * live-demo panels are rendered server-side by dispatching the actual
 * /.well-known endpoints in-process (Deno Deploy's edge 508s a deployment that
 * fetches its own domain, so the panels must not self-fetch over the network).
 */

import { CATEGORIES, SPECS } from "./registry.ts";
import { DEFACTO, IANA } from "./iana.ts";
import type { Spec } from "./types.ts";
import { type EndpointCtx, serveWellKnown } from "./endpoints.ts";
import { serveSupporting } from "./supporting.ts";
import type { DemoKeys } from "./keys.ts";
import { EXPLAIN, WILD } from "./enrich.ts";

export interface RenderOptions {
  platformName?: string;
  hostingProvider?: string;
}

const esc = (value: string): string => value.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function shell(
  title: string,
  body: string,
  activeSlug?: string,
  opts: RenderOptions = {},
): string {
  const platformName = opts.platformName ?? "Cloudflare Workers";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} — /.well-known/ Showcase</title>
<meta name="description" content="An archive of every known RFC 8615 /.well-known/ URI — what each one is, the threat it addresses, how it works, and a live endpoint you can query.">
<link rel="stylesheet" href="/public/styles.css">
<link rel="icon" href="data:image/svg+xml,${
    encodeURIComponent(
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" rx="18" fill="#4338ca"/><text x="50" y="68" font-size="52" text-anchor="middle" fill="#fff" font-family="monospace">.w</text></svg>',
    )
  }">
</head>
<body>
<header class="site-header">
  <a class="brand" href="/"><span class="brand-mark">/.well-known/</span><span class="brand-name">Showcase</span></a>
  <nav>
    <a href="/" class="${activeSlug === undefined ? "active" : ""}">Archive</a>
    <a href="/specs">Explorers</a>
    <a href="https://github.com/PaulKinlan/well-known-showcase">GitHub</a>
  </nav>
</header>
<main>${body}</main>
<footer>
  <p>An archive of <strong>${SPECS.length} deep-dive specs</strong> and <strong>${IANA.length} IANA-registered URIs</strong> (plus the well-known de-facto URIs the registry misses). Built by an agent, served from ${
    esc(platformName)
  }, source on <a href="https://github.com/PaulKinlan/well-known-showcase">GitHub</a>.</p>
  <p class="fineprint">Every endpoint on this site is either spec-accurate (<span class="badge badge-live">live</span>), format-valid but illustrative (<span class="badge badge-demo">demo</span>), or documented only (<span class="badge badge-ref">reference</span>). Nothing here is faked as something it isn't.</p>
</footer>
</body>
</html>`;
}

const LABELS: Record<string, { label: string; cls: string; text: string }> = {
  live: {
    label: "Live · spec-accurate",
    cls: "badge-live",
    text: "This endpoint is served with a real, spec-accurate response.",
  },
  demo: {
    label: "Demo · format-valid",
    cls: "badge-demo",
    text: "Format-valid response with illustrative values — clearly labelled as a demonstration.",
  },
  reference: {
    label: "Reference · not served",
    cls: "badge-ref",
    text: "Documented here; no endpoint is served for it.",
  },
};

function badge(kind: string): string {
  const l = LABELS[kind] ?? LABELS.reference;
  return `<span class="badge ${l.cls}" title="${esc(l.text)}">${esc(l.label)}</span>`;
}

function ianaBadge(spec: Spec): string {
  if (spec.registrar === "iana" && spec.ianaStatus) {
    return `<span class="badge badge-iana ${
      spec.ianaStatus === "deprecated" || spec.ianaStatus === "obsoleted" ? "badge-iana-dead" : ""
    }">IANA · ${esc(spec.ianaStatus)}</span>`;
  }
  if (spec.registrar === "defacto") return `<span class="badge badge-iana">de-facto</span>`;
  if (spec.registrar === "w3c") return `<span class="badge badge-iana">W3C</span>`;
  return `<span class="badge badge-iana">community</span>`;
}

function uriList(spec: Spec): string {
  const uris = Array.isArray(spec.uri) ? spec.uri : [spec.uri];
  return uris.map((u) => `<code class="uri">${esc(u)}</code>`).join(" ");
}

// ------------------------------------------------------------------- index

export function renderIndex(origin: string, opts: RenderOptions = {}): string {
  const byCategory = new Map<string, Spec[]>();
  for (const s of SPECS) {
    if (!byCategory.has(s.category)) byCategory.set(s.category, []);
    byCategory.get(s.category)!.push(s);
  }
  const live = SPECS.filter((s) => s.demoKind === "live").length;
  const demo = SPECS.filter((s) => s.demoKind === "demo").length;

  const categorySections = [...byCategory.entries()]
    .filter(([cat]) => cat !== "reference")
    .map(([cat, specs]) => {
      const meta = CATEGORIES[cat];
      return `<section class="category">
        <h2 id="${cat}">${esc(meta.label)}</h2>
        <p class="category-blurb">${esc(meta.blurb)}</p>
        <div class="card-grid">
          ${
        specs.map((s) =>
          `<a class="card" href="/specs/${s.slug}">
            <div class="card-top">${badge(s.demoKind)}</div>
            <h3>${esc(s.name)}</h3>
            <p class="card-uri">${uriList(s)}</p>
            <p>${esc(s.summary)}</p>
          </a>`
        ).join("\n")
      }
        </div>
      </section>`;
    }).join("\n");

  return shell(
    "Archive",
    `
    <section class="hero">
      <h1>Every <code>/.well-known/</code> URI, explained and served live</h1>
      <p class="lede">RFC 8615 gives the web a convention: anything a site wants the world to find lives at a predictable URL under <code>/.well-known/</code>. Security contacts, identity endpoints, policy files and agent cards each have their own path there. This site explains the spec behind each one and serves most of the endpoints for real.</p>
      <div class="hero-stats">
        <div><strong>${SPECS.length}</strong><span>deep-dive specs</span></div>
        <div><strong>${live}</strong><span>served live &amp; spec-accurate</span></div>
        <div><strong>${demo}</strong><span>served as format demos</span></div>
        <div><strong>${IANA.length}</strong><span>IANA-registered URIs catalogued</span></div>
      </div>
      <p class="tryit">Try it: <code>curl ${origin}/.well-known/security.txt</code> returns a real file. So does <code>${origin}/.well-known/jwks.json</code>, which holds a real Ed25519 key, and <code>${origin}/.well-known/webfinger?resource=acct:demo@${
      new URL(origin).host
    }</code>.</p>
    </section>
    <section>
      <h2>The three labels</h2>
      <p>Every endpoint on this site carries one of three labels.</p>
      <ul class="honesty">
        <li>${
      badge("live")
    } The response is genuinely spec-accurate: a real security.txt, a real signed JWT, a real NodeInfo document.</li>
        <li>${
      badge("demo")
    } Format-valid with illustrative values: right shape, right content types, placeholders labelled as such. No fake accounts, keys or services are implied.</li>
        <li>${
      badge("reference")
    } Documented but not served; serving it would need real infrastructure this host doesn't run.</li>
      </ul>
      <p class="fineprint">A demo is never presented as a live service. Where an endpoint needs real infrastructure, the response says so in-band.</p>
    </section>
    ${categorySections}
    <section class="category">
      <h2 id="registry">The full IANA registry</h2>
      <p class="category-blurb">All ${IANA.length} entries in the IANA Well-Known URIs registry (fetched 2026-08-05). Each has its own reference page.</p>
      <details class="table-wrap">
        <summary>Browse all ${IANA.length} registered URIs</summary>
        <table>
          <thead><tr><th>URI</th><th>Standard</th><th>Status</th><th>Controller</th><th>Registered</th></tr></thead>
          <tbody>
            ${
      IANA.map((e) =>
        `<tr>
              <td><a href="/registry/${esc(e.suffix)}"><code>${esc(e.uri)}</code></a></td>
              <td>${esc(e.standard)}</td>
              <td>${esc(e.status)}</td>
              <td>${esc(e.org)}</td>
              <td>${esc(e.registered)}</td>
            </tr>`
      ).join("\n")
    }
          </tbody>
        </table>
      </details>
    </section>
    <section class="category">
      <h2 id="defacto">The de-facto well-known URIs</h2>
      <p class="category-blurb">Widely deployed but standardized outside the IANA registry. Apple, Microsoft, OpenID, Solid, Nostr, LNURL and AARC all publish here.</p>
      <div class="card-grid">
        ${
      DEFACTO.map((e) => {
        const deep = e.deepDive ? SPECS.find((s) => s.slug === e.deepDive) : undefined;
        const href = deep ? `/specs/${deep.slug}` : `/registry/${esc(e.suffix)}`;
        return `<a class="card" href="${href}">
            <div class="card-top">${deep ? badge(deep.demoKind) : badge("reference")}</div>
            <h3>${esc(e.suffix)}</h3>
            <p class="card-uri"><code>${esc(e.uri)}</code></p>
            <p>${esc(e.summary)}</p>
          </a>`;
      }).join("\n")
    }
      </div>
    </section>
  `,
    undefined,
    opts,
  );
}

// ---------------------------------------------------------------- spec page

/**
 * Demo panel for one spec. Dispatches through the REAL routing layer
 * (serveWellKnown / serveSupporting) but IN-PROCESS, with a synthetic Request
 * instead of a network fetch — Deno Deploy's edge returns 508 LOOP_DETECTED
 * when a deployment fetches its own domain, so a server-side self-fetch can
 * never work there. In-process dispatch is the same code path a real request
 * takes, without the network hop.
 */
async function demoPanel(
  spec: Spec,
  origin: string,
  keys: DemoKeys,
  opts: RenderOptions = {},
): Promise<string> {
  if (spec.demoKind === "reference") {
    return `<div class="panel panel-ref"><p>Reference only — no endpoint is served for this spec on this host.</p></div>`;
  }
  const defaultPath = typeof spec.uri === "string" ? spec.uri : (spec.uri[0] ?? "/");
  const path = (spec.demoPath ?? defaultPath)
    .replace("__HOST__", new URL(origin).host);
  const fetchOpts = spec.demoFetch ?? {};
  const label = spec.demoLabel ?? LABELS[spec.demoKind].text;

  const target = new URL(path, origin);
  const ctx: EndpointCtx = {
    origin,
    host: target.host,
    keys,
    specs: SPECS,
    hostingProvider: opts.hostingProvider,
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
  if (!res) res = new Response("404 — no endpoint at this path", { status: 404 });

  const bytes = new Uint8Array(await res.arrayBuffer());
  const isDns = (res.headers.get("content-type") ?? "").includes("dns-message");
  const textBody = isDns
    ? `(binary DNS message, ${bytes.length} bytes)\nbase64: ${b64(bytes)}`
    : new TextDecoder().decode(bytes);
  const fetched = {
    status: res.status,
    contentType: res.headers.get("content-type") ?? "",
    body: textBody.length > 6000 ? textBody.slice(0, 6000) + "\n… (truncated)" : textBody,
  };

  const isJson = fetched.contentType.includes("json");
  const pretty = isJson ? prettyJson(fetched.body) : fetched.body;

  return `<div class="panel">
    <div class="panel-head">
      <div>
        <h3>Live demo</h3>
        <p class="fineprint">${esc(label)}</p>
      </div>
      <div class="panel-actions">
        <span class="http-status">HTTP ${fetched.status || "—"}</span>
        <a class="btn" href="${esc(path)}" target="_blank" rel="noopener">Open ${
    esc(fetchOpts.method ?? "GET")
  } ${esc(path)} ↗</a>
      </div>
    </div>
    <div class="panel-meta">Content-Type: <code>${esc(fetched.contentType)}</code></div>
    <pre class="response ${isJson ? "response-json" : ""}"><code>${esc(pretty)}</code></pre>
  </div>`;
}

function prettyJson(body: string): string {
  try {
    return JSON.stringify(JSON.parse(body), null, 2);
  } catch {
    return body;
  }
}

function b64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export async function renderSpec(
  spec: Spec,
  origin: string,
  keys: DemoKeys,
  opts: RenderOptions = {},
): Promise<string> {
  const demo = await demoPanel(spec, origin, keys, opts);
  const uris = Array.isArray(spec.uri) ? spec.uri : [spec.uri];
  return shell(
    `${spec.name} — ${spec.standard}`,
    `
    <article class="spec">
      <nav class="crumbs"><a href="/">Archive</a> › ${esc(CATEGORIES[spec.category].label)} › ${
      esc(spec.name)
    }</nav>
      <header class="spec-head">
        <h1>${esc(spec.name)}</h1>
        <div class="spec-badges">${badge(spec.demoKind)} ${ianaBadge(spec)}</div>
        <p class="spec-uris">${uris.map((u) => `<code class="uri">${esc(u)}</code>`).join(" ")}</p>
        <p class="spec-standard">Standard: <a href="${esc(spec.standardUrl)}" rel="noopener">${
      esc(spec.standard)
    }</a></p>
        <p class="spec-summary">${esc(spec.summary)}</p>
      </header>
      <section>
        <h2>What it is</h2>
        <p>${esc(spec.what)}</p>
      </section>
      <section>
        <h2>The threat it addresses</h2>
        <p>${esc(spec.threat)}</p>
      </section>
      <section>
        <h2>How it works</h2>
        <ul>${spec.how.map((h) => `<li>${esc(h)}</li>`).join("\n")}</ul>
      </section>
      ${
      spec.notes && spec.notes.length
        ? `<section>
        <h2>Honesty notes</h2>
        <ul>${spec.notes.map((n) => `<li>${esc(n)}</li>`).join("\n")}</ul>
      </section>`
        : ""
    }
      ${wildSection(spec)}
      <section>
        <h2>Try it</h2>
        ${demo}
      </section>
    </article>
  `,
    spec.slug,
    opts,
  );
}

export function renderSpecsIndex(opts: RenderOptions = {}): string {
  return shell(
    "Explorers",
    `
    <h1>All deep-dive explainers</h1>
    <p class="lede">${SPECS.length} specs, grouped by the problem space they live in. Every page explains what the spec is, the threat it addresses, how it works, and serves the real endpoint where possible.</p>
    <div class="index-list">
      ${
      SPECS.map((s) =>
        `<a class="index-row" href="/specs/${s.slug}">
        <span class="index-name">${esc(s.name)}</span>
        <span class="index-uri">${uriList(s)}</span>
        <span class="index-badge">${badge(s.demoKind)}</span>
      </a>`
      ).join("\n")
    }
    </div>
  `,
    "specs",
    opts,
  );
}

// ------------------------------------------------------------ reference page

export function renderRegistryEntry(
  suffix: string,
  _origin: string,
  opts: RenderOptions = {},
): string {
  const entry = IANA.find((e) => e.suffix === suffix) ??
    DEFACTO.find((e) => e.suffix === suffix);
  if (!entry) return renderNotFound(suffix, opts);
  const deep = entry.deepDive ? SPECS.find((s) => s.slug === entry.deepDive) : undefined;
  const explain = EXPLAIN[entry.suffix] ?? entry.summary;
  const wild = WILD[entry.suffix];
  const registryUrl = "https://www.iana.org/assignments/well-known-uris/well-known-uris.xhtml";
  return shell(
    `${entry.suffix} — registry entry`,
    `
    <article class="spec">
      <nav class="crumbs"><a href="/">Archive</a> › <a href="/#registry">IANA registry</a> › ${
      esc(entry.suffix)
    }</nav>
      <header class="spec-head">
        <h1><code>${esc(entry.uri)}</code></h1>
        <div class="spec-badges"><span class="badge badge-iana">IANA · ${
      esc(entry.status)
    }</span></div>
        <p class="spec-standard">Specification: <a href="${esc(entry.url)}" rel="noopener">${
      esc(entry.standard)
    }</a></p>
        <p class="spec-standard">Change controller: ${esc(entry.org)} · Registered: ${
      esc(entry.registered)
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
          <li>Status in the IANA Well-Known URIs registry: <strong>${
      esc(entry.status)
    }</strong> (RFC 8615).</li>
          <li>Change controller: ${esc(entry.org)}.</li>
          <li>Registered: ${esc(entry.registered)}.</li>
          <li><a href="${registryUrl}" rel="noopener">Full IANA registry</a></li>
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
        <p class="fineprint">Links verified to serve this URI on 2026-08-05; some point at the governing spec where no live deployment could be verified.</p>
      </section>`
        : ""
    }
      ${
      deep
        ? `<section><h2>Deep dive</h2><p>This URI has a full explainer with a live demo panel: <a href="/specs/${deep.slug}">${
          esc(deep.name)
        }</a>.</p></section>`
        : `<section><p>This URI is registered but is not served on this host — see the specification link above for how real deployments use it.</p></section>`
    }
    </article>
  `,
    `registry/${entry.suffix}`,
    opts,
  );
}

function shorten(url: string): string {
  return url.replace(/^https?:\/\//, "").replace(/\/$/, "");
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
    <p class="fineprint">Links verified to serve this URI on 2026-08-05; some point at the governing spec where no live deployment could be verified.</p>
  </section>`;
}

// ------------------------------------------------------------------- 404

export function renderNotFound(what: string, opts: RenderOptions = {}): string {
  return shell(
    "Not found",
    `
    <section class="hero">
      <h1>404 — <code>${esc(what)}</code> isn't here</h1>
      <p class="lede">Not every path is a well-known path. <a href="/">Back to the archive.</a></p>
    </section>
  `,
    "not-found",
    opts,
  );
}
