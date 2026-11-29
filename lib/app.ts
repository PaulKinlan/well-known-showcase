/**
 * Runtime-agnostic Web Standard request router for well-known-showcase.
 *
 * Shared by the Cloudflare Workers entrypoint (src/worker.ts) and the local
 * Deno entrypoint (server.ts). All runtime-specific concerns (KV storage,
 * static assets, key lifecycle, hosting-provider identity) are injected via
 * AppDeps.
 */

import { type EndpointCtx, serveWellKnown } from "./endpoints.ts";
import type { DemoKeys } from "./keys.ts";
import { specBySlug, SPECS } from "./registry.ts";
import { serveSupporting } from "./supporting.ts";
import {
  ACCOUNT_NAME,
  accountStatus,
  type AccountStore,
  changePassword,
  resetPassword,
} from "./account.ts";
import {
  renderIndex,
  renderNotFound,
  type RenderOptions,
  renderRegistryEntry,
  renderSpec,
  renderSpecsIndex,
} from "./html.ts";

export interface AppDeps {
  getKeys: () => Promise<DemoKeys>;
  accountStore: AccountStore;
  serveStatic: (pathname: string, req: Request) => Promise<Response | null>;
  hostingProvider?: string;
  platformName?: string;
}

export async function handleRequest(req: Request, deps: AppDeps): Promise<Response> {
  const url = new URL(req.url);
  const pathname = url.pathname;
  const origin = url.origin;
  const renderOpts: RenderOptions = {
    platformName: deps.platformName ?? "Cloudflare Workers",
    hostingProvider: deps.hostingProvider ?? "https://cloudflare.com",
  };

  // Demo account pages for the /.well-known/change-password flow.
  if (pathname === "/account/password" || pathname === "/account/password/") {
    return withSecurityHeaders(await accountPassword(req, origin, deps.accountStore));
  }

  // Well-known endpoints first — they own the /.well-known/ namespace.
  if (pathname.startsWith("/.well-known/")) {
    const keys = await deps.getKeys();
    const ctx: EndpointCtx = {
      origin,
      host: url.host,
      keys,
      specs: SPECS,
      hostingProvider: renderOpts.hostingProvider,
    };
    const res = await serveWellKnown(pathname, req, ctx);
    if (res) return withSecurityHeaders(res);
    return withSecurityHeaders(
      new Response("404 — no well-known URI registered at this path\n", {
        status: 404,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      }),
    );
  }

  if (pathname === "/" || pathname === "") {
    return withSecurityHeaders(htmlResponse(renderIndex(origin, renderOpts), 200, 300));
  }
  if (pathname === "/specs") {
    return withSecurityHeaders(htmlResponse(renderSpecsIndex(renderOpts), 200, 300));
  }
  if (pathname.startsWith("/specs/")) {
    const slug = pathname.slice("/specs/".length).replace(/\/+$/, "");
    const spec = specBySlug(slug);
    if (!spec) return withSecurityHeaders(htmlResponse(renderNotFound(slug, renderOpts), 404, 300));
    const keys = await deps.getKeys();
    return withSecurityHeaders(
      htmlResponse(await renderSpec(spec, origin, keys, renderOpts), 200, 300),
    );
  }
  if (pathname.startsWith("/registry/")) {
    const suffix = pathname.slice("/registry/".length).replace(/\/+$/, "");
    return withSecurityHeaders(
      htmlResponse(renderRegistryEntry(suffix, origin, renderOpts), 200, 300),
    );
  }
  if (pathname.startsWith("/public/")) {
    const assetRes = await deps.serveStatic(pathname, req);
    if (assetRes) return withSecurityHeaders(assetRes);
    return withSecurityHeaders(new Response("", { status: 404 }));
  }

  const supporting = serveSupporting(pathname, origin);
  if (supporting) return withSecurityHeaders(supporting);

  return withSecurityHeaders(htmlResponse(renderNotFound(pathname, renderOpts), 404, 300));
}

function withSecurityHeaders(res: Response): Response {
  const headers = new Headers(res.headers);
  if (!headers.has("x-content-type-options")) {
    headers.set("x-content-type-options", "nosniff");
  }
  if (!headers.has("referrer-policy")) {
    headers.set("referrer-policy", "strict-origin-when-cross-origin");
  }
  if (!headers.has("x-frame-options")) {
    headers.set("x-frame-options", "DENY");
  }
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

function htmlResponse(body: string, status: number, maxAge: number): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": `public, max-age=${maxAge}`,
    },
  });
}

// ------------------------------------------------------- account demo pages

async function accountPassword(
  req: Request,
  origin: string,
  store: AccountStore,
): Promise<Response> {
  if (req.method === "POST" && new URL(req.url).searchParams.get("reset") === "1") {
    await resetPassword(store);
    return htmlRedirect("/account/password?reset=ok");
  }

  if (req.method === "POST") {
    let form: FormData;
    try {
      form = await req.formData();
    } catch {
      return accountPage(origin, "error:Invalid form submission.", store);
    }
    const current = String(form.get("current") ?? "");
    const next = String(form.get("next") ?? "");
    const confirm = String(form.get("confirm") ?? "");
    const result = await changePassword(current, next, confirm, store);
    if (!result.ok) {
      return accountPage(origin, `error:${result.error ?? "unknown error"}`, store);
    }
    return htmlRedirect("/account/password?changed=ok");
  }

  const query = new URL(req.url).searchParams;
  const flash = query.get("changed") === "ok"
    ? "Password changed. The new hash is stored in this project's KV database."
    : query.get("reset") === "ok"
    ? "Demo reset — the account password is back to demo-pass."
    : "";
  return accountPage(origin, flash ? `ok:${flash}` : "", store);
}

function htmlRedirect(location: string): Response {
  return new Response(null, {
    status: 303,
    headers: { location, "cache-control": "no-store" },
  });
}

async function accountPage(
  _origin: string,
  message: string,
  store: AccountStore,
): Promise<Response> {
  const esc = (v: string) => v.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  const { changedAt, backend } = await accountStatus(store);
  const msg = message.startsWith("error:")
    ? `<p class="flash flash-err">${esc(message.slice(6))}</p>`
    : message.startsWith("ok:")
    ? `<p class="flash flash-ok">${esc(message.slice(3))}</p>`
    : "";
  const current = changedAt
    ? `Changed on ${esc(changedAt.slice(0, 10))} — reset below to try again.`
    : `Still the initial password — change it below to exercise the flow.`;
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Change password (demo) — /.well-known/ Showcase</title>
<link rel="stylesheet" href="/public/styles.css"></head>
<body>
<header class="site-header">
  <a class="brand" href="/"><span class="brand-mark">/.well-known/</span><span class="brand-name">Showcase</span></a>
  <nav><a href="/">Archive</a><a href="/specs">Explorers</a></nav>
</header>
<main class="hero">
  <h1>Change password (demo)</h1>
  <p class="lede">This page is where <code>/.well-known/change-password</code> lands — the URL the W3C tells browsers and password managers to navigate to when a user needs to reset a password. A real site puts its password form here. This one works: one fictional account (<code>${
    esc(ACCOUNT_NAME)
  }</code>), password stored as a salted SHA-256 hash in ${esc(backend)}.</p>
  ${msg}
  <p><strong>Account status:</strong> ${current}</p>
  <form method="post" action="/account/password" class="password-form">
    <label>Current password <input type="password" name="current" autocomplete="current-password"></label>
    <label>New password (min 8 chars) <input type="password" name="next" autocomplete="new-password"></label>
    <label>Repeat new password <input type="password" name="confirm" autocomplete="new-password"></label>
    <button type="submit" class="btn">Change password</button>
  </form>
  <p class="fineprint">The initial password is <code>demo-pass</code>. No real account exists; nothing here guards a real identity.</p>
  <form method="post" action="/account/password?reset=1"><button type="submit" class="btn btn-secondary">Reset demo to demo-pass</button></form>
  <p><a href="/specs/change-password">← The change-password explainer</a></p>
</main>
</body></html>`;
  return new Response(html, {
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}
