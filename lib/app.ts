/**
 * Web Standard request router for well-known.page on Cloudflare Workers.
 */

import {
  ACCOUNT_NAME,
  accountStatus,
  type AccountStore,
  changePassword,
  resetPassword,
} from "./account.ts";
import { type EndpointCtx, serveWellKnown } from "./endpoints.ts";
import {
  renderIndex,
  renderInspectPage,
  renderNotFound,
  renderRegistryEntry,
  renderSpec,
  renderSpecsIndex,
} from "./html.ts";
import {
  createInspectRateLimiter,
  inspectDomain,
  type InspectReport,
  validateDomain,
} from "./inspect.ts";
import type { DemoKeys } from "./keys.ts";
import { specBySlug, SPECS } from "./registry.ts";
import { serveSupporting } from "./supporting.ts";

export interface AppDeps {
  getKeys: () => Promise<DemoKeys>;
  accountStore: AccountStore;
  serveStatic: (pathname: string, req: Request) => Promise<Response | null>;
  inspectFetch?: typeof fetch;
  allowInspect?: (clientIp: string) => boolean;
}

const defaultAllowInspect = createInspectRateLimiter(20, 60_000);

export async function handleRequest(req: Request, deps: AppDeps): Promise<Response> {
  const url = new URL(req.url);
  const pathname = url.pathname;
  const origin = url.origin;

  // Demo account page for /.well-known/change-password.
  if (pathname === "/account/password" || pathname === "/account/password/") {
    return withSecurityHeaders(await accountPassword(req, origin, deps.accountStore));
  }

  // Well-known endpoints own the /.well-known/ namespace.
  if (pathname.startsWith("/.well-known/")) {
    const keys = await deps.getKeys();
    const ctx: EndpointCtx = {
      origin,
      host: url.host,
      keys,
      specs: SPECS,
    };
    const res = await serveWellKnown(pathname, req, ctx);
    if (res) return withSecurityHeaders(res);
    return withSecurityHeaders(
      new Response("404: no well-known URI registered at this path\n", {
        status: 404,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      }),
    );
  }

  if (pathname === "/" || pathname === "") {
    return withSecurityHeaders(htmlResponse(renderIndex(origin), 200, 300));
  }
  if (pathname === "/specs" || pathname === "/specs/") {
    return withSecurityHeaders(htmlResponse(renderSpecsIndex(), 200, 300));
  }
  if (pathname.startsWith("/specs/")) {
    const slug = pathname.slice("/specs/".length).replace(/\/+$/, "");
    const spec = specBySlug(slug);
    if (!spec) return withSecurityHeaders(htmlResponse(renderNotFound(slug), 404, 300));
    const keys = await deps.getKeys();
    const tryParam = url.searchParams.get("try");
    const html = await renderSpec(spec, origin, keys, tryParam);
    return withSecurityHeaders(htmlResponse(html, 200, tryParam !== null ? 0 : 300));
  }
  if (pathname === "/inspect" || pathname === "/inspect/") {
    return withSecurityHeaders(await handleInspect(req, url, deps));
  }
  if (pathname.startsWith("/registry/")) {
    const suffix = pathname.slice("/registry/".length).replace(/\/+$/, "");
    return withSecurityHeaders(
      htmlResponse(renderRegistryEntry(suffix, origin), 200, 300),
    );
  }
  if (pathname.startsWith("/public/")) {
    const assetRes = await deps.serveStatic(pathname, req);
    if (assetRes) return withSecurityHeaders(assetRes);
    return withSecurityHeaders(new Response("", { status: 404 }));
  }

  const supporting = serveSupporting(pathname, origin);
  if (supporting) return withSecurityHeaders(supporting);

  return withSecurityHeaders(htmlResponse(renderNotFound(pathname), 404, 300));
}

async function handleInspect(req: Request, url: URL, deps: AppDeps): Promise<Response> {
  const rawDomain = url.searchParams.get("domain") ?? "";
  const wantsJson = url.searchParams.get("format") === "json" ||
    (req.headers.get("accept") ?? "").includes("application/json");

  if (!rawDomain.trim()) {
    if (wantsJson) {
      return Response.json(
        { error: "Pass ?domain=<hostname> to inspect a public domain." },
        {
          status: 400,
          headers: {
            "access-control-allow-origin": "*",
            "cache-control": "no-store",
          },
        },
      );
    }
    return htmlResponse(renderInspectPage(url.origin, "", null, null), 200, 300);
  }

  const validation = validateDomain(rawDomain);
  if (!validation.ok) {
    if (wantsJson) {
      return Response.json(
        { error: validation.error },
        {
          status: 400,
          headers: {
            "access-control-allow-origin": "*",
            "cache-control": "no-store",
          },
        },
      );
    }
    return htmlResponse(renderInspectPage(url.origin, rawDomain, null, validation.error), 400, 0);
  }

  const domain = validation.domain;
  const isSelf = domain === url.host.toLowerCase();
  const cacheKey = new Request(`https://${url.host}/inspect?domain=${encodeURIComponent(domain)}&format=json`);

  let report: InspectReport | null = null;
  const cacheStorage = typeof caches !== "undefined" ? (caches as unknown as { default?: Cache }).default : undefined;

  if (!isSelf && cacheStorage && !deps.inspectFetch) {
    try {
      const cached = await cacheStorage.match(cacheKey);
      if (cached) {
        report = (await cached.json()) as InspectReport;
      }
    } catch {
      // Cache lookup failed; continue with live probe.
    }
  }

  if (!report) {
    if (!isSelf) {
      const clientIp = req.headers.get("cf-connecting-ip") ??
        req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
        "unknown";
      const allow = deps.allowInspect ?? defaultAllowInspect;
      if (!allow(clientIp)) {
        const msg = "Rate limit exceeded (max 20 external inspections per minute). Try again shortly.";
        if (wantsJson) {
          return Response.json(
            { error: msg },
            {
              status: 429,
              headers: {
                "retry-after": "60",
                "access-control-allow-origin": "*",
                "cache-control": "no-store",
              },
            },
          );
        }
        return new Response(renderInspectPage(url.origin, domain, null, msg), {
          status: 429,
          headers: {
            "content-type": "text/html; charset=utf-8",
            "retry-after": "60",
            "cache-control": "no-store",
          },
        });
      }
    }

    const keys = await deps.getKeys();
    report = await inspectDomain(domain, {
      selfHost: url.host,
      selfOrigin: url.origin,
      keys,
      specs: SPECS,
      fetchFn: deps.inspectFetch,
    });

    if (!isSelf && cacheStorage && !deps.inspectFetch) {
      try {
        await cacheStorage.put(
          cacheKey,
          new Response(JSON.stringify(report), {
            headers: {
              "content-type": "application/json; charset=utf-8",
              "cache-control": "public, max-age=60",
            },
          }),
        );
      } catch {
        // Ignore cache write errors in local test environments.
      }
    }
  }

  if (wantsJson) {
    return new Response(JSON.stringify(report, null, 2), {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "access-control-allow-origin": "*",
        "cache-control": isSelf ? "no-store" : "public, max-age=60",
      },
    });
  }

  return htmlResponse(
    renderInspectPage(url.origin, domain, report, null),
    200,
    isSelf ? 0 : 60,
  );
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
      "cache-control": maxAge > 0 ? `public, max-age=${maxAge}` : "no-store",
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
    ? "Password changed. The updated salted hash is stored in KV."
    : query.get("reset") === "ok"
    ? "Demo reset. The password is back to demo-pass."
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
    ? `Changed on ${esc(changedAt.slice(0, 10))}. Reset below to test again.`
    : "Still set to the initial password (demo-pass).";
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Change password demo | well-known.page</title>
<link rel="stylesheet" href="/public/styles.css"></head>
<body>
<header class="site-header">
  <a class="brand" href="/"><span class="brand-mark">/.well-known/</span><span class="brand-name">well-known.page</span></a>
  <nav aria-label="Main navigation">
    <a href="/">Archive</a>
    <a href="/specs">All Specs</a>
    <a href="/inspect">Inspector</a>
  </nav>
</header>
<main class="hero">
  <h1>Change password demo</h1>
  <p class="lede"><code>/.well-known/change-password</code> redirects here so browsers and password managers have a predictable landing page. This form updates one sample account (<code>${
    esc(ACCOUNT_NAME)
  }</code>), stored as a salted SHA-256 hash in ${esc(backend)}.</p>
  ${msg}
  <p><strong>Account status:</strong> ${current}</p>
  <form method="post" action="/account/password" class="password-form">
    <label>Current password <input type="password" name="current" autocomplete="current-password"></label>
    <label>New password (min 8 chars) <input type="password" name="next" autocomplete="new-password"></label>
    <label>Repeat new password <input type="password" name="confirm" autocomplete="new-password"></label>
    <button type="submit" class="btn">Change password</button>
  </form>
  <p class="fineprint">Initial password: <code>demo-pass</code>. This is a standalone test account.</p>
  <form method="post" action="/account/password?reset=1"><button type="submit" class="btn btn-secondary">Reset demo to demo-pass</button></form>
  <p><a href="/specs/change-password">&larr; Back to the change-password guide</a></p>
</main>
</body></html>`;
  return new Response(html, {
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  });
}
