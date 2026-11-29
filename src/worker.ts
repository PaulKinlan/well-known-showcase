/**
 * Cloudflare Workers entrypoint for well-known-showcase.
 *
 * Uses generated Env types from `wrangler types` (worker-configuration.d.ts):
 *   - env.ASSETS      — Workers Static Assets binding serving ./public
 *   - env.ACCOUNT_KV  — Workers KV namespace for the /.well-known/change-password demo
 */

import { createWorkersKvStore } from "../lib/account.ts";
import { handleRequest } from "../lib/app.ts";
import { createDemoKeys, type DemoKeys } from "../lib/keys.ts";

// Isolate-scoped Ed25519 demo keypair, lazily created inside fetch() because
// Cloudflare Workers disallows Web Crypto random generation in global scope.
let isolateKeys: DemoKeys | null = null;

async function getIsolateKeys(): Promise<DemoKeys> {
  if (!isolateKeys) {
    isolateKeys = await createDemoKeys();
  }
  return isolateKeys;
}

export default {
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    try {
      return await handleRequest(request, {
        getKeys: getIsolateKeys,
        accountStore: createWorkersKvStore(env.ACCOUNT_KV),
        hostingProvider: "https://cloudflare.com",
        platformName: "Cloudflare Workers",
        async serveStatic(pathname, req) {
          const assetPath = pathname.slice("/public".length);
          if (!assetPath || assetPath === "/") return null;
          const assetUrl = new URL(assetPath, req.url);
          const assetRes = await env.ASSETS.fetch(new Request(assetUrl, req));
          if (assetRes.status === 404) return null;
          const headers = new Headers(assetRes.headers);
          if (!headers.has("cache-control")) {
            headers.set("cache-control", "public, max-age=3600");
          }
          return new Response(assetRes.body, {
            status: assetRes.status,
            statusText: assetRes.statusText,
            headers,
          });
        },
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const pathname = (() => {
        try {
          return new URL(request.url).pathname;
        } catch {
          return "<invalid-url>";
        }
      })();
      console.error(
        JSON.stringify({
          message: "unhandled request error",
          method: request.method,
          path: pathname,
          error: message,
        }),
      );
      return Response.json(
        { error: "Internal server error" },
        {
          status: 500,
          headers: {
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
          },
        },
      );
    }
  },
} satisfies ExportedHandler<Env>;
