/**
 * Local Deno entrypoint for well-known-showcase.
 *
 * Production runs on Cloudflare Workers (src/worker.ts). This adapter keeps
 * local `deno task serve` and `deno task test` working against the shared
 * Web Standard router in lib/app.ts.
 */

import { type AccountStore, createMemoryAccountStore } from "./lib/account.ts";
import { handleRequest } from "./lib/app.ts";
import { createDemoKeys } from "./lib/keys.ts";

const PORT = Number(Deno.env.get("PORT") ?? "8787");
const HOST = Deno.env.get("HOST") ?? "0.0.0.0";
const projectVersion = "0.1.0";

async function createDenoAccountStore(): Promise<AccountStore> {
  try {
    const kv = await Deno.openKv();
    return {
      label: "Deno KV",
      async get(key: string): Promise<string | null> {
        const res = await kv.get<string>(["account", key]);
        return res.value ?? null;
      },
      async put(key: string, value: string): Promise<void> {
        await kv.set(["account", key], value);
      },
    };
  } catch {
    return createMemoryAccountStore("in-memory (KV unreachable)");
  }
}

const keys = await createDemoKeys();
const accountStore = await createDenoAccountStore();
console.log(`well-known-showcase ${projectVersion} starting on ${HOST}:${PORT}`);

Deno.serve({ port: PORT, hostname: HOST }, (req) =>
  handleRequest(req, {
    getKeys: () => Promise.resolve(keys),
    accountStore,
    hostingProvider: "https://deno.com",
    platformName: "Deno",
    async serveStatic(pathname) {
      if (pathname !== "/public/styles.css") return null;
      try {
        const css = await Deno.readFile(new URL("./public/styles.css", import.meta.url));
        return new Response(css, {
          headers: {
            "content-type": "text/css; charset=utf-8",
            "cache-control": "public, max-age=3600",
          },
        });
      } catch {
        return null;
      }
    },
  }));
