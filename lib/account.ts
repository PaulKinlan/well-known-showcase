/**
 * Demo account for the /.well-known/change-password flow.
 *
 * One fictional account whose password is stored as a salted SHA-256 hash in
 * the configured key-value store (Cloudflare Workers KV in production, or a
 * caller-supplied store such as Deno KV / in-memory map). The demo exists so
 * the change-password flow can be exercised end to end. It is not a real
 * account: no identity, no sessions, nothing sensitive — the initial password
 * is printed on the page so visitors can run the flow.
 */

export const INITIAL_PASSWORD = "demo-pass";
export const ACCOUNT_NAME = "demo@well-known-showcase";

const ACCOUNT_STORAGE_KEY = "demo:account:v1";

interface AccountRecord {
  salt: string;
  hash: string;
  changedAt: string | null; // null = still the initial password
}

export interface AccountStore {
  label: string;
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
}

export interface WorkersKvLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
}

export function createWorkersKvStore(kv: WorkersKvLike): AccountStore {
  return {
    label: "Cloudflare Workers KV",
    get: (key) => kv.get(key),
    put: (key, value) => kv.put(key, value),
  };
}

export function createMemoryAccountStore(label = "in-memory (KV unreachable)"): AccountStore {
  const memory = new Map<string, string>();
  return {
    label,
    get(key) {
      return Promise.resolve(memory.get(key) ?? null);
    },
    put(key, value) {
      memory.set(key, value);
      return Promise.resolve();
    },
  };
}

async function sha256(input: string): Promise<string> {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const subtle = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (x: ArrayBuffer, y: ArrayBuffer) => boolean;
  };
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(da, db);
  }
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < ba.length; i++) {
    diff |= ba[i] ^ bb[i];
  }
  return diff === 0;
}

function salt(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hash(password: string, saltHex: string): Promise<string> {
  return sha256(`${saltHex}:${password}`);
}

function parseRecord(raw: string | null): AccountRecord | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<AccountRecord>;
    if (
      typeof parsed.salt === "string" &&
      typeof parsed.hash === "string" &&
      (parsed.changedAt === null || typeof parsed.changedAt === "string")
    ) {
      return { salt: parsed.salt, hash: parsed.hash, changedAt: parsed.changedAt };
    }
  } catch {
    // Corrupted record; re-initialize cleanly.
  }
  return null;
}

async function putRecord(store: AccountStore, value: AccountRecord): Promise<void> {
  await store.put(ACCOUNT_STORAGE_KEY, JSON.stringify(value));
}

async function getOrInitRecord(store: AccountStore): Promise<AccountRecord> {
  const existing = parseRecord(await store.get(ACCOUNT_STORAGE_KEY));
  if (existing) return existing;

  // First touch: create the account with the initial password.
  const saltHex = salt();
  const initial: AccountRecord = {
    salt: saltHex,
    hash: await hash(INITIAL_PASSWORD, saltHex),
    changedAt: null,
  };
  await putRecord(store, initial);
  return initial;
}

export interface ChangeResult {
  ok: boolean;
  error?: string;
}

export async function changePassword(
  current: string,
  next: string,
  confirm: string,
  store: AccountStore,
): Promise<ChangeResult> {
  const rec = await getOrInitRecord(store);
  const currentHash = await hash(current, rec.salt);
  if (!(await constantTimeEqual(currentHash, rec.hash))) {
    return {
      ok: false,
      error: "The current password doesn't match. The demo account's password is " +
        INITIAL_PASSWORD + " until you change it.",
    };
  }
  if (next.length < 8) {
    return {
      ok: false,
      error:
        "New passwords must be at least 8 characters — that's the only rule this demo enforces.",
    };
  }
  if (next !== confirm) {
    return { ok: false, error: "The two copies of the new password don't match." };
  }
  const saltHex = salt();
  const updated: AccountRecord = {
    salt: saltHex,
    hash: await hash(next, saltHex),
    changedAt: new Date().toISOString(),
  };
  await putRecord(store, updated);
  return { ok: true };
}

export async function resetPassword(store: AccountStore): Promise<void> {
  await getOrInitRecord(store);
  const saltHex = salt();
  const reset: AccountRecord = {
    salt: saltHex,
    hash: await hash(INITIAL_PASSWORD, saltHex),
    changedAt: null,
  };
  await putRecord(store, reset);
}

export async function accountStatus(
  store: AccountStore,
): Promise<{ changedAt: string | null; backend: string }> {
  const rec = await getOrInitRecord(store);
  return {
    changedAt: rec.changedAt,
    backend: store.label,
  };
}
