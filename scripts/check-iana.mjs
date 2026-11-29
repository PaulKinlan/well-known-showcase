#!/usr/bin/env node
/**
 * Compare lib/iana.ts against the live IANA Well-Known URIs XML registry.
 *
 * Usage:
 *   npm run check:iana
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const IANA_XML_URL = "https://www.iana.org/assignments/well-known-uris/well-known-uris.xml";

const localSource = readFileSync(resolve(process.cwd(), "lib/iana.ts"), "utf8");
const ianaBlock = localSource.split("export const DEFACTO")[0] ?? localSource;
const localEntries = new Map();

const entryRe = /suffix:\s*"([^"]+)"[\s\S]*?status:\s*"([^"]+)"/g;
for (const match of ianaBlock.matchAll(entryRe)) {
  localEntries.set(match[1], match[2]);
}

const dateMatch = /IANA_FETCHED_DATE\s*=\s*"([^"]+)"/.exec(localSource);
const localDate = dateMatch ? dateMatch[1] : "unknown";

const res = await fetch(IANA_XML_URL, {
  headers: { "user-agent": "well-known.page-iana-check/1.0" },
});
if (!res.ok) {
  console.error(`Failed to fetch ${IANA_XML_URL}: HTTP ${res.status}`);
  process.exit(1);
}
const xml = await res.text();
const updatedMatch = /<updated>([^<]+)<\/updated>/.exec(xml);
const remoteDate = updatedMatch ? updatedMatch[1] : "unknown";

const remoteEntries = new Map();
const recordRe = /<record[^>]*>([\s\S]*?)<\/record>/g;
for (const m of xml.matchAll(recordRe)) {
  const block = m[1];
  const value = /<value>([^<]+)<\/value>/.exec(block)?.[1]?.trim();
  const status = /<status>([^<]+)<\/status>/.exec(block)?.[1]?.trim().toLowerCase() ?? "unknown";
  if (value) {
    remoteEntries.set(value, status);
  }
}

const added = [...remoteEntries.keys()].filter((k) => !localEntries.has(k)).sort();
const removed = [...localEntries.keys()].filter((k) => !remoteEntries.has(k)).sort();
const changed = [...remoteEntries.entries()]
  .filter(([k, st]) => localEntries.has(k) && localEntries.get(k) !== st)
  .map(([k, st]) => `${k}: ${localEntries.get(k)} -> ${st}`);

console.log(`Local IANA snapshot:  ${localDate} (${localEntries.size} entries)`);
console.log(`Remote IANA registry: ${remoteDate} (${remoteEntries.size} entries)`);

if (added.length === 0 && removed.length === 0 && changed.length === 0) {
  console.log("OK: lib/iana.ts matches the live IANA Well-Known URIs registry.");
  process.exit(0);
}

if (added.length) console.log("\nAdded in IANA:\n  - " + added.join("\n  - "));
if (removed.length) console.log("\nRemoved from IANA:\n  - " + removed.join("\n  - "));
if (changed.length) console.log("\nStatus changed:\n  - " + changed.join("\n  - "));
process.exit(1);
