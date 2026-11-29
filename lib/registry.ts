/**
 * Deep-dive specification registry composed from category modules.
 */

import { AGENTS_AND_DEPRECATED_SPECS } from "./specs/agents-deprecated.ts";
import { DISCOVERY_SPECS } from "./specs/discovery.ts";
import { EMAIL_AND_PRIVACY_SPECS } from "./specs/email-privacy.ts";
import { IDENTITY_SPECS } from "./specs/identity.ts";
import { PLATFORM_SPECS } from "./specs/platform.ts";
import { SECURITY_SPECS } from "./specs/security.ts";
import type { Spec } from "./types.ts";

export const CATEGORIES: Record<string, { label: string; blurb: string }> = {
  security: {
    label: "Security & Trust",
    blurb: "Domain validation, vulnerability disclosure, key distribution, and transport security policies.",
  },
  identity: {
    label: "Identity, Auth & Federation",
    blurb: "OAuth, OpenID Connect, verifiable credentials, DIDs, and federated social discovery.",
  },
  platform: {
    label: "Platform & Browser Integration",
    blurb: "Files fetched by iOS, Android, Chrome, Safari, and password managers to verify app and browser capabilities.",
  },
  email: {
    label: "Email",
    blurb: "Automatic mail client setup for Thunderbird, Outlook, and Exchange.",
  },
  privacy: {
    label: "Privacy",
    blurb: "Opt-out declarations, Private Access Tokens, and Oblivious HTTP gateway keys.",
  },
  discovery: {
    label: "Discovery & Metadata",
    blurb: "API catalogs, SBOMs, payment pointers, registries, DNS-over-HTTPS, and host metadata.",
  },
  agents: {
    label: "AI, Agents & Automation",
    blurb: "Discovery, bot authentication, skills, commerce, and crawling policies fetched by AI agents and MCP clients.",
  },
  deprecated: {
    label: "Deprecated & Historical",
    blurb: "Retired paths kept here for reference when you run across them in server logs or older docs.",
  },
  reference: {
    label: "Reference",
    blurb: "Registered paths documented without a live handler.",
  },
};

export const SPECS: Spec[] = [
  ...SECURITY_SPECS,
  ...IDENTITY_SPECS,
  ...PLATFORM_SPECS,
  ...EMAIL_AND_PRIVACY_SPECS,
  ...DISCOVERY_SPECS,
  ...AGENTS_AND_DEPRECATED_SPECS,
];

export function specBySlug(slug: string): Spec | undefined {
  return SPECS.find((s) => s.slug === slug);
}
