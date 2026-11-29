/**
 * Core data model for well-known.page.
 */

export type Category =
  | "security"
  | "identity"
  | "platform"
  | "email"
  | "privacy"
  | "discovery"
  | "agents"
  | "deprecated"
  | "reference";

export type DemoKind = "live" | "demo" | "reference";

export interface DemoInteractive {
  /** How the user input maps into the well-known request */
  kind: "webfinger" | "acme" | "search" | "dns" | "nostr" | "appspecific";
  label: string;
  placeholder: string;
  defaultValue: string;
  presets?: Array<{ label: string; value: string }>;
}

export interface Spec {
  /** URL slug for /specs/<slug> */
  slug: string;
  /** Display name of the spec or URI */
  name: string;
  /** Well-known URI(s) this spec defines, e.g. "/.well-known/security.txt" */
  uri: string | string[];
  /** Short label for the governing standard, e.g. "RFC 9116" */
  standard: string;
  /** URL of the primary specification document */
  standardUrl: string;
  /** Registry tier */
  registrar: "iana" | "w3c" | "ietf" | "community" | "defacto";
  /** IANA status when IANA-registered: permanent | provisional | deprecated | obsoleted */
  ianaStatus?: string;
  /** Category for index grouping */
  category: Category;
  /** One-line description used in indexes and meta tags */
  summary: string;
  /** Client software that fetches this URI and when */
  fetchedBy: string;
  /** Expected media type in production deployments */
  expectedContentType?: string;
  /** Whether HTTP redirects are allowed by clients */
  redirectsAllowed?: "yes" | "no" | "avoid";
  /** What the file contains and does */
  what: string;
  /** Why this path exists and what fails or gets guessed without it */
  why: string;
  /** How clients and servers interact with it */
  how: string[];
  /** Practical implementation pitfalls (MIME types, subdomains, redirects, parsers) */
  gotchas?: string[];
  /** Short factual notes about what well-known.page serves at this path */
  caveats?: string[];
  /** Related spec slugs to cross-link */
  related?: string[];
  /** Endpoint mode: live = real data for this host; demo = valid sample; reference = not served */
  demoKind: DemoKind;
  /** Short label shown in the response panel header */
  demoLabel?: string;
  /** Request path dispatched by the spec page panel (defaults to uri when string) */
  demoPath?: string;
  /** Optional method/headers/body for non-GET endpoints */
  demoFetch?: { method?: string; body?: string; headers?: Record<string, string> };
  /** Optional interactive query/parameter form on the spec page */
  interactive?: DemoInteractive;
}

export interface RegistryEntry {
  /** IANA or de-facto URI suffix, e.g. "security.txt" */
  suffix: string;
  /** Full well-known path */
  uri: string;
  /** Specification reference label */
  standard: string;
  /** Specification URL */
  url: string;
  /** IANA status or "de-facto" */
  status: string;
  /** Change controller or organization */
  org: string;
  /** Registration date (YYYY-MM-DD) or "-" */
  registered: string;
  /** Short factual description */
  summary: string;
  /** Optional deep-dive slug under /specs/<slug> */
  deepDive?: string;
}
