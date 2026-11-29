import type { Spec } from "../types.ts";

const RFC = (num: number) => `https://www.rfc-editor.org/rfc/rfc${num}`;

export const EMAIL_AND_PRIVACY_SPECS: Spec[] = [
  // ------------------------------------------------------------------ email
  {
    slug: "autoconfig",
    name: "Mozilla Autoconfig",
    uri: "/.well-known/autoconfig/mail/config-v1.1.xml",
    standard: "Mozilla Autoconfig",
    standardUrl: "https://wiki.mozilla.org/Thunderbird:Autoconfiguration",
    registrar: "defacto",
    category: "email",
    summary: "XML mail settings file so Thunderbird and other clients configure IMAP and SMTP automatically.",
    fetchedBy: "Mozilla Thunderbird, K-9 Mail, Evolution, and other open-source email clients during account setup.",
    expectedContentType: "text/xml; charset=utf-8",
    redirectsAllowed: "yes",
    what:
      "An XML clientConfig document listing your domain's IMAP/POP3 incoming servers, SMTP outgoing servers, ports, TLS mode (SSL or STARTTLS), and username format.",
    why:
      "Asking users to type hostnames, port numbers, and SSL settings causes broken setups and pushes people toward insecure defaults. Hosting config-v1.1.xml lets mail clients configure an account from just an email address.",
    how: [
      "Serve the XML at https://<domain>/.well-known/autoconfig/mail/config-v1.1.xml (clients also probe https://autoconfig.<domain>/mail/config-v1.1.xml).",
      "Declare incomingServer and outgoingServer entries with hostname, port, socketType, authentication, and username (%EMAILADDRESS% or %EMAILLOCALPART%).",
      "If the file is missing, clients fall back to Mozilla's ISPDB or DNS guessing.",
    ],
    gotchas: [
      "Serve valid UTF-8 XML with Content-Type: text/xml or application/xml.",
      "Use socketType SSL for implicit TLS (IMAP 993, SMTP 465) and STARTTLS for port 587.",
    ],
    caveats: [
      "Points at illustrative mail.<host> servers; well-known.page does not run mail servers.",
    ],
    related: ["autodiscover", "mta-sts", "jmap"],
    demoKind: "demo",
    demoLabel: "Sample Thunderbird autoconfig XML (no mail servers run here)",
  },
  {
    slug: "autodiscover",
    name: "Microsoft Autodiscover",
    uri: "/.well-known/autodiscover/autodiscover.xml",
    standard: "Microsoft Autodiscover",
    standardUrl:
      "https://learn.microsoft.com/en-us/exchange/client-developer/exchange-web-services/autodiscover-for-exchange",
    registrar: "defacto",
    category: "email",
    summary: "XML discovery response used by Outlook and Exchange-compatible mail clients to find server settings.",
    fetchedBy: "Microsoft Outlook, Apple Mail, and Exchange ActiveSync clients during account setup.",
    expectedContentType: "text/xml; charset=utf-8",
    redirectsAllowed: "yes",
    what:
      "An Autodiscover XML document returning IMAP, SMTP, or Exchange protocol blocks (server hostname, port, SSL, and auth requirements) for a mail domain.",
    why:
      "Outlook checks Autodiscover endpoints automatically when a user enters an email address, letting mail administrators configure clients without manual setup instructions.",
    how: [
      "Clients try Exchange Autodiscover URLs (including /autodiscover/autodiscover.xml and /.well-known/autodiscover/autodiscover.xml).",
      "The server responds with an <Autodiscover> XML envelope containing <Account> and <Protocol> elements.",
      "The client applies the returned server hostnames, ports, and TLS flags.",
    ],
    gotchas: [
      "Many Outlook clients send an HTTP POST with an XML request body containing the user's email address; production servers handle both POST and GET.",
    ],
    caveats: [
      "Illustrative IMAP/SMTP XML response; no Exchange or mail server runs on this host.",
    ],
    related: ["autoconfig", "mta-sts", "caldav-carddav"],
    demoKind: "demo",
    demoLabel: "Sample Autodiscover XML (no mail server runs here)",
  },

  // ----------------------------------------------------------------- privacy
  {
    slug: "gpc-json",
    name: "gpc.json",
    uri: "/.well-known/gpc.json",
    standard: "W3C Global Privacy Control",
    standardUrl: "https://www.w3.org/TR/gpc/",
    registrar: "iana",
    ianaStatus: "provisional",
    category: "privacy",
    summary: "Machine-readable declaration stating whether a site honors the Global Privacy Control opt-out signal.",
    fetchedBy: "Browsers, privacy extensions, researchers, and compliance auditors checking GPC support.",
    expectedContentType: "application/json",
    redirectsAllowed: "yes",
    what:
      "A minimal JSON file at /.well-known/gpc.json with a boolean gpc field (true or false) and an optional lastUpdate date string.",
    why:
      "When a browser sends Sec-GPC: 1 to opt out of data sale or sharing (for CCPA/CPRA and similar laws), there is otherwise no standard way for automated tools or browsers to verify whether a site actually acknowledges the signal.",
    how: [
      "Serve /.well-known/gpc.json as application/json with {\"gpc\": true} if your site honors Sec-GPC: 1.",
      "Optionally add lastUpdate (YYYY-MM-DD or ISO timestamp) showing when the policy was last reviewed.",
      "Absence of the file means GPC support is unspecified, not necessarily false.",
    ],
    gotchas: [
      "gpc must be a JSON boolean (true or false), not a string like \"true\".",
    ],
    related: ["dnt", "dnt-policy-txt", "tdmrep-json"],
    demoKind: "live",
    demoLabel: "Live declaration (well-known.page runs no analytics or ad trackers)",
  },
  {
    slug: "dnt",
    name: "Do Not Track status resource",
    uri: "/.well-known/dnt/",
    standard: "W3C Tracking Preference Expression",
    standardUrl: "https://www.w3.org/TR/tracking-dnt/",
    registrar: "iana",
    ianaStatus: "permanent",
    category: "privacy",
    summary: "Tracking status JSON resource paired with the W3C Do Not Track (DNT / Tk) headers.",
    fetchedBy: "Privacy auditing tools and browsers inspecting a site's W3C Tracking Status Object.",
    expectedContentType: "application/tracking-status+json",
    redirectsAllowed: "yes",
    what:
      "A JSON object served as application/tracking-status+json reporting the origin's tracking status value (N for not tracking, T for tracking, C for consent, D for disregarding).",
    why:
      "The W3C DNT spec paired the client's DNT request header with a server-side status resource so tools could inspect a site's tracking stance and compliance links before loading pages.",
    how: [
      "Serve /.well-known/dnt/ with Content-Type: application/tracking-status+json.",
      "Return {\"tracking\": \"N\"} when the origin does not track visitors.",
      "Sites with path-specific policies can reference /.well-known/dnt/<status-id> from the Tk response header.",
    ],
    gotchas: [
      "The trailing slash (/.well-known/dnt/) and the application/tracking-status+json media type are both part of the W3C spec.",
    ],
    related: ["gpc-json", "dnt-policy-txt"],
    demoKind: "live",
    demoLabel: "Live tracking status (tracking: N)",
    demoPath: "/.well-known/dnt/",
  },
  {
    slug: "dnt-policy-txt",
    name: "dnt-policy.txt",
    uri: "/.well-known/dnt-policy.txt",
    standard: "EFF DNT Policy",
    standardUrl: "https://www.eff.org/dnt-policy",
    registrar: "iana",
    ianaStatus: "permanent",
    category: "privacy",
    summary: "Plain-text DNT compliance commitment file checked by EFF Privacy Badger.",
    fetchedBy: "EFF Privacy Badger and privacy scanners checking if a third-party domain commits to EFF's DNT policy.",
    expectedContentType: "text/plain; charset=utf-8",
    redirectsAllowed: "avoid",
    what:
      "A plain-text file containing the verbatim text of the EFF Do Not Track Policy that the domain operator agrees to follow.",
    why:
      "W3C's DNT header never got universal agreement on what 'do not track' legally required. EFF published a concrete policy text and taught Privacy Badger to stop blocking third-party domains that host the exact policy hash at /.well-known/dnt-policy.txt.",
    how: [
      "Download the official EFF DNT policy text from eff.org/files/dnt-policy.txt.",
      "Serve the exact unmodified file at /.well-known/dnt-policy.txt as text/plain; charset=utf-8.",
      "Privacy Badger hashes the file against known EFF policy versions to verify the commitment.",
    ],
    gotchas: [
      "Privacy Badger matches the file by cryptographic hash. Editing even whitespace invalidates the match.",
    ],
    caveats: [
      "Abridged sample text only; this host does not serve third-party tracking scripts.",
    ],
    related: ["dnt", "gpc-json"],
    demoKind: "demo",
    demoLabel: "Abridged policy format sample",
  },
  {
    slug: "private-token-issuer-directory",
    name: "private-token-issuer-directory (Privacy Pass)",
    uri: "/.well-known/private-token-issuer-directory",
    standard: "RFC 9578",
    standardUrl: RFC(9578),
    registrar: "iana",
    ianaStatus: "permanent",
    category: "privacy",
    summary: "Publishes Privacy Pass / Private Access Token issuer keys used to replace CAPTCHAs without tracking users.",
    fetchedBy: "Safari/iOS (Apple Private Access Tokens), Chrome, Cloudflare, and Fastly origins validating anonymous attestation tokens.",
    expectedContentType: "application/private-token-issuer-directory",
    redirectsAllowed: "avoid",
    what:
      "A JSON directory listing an issuer's token request endpoint (issuer-request-uri) and its active public signing keys (token-keys) with token types and validity timestamps.",
    why:
      "Origins want to tell legitimate devices from bots without forcing humans through CAPTCHAs or sharing cross-site tracking cookies. Privacy Pass uses blind RSA signatures so an attester can vouch for a device while the origin verifies tokens using this directory without learning who the user is.",
    how: [
      "An origin challenges a client with WWW-Authenticate: PrivateToken and names a trusted token issuer.",
      "Both the client and origin fetch https://<issuer>/.well-known/private-token-issuer-directory.",
      "The client requests a blinded token from issuer-request-uri and redeems the unblinded token at the origin, which checks it against token-keys.",
    ],
    gotchas: [
      "RFC 9578 Section 4 mandates the exact Content-Type: application/private-token-issuer-directory.",
      "token-type 2 indicates Blind RSA (2048-bit), with token-key encoded as base64url SubjectPublicKeyInfo (SPKI).",
    ],
    caveats: [
      "Example directory with a placeholder token-key; no Privacy Pass issuer runs on this host.",
    ],
    related: ["ohttp-gateway", "http-message-signatures-directory"],
    demoKind: "demo",
    demoLabel: "RFC 9578 sample with strict media type",
  },
  {
    slug: "ohttp-gateway",
    name: "ohttp-gateway (Oblivious HTTP)",
    uri: "/.well-known/ohttp-gateway",
    standard: "RFC 9540 / RFC 9458",
    standardUrl: RFC(9540),
    registrar: "iana",
    ianaStatus: "permanent",
    category: "privacy",
    summary: "Publishes binary HPKE public keys so Oblivious HTTP clients can encrypt requests before sending them through a relay.",
    fetchedBy: "Apple Private Relay / Safari Safe Browsing, Firefox OHTTP telemetry, and DNS-over-OHTTP clients.",
    expectedContentType: "application/ohttp-keys",
    redirectsAllowed: "avoid",
    what:
      "A compact binary KeyConfigList (RFC 9458 Section 3.2) encoding a key ID, HPKE KEM algorithm (such as X25519), raw public key bytes, and supported KDF/AEAD cipher suites.",
    why:
      "Oblivious HTTP splits identity from content: an OHTTP relay sees the client's IP address but cannot read the encrypted HTTP payload, while the OHTTP gateway decrypts the request using its private HPKE key without ever seeing the client's IP.",
    how: [
      "Clients fetch /.well-known/ohttp-gateway and check for Content-Type: application/ohttp-keys.",
      "The client parses the 2-byte length-prefixed KeyConfig entries and picks a supported KEM/KDF/AEAD suite.",
      "It encrypts its inner Binary HTTP (RFC 9292) request with HPKE and POSTs the ciphertext to an OHTTP relay.",
    ],
    gotchas: [
      "The response is raw binary (application/ohttp-keys), not JSON or PEM. Serving text or corrupting bytes with UTF-8 re-encoding breaks parsing.",
      "Key rotation requires publishing both the old and new KeyConfigs in the same KeyConfigList during the overlap window.",
    ],
    caveats: [
      "Returns a structurally valid 47-byte RFC 9458 KeyConfigList using the RFC Appendix A test public key; no OHTTP gateway runs here.",
    ],
    related: ["private-token-issuer-directory", "dns-query"],
    demoKind: "demo",
    demoLabel: "Valid 47-byte binary application/ohttp-keys payload",
  },
];
