/**
 * Plain-English explanations and real-world deployment examples for IANA and
 * de-facto registry entries.
 *
 * Keys in `WILD` match the first path segment after `/.well-known/` (for
 * example `gpc.json`, `tdmrep.json`, `security.txt`, `matrix`).
 */

export const EXPLAIN: Record<string, string> = {
  amphtml:
    "AMP caches (Google, Cloudflare, and others) check this URL during update-cache pings to invalidate cached AMP copies when an origin page changes.",
  appspecific:
    "Reverse-DNS namespace under /.well-known/appspecific/ so applications can publish config files like com.chrome.devtools.json without colliding with other apps.",
  ashrae:
    "Entry point for BACnet/WS building-automation services defined by ASHRAE.",
  bluejetty:
    "Service discovery metadata registered by PopUp Space Systems LLC for BlueJetty AI services.",
  "broadband-labels":
    "Machine-readable ISP consumer disclosure labels (price, download/upload speeds, latency, data caps) formatted for FCC broadband nutrition label tooling.",
  brski:
    "Bootstrapping Remote Secure Key Infrastructure (RFC 8995). Lets a new device discover a registrar over HTTPS and enroll for a client certificate without a pre-shared secret.",
  cdmi:
    "SNIA Cloud Data Management Interface (CDMI) capability discovery endpoint.",
  cmp:
    "Certificate Management Protocol (RFC 9482 / RFC 9811) endpoints exposed by a CA for automated certificate enrollment and renewal.",
  coap:
    "Discovery resource for CoAP (Constrained Application Protocol) services running over TCP or TLS rather than UDP.",
  "coap-eap":
    "Endpoints for EAP-based authentication over CoAP (RFC 9820), used to onboard constrained IoT devices.",
  core:
    "CoRE Link Format discovery endpoint (RFC 6690). CoAP and IoT devices answer GET /.well-known/core with an application/link-format list of hosted resources.",
  "csaf-aggregator":
    "Metadata published by CSAF (Common Security Advisory Framework) aggregators listing which vendor CSAF advisory feeds they mirror.",
  csipaus:
    "Common Smart Inverter Profile for Australia (SA TS 5573:2025). Solar and battery inverters expose grid-control capabilities at this path.",
  "cyclic-trigger":
    "Standardized HTTP endpoint for periodic cron-style service triggers registered by the SmartStandards Community.",
  dots:
    "DDoS Open Threat Signaling (RFC 9132). A DOTS gateway publishes its signal channel configuration here so clients can request DDoS mitigation.",
  "easy-proxy":
    "ByteDance G3 easy-proxy discovery endpoint announcing proxy configuration for a domain.",
  ecips:
    "Ethereum Classic Improvement Proposal (ECIP) URI resource metadata.",
  edhoc:
    "Ephemeral Diffie-Hellman Over COSE (RFC 9528). Lightweight authenticated key exchange endpoint for constrained devices.",
  "enterprise-network-security":
    "ETSI TS 103 523-5 network-security enrollment endpoint for enterprise smart appliances.",
  "enterprise-transport-security":
    "ETSI TS 103 523-3 transport-security enrollment endpoint for enterprise smart appliances.",
  genid:
    "RDF 1.1 service that mints skolemized IRIs to replace RDF blank nodes.",
  gs1resolver:
    "GS1 Digital Link resolver description file so barcode and QR scanners can discover how to resolve GTINs and other GS1 identifiers.",
  "http-opportunistic":
    "Historic (RFC 8164, retired 2021). Advertised opportunistic HTTP/2 encryption over cleartext origins.",
  "ic-domains":
    "Internet Computer custom-domain mapping file telling IC boundary nodes which canister serves a custom domain.",
  knx:
    "Discovery endpoint for KNX building-automation cloud services.",
  "looking-glass":
    "RFC 8522 Looking Glass metadata. Network operators advertise BGP and peering diagnostic endpoints here.",
  masque:
    "RFC 9298 / RFC 9484 MASQUE proxy configuration for tunneling UDP and IP over HTTP/3.",
  mud:
    "Manufacturer Usage Description (RFC 8520, obsoleted 2021). Let networks fetch manufacturer-defined access rules for IoT devices.",
  "nfv-oauth-server-configuration":
    "ETSI NFV-SEC 022 OAuth authorization server metadata for Network Functions Virtualization management.",
  ni:
    "RFC 6920 Named Information (ni://) URI resolver path mapping content hashes to retrievable HTTP resources.",
  "ohttp-gateway":
    "Oblivious HTTP (RFC 9540 / RFC 9458). Publishes a gateway's binary HPKE key configuration (application/ohttp-keys) so relays can forward encrypted requests without exposing client IPs.",
  "ojobpub.json":
    "Open Job Publication manifest (letsemploy.org) exposing structured job listings at /.well-known/ojobpub.json.",
  openbindings:
    "Discovery file for OpenBindings interface definitions on an origin.",
  openorg:
    "Open Organizational Data publishing metadata describing an institution's public datasets.",
  "private-token-issuer-directory":
    "RFC 9578 Privacy Pass / Private Access Token issuer directory (application/private-token-issuer-directory) publishing token signing keys and request URIs.",
  "probing.txt":
    "RFC 9511 Attribution of Internet Probes. Plain-text contact and description file hosted by network scanners so defenders can tell who is probing their infrastructure.",
  pvd:
    "RFC 8801 Provisioning Domains. Exposes additional IPv6 network provisioning metadata over HTTPS.",
  rd:
    "RFC 9176 CoRE Resource Directory. Entry point for constrained IoT nodes to register and discover resources in a CoRE network.",
  "reload-config":
    "RFC 6940 RELOAD peer-to-peer overlay configuration file used by peers joining an overlay.",
  "repute-template":
    "RFC 7072 Reputation Services query template describing how to query a reputation provider.",
  "ssf-configuration":
    "OpenID Shared Signals Framework metadata for CAEP and RISC security event streams.",
  sshfp:
    "Publishes SSH host-key fingerprints over HTTPS as an alternative to DNS SSHFP records.",
  "stun-key":
    "RFC 7635 key distribution endpoint for third-party STUN/TURN relay authentication.",
  tea:
    "ECMA TC54 Transparency Exchange API discovery document pointing supply-chain tools to SBOM, VEX, and provenance endpoints.",
  thread:
    "Thread Group mesh network configuration endpoint for IoT devices.",
  time:
    "HTTP Time Protocol (Poul-Henning Kamp). Minimal uncached endpoint whose HTTP Date header lets clients sync clocks when NTP is blocked.",
  timezone:
    "RFC 7808 TZDIST timezone data distribution service discovery.",
  tpcd:
    "Chrome Third-Party Cookie Deprecation grace-period opt-out path, deprecated in 2026.",
  "traffic-advice":
    "Chrome Private Prefetch Proxy rules served as application/trafficadvice+json telling the proxy whether and at what fraction it may prefetch pages.",
  ucp:
    "Universal Commerce Protocol merchant profile declaring commerce capabilities, transport endpoints (REST, MCP, A2A), and signing keys.",
  "vacation-rental.json":
    "Machine-readable vacation rental property and availability metadata registered under the Vacation Rental Protocol.",
  "webhook-authorized-senders.json":
    "Intempus manifest listing authorized webhook senders and verification material.",
  wot:
    "W3C Web of Things Discovery endpoint exposing a Thing Description or Thing Directory.",
  xregistry:
    "CNCF xRegistry Core v1 discovery endpoint locating schema, message, and endpoint registries.",
};

export interface WildExample {
  label: string;
  url: string;
}

/**
 * Notable live deployments and reference URLs.
 */
export const WILD: Record<string, WildExample[]> = {
  "security.txt": [
    { label: "GitHub", url: "https://github.com/.well-known/security.txt" },
    { label: "Google", url: "https://www.google.com/.well-known/security.txt" },
    { label: "Cloudflare", url: "https://www.cloudflare.com/.well-known/security.txt" },
  ],
  webfinger: [
    {
      label: "Mastodon (mastodon.social)",
      url: "https://mastodon.social/.well-known/webfinger?resource=acct:Gargron@mastodon.social",
    },
  ],
  nodeinfo: [
    { label: "mastodon.social", url: "https://mastodon.social/.well-known/nodeinfo" },
    { label: "hachyderm.io", url: "https://hachyderm.io/.well-known/nodeinfo" },
  ],
  "host-meta": [
    { label: "Mastodon (mastodon.social)", url: "https://mastodon.social/.well-known/host-meta" },
  ],
  "openid-configuration": [
    { label: "Google", url: "https://accounts.google.com/.well-known/openid-configuration" },
    { label: "Apple", url: "https://appleid.apple.com/.well-known/openid-configuration" },
  ],
  "jwks.json": [
    { label: "Google OAuth2 certs", url: "https://www.googleapis.com/oauth2/v3/certs" },
  ],
  "change-password": [
    { label: "GitHub", url: "https://github.com/.well-known/change-password" },
  ],
  "mta-sts.txt": [
    { label: "Google (gmail.com)", url: "https://mta-sts.gmail.com/.well-known/mta-sts.txt" },
    { label: "Cloudflare", url: "https://mta-sts.cloudflare.com/.well-known/mta-sts.txt" },
  ],
  matrix: [
    { label: "matrix.org", url: "https://matrix.org/.well-known/matrix/client" },
  ],
  "dns-query": [
    { label: "Cloudflare DoH", url: "https://cloudflare-dns.com/dns-query" },
  ],
  "apple-app-site-association": [
    { label: "Apple", url: "https://www.apple.com/.well-known/apple-app-site-association" },
    { label: "GitHub", url: "https://github.com/.well-known/apple-app-site-association" },
  ],
  "assetlinks.json": [
    { label: "GitHub", url: "https://github.com/.well-known/assetlinks.json" },
  ],
  "gpc.json": [
    { label: "Global Privacy Control spec", url: "https://globalprivacycontrol.org/" },
  ],
  "tdmrep.json": [
    {
      label: "W3C TDMRep CG Final Report",
      url: "https://www.w3.org/community/reports/tdmrep/CG-FINAL-tdmrep-20240702/",
    },
  ],
  "traffic-advice": [
    { label: "Google", url: "https://www.google.com/.well-known/traffic-advice" },
  ],
  "web-identity": [
    { label: "Google Accounts (FedCM)", url: "https://accounts.google.com/.well-known/web-identity" },
  ],
  "atproto-did": [
    { label: "Bluesky (bsky.app)", url: "https://bsky.app/.well-known/atproto-did" },
  ],
  "http-message-signatures-directory": [
    {
      label: "IETF Web Bot Auth draft",
      url: "https://datatracker.ietf.org/doc/draft-meunier-http-message-signatures-directory/",
    },
  ],
  "private-token-issuer-directory": [
    {
      label: "Cloudflare Privacy Pass issuer",
      url: "https://demo-pat.issuer.cloudflare.com/.well-known/private-token-issuer-directory",
    },
  ],
  lnurlp: [
    { label: "Lightning Address spec", url: "https://www.lightningaddress.com/" },
  ],
};
