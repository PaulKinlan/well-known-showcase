/**
 * Isolate-scoped Ed25519 keypair generated lazily on first request.
 *
 * One keypair powers five cryptographic endpoints on this host:
 *  - /.well-known/jwks.json                           (RFC 7517 JWK Set)
 *  - /.well-known/did.json                            (did:web verification method)
 *  - /.well-known/did-configuration.json              (signed DIF domain-linkage JWT)
 *  - /.well-known/http-message-signatures-directory   (Web Bot Auth directory + RFC 9421 self-signature)
 *  - /.well-known/openid-federation                   (signed Entity Statement JWT)
 *
 * The private key never leaves the isolate. Only the public JWK is published.
 */

export interface DemoKeys {
  publicJwk: JsonWebKey;
  /** RFC 7638 JWK SHA-256 thumbprint (base64url) */
  thumbprint: string;
  /** Sign a UTF-8 string and return raw Ed25519 signature bytes */
  signBytes: (input: string) => Promise<Uint8Array>;
  /** Sign a UTF-8 string (JWT signing input) and return base64url signature */
  sign: (input: string) => Promise<string>;
  kid: string;
}

/** did:web identifier for a host, computed per request so custom domains work. */
export function didForHost(host: string): string {
  return `did:web:${host}`;
}

export function b64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export function b64url(bytes: Uint8Array): string {
  return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlJson(value: unknown): string {
  return b64url(new TextEncoder().encode(JSON.stringify(value)));
}

export async function createDemoKeys(): Promise<DemoKeys> {
  const kid = "well-known-showcase-demo-1";
  const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ]) as CryptoKeyPair;
  const exported = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  if (exported instanceof ArrayBuffer) {
    throw new Error("Expected JWK export for Ed25519 public key");
  }
  const publicJwk = {
    kty: exported.kty,
    crv: exported.crv,
    x: exported.x,
    use: "sig",
    alg: "EdDSA",
    kid,
  } as JsonWebKey;

  // RFC 7638 thumbprint over lexicographically ordered required OKP members.
  const thumbInput = { crv: publicJwk.crv, kty: publicJwk.kty, x: publicJwk.x };
  const thumbBytes = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(JSON.stringify(thumbInput)),
  );
  const thumbprint = b64url(new Uint8Array(thumbBytes));

  async function signBytes(input: string): Promise<Uint8Array> {
    const sig = await crypto.subtle.sign(
      { name: "Ed25519" },
      keyPair.privateKey,
      new TextEncoder().encode(input),
    );
    return new Uint8Array(sig);
  }

  return {
    publicJwk,
    thumbprint,
    kid,
    signBytes,
    async sign(input: string): Promise<string> {
      return b64url(await signBytes(input));
    },
  };
}

export function signJwt(
  keys: DemoKeys,
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
): Promise<string> {
  const signingInput = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  return keys.sign(signingInput).then((sig) => `${signingInput}.${sig}`);
}
