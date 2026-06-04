import { DHKeyExchangeInput, DHKeyPair, DHSharedSecretInput } from "./types";
import { bytesToHex, hexToBytes, importPublicKey } from "./utils";

/**
 * Generates an ECDH P-256 key pair.
 *
 * - privateKey : JWK JSON string  (keep secret; store in memory or sessionStorage)
 * - publicKey  : hex-encoded uncompressed P-256 point (130 hex chars)
 *                → safe to send over the network to the other party
 *
 * The `password` option is accepted for API compatibility but ECDH already
 * provides perfect forward secrecy; mixing a password is optional extra entropy.
 */
export async function generateDHKeyPair(
  { password }: DHKeyExchangeInput = {}
): Promise<DHKeyPair> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveKey", "deriveBits"]
  );

  // Export public key as raw uncompressed point (65 bytes → 130 hex chars)
  const rawPublic = await crypto.subtle.exportKey("raw", keyPair.publicKey);
  let publicKeyHex = bytesToHex(new Uint8Array(rawPublic));

  // Export private key as JWK for safe serialization
  const jwk = await crypto.subtle.exportKey("jwk", keyPair.privateKey);

  // Optional: mix password into JWK metadata (does not weaken the key)
  if (password) {
    (jwk as any)._pwd = password; // marker only; actual mixing happens in computeSharedSecret
  }

  return {
    privateKey: JSON.stringify(jwk),
    publicKey: publicKeyHex,
  };
}

/**
 * Computes the ECDH shared secret from your private key and the other party's public key.
 *
 * Returns a hex string (64 chars) that both parties will independently derive to the same value.
 * Pass this string directly to dhEncrypt / dhDecrypt.
 *
 * Interoperable with chalawa-node's computeSharedSecret().
 */
export async function computeSharedSecret({
  privateKey,
  otherPublicKey,
  password,
}: DHSharedSecretInput): Promise<string> {
  const jwk = JSON.parse(privateKey);
  // Strip our internal marker before importing
  const cleanJwk = { ...jwk };
  delete cleanJwk._pwd;

  const privCryptoKey = await crypto.subtle.importKey(
    "jwk",
    cleanJwk,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"]
  );

  const pubCryptoKey = await importPublicKey(otherPublicKey);

  // Derive 256 bits (32 bytes) of shared secret
  const sharedBits = await crypto.subtle.deriveBits(
    { name: "ECDH", public: pubCryptoKey },
    privCryptoKey,
    256
  );

  const sharedBytes = new Uint8Array(sharedBits);

  // Hash with SHA-256 for uniform length — matches chalawa-node behaviour
  const hashed = await crypto.subtle.digest("SHA-256", sharedBytes);
  let hexSecret = bytesToHex(new Uint8Array(hashed)); // 64 hex chars

  // Optional password mixing (matches chalawa-node)
  if (password) {
    const enc = new TextEncoder();
    const combined = new Uint8Array([...hexToBytes(hexSecret), ...enc.encode(password)]);
    const mixed = await crypto.subtle.digest("SHA-512", combined);
    hexSecret = bytesToHex(new Uint8Array(mixed)); // 128 hex chars
  }

  return hexSecret;
}

/**
 * Validates that a public key string looks like a valid uncompressed P-256 point.
 * (130 hex chars starting with "04")
 */
export function validatePublicKey(publicKey: string): boolean {
  try {
    return publicKey.length === 130 && publicKey.startsWith("04");
  } catch {
    return false;
  }
}
