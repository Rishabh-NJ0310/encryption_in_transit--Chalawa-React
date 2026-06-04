// ─── Encoding helpers ─────────────────────────────────────────────────────────

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  if (hex.length % 2 !== 0) throw new Error("Invalid hex string length");
  const bytes = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

// ─── Key derivation ───────────────────────────────────────────────────────────

/**
 * Derives a 32-byte AES-256-GCM key from a password.
 *
 * Algorithm (mirrors the original Node.js chalawa package exactly):
 *   1. SHA-512( UTF-8(password) )  →  64-byte hash
 *   2. Hex-encode  →  128-char string
 *   3. Take first 32 chars  →  32-byte UTF-8 key material
 *   4. Import as AES-GCM key
 *
 * This guarantees cross-package interoperability.
 */
export async function deriveKeyFromPassword(
  password: string,
  usage: "encrypt" | "decrypt"
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const hashBuf = await crypto.subtle.digest("SHA-512", enc.encode(password));
  const hashHex = bytesToHex(new Uint8Array(hashBuf));
  const keyBytes = enc.encode(hashHex.substring(0, 32)); // 32 UTF-8 bytes
  return crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, [usage]);
}

/**
 * Derives a 32-byte AES-256-GCM key from a shared secret hex string.
 *
 * Algorithm (mirrors the Node.js chalawa-node package exactly):
 *   1. Decode hex string  →  raw bytes
 *   2. SHA-512( raw bytes )  →  64-byte hash
 *   3. Hex-encode  →  128-char string
 *   4. Take first 32 chars  →  32-byte UTF-8 key material
 *   5. Import as AES-GCM key
 */
export async function deriveKeyFromSharedSecret(
  sharedSecret: string,
  usage: "encrypt" | "decrypt"
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const secretBytes = hexToBytes(sharedSecret);
  const hashBuf = await crypto.subtle.digest("SHA-512", secretBytes);
  const hashHex = bytesToHex(new Uint8Array(hashBuf));
  const keyBytes = enc.encode(hashHex.substring(0, 32)); // 32 UTF-8 bytes
  return crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, [usage]);
}

/**
 * Imports a raw hex-encoded uncompressed P-256 public key as a CryptoKey.
 */
export async function importPublicKey(hexKey: string): Promise<CryptoKey> {
  const keyBytes = hexToBytes(hexKey);
  return crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "ECDH", namedCurve: "P-256" },
    true,
    []
  );
}
