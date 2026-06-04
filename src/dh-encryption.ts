import { DHEncryptionInput, DHDecryptionInput } from "./types";
import { bytesToBase64, base64ToBytes, deriveKeyFromSharedSecret } from "./utils";

/**
 * Encrypts plainText using AES-256-GCM with the ECDH shared secret.
 *
 * Wire format (colon-separated, all base64):
 *   `<ciphertext>:<iv>:<authTag>`
 *
 * Fully interoperable with chalawa-node's dhDecrypt().
 *
 * @param plainText   - the string to encrypt (JSON.stringify your objects first)
 * @param sharedSecret - hex string from computeSharedSecret()
 * @returns Promise<string> — encrypted payload
 */
export async function dhEncrypt({ plainText, sharedSecret }: DHEncryptionInput): Promise<string> {
  const enc = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKeyFromSharedSecret(sharedSecret, "encrypt");

  const cipherBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, tagLength: 128 },
    key,
    enc.encode(plainText)
  );

  const cipherBytes = new Uint8Array(cipherBuf);
  const ciphertext = cipherBytes.slice(0, cipherBytes.length - 16);
  const authTag = cipherBytes.slice(cipherBytes.length - 16);

  return `${bytesToBase64(ciphertext)}:${bytesToBase64(iv)}:${bytesToBase64(authTag)}`;
}

/**
 * Decrypts an AES-256-GCM payload produced by dhEncrypt() or chalawa-node's dhEncrypt().
 *
 * @param encryptedText - wire-format string from dhEncrypt()
 * @param sharedSecret  - hex string from computeSharedSecret()
 * @returns Promise<any> — the original parsed JSON value
 */
export async function dhDecrypt({ encryptedText, sharedSecret }: DHDecryptionInput): Promise<any> {
  const parts = encryptedText.split(":");
  if (parts.length !== 3) throw new Error("Invalid encrypted text format");

  const ciphertext = base64ToBytes(parts[0]);
  const iv = base64ToBytes(parts[1]);
  const authTag = base64ToBytes(parts[2]);

  // Web Crypto expects ciphertext + authTag concatenated.
  // Explicit new ArrayBuffer() gives Uint8Array<ArrayBuffer> satisfying BufferSource in TS 5.x.
  const cipherWithTag = new Uint8Array(new ArrayBuffer(ciphertext.length + authTag.length));
  cipherWithTag.set(ciphertext, 0);
  cipherWithTag.set(authTag, ciphertext.length);

  const key = await deriveKeyFromSharedSecret(sharedSecret, "decrypt");

  const decryptedBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, tagLength: 128 },
    key,
    cipherWithTag
  );

  const dec = new TextDecoder();
  return JSON.parse(dec.decode(decryptedBuf));
}
