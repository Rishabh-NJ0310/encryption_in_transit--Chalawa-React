import { EncryptionInput } from "./types";
import { bytesToBase64, deriveKeyFromPassword } from "./utils";

/**
 * Encrypts plainText using AES-256-GCM with a password-derived key.
 *
 * Wire format (colon-separated, all base64):
 *   `<ciphertext>:<iv>:<authTag>`
 *
 * Fully interoperable with chalawa-node's decrypt() when the same password is used.
 *
 * @returns Promise<string> — encrypted payload
 */
export async function encrypt({ plainText, password }: EncryptionInput): Promise<string> {
  const enc = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveKeyFromPassword(password, "encrypt");

  // Web Crypto AES-GCM returns ciphertext + authTag concatenated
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
