import { DecryptionInput } from "./types";
import { base64ToBytes, deriveKeyFromPassword } from "./utils";

/**
 * Decrypts an AES-256-GCM payload that was produced by encrypt() or chalawa-node's encrypt().
 *
 * Expects wire format: `<ciphertext>:<iv>:<authTag>` (all base64)
 *
 * @returns Promise<any> — the original parsed JSON value
 */
export async function decrypt({ encryptedText, password }: DecryptionInput): Promise<any> {
  const parts = encryptedText.split(":");
  if (parts.length !== 3) throw new Error("Invalid encrypted text format");

  const ciphertext = base64ToBytes(parts[0]);
  const iv = base64ToBytes(parts[1]);
  const authTag = base64ToBytes(parts[2]);

  // Web Crypto decrypt expects ciphertext + authTag concatenated.
  // Use new ArrayBuffer() explicitly to get Uint8Array<ArrayBuffer> (not ArrayBufferLike)
  // so it satisfies the BufferSource constraint in TypeScript 5.x DOM types.
  const cipherWithTag = new Uint8Array(new ArrayBuffer(ciphertext.length + authTag.length));
  cipherWithTag.set(ciphertext, 0);
  cipherWithTag.set(authTag, ciphertext.length);

  const key = await deriveKeyFromPassword(password, "decrypt");

  const decryptedBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, tagLength: 128 },
    key,
    cipherWithTag
  );

  const dec = new TextDecoder();
  return JSON.parse(dec.decode(decryptedBuf));
}
