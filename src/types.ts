// ─── Basic Encryption ────────────────────────────────────────────────────────

export type EncryptionInput = {
  plainText: string;
  password: string;
};

export type DecryptionInput = {
  encryptedText: string;
  password: string;
};

// ─── ECDH Key Exchange ────────────────────────────────────────────────────────

/**
 * Optional password to mix into key derivation for an extra security layer.
 */
export type DHKeyExchangeInput = {
  password?: string;
};

/**
 * privateKey : JWK JSON string  (safe for sessionStorage / in-memory)
 * publicKey  : hex-encoded uncompressed P-256 point  (130 hex chars)
 *              → exchange this over the network with the other party
 */
export type DHKeyPair = {
  privateKey: string;
  publicKey: string;
};

export type DHSharedSecretInput = {
  /** JWK JSON string returned by generateDHKeyPair */
  privateKey: string;
  /** hex-encoded uncompressed P-256 point received from the other party */
  otherPublicKey: string;
  /** optional additional password for extra entropy */
  password?: string;
};

// ─── DH Encryption ───────────────────────────────────────────────────────────

export type DHEncryptionInput = {
  plainText: string;
  /** hex string returned by computeSharedSecret */
  sharedSecret: string;
};

export type DHDecryptionInput = {
  encryptedText: string;
  /** hex string returned by computeSharedSecret */
  sharedSecret: string;
};
