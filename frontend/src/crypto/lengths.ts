/** FIPS 203 / FIPS 204 / RFC 7748 sizes. The API rejects anything else. */

export const LENGTHS = {
  mlkemPublic: 1184,
  mlkemSecret: 2400,
  mlkemCiphertext: 1088,
  x25519: 32,
  mldsaPublic: 1952,
  mldsaSecret: 4032,
  mldsaSignature: 3309,
  aesKey: 32,
  aesNonce: 12,
  sha256: 32,
  gcmTag: 16,
  wrappedFileKey: 48,
  kdfSalt: 16,
} as const;

export const MAX_CIPHERTEXT_BYTES = 52_428_800;
export const MAX_PLAINTEXT_BYTES = MAX_CIPHERTEXT_BYTES - LENGTHS.gcmTag;

export const SIGN_MAGIC = "COFFER1";
