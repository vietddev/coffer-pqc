import { copyBytes } from "./bytes";
import { LENGTHS } from "./lengths";

async function importAes(key: Uint8Array, usage: "encrypt" | "decrypt"): Promise<CryptoKey> {
  if (key.length !== LENGTHS.aesKey) {
    throw new Error("AES-256 key must be 32 bytes.");
  }
  return crypto.subtle.importKey("raw", copyBytes(key), "AES-GCM", false, [usage]);
}

function params(nonce: Uint8Array, aad?: Uint8Array): AesGcmParams {
  if (nonce.length !== LENGTHS.aesNonce) {
    throw new Error("AES-GCM nonce must be 12 bytes.");
  }
  const algorithm: AesGcmParams = { name: "AES-GCM", iv: copyBytes(nonce) };
  if (aad) algorithm.additionalData = copyBytes(aad);
  return algorithm;
}

export async function aesGcmEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  nonce: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const cryptoKey = await importAes(key, "encrypt");
  const ciphertext = await crypto.subtle.encrypt(params(nonce, aad), cryptoKey, copyBytes(plaintext));
  return new Uint8Array(ciphertext);
}

export async function aesGcmDecrypt(
  key: Uint8Array,
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const cryptoKey = await importAes(key, "decrypt");
  try {
    const plaintext = await crypto.subtle.decrypt(params(nonce, aad), cryptoKey, copyBytes(ciphertext));
    return new Uint8Array(plaintext);
  } catch {
    throw new Error("Decryption failed. The ciphertext was modified, or this key does not open it.");
  }
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", copyBytes(data));
  return new Uint8Array(digest);
}

export async function hkdfSha256(
  ikm: Uint8Array,
  info: string,
  salt: Uint8Array,
  length = 32,
): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", copyBytes(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: copyBytes(salt),
      info: new TextEncoder().encode(info),
    },
    key,
    length * 8,
  );
  return new Uint8Array(bits);
}
