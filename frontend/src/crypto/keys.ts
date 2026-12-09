import { aesGcmDecrypt, aesGcmEncrypt, sha256 } from "./aes";
import { base64UrlToBytes, bytesToBase64Url, concat, equalBytes, randomBytes, utf8 } from "./bytes";
import { LENGTHS } from "./lengths";
import {
  generateMlkem,
  generateMldsa,
  generateX25519,
  type KeyPair,
} from "./primitives";

export type IdentityKeys = {
  mlkem: KeyPair;
  x25519: KeyPair;
  mldsa: KeyPair;
};

export type PublishedKeys = {
  mlkemPublicKey: Uint8Array;
  x25519PublicKey: Uint8Array;
  mldsaPublicKey: Uint8Array;
};

type PrivateBundle = {
  v: 1;
  mlkemPublic: string;
  mlkemSecret: string;
  x25519Public: string;
  x25519Secret: string;
  mldsaPublic: string;
  mldsaSecret: string;
};

export function generateIdentity(): IdentityKeys {
  return {
    mlkem: generateMlkem(),
    x25519: generateX25519(),
    mldsa: generateMldsa(),
  };
}

export function publishedKeys(keys: IdentityKeys): PublishedKeys {
  return {
    mlkemPublicKey: keys.mlkem.publicKey,
    x25519PublicKey: keys.x25519.publicKey,
    mldsaPublicKey: keys.mldsa.publicKey,
  };
}

export function keysMatchAccount(keys: IdentityKeys, account: PublishedKeys): boolean {
  return (
    equalBytes(keys.mlkem.publicKey, account.mlkemPublicKey) &&
    equalBytes(keys.x25519.publicKey, account.x25519PublicKey) &&
    equalBytes(keys.mldsa.publicKey, account.mldsaPublicKey)
  );
}

export async function encryptPrivateKeys(
  keys: IdentityKeys,
  kek: Uint8Array,
  email: string,
): Promise<Uint8Array> {
  const bundle: PrivateBundle = {
    v: 1,
    mlkemPublic: bytesToBase64Url(keys.mlkem.publicKey),
    mlkemSecret: bytesToBase64Url(keys.mlkem.secretKey),
    x25519Public: bytesToBase64Url(keys.x25519.publicKey),
    x25519Secret: bytesToBase64Url(keys.x25519.secretKey),
    mldsaPublic: bytesToBase64Url(keys.mldsa.publicKey),
    mldsaSecret: bytesToBase64Url(keys.mldsa.secretKey),
  };
  const nonce = randomBytes(LENGTHS.aesNonce);
  const ciphertext = await aesGcmEncrypt(kek, utf8(JSON.stringify(bundle)), nonce, utf8(email));
  const out = new Uint8Array(nonce.length + ciphertext.length);
  out.set(nonce, 0);
  out.set(ciphertext, nonce.length);
  return out;
}

export async function decryptPrivateKeys(
  blob: Uint8Array,
  kek: Uint8Array,
  email: string,
): Promise<IdentityKeys> {
  if (blob.length < LENGTHS.aesNonce + LENGTHS.gcmTag) {
    throw new Error("The sealed key bundle is truncated.");
  }
  const nonce = blob.subarray(0, LENGTHS.aesNonce);
  const ciphertext = blob.subarray(LENGTHS.aesNonce);
  const plaintext = await aesGcmDecrypt(kek, ciphertext, nonce, utf8(email));
  const parsed = JSON.parse(new TextDecoder().decode(plaintext)) as Partial<PrivateBundle>;
  if (parsed.v !== 1 || !parsed.mlkemSecret || !parsed.x25519Secret || !parsed.mldsaSecret) {
    throw new Error("The sealed key bundle is not a Coffer key package.");
  }
  const keys: IdentityKeys = {
    mlkem: {
      publicKey: base64UrlToBytes(required(parsed.mlkemPublic)),
      secretKey: base64UrlToBytes(parsed.mlkemSecret),
    },
    x25519: {
      publicKey: base64UrlToBytes(required(parsed.x25519Public)),
      secretKey: base64UrlToBytes(parsed.x25519Secret),
    },
    mldsa: {
      publicKey: base64UrlToBytes(required(parsed.mldsaPublic)),
      secretKey: base64UrlToBytes(parsed.mldsaSecret),
    },
  };
  assertLengths(keys);
  return keys;
}

function required(value: string | undefined): string {
  if (!value) throw new Error("The sealed key bundle is missing a public key.");
  return value;
}

function assertLengths(keys: IdentityKeys): void {
  const pairs: Array<[Uint8Array, number, string]> = [
    [keys.mlkem.publicKey, LENGTHS.mlkemPublic, "ML-KEM public"],
    [keys.mlkem.secretKey, LENGTHS.mlkemSecret, "ML-KEM secret"],
    [keys.x25519.publicKey, LENGTHS.x25519, "X25519 public"],
    [keys.x25519.secretKey, LENGTHS.x25519, "X25519 secret"],
    [keys.mldsa.publicKey, LENGTHS.mldsaPublic, "ML-DSA public"],
    [keys.mldsa.secretKey, LENGTHS.mldsaSecret, "ML-DSA secret"],
  ];
  for (const [bytes, length, label] of pairs) {
    if (bytes.length !== length) {
      throw new Error(`${label} key has length ${bytes.length}, expected ${length}.`);
    }
  }
}

export async function signingFingerprint(publicKey: Uint8Array): Promise<string> {
  return formatFingerprint(await sha256(publicKey));
}

export async function identityFingerprint(keys: IdentityKeys): Promise<string> {
  const digest = await sha256(concat([keys.mlkem.publicKey, keys.x25519.publicKey, keys.mldsa.publicKey]));
  return formatFingerprint(digest);
}

function formatFingerprint(digest: Uint8Array): string {
  const hex = [...digest.subarray(0, 16)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return hex.toUpperCase().match(/.{4}/g)?.join("-") ?? hex.toUpperCase();
}
