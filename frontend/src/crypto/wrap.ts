import { aesGcmDecrypt, aesGcmEncrypt, hkdfSha256, sha256 } from "./aes";
import { concat, randomBytes, utf8 } from "./bytes";
import { LENGTHS } from "./lengths";
import { x25519 } from "@noble/curves/ed25519.js";

import { mlkemDecapsulate, mlkemEncapsulate, x25519SharedSecret } from "./primitives";

export type WrapMaterial = {
  recipientId: string;
  mlkemCiphertext: Uint8Array;
  x25519EphemeralPublic: Uint8Array;
  wrapNonce: Uint8Array;
  wrappedKey: Uint8Array;
};

export type RecipientPublicKeys = {
  mlkemPublicKey: Uint8Array;
  x25519PublicKey: Uint8Array;
};

/**
 * Hybrid wrap.
 *
 * ML-KEM-768 and X25519 each contribute a shared secret. HKDF-SHA256 mixes them
 * with a salt that commits to the transcript (both ciphertexts/public keys, the
 * file id, and the recipient id). The file key is then sealed with AES-256-GCM
 * whose additional data is `fileId|recipientId`, so a wrap cannot be moved to
 * another file or another person without the tag check failing.
 *
 * This follows the requested HKDF combiner and adds transcript binding in the
 * spirit of hybrid KEMs such as X-Wing, using WebCrypto's HKDF rather than a
 * hand-rolled hash.
 */
export async function wrapFileKey(input: {
  fileKey: Uint8Array;
  fileId: string;
  recipientId: string;
  recipient: RecipientPublicKeys;
  ephemeralSecret?: Uint8Array;
}): Promise<WrapMaterial> {
  const encapsulated = mlkemEncapsulate(input.recipient.mlkemPublicKey);
  const ephemeralSecret = input.ephemeralSecret ?? randomBytes(LENGTHS.x25519);
  const ephemeralPublic = x25519.getPublicKey(ephemeralSecret);
  const classical = x25519SharedSecret(ephemeralSecret, input.recipient.x25519PublicKey);
  const wrapKey = await deriveWrapKey({
    mlkemShared: encapsulated.sharedSecret,
    x25519Shared: classical,
    mlkemCiphertext: encapsulated.cipherText,
    ephemeralPublic,
    recipient: input.recipient,
    fileId: input.fileId,
    recipientId: input.recipientId,
  });
  const wrapNonce = randomBytes(LENGTHS.aesNonce);
  const wrappedKey = await aesGcmEncrypt(wrapKey, input.fileKey, wrapNonce, aad(input.fileId, input.recipientId));
  return {
    recipientId: input.recipientId,
    mlkemCiphertext: encapsulated.cipherText,
    x25519EphemeralPublic: ephemeralPublic,
    wrapNonce,
    wrappedKey,
  };
}

export async function unwrapFileKey(input: {
  wrap: WrapMaterial;
  fileId: string;
  mlkemSecret: Uint8Array;
  x25519Secret: Uint8Array;
  recipient: RecipientPublicKeys;
}): Promise<Uint8Array> {
  const mlkemShared = mlkemDecapsulate(input.wrap.mlkemCiphertext, input.mlkemSecret);
  const classical = x25519SharedSecret(input.x25519Secret, input.wrap.x25519EphemeralPublic);
  const wrapKey = await deriveWrapKey({
    mlkemShared,
    x25519Shared: classical,
    mlkemCiphertext: input.wrap.mlkemCiphertext,
    ephemeralPublic: input.wrap.x25519EphemeralPublic,
    recipient: input.recipient,
    fileId: input.fileId,
    recipientId: input.wrap.recipientId,
  });
  return aesGcmDecrypt(wrapKey, input.wrap.wrappedKey, input.wrap.wrapNonce, aad(input.fileId, input.wrap.recipientId));
}

async function deriveWrapKey(input: {
  mlkemShared: Uint8Array;
  x25519Shared: Uint8Array;
  mlkemCiphertext: Uint8Array;
  ephemeralPublic: Uint8Array;
  recipient: RecipientPublicKeys;
  fileId: string;
  recipientId: string;
}): Promise<Uint8Array> {
  const transcript = concat([
    utf8("coffer-wrap-transcript-v1"),
    input.mlkemCiphertext,
    input.ephemeralPublic,
    input.recipient.x25519PublicKey,
    input.recipient.mlkemPublicKey,
    utf8(input.fileId),
    utf8(input.recipientId),
  ]);
  const salt = await sha256(transcript);
  return hkdfSha256(concat([input.mlkemShared, input.x25519Shared]), "coffer-wrap-v1", salt);
}

function aad(fileId: string, recipientId: string): Uint8Array {
  return utf8(`${fileId}|${recipientId}`);
}
