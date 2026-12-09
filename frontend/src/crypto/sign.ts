import { concat, utf8 } from "./bytes";
import { LENGTHS, SIGN_MAGIC } from "./lengths";
import { mldsaSign, mldsaVerify } from "./primitives";
import type { WrapMaterial } from "./wrap";

export type SignInput = {
  signerPublicKey: Uint8Array;
  ownerId: string;
  fileId: string;
  filename: string;
  contentType: string;
  plaintextSize: number;
  ciphertextSize: number;
  ciphertextSha256: Uint8Array;
  iv: Uint8Array;
  wraps: WrapMaterial[];
};

export type SignatureCheck = {
  valid: boolean;
  keyMatchesAccount: boolean;
  reason?: string;
};

/**
 * Canonical bytes covered by the ML-DSA-65 signature.
 *
 * Wraps are sorted by recipient id so two browsers produce the same message.
 * The signer public key is inside the message, so verification can use the key
 * that was actually signed and then compare it with the account's current key.
 */
export function canonicalSignBytes(input: SignInput): Uint8Array {
  assertSignInput(input);
  const wraps = [...input.wraps].sort((left, right) => left.recipientId.localeCompare(right.recipientId));
  const parts: Uint8Array[] = [
    utf8(SIGN_MAGIC),
    u8(1),
    input.signerPublicKey,
    lengthPrefixed(utf8(input.ownerId)),
    lengthPrefixed(utf8(input.fileId)),
    lengthPrefixed(utf8(input.filename)),
    lengthPrefixed(utf8(input.contentType)),
    u64(input.plaintextSize),
    u64(input.ciphertextSize),
    input.ciphertextSha256,
    input.iv,
    u32(wraps.length),
  ];
  for (const wrap of wraps) {
    parts.push(
      lengthPrefixed(utf8(wrap.recipientId)),
      wrap.mlkemCiphertext,
      wrap.x25519EphemeralPublic,
      wrap.wrapNonce,
      wrap.wrappedKey,
    );
  }
  return concat(parts);
}

export function signFile(input: SignInput, secretKey: Uint8Array): Uint8Array {
  return mldsaSign(secretKey, canonicalSignBytes(input));
}

export function verifyFile(
  input: SignInput,
  signature: Uint8Array,
  accountPublicKey: Uint8Array,
): SignatureCheck {
  try {
    assertSignInput(input);
  } catch (error) {
    return {
      valid: false,
      keyMatchesAccount: false,
      reason: error instanceof Error ? error.message : "Malformed signed data.",
    };
  }
  if (signature.length !== LENGTHS.mldsaSignature) {
    return { valid: false, keyMatchesAccount: false, reason: "Signature has the wrong length." };
  }
  const valid = mldsaVerify(input.signerPublicKey, canonicalSignBytes(input), signature);
  const keyMatchesAccount = equalPublic(input.signerPublicKey, accountPublicKey);
  if (!valid) {
    return { valid: false, keyMatchesAccount, reason: "ML-DSA-65 signature check failed." };
  }
  return { valid: true, keyMatchesAccount };
}

function assertSignInput(input: SignInput): void {
  if (input.signerPublicKey.length !== LENGTHS.mldsaPublic) {
    throw new Error("Signer public key has the wrong length.");
  }
  if (input.ciphertextSha256.length !== LENGTHS.sha256) {
    throw new Error("Ciphertext hash has the wrong length.");
  }
  if (input.iv.length !== LENGTHS.aesNonce) {
    throw new Error("File nonce has the wrong length.");
  }
  for (const wrap of input.wraps) {
    if (
      wrap.mlkemCiphertext.length !== LENGTHS.mlkemCiphertext ||
      wrap.x25519EphemeralPublic.length !== LENGTHS.x25519 ||
      wrap.wrapNonce.length !== LENGTHS.aesNonce ||
      wrap.wrappedKey.length !== LENGTHS.wrappedFileKey
    ) {
      throw new Error("A wrapped key is malformed.");
    }
  }
}

function equalPublic(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let index = 0; index < left.length; index += 1) diff |= left[index] ^ right[index];
  return diff === 0;
}

function u8(value: number): Uint8Array {
  return Uint8Array.of(value);
}

function u32(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

function u64(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error("Size is out of range.");
  }
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

function lengthPrefixed(data: Uint8Array): Uint8Array {
  if (data.length > 0xffff) throw new Error("Field is too long to sign.");
  const out = new Uint8Array(2 + data.length);
  new DataView(out.buffer).setUint16(0, data.length, false);
  out.set(data, 2);
  return out;
}
