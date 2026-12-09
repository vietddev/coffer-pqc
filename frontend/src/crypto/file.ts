import { aesGcmDecrypt, aesGcmEncrypt, sha256 } from "./aes";
import { randomBytes, utf8 } from "./bytes";
import { LENGTHS } from "./lengths";

export type SealedFile = {
  fileKey: Uint8Array;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  ciphertextSha256: Uint8Array;
};

/** Whole-file AES-256-GCM. The file id is additional data, so ciphertext cannot be swapped between records. */
export async function sealFile(plaintext: Uint8Array, fileId: string): Promise<SealedFile> {
  const fileKey = randomBytes(LENGTHS.aesKey);
  const iv = randomBytes(LENGTHS.aesNonce);
  const ciphertext = await aesGcmEncrypt(fileKey, plaintext, iv, utf8(fileId));
  return {
    fileKey,
    iv,
    ciphertext,
    ciphertextSha256: await sha256(ciphertext),
  };
}

export async function openFile(
  ciphertext: Uint8Array,
  fileKey: Uint8Array,
  iv: Uint8Array,
  fileId: string,
): Promise<Uint8Array> {
  return aesGcmDecrypt(fileKey, ciphertext, iv, utf8(fileId));
}
