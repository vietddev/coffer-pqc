import { argon2id } from "hash-wasm";

import { hkdfSha256 } from "./aes";

/**
 * Keep this in sync with DEFAULT_KDF_PARAMS in backend/app/kdf.py.
 * OWASP's 2024 Argon2id floor is 19 MiB and 2 iterations at parallelism 1.
 */
export const PRODUCTION_KDF: KdfParams = {
  algorithm: "argon2id",
  memoryKib: 19456,
  iterations: 2,
  parallelism: 1,
  hashLength: 32,
};

export type KdfParams = {
  algorithm: "argon2id";
  memoryKib: number;
  iterations: number;
  parallelism: number;
  hashLength: number;
};

export type ApiKdfParams = {
  algorithm: string;
  memory_kib: number;
  iterations: number;
  parallelism: number;
  hash_length: number;
};

export function kdfFromApi(raw: ApiKdfParams): KdfParams {
  if (raw.algorithm !== "argon2id") {
    throw new Error("Unsupported key derivation.");
  }
  const params: KdfParams = {
    algorithm: "argon2id",
    memoryKib: raw.memory_kib,
    iterations: raw.iterations,
    parallelism: raw.parallelism,
    hashLength: raw.hash_length,
  };
  assertKdfFloor(params);
  return params;
}

/** Refuse a downgrade. A hostile server must not be able to weaken the password KDF. */
export function assertKdfFloor(params: KdfParams): void {
  if (
    params.memoryKib < PRODUCTION_KDF.memoryKib ||
    params.iterations < PRODUCTION_KDF.iterations ||
    params.parallelism < 1 ||
    params.hashLength !== 32
  ) {
    throw new Error("The server offered weaker key derivation than Coffer allows.");
  }
}

export async function deriveMasterKey(
  password: string,
  salt: Uint8Array,
  params: KdfParams,
): Promise<Uint8Array> {
  const hash = await argon2id({
    password: password.normalize("NFKC"),
    salt,
    parallelism: params.parallelism,
    iterations: params.iterations,
    memorySize: params.memoryKib,
    hashLength: params.hashLength,
    outputType: "binary",
  });
  return new Uint8Array(hash);
}

/**
 * Split the master key so the server can check a login without being able to
 * unwrap private keys. HKDF is one-way: the auth verifier does not reveal the KEK.
 */
export async function splitMasterKey(
  masterKey: Uint8Array,
  salt: Uint8Array,
): Promise<{ authVerifier: Uint8Array; kek: Uint8Array }> {
  const authVerifier = await hkdfSha256(masterKey, "coffer-auth-v1", salt);
  const kek = await hkdfSha256(masterKey, "coffer-kek-v1", salt);
  masterKey.fill(0);
  return { authVerifier, kek };
}

export function passwordTooShort(password: string): boolean {
  return password.normalize("NFKC").length < 12;
}

export const PASSWORD_HINT =
  "Use at least 12 characters. This password seals your keys, and Coffer cannot reset it.";
