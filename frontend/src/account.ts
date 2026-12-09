import { api, type ApiAccount } from "./api";
import { base64UrlToBytes, bytesToBase64Url, randomBytes } from "./crypto/bytes";
import {
  PRODUCTION_KDF,
  PASSWORD_HINT,
  deriveMasterKey,
  kdfFromApi,
  passwordTooShort,
  splitMasterKey,
} from "./crypto/kdf";
import {
  decryptPrivateKeys,
  encryptPrivateKeys,
  generateIdentity,
  keysMatchAccount,
  type IdentityKeys,
} from "./crypto/keys";
import { LENGTHS } from "./crypto/lengths";

export type Session = {
  token: string;
  email: string;
  userId: string;
  keys: IdentityKeys;
  keyMismatch: boolean;
  account: ApiAccount;
};

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export async function signup(email: string, password: string): Promise<Session> {
  if (passwordTooShort(password)) throw new Error(PASSWORD_HINT);
  const normalized = normalizeEmail(email);
  const salt = randomBytes(LENGTHS.kdfSalt);
  const master = await deriveMasterKey(password, salt, PRODUCTION_KDF);
  const { authVerifier, kek } = await splitMasterKey(master, salt);
  const keys = generateIdentity();
  const encrypted = await encryptPrivateKeys(keys, kek, normalized);
  const response = await api.signup({
    email: normalized,
    auth_verifier: bytesToBase64Url(authVerifier),
    kdf_salt: bytesToBase64Url(salt),
    kdf_params: {
      algorithm: PRODUCTION_KDF.algorithm,
      memory_kib: PRODUCTION_KDF.memoryKib,
      iterations: PRODUCTION_KDF.iterations,
      parallelism: PRODUCTION_KDF.parallelism,
      hash_length: PRODUCTION_KDF.hashLength,
    },
    encrypted_private_keys: bytesToBase64Url(encrypted),
    mlkem_public_key: bytesToBase64Url(keys.mlkem.publicKey),
    x25519_public_key: bytesToBase64Url(keys.x25519.publicKey),
    mldsa_public_key: bytesToBase64Url(keys.mldsa.publicKey),
  });
  return sessionFrom(response.token, response.user, keys, false);
}

export async function login(email: string, password: string): Promise<Session> {
  const normalized = normalizeEmail(email);
  const material = await api.kdf(normalized);
  const params = kdfFromApi(material.kdf_params);
  const salt = base64UrlToBytes(material.kdf_salt);
  const master = await deriveMasterKey(password, salt, params);
  const { authVerifier, kek } = await splitMasterKey(master, salt);
  const response = await api.login(normalized, bytesToBase64Url(authVerifier));
  let keys: IdentityKeys;
  try {
    keys = await decryptPrivateKeys(
      base64UrlToBytes(response.user.encrypted_private_keys),
      kek,
      response.user.email,
    );
  } catch {
    throw new Error("The password was accepted, but the sealed key bundle would not open.");
  }
  const mismatch = !keysMatchAccount(keys, {
    mlkemPublicKey: base64UrlToBytes(response.user.mlkem_public_key),
    x25519PublicKey: base64UrlToBytes(response.user.x25519_public_key),
    mldsaPublicKey: base64UrlToBytes(response.user.mldsa_public_key),
  });
  return sessionFrom(response.token, response.user, keys, mismatch);
}

function sessionFrom(token: string, account: ApiAccount, keys: IdentityKeys, keyMismatch: boolean): Session {
  return {
    token,
    email: account.email,
    userId: account.id,
    keys,
    keyMismatch,
    account,
  };
}
