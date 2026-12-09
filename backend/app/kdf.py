"""Password-derivation parameters the honest client uses.

Keep this in sync with PRODUCTION_KDF in frontend/src/crypto/kdf.ts.
The server never runs Argon2id on the password. It only refuses parameter
sets below this floor, and it returns this floor as a decoy when an email
has no account so the login path does not reveal who is registered.
"""

DEFAULT_KDF_PARAMS = {
    "algorithm": "argon2id",
    "memory_kib": 19456,
    "iterations": 2,
    "parallelism": 1,
    "hash_length": 32,
}
