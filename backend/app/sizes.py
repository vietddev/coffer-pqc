"""On-the-wire sizes for the protocol.

These match FIPS 203 (ML-KEM-768), FIPS 204 (ML-DSA-65), RFC 7748 (X25519),
and AES-256-GCM as produced by WebCrypto. The browser tests assert the same
lengths against @noble/post-quantum, so a library upgrade that changes
encoding fails in CI instead of silently storing unpackable keys.
"""

MLKEM768_PUBLIC_KEY = 1184
MLKEM768_CIPHERTEXT = 1088
X25519_PUBLIC_KEY = 32
MLDSA65_PUBLIC_KEY = 1952
MLDSA65_SIGNATURE = 3309
AES_GCM_NONCE = 12
SHA256_LEN = 32
GCM_TAG_LEN = 16
# AES-256-GCM over a 32-byte file key: ciphertext is key || 16-byte tag.
WRAPPED_FILE_KEY = 32 + GCM_TAG_LEN
KDF_SALT_LEN = 16
AUTH_VERIFIER_LEN = 32
MIN_ENCRYPTED_PRIVATE_KEYS = AES_GCM_NONCE + GCM_TAG_LEN + 32
MAX_ENCRYPTED_PRIVATE_KEYS = 64 * 1024
MAX_PENDING_UPLOADS = 20
MAX_LISTED_FILES = 100
MAX_REQUEST_BYTES = 1_000_000
