import { describe, expect, it } from "vitest";

import { equalBytes } from "./bytes";
import { openFile, sealFile } from "./file";
import { PRODUCTION_KDF, deriveMasterKey, splitMasterKey } from "./kdf";
import { decryptPrivateKeys, encryptPrivateKeys, generateIdentity, keysMatchAccount } from "./keys";
import { LENGTHS } from "./lengths";
import { canonicalSignBytes, signFile, verifyFile } from "./sign";
import { unwrapFileKey, wrapFileKey, type WrapMaterial } from "./wrap";

const TEST_KDF = { ...PRODUCTION_KDF, memoryKib: 8192, iterations: 2 };

function flip(bytes: Uint8Array, index = 0): Uint8Array {
  const copy = new Uint8Array(bytes);
  copy[index] ^= 0x01;
  return copy;
}

async function sealedFor(ownerId: string, recipientIds: string[], plaintext: Uint8Array) {
  const people = recipientIds.map((id) => ({ id, keys: generateIdentity() }));
  const fileId = "11111111-1111-4111-8111-111111111111";
  const sealed = await sealFile(plaintext, fileId);
  const wraps: WrapMaterial[] = [];
  for (const person of people) {
    wraps.push(
      await wrapFileKey({
        fileKey: sealed.fileKey,
        fileId,
        recipientId: person.id,
        recipient: {
          mlkemPublicKey: person.keys.mlkem.publicKey,
          x25519PublicKey: person.keys.x25519.publicKey,
        },
      }),
    );
  }
  const owner = people[0];
  if (!owner) throw new Error("need an owner");
  const signInput = {
    signerPublicKey: owner.keys.mldsa.publicKey,
    ownerId,
    fileId,
    filename: "notes.txt",
    contentType: "text/plain",
    plaintextSize: plaintext.length,
    ciphertextSize: sealed.ciphertext.length,
    ciphertextSha256: sealed.ciphertextSha256,
    iv: sealed.iv,
    wraps,
  };
  const signature = signFile(signInput, owner.keys.mldsa.secretKey);
  return { people, fileId, sealed, wraps, signInput, signature, owner };
}

describe("file encryption", () => {
  it("round-trips and rejects a flipped ciphertext byte", async () => {
    const fileId = "file-1";
    const plaintext = new TextEncoder().encode("harvest now, decrypt later");
    const sealed = await sealFile(plaintext, fileId);
    expect(sealed.ciphertext.length).toBe(plaintext.length + LENGTHS.gcmTag);
    const opened = await openFile(sealed.ciphertext, sealed.fileKey, sealed.iv, fileId);
    expect(equalBytes(opened, plaintext)).toBe(true);
    await expect(openFile(flip(sealed.ciphertext, 3), sealed.fileKey, sealed.iv, fileId)).rejects.toThrow(
      /Decryption failed/,
    );
    await expect(openFile(sealed.ciphertext, sealed.fileKey, sealed.iv, "other-file")).rejects.toThrow(
      /Decryption failed/,
    );
  });
});

describe("hybrid wrap", () => {
  it("lets the recipient and the sender unwrap, and rejects tamper or transplant", async () => {
    const alice = generateIdentity();
    const bob = generateIdentity();
    const fileKey = crypto.getRandomValues(new Uint8Array(32));
    const fileId = "file-42";
    const wrap = await wrapFileKey({
      fileKey,
      fileId,
      recipientId: "bob",
      recipient: { mlkemPublicKey: bob.mlkem.publicKey, x25519PublicKey: bob.x25519.publicKey },
    });
    const opened = await unwrapFileKey({
      wrap,
      fileId,
      mlkemSecret: bob.mlkem.secretKey,
      x25519Secret: bob.x25519.secretKey,
      recipient: { mlkemPublicKey: bob.mlkem.publicKey, x25519PublicKey: bob.x25519.publicKey },
    });
    expect(equalBytes(opened, fileKey)).toBe(true);

    const self = await wrapFileKey({
      fileKey,
      fileId,
      recipientId: "alice",
      recipient: { mlkemPublicKey: alice.mlkem.publicKey, x25519PublicKey: alice.x25519.publicKey },
    });
    const aliceOpened = await unwrapFileKey({
      wrap: self,
      fileId,
      mlkemSecret: alice.mlkem.secretKey,
      x25519Secret: alice.x25519.secretKey,
      recipient: { mlkemPublicKey: alice.mlkem.publicKey, x25519PublicKey: alice.x25519.publicKey },
    });
    expect(equalBytes(aliceOpened, fileKey)).toBe(true);

    await expect(
      unwrapFileKey({
        wrap,
        fileId,
        mlkemSecret: alice.mlkem.secretKey,
        x25519Secret: alice.x25519.secretKey,
        recipient: { mlkemPublicKey: bob.mlkem.publicKey, x25519PublicKey: bob.x25519.publicKey },
      }),
    ).rejects.toThrow(/Decryption failed/);

    const tampered = { ...wrap, wrappedKey: flip(wrap.wrappedKey, 4) };
    await expect(
      unwrapFileKey({
        wrap: tampered,
        fileId,
        mlkemSecret: bob.mlkem.secretKey,
        x25519Secret: bob.x25519.secretKey,
        recipient: { mlkemPublicKey: bob.mlkem.publicKey, x25519PublicKey: bob.x25519.publicKey },
      }),
    ).rejects.toThrow(/Decryption failed/);

    await expect(
      unwrapFileKey({
        wrap,
        fileId: "other-file",
        mlkemSecret: bob.mlkem.secretKey,
        x25519Secret: bob.x25519.secretKey,
        recipient: { mlkemPublicKey: bob.mlkem.publicKey, x25519PublicKey: bob.x25519.publicKey },
      }),
    ).rejects.toThrow(/Decryption failed/);
  });
});

describe("signatures", () => {
  it("verifies, ignores wrap order, and detects tampering", async () => {
    const plaintext = new TextEncoder().encode("sealed note");
    const flow = await sealedFor("owner", ["owner", "bob"], plaintext);
    const check = verifyFile(flow.signInput, flow.signature, flow.owner.keys.mldsa.publicKey);
    expect(check).toEqual({ valid: true, keyMatchesAccount: true });

    const reversed = { ...flow.signInput, wraps: [...flow.wraps].reverse() };
    expect(equalBytes(canonicalSignBytes(flow.signInput), canonicalSignBytes(reversed))).toBe(true);
    expect(verifyFile(reversed, flow.signature, flow.owner.keys.mldsa.publicKey).valid).toBe(true);

    const renamed = { ...flow.signInput, filename: "notes.txt.exe" };
    const badMeta = verifyFile(renamed, flow.signature, flow.owner.keys.mldsa.publicKey);
    expect(badMeta.valid).toBe(false);
    expect(badMeta.reason).toMatch(/failed/);

    const badSig = verifyFile(flow.signInput, flip(flow.signature, 20), flow.owner.keys.mldsa.publicKey);
    expect(badSig.valid).toBe(false);

    const other = generateIdentity();
    const mismatch = verifyFile(flow.signInput, flow.signature, other.mldsa.publicKey);
    expect(mismatch.valid).toBe(true);
    expect(mismatch.keyMatchesAccount).toBe(false);
  });
});

describe("password-sealed keys", () => {
  it("separates the login verifier from the key-encryption key and round-trips", async () => {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const master = await deriveMasterKey("correct horse battery", salt, TEST_KDF);
    const split = await splitMasterKey(master, salt);
    expect(equalBytes(split.authVerifier, split.kek)).toBe(false);
    expect(master.every((byte) => byte === 0)).toBe(true);

    const keys = generateIdentity();
    expect(keys.mlkem.publicKey.length).toBe(LENGTHS.mlkemPublic);
    expect(keys.mldsa.publicKey.length).toBe(LENGTHS.mldsaPublic);
    const blob = await encryptPrivateKeys(keys, split.kek, "ada@example.com");
    const opened = await decryptPrivateKeys(blob, split.kek, "ada@example.com");
    expect(keysMatchAccount(opened, {
      mlkemPublicKey: keys.mlkem.publicKey,
      x25519PublicKey: keys.x25519.publicKey,
      mldsaPublicKey: keys.mldsa.publicKey,
    })).toBe(true);
    expect(equalBytes(opened.mldsa.secretKey, keys.mldsa.secretKey)).toBe(true);

    const wrongMaster = await deriveMasterKey("wrong horse battery!", salt, TEST_KDF);
    const wrong = await splitMasterKey(wrongMaster, salt);
    await expect(decryptPrivateKeys(blob, wrong.kek, "ada@example.com")).rejects.toThrow(/Decryption failed/);
  });

  it("accepts the published Argon2id parameters", async () => {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const master = await deriveMasterKey("a reasonably long passphrase", salt, PRODUCTION_KDF);
    expect(master.length).toBe(32);
  });
});

describe("two-person share", () => {
  it("lets both parties decrypt and shows a tampered signature", async () => {
    const plaintext = new TextEncoder().encode("minutes of the meeting");
    const flow = await sealedFor("alice-id", ["alice-id", "bob-id"], plaintext);
    const bob = flow.people[1];
    if (!bob) throw new Error("missing bob");
    const bobWrap = flow.wraps.find((wrap) => wrap.recipientId === "bob-id");
    if (!bobWrap) throw new Error("missing wrap");
    const fileKey = await unwrapFileKey({
      wrap: bobWrap,
      fileId: flow.fileId,
      mlkemSecret: bob.keys.mlkem.secretKey,
      x25519Secret: bob.keys.x25519.secretKey,
      recipient: {
        mlkemPublicKey: bob.keys.mlkem.publicKey,
        x25519PublicKey: bob.keys.x25519.publicKey,
      },
    });
    const opened = await openFile(flow.sealed.ciphertext, fileKey, flow.sealed.iv, flow.fileId);
    expect(new TextDecoder().decode(opened)).toBe("minutes of the meeting");

    const tamperedWraps = flow.wraps.map((wrap) =>
      wrap.recipientId === "bob-id" ? { ...wrap, wrappedKey: flip(wrap.wrappedKey) } : wrap,
    );
    const tamperedInput = { ...flow.signInput, wraps: tamperedWraps };
    expect(verifyFile(tamperedInput, flow.signature, flow.owner.keys.mldsa.publicKey).valid).toBe(false);
  });
});
