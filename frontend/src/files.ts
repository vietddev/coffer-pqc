import { api, type ApiWrap, type FileDetail } from "./api";
import type { Session } from "./account";
import { base64UrlToBytes, bytesToBase64Url, equalBytes } from "./crypto/bytes";
import { sha256 } from "./crypto/aes";
import { openFile, sealFile } from "./crypto/file";
import { signingFingerprint } from "./crypto/keys";
import { MAX_PLAINTEXT_BYTES } from "./crypto/lengths";
import { signFile, verifyFile, type SignInput } from "./crypto/sign";
import { unwrapFileKey, wrapFileKey, type WrapMaterial } from "./crypto/wrap";

export type UploadProgress = {
  phase: "encrypting" | "uploading" | "sealing";
  loaded?: number;
  total?: number;
};

export type DownloadOutcome = {
  plaintext: Uint8Array | null;
  filename: string;
  contentType: string;
  verification: "verified" | "key-mismatch" | "invalid";
  signerFingerprint: string;
  message: string;
};

export async function uploadFile(
  session: Session,
  file: File,
  onProgress?: (progress: UploadProgress) => void,
): Promise<void> {
  if (file.size < 1) throw new Error("That file is empty.");
  if (file.size > MAX_PLAINTEXT_BYTES) {
    throw new Error("Coffer seals files up to 50 MB. This one is larger.");
  }
  onProgress?.({ phase: "encrypting" });
  const plaintext = new Uint8Array(await file.arrayBuffer());
  const started = await api.initiate(session.token, {
    filename: file.name,
    content_type: file.type || "application/octet-stream",
    plaintext_size: plaintext.length,
    ciphertext_size: plaintext.length + 16,
  });
  const sealed = await sealFile(plaintext, started.file_id);
  if (sealed.ciphertext.length !== started.ciphertext_size) {
    throw new Error("Encrypted size did not match what the server reserved.");
  }
  const wrap = await wrapFor(session, sealed.fileKey, started.file_id, session.userId);
  const signature = signFile(
    signInput(session, started, sealed.ciphertextSha256, sealed.iv, [wrap]),
    session.keys.mldsa.secretKey,
  );
  onProgress?.({ phase: "uploading", loaded: 0, total: sealed.ciphertext.length });
  await putCiphertext(started.upload_url, sealed.ciphertext, (loaded, total) => {
    onProgress?.({ phase: "uploading", loaded, total });
  });
  onProgress?.({ phase: "sealing" });
  await api.complete(session.token, started.file_id, {
    ciphertext_sha256: bytesToBase64Url(sealed.ciphertextSha256),
    iv: bytesToBase64Url(sealed.iv),
    signature: bytesToBase64Url(signature),
    signer_public_key: bytesToBase64Url(session.keys.mldsa.publicKey),
    wraps: [wrapToApi(wrap)],
  });
}

export async function downloadFile(
  session: Session,
  fileId: string,
  options: { decryptOnInvalidSignature?: boolean } = {},
): Promise<DownloadOutcome> {
  const detail = await api.detail(session.token, fileId);
  const ciphertext = await getCiphertext(detail.download_url);
  if (ciphertext.length !== detail.ciphertext_size) {
    throw new Error("The downloaded object is a different size than the sealed record.");
  }
  const digest = await sha256(ciphertext);
  if (!equalBytes(digest, base64UrlToBytes(detail.ciphertext_sha256))) {
    throw new Error("The ciphertext hash does not match. Coffer will not decrypt it.");
  }
  const wraps = detail.wraps.map(wrapFromApi);
  const input = signInputFromDetail(detail, wraps);
  const signerFingerprint = await signingFingerprint(input.signerPublicKey);
  const check = verifyFile(
    input,
    base64UrlToBytes(detail.signature),
    base64UrlToBytes(detail.owner_mldsa_public_key),
  );
  const verification = !check.valid ? "invalid" : check.keyMatchesAccount ? "verified" : "key-mismatch";
  if (verification === "invalid" && !options.decryptOnInvalidSignature) {
    return {
      plaintext: null,
      filename: detail.filename,
      contentType: detail.content_type,
      verification,
      signerFingerprint,
      message: "Signature check failed. The metadata or wrapped keys do not match what was signed.",
    };
  }
  const mine = wraps.find((wrap) => wrap.recipientId === session.userId);
  if (!mine) throw new Error("There is no wrapped key for this account.");
  const fileKey = await unwrapFileKey({
    wrap: mine,
    fileId: detail.id,
    mlkemSecret: session.keys.mlkem.secretKey,
    x25519Secret: session.keys.x25519.secretKey,
    recipient: {
      mlkemPublicKey: session.keys.mlkem.publicKey,
      x25519PublicKey: session.keys.x25519.publicKey,
    },
  });
  const plaintext = await openFile(ciphertext, fileKey, base64UrlToBytes(detail.iv), detail.id);
  const message =
    verification === "verified"
      ? `Signature verified. Sealed by ${detail.owner_email}.`
      : verification === "key-mismatch"
        ? "The signature is valid for the embedded key, which is not this account's current signing key."
        : "Signature check failed. Decrypted anyway, because you asked.";
  return {
    plaintext,
    filename: detail.filename,
    contentType: detail.content_type,
    verification,
    signerFingerprint,
    message,
  };
}

export async function shareFile(session: Session, fileId: string, email: string): Promise<void> {
  const detail = await api.detail(session.token, fileId);
  const recipient = await api.lookup(session.token, email.trim().toLowerCase());
  const mine = detail.wraps.map(wrapFromApi).find((wrap) => wrap.recipientId === session.userId);
  if (!mine) throw new Error("Your wrapped key is missing, so this file cannot be shared.");
  const fileKey = await unwrapFileKey({
    wrap: mine,
    fileId: detail.id,
    mlkemSecret: session.keys.mlkem.secretKey,
    x25519Secret: session.keys.x25519.secretKey,
    recipient: {
      mlkemPublicKey: session.keys.mlkem.publicKey,
      x25519PublicKey: session.keys.x25519.publicKey,
    },
  });
  const extra = await wrapFor(session, fileKey, detail.id, recipient.id, {
    mlkemPublicKey: base64UrlToBytes(recipient.mlkem_public_key),
    x25519PublicKey: base64UrlToBytes(recipient.x25519_public_key),
  });
  const wraps = [...detail.wraps.map(wrapFromApi), extra];
  const signature = signFile(signInputFromDetail(detail, wraps), session.keys.mldsa.secretKey);
  await api.share(session.token, fileId, {
    recipient_email: recipient.email,
    wrap: wrapToApi(extra),
    signature: bytesToBase64Url(signature),
  });
}

export async function unshareFile(session: Session, fileId: string, recipientId: string): Promise<void> {
  const detail = await api.detail(session.token, fileId);
  const wraps = detail.wraps.map(wrapFromApi).filter((wrap) => wrap.recipientId !== recipientId);
  const signature = signFile(signInputFromDetail(detail, wraps), session.keys.mldsa.secretKey);
  await api.unshare(session.token, fileId, {
    recipient_id: recipientId,
    signature: bytesToBase64Url(signature),
  });
}

export async function deleteFile(session: Session, fileId: string): Promise<void> {
  await api.remove(session.token, fileId);
}

async function wrapFor(
  session: Session,
  fileKey: Uint8Array,
  fileId: string,
  recipientId: string,
  recipient = {
    mlkemPublicKey: session.keys.mlkem.publicKey,
    x25519PublicKey: session.keys.x25519.publicKey,
  },
): Promise<WrapMaterial> {
  return wrapFileKey({ fileKey, fileId, recipientId, recipient });
}

function signInput(
  session: Session,
  started: { file_id: string; filename: string; content_type: string; plaintext_size: number; ciphertext_size: number },
  ciphertextSha256: Uint8Array,
  iv: Uint8Array,
  wraps: WrapMaterial[],
): SignInput {
  return {
    signerPublicKey: session.keys.mldsa.publicKey,
    ownerId: session.userId,
    fileId: started.file_id,
    filename: started.filename,
    contentType: started.content_type,
    plaintextSize: started.plaintext_size,
    ciphertextSize: started.ciphertext_size,
    ciphertextSha256,
    iv,
    wraps,
  };
}

function signInputFromDetail(detail: FileDetail, wraps: WrapMaterial[]): SignInput {
  return {
    signerPublicKey: base64UrlToBytes(detail.signer_mldsa_public_key),
    ownerId: detail.owner_id,
    fileId: detail.id,
    filename: detail.filename,
    contentType: detail.content_type,
    plaintextSize: detail.plaintext_size,
    ciphertextSize: detail.ciphertext_size,
    ciphertextSha256: base64UrlToBytes(detail.ciphertext_sha256),
    iv: base64UrlToBytes(detail.iv),
    wraps,
  };
}

function wrapFromApi(wrap: ApiWrap): WrapMaterial {
  return {
    recipientId: wrap.recipient_id,
    mlkemCiphertext: base64UrlToBytes(wrap.mlkem_ciphertext),
    x25519EphemeralPublic: base64UrlToBytes(wrap.x25519_ephemeral_public),
    wrapNonce: base64UrlToBytes(wrap.wrap_nonce),
    wrappedKey: base64UrlToBytes(wrap.wrapped_key),
  };
}

function wrapToApi(wrap: WrapMaterial): Record<string, string> {
  return {
    recipient_id: wrap.recipientId,
    mlkem_ciphertext: bytesToBase64Url(wrap.mlkemCiphertext),
    x25519_ephemeral_public: bytesToBase64Url(wrap.x25519EphemeralPublic),
    wrap_nonce: bytesToBase64Url(wrap.wrapNonce),
    wrapped_key: bytesToBase64Url(wrap.wrappedKey),
  };
}

function putCiphertext(
  url: string,
  body: Uint8Array,
  onProgress?: (loaded: number, total: number) => void,
): Promise<void> {
  const bytes = new Uint8Array(body.byteLength);
  bytes.set(body);
  if (typeof XMLHttpRequest !== "undefined" && onProgress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("PUT", url);
      xhr.setRequestHeader("Content-Type", "application/octet-stream");
      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable) onProgress(event.loaded, event.total);
      };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) resolve();
        else reject(new Error(`Upload failed (${xhr.status}).`));
      };
      xhr.onerror = () => reject(new Error("Upload failed before storage accepted the ciphertext."));
      xhr.send(bytes);
    });
  }
  return fetch(url, {
    method: "PUT",
    headers: { "Content-Type": "application/octet-stream" },
    body: bytes,
  }).then((response) => {
    if (!response.ok) throw new Error(`Upload failed (${response.status}).`);
  });
}

async function getCiphertext(url: string): Promise<Uint8Array> {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`Download failed (${response.status}).`);
  return new Uint8Array(await response.arrayBuffer());
}
