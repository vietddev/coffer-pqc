import { useCallback, useEffect, useState, type DragEvent, type FormEvent } from "react";
import { Navigate } from "react-router-dom";

import { api, type FileList, type FileSummary } from "../api";
import { Modal } from "../components/Modal";
import { Seal } from "../components/Seal";
import { identityFingerprint } from "../crypto/keys";
import { deleteFile, downloadFile, shareFile, unshareFile, uploadFile, type DownloadOutcome } from "../files";
import { formatBytes, formatWhen } from "../format";
import { useSession } from "../session";

type Box = "mine" | "shared";

export function VaultPage() {
  const { session, ready, setSession } = useSession();
  const [box, setBox] = useState<Box>("mine");
  const [files, setFiles] = useState<FileList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [fingerprint, setFingerprint] = useState<string>("");
  const [dragging, setDragging] = useState(false);
  const [uploadLabel, setUploadLabel] = useState<string | null>(null);
  const [shareTarget, setShareTarget] = useState<FileSummary | null>(null);
  const [notes, setNotes] = useState<Record<string, DownloadOutcome | { message: string; verification: "error" }>>({});

  const refresh = useCallback(async () => {
    if (!session) return;
    const listed = await api.listFiles(session.token);
    setFiles(listed);
  }, [session]);

  useEffect(() => {
    if (!session) return;
    let cancelled = false;
    identityFingerprint(session.keys).then((value) => {
      if (!cancelled) setFingerprint(value);
    });
    refresh().catch((caught: unknown) => {
      if (!cancelled) setError(caught instanceof Error ? caught.message : "Could not load files.");
    });
    return () => {
      cancelled = true;
    };
  }, [session, refresh]);

  if (!ready) return <main className="vault-loading">Opening your coffer…</main>;
  if (!session) return <Navigate to="/" replace />;

  async function onUpload(file: File | undefined) {
    if (!file || !session) return;
    setError(null);
    setUploadLabel("Reading…");
    try {
      await uploadFile(session, file, (progress) => {
        if (progress.phase === "encrypting") setUploadLabel("Encrypting in this browser…");
        if (progress.phase === "uploading") {
          const pct = progress.total ? Math.round(((progress.loaded ?? 0) / progress.total) * 100) : 0;
          setUploadLabel(`Uploading ciphertext… ${pct}%`);
        }
        if (progress.phase === "sealing") setUploadLabel("Recording wrapped keys…");
      });
      await refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Upload failed.");
    } finally {
      setUploadLabel(null);
    }
  }

  function onDrop(event: DragEvent) {
    event.preventDefault();
    setDragging(false);
    void onUpload(event.dataTransfer.files[0]);
  }

  async function onDownload(file: FileSummary, force = false) {
    if (!session) return;
    setNotes((current) => ({ ...current, [file.id]: { message: "Downloading and checking the signature…", verification: "error" } }));
    try {
      const outcome = await downloadFile(session, file.id, { decryptOnInvalidSignature: force });
      setNotes((current) => ({ ...current, [file.id]: outcome }));
      if (outcome.plaintext) saveDownload(outcome.plaintext, outcome.filename, outcome.contentType);
    } catch (caught) {
      setNotes((current) => ({
        ...current,
        [file.id]: { message: caught instanceof Error ? caught.message : "Download failed.", verification: "error" },
      }));
    }
  }

  const rows = box === "mine" ? (files?.mine ?? []) : (files?.shared ?? []);

  return (
    <div className="vault">
      <header className="topbar">
        <div className="wordmark">
          <Seal size={28} />
          <span>Coffer</span>
        </div>
        <div className="who">
          <span>{session.email}</span>
          {fingerprint ? (
            <button
              type="button"
              className="fingerprint"
              title="SHA-256 of your ML-KEM, X25519, and ML-DSA public keys. A download shows a different fingerprint: SHA-256 of the ML-DSA signing key only."
              onClick={() => navigator.clipboard.writeText(fingerprint)}
            >
              Account {fingerprint}
            </button>
          ) : null}
        </div>
        <button type="button" className="btn btn-ghost" onClick={() => setSession(null)}>
          Log out
        </button>
      </header>
      <main className="vault-main">
        {session.keyMismatch ? (
          <p className="banner banner-warn" role="alert">
            The server is advertising different public keys than the ones sealed with your password.
            Other people may not be encrypting to the key you think. Your local keys were kept.
          </p>
        ) : null}
        <div className="vault-intro">
          <h1>{box === "mine" ? "Your sealed files" : "Shared with you"}</h1>
          <p className="muted">
            Plaintext and private keys stay in this tab. The server stores ciphertext, public keys, and
            wrapped file keys.
          </p>
        </div>
        <div className="tabs" role="tablist">
          <button type="button" role="tab" aria-selected={box === "mine"} onClick={() => setBox("mine")}>
            My files
          </button>
          <button type="button" role="tab" aria-selected={box === "shared"} onClick={() => setBox("shared")}>
            Shared with me
          </button>
        </div>
        {box === "mine" ? (
          <label
            className={dragging ? "dropzone dragging" : "dropzone"}
            onDragOver={(event) => {
              event.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
          >
            <input
              type="file"
              disabled={uploadLabel !== null}
              onChange={(event) => {
                void onUpload(event.target.files?.[0]);
                event.target.value = "";
              }}
            />
            <strong>{uploadLabel ?? "Drop a file, or choose one"}</strong>
            <span>Encrypted here, then uploaded straight to storage. Up to 50 MB.</span>
          </label>
        ) : null}
        {error ? (
          <p className="banner banner-bad" role="alert">
            {error}
          </p>
        ) : null}
        {files === null ? (
          <p className="muted">Loading…</p>
        ) : rows.length === 0 ? (
          <p className="empty">
            {box === "mine"
              ? "Nothing sealed yet. A file dropped above is encrypted before it leaves this browser."
              : "When someone wraps a file to your public key, it shows up here."}
          </p>
        ) : (
          <ul className="file-list">
            {rows.map((file) => (
              <li key={file.id} className="file-row">
                <div>
                  <h2>{file.filename}</h2>
                  <p className="muted">
                    {formatBytes(file.plaintext_size)} · {formatWhen(file.created_at)}
                    {box === "shared" ? ` · from ${file.owner_email}` : ""}
                  </p>
                  {file.recipients.length > 0 ? (
                    <ul className="recipients">
                      {file.recipients.map((recipient) => (
                        <li key={recipient.id}>
                          <span>{recipient.email}</span>
                          <button
                            type="button"
                            className="btn btn-ghost"
                            onClick={() => {
                              if (!session) return;
                              unshareFile(session, file.id, recipient.id)
                                .then(refresh)
                                .catch((caught: unknown) =>
                                  setError(caught instanceof Error ? caught.message : "Could not remove access."),
                                );
                            }}
                          >
                            Remove
                          </button>
                        </li>
                      ))}
                    </ul>
                  ) : null}
                  <FileNote
                    note={notes[file.id]}
                    onForce={() => void onDownload(file, true)}
                  />
                </div>
                <div className="row-actions">
                  <button type="button" className="btn btn-primary" onClick={() => void onDownload(file)}>
                    Download
                  </button>
                  {box === "mine" ? (
                    <button type="button" className="btn" onClick={() => setShareTarget(file)}>
                      Share
                    </button>
                  ) : null}
                  {box === "mine" ? (
                    <button
                      type="button"
                      className="btn btn-danger"
                      onClick={() => {
                        if (!session) return;
                        const confirmed = window.confirm(`Delete ${file.filename}? This removes the ciphertext.`);
                        if (!confirmed) return;
                        deleteFile(session, file.id)
                          .then(refresh)
                          .catch((caught: unknown) =>
                            setError(caught instanceof Error ? caught.message : "Could not delete the file."),
                          );
                      }}
                    >
                      Delete
                    </button>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        )}
      </main>
      {shareTarget && session ? (
        <ShareDialog
          filename={shareTarget.filename}
          onClose={() => setShareTarget(null)}
          onShare={async (email) => {
            await shareFile(session, shareTarget.id, email);
            await refresh();
            setShareTarget(null);
          }}
        />
      ) : null}
    </div>
  );
}

function FileNote({
  note,
  onForce,
}: {
  note: DownloadOutcome | { message: string; verification: "error" } | undefined;
  onForce: () => void;
}) {
  if (!note) return null;
  const tone =
    "verification" in note && note.verification === "verified"
      ? "banner-ok"
      : "verification" in note && note.verification === "key-mismatch"
        ? "banner-warn"
        : "verification" in note && note.verification === "invalid"
          ? "banner-bad"
          : "banner-warn";
  const fingerprint = "signerFingerprint" in note ? note.signerFingerprint : null;
  return (
    <div className={`banner ${tone}`}>
      <p>{note.message}</p>
      {fingerprint ? <p className="fingerprint-inline">Signing key {fingerprint}</p> : null}
      {"verification" in note && note.verification === "invalid" ? (
        <button type="button" className="btn btn-danger" onClick={onForce}>
          Decrypt anyway
        </button>
      ) : null}
    </div>
  );
}

function ShareDialog({
  filename,
  onClose,
  onShare,
}: {
  filename: string;
  onClose: () => void;
  onShare: (email: string) => Promise<void>;
}) {
  const [email, setEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await onShare(email);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not share.");
      setBusy(false);
    }
  }

  return (
    <Modal title={`Share ${filename}`} onClose={onClose}>
      <p className="muted">
        The file key is wrapped to their ML-KEM and X25519 public keys. They must already have an account.
      </p>
      <form onSubmit={onSubmit}>
        <label className="field">
          Their email
          <input
            type="email"
            required
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            autoComplete="off"
          />
        </label>
        {error ? (
          <p className="banner banner-bad" role="alert">
            {error}
          </p>
        ) : null}
        <button className="btn btn-primary" type="submit" disabled={busy}>
          {busy ? "Wrapping the file key…" : "Wrap and share"}
        </button>
      </form>
    </Modal>
  );
}

function saveDownload(bytes: Uint8Array, filename: string, contentType: string) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const blob = new Blob([copy], { type: contentType || "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
