import type { ApiKdfParams } from "./crypto/kdf";

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function apiBase(): string {
  const configured = import.meta.env.VITE_API_BASE;
  if (typeof configured === "string" && configured.length > 0) {
    return configured.replace(/\/$/, "");
  }
  return "";
}

export type ApiAccount = {
  id: string;
  email: string;
  kdf_salt: string;
  kdf_params: ApiKdfParams;
  encrypted_private_keys: string;
  mlkem_public_key: string;
  x25519_public_key: string;
  mldsa_public_key: string;
};

export type AuthResponse = {
  token: string;
  user: ApiAccount;
};

export type PublicUser = {
  id: string;
  email: string;
  mlkem_public_key: string;
  x25519_public_key: string;
  mldsa_public_key: string;
};

export type InitiateResponse = {
  file_id: string;
  storage_key: string;
  upload_url: string;
  filename: string;
  content_type: string;
  plaintext_size: number;
  ciphertext_size: number;
};

export type ApiWrap = {
  recipient_id: string;
  recipient_email: string;
  mlkem_ciphertext: string;
  x25519_ephemeral_public: string;
  wrap_nonce: string;
  wrapped_key: string;
};

export type FileSummary = {
  id: string;
  filename: string;
  content_type: string;
  plaintext_size: number;
  ciphertext_size: number;
  created_at: string;
  owner_id: string;
  owner_email: string;
  owner_mldsa_public_key: string;
  recipients: { id: string; email: string }[];
};

export type FileList = {
  mine: FileSummary[];
  shared: FileSummary[];
};

export type FileDetail = {
  id: string;
  filename: string;
  content_type: string;
  plaintext_size: number;
  ciphertext_size: number;
  ciphertext_sha256: string;
  iv: string;
  signature: string;
  created_at: string;
  owner_id: string;
  owner_email: string;
  owner_mldsa_public_key: string;
  signer_mldsa_public_key: string;
  download_url: string;
  wraps: ApiWrap[];
};

async function request<T>(
  path: string,
  options: { method?: string; token?: string; body?: unknown } = {},
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  let response: Response;
  try {
    response = await fetch(`${apiBase()}${path}`, {
      method: options.method ?? "GET",
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
  } catch {
    throw new ApiError(0, "Could not reach Coffer. Is the API running?");
  }
  if (!response.ok) {
    let detail = response.statusText || "Request failed.";
    try {
      const data = (await response.json()) as { detail?: unknown };
      const formatted = formatDetail(data.detail);
      if (formatted) detail = formatted;
    } catch {
      /* The body was not JSON. */
    }
    throw new ApiError(response.status, detail);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

function formatDetail(detail: unknown): string | null {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const messages = detail
      .map((item) => {
        if (item && typeof item === "object" && "msg" in item && typeof item.msg === "string") {
          return item.msg;
        }
        return null;
      })
      .filter((item): item is string => item !== null);
    return messages.length > 0 ? messages.join(" ") : "Some of those details are not valid.";
  }
  return null;
}

export const api = {
  kdf: (email: string) => request<{ kdf_salt: string; kdf_params: ApiKdfParams }>(`/api/auth/kdf?email=${encodeURIComponent(email)}`),
  signup: (body: Record<string, unknown>) => request<AuthResponse>("/api/auth/signup", { method: "POST", body }),
  login: (email: string, authVerifier: string) =>
    request<AuthResponse>("/api/auth/login", {
      method: "POST",
      body: { email, auth_verifier: authVerifier },
    }),
  lookup: (token: string, email: string) =>
    request<PublicUser>(`/api/users/lookup?email=${encodeURIComponent(email)}`, { token }),
  listFiles: (token: string) => request<FileList>("/api/files", { token }),
  initiate: (token: string, body: Record<string, unknown>) =>
    request<InitiateResponse>("/api/files/uploads", { method: "POST", token, body }),
  complete: (token: string, fileId: string, body: Record<string, unknown>) =>
    request<FileDetail>(`/api/files/${fileId}/complete`, { method: "POST", token, body }),
  detail: (token: string, fileId: string) => request<FileDetail>(`/api/files/${fileId}`, { token }),
  share: (token: string, fileId: string, body: Record<string, unknown>) =>
    request<FileDetail>(`/api/files/${fileId}/shares`, { method: "POST", token, body }),
  unshare: (token: string, fileId: string, body: Record<string, unknown>) =>
    request<FileDetail>(`/api/files/${fileId}/unshare`, { method: "POST", token, body }),
  remove: (token: string, fileId: string) =>
    request<void>(`/api/files/${fileId}`, { method: "DELETE", token }),
};
