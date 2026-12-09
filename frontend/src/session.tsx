import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import type { Session } from "./account";
import { base64UrlToBytes, bytesToBase64Url } from "./crypto/bytes";
import type { IdentityKeys } from "./crypto/keys";

const STORAGE_KEY = "coffer.session.v1";

type SessionContextValue = {
  session: Session | null;
  ready: boolean;
  setSession: (session: Session | null) => void;
};

const SessionContext = createContext<SessionContextValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSessionState] = useState<Session | null>(null);
  const [ready, setReady] = useState(false);

  useEffect(() => {
    setSessionState(readSession());
    setReady(true);
  }, []);

  const value = useMemo<SessionContextValue>(
    () => ({
      session,
      ready,
      setSession: (next) => {
        setSessionState(next);
        if (next) writeSession(next);
        else sessionStorage.removeItem(STORAGE_KEY);
      },
    }),
    [session, ready],
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionContextValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error("SessionProvider is missing.");
  return value;
}

function writeSession(session: Session): void {
  const payload = {
    token: session.token,
    email: session.email,
    userId: session.userId,
    keyMismatch: session.keyMismatch,
    account: session.account,
    mlkemPublic: bytesToBase64Url(session.keys.mlkem.publicKey),
    mlkemSecret: bytesToBase64Url(session.keys.mlkem.secretKey),
    x25519Public: bytesToBase64Url(session.keys.x25519.publicKey),
    x25519Secret: bytesToBase64Url(session.keys.x25519.secretKey),
    mldsaPublic: bytesToBase64Url(session.keys.mldsa.publicKey),
    mldsaSecret: bytesToBase64Url(session.keys.mldsa.secretKey),
  };
  sessionStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
}

function readSession(): Session | null {
  const raw = sessionStorage.getItem(STORAGE_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as {
      token: string;
      email: string;
      userId: string;
      keyMismatch: boolean;
      account: Session["account"];
      mlkemPublic: string;
      mlkemSecret: string;
      x25519Public: string;
      x25519Secret: string;
      mldsaPublic: string;
      mldsaSecret: string;
    };
    const keys: IdentityKeys = {
      mlkem: { publicKey: base64UrlToBytes(parsed.mlkemPublic), secretKey: base64UrlToBytes(parsed.mlkemSecret) },
      x25519: {
        publicKey: base64UrlToBytes(parsed.x25519Public),
        secretKey: base64UrlToBytes(parsed.x25519Secret),
      },
      mldsa: { publicKey: base64UrlToBytes(parsed.mldsaPublic), secretKey: base64UrlToBytes(parsed.mldsaSecret) },
    };
    return {
      token: parsed.token,
      email: parsed.email,
      userId: parsed.userId,
      keyMismatch: parsed.keyMismatch,
      account: parsed.account,
      keys,
    };
  } catch {
    sessionStorage.removeItem(STORAGE_KEY);
    return null;
  }
}
