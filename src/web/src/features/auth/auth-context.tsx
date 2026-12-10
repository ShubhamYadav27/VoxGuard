"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import { VoxGuardApiClient, parseApiError } from "@/lib/api/client";
import type {
  ClientSessionBundle,
  LoginCredentials,
  PrincipalProfile,
} from "@/lib/types/api";

export type AuthStatus =
  | "initializing"
  | "authenticated"
  | "unauthenticated"
  | "expired";

export interface AuthContextValue {
  status: AuthStatus;
  principal: PrincipalProfile | null;
  api: VoxGuardApiClient;
  login: (credentials: LoginCredentials) => Promise<PrincipalProfile>;
  logout: (allSessions?: boolean) => Promise<void>;
  refreshNow: () => Promise<string | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

// Shared single-flight refresh lock prevents React StrictMode double-mounts or
// concurrent 401 retries from racing on single-use rotated refresh tokens.
let inflightRefreshPromise: Promise<ClientSessionBundle | null> | null = null;

async function executeRefreshOnce(): Promise<ClientSessionBundle | null> {
  if (inflightRefreshPromise) {
    return inflightRefreshPromise;
  }
  inflightRefreshPromise = (async () => {
    try {
      const resp = await fetch("/api/session/refresh", {
        method: "POST",
        cache: "no-store",
      });
      if (!resp.ok) {
        return null;
      }
      return (await resp.json()) as ClientSessionBundle;
    } catch {
      return null;
    } finally {
      inflightRefreshPromise = null;
    }
  })();
  return inflightRefreshPromise;
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>("initializing");
  const [principal, setPrincipal] = useState<PrincipalProfile | null>(null);
  const accessTokenRef = useRef<string | null>(null);
  const explicitLogoutRef = useRef(false);

  const applyBundle = useCallback((bundle: ClientSessionBundle) => {
    explicitLogoutRef.current = false;
    accessTokenRef.current = bundle.access_token;
    setPrincipal(bundle.principal);
    setStatus("authenticated");
  }, []);

  const markExpired = useCallback(() => {
    accessTokenRef.current = null;
    setPrincipal(null);
    setStatus(explicitLogoutRef.current ? "unauthenticated" : "expired");
  }, []);

  const refreshNow = useCallback(async (): Promise<string | null> => {
    const bundle = await executeRefreshOnce();
    if (!bundle) {
      return null;
    }
    applyBundle(bundle);
    return bundle.access_token;
  }, [applyBundle]);

  useEffect(() => {
    let active = true;
    void (async () => {
      const bundle = await executeRefreshOnce();
      if (!active) return;
      if (bundle) {
        applyBundle(bundle);
      } else {
        accessTokenRef.current = null;
        setPrincipal(null);
        setStatus("unauthenticated");
      }
    })();
    return () => {
      active = false;
    };
  }, [applyBundle]);

  const login = useCallback(
    async (credentials: LoginCredentials): Promise<PrincipalProfile> => {
      const resp = await fetch("/api/session/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        cache: "no-store",
        body: JSON.stringify({
          email: credentials.email.trim(),
          password: credentials.password,
          ...(credentials.tenant_slug?.trim()
            ? { tenant_slug: credentials.tenant_slug.trim() }
            : {}),
        }),
      });

      if (!resp.ok) {
        throw await parseApiError(resp);
      }

      const bundle = (await resp.json()) as ClientSessionBundle;
      applyBundle(bundle);
      return bundle.principal;
    },
    [applyBundle],
  );

  const logout = useCallback(async (allSessions = false): Promise<void> => {
    explicitLogoutRef.current = true;
    const token = accessTokenRef.current;
    accessTokenRef.current = null;
    setPrincipal(null);
    setStatus("unauthenticated");

    await fetch("/api/session/logout", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      cache: "no-store",
      body: JSON.stringify({ all_sessions: allSessions }),
    }).catch(() => undefined);
  }, []);

  const api = useMemo(
    () =>
      new VoxGuardApiClient({
        getAccessToken: () => accessTokenRef.current,
        refreshAccessToken: refreshNow,
        onSessionExpired: markExpired,
      }),
    [refreshNow, markExpired],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      principal,
      api,
      login,
      logout,
      refreshNow,
    }),
    [status, principal, api, login, logout, refreshNow],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside <AuthProvider>");
  }
  return ctx;
}
