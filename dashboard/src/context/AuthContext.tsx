import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";

import { ApiError, DeltaApiClient } from "../api/client";
import type { StatusResponse } from "../types/api";

interface AuthContextValue {
  isAuthenticated: boolean;
  isAuthenticating: boolean;
  authError: string | null;
  initialStatus: StatusResponse | null;
  client: DeltaApiClient;
  login: (apiKey: string) => Promise<boolean>;
  logout: (reason?: string) => void;
  clearAuthError: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  // Store API credentials strictly in React memory for the active tab session.
  const [apiKey, setApiKey] = useState<string | null>(null);
  const [isAuthenticating, setIsAuthenticating] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [initialStatus, setInitialStatus] = useState<StatusResponse | null>(null);

  const apiKeyRef = useRef<string | null>(null);
  apiKeyRef.current = apiKey;

  const logout = useCallback((reason?: string) => {
    apiKeyRef.current = null;
    setApiKey(null);
    setInitialStatus(null);
    setAuthError(reason ?? null);
  }, []);

  const client = useMemo(
    () =>
      new DeltaApiClient({
        getApiKey: () => apiKeyRef.current,
        onUnauthorized: (reason) => {
          logout(reason);
        },
      }),
    [logout]
  );

  const login = useCallback(async (candidateKey: string): Promise<boolean> => {
    const trimmed = candidateKey.trim();
    if (!trimmed) {
      setAuthError("Enter a valid DELTA API key.");
      return false;
    }

    setIsAuthenticating(true);
    setAuthError(null);
    try {
      const probeClient = new DeltaApiClient({
        getApiKey: () => trimmed,
      });
      const status = await probeClient.getStatus();
      apiKeyRef.current = trimmed;
      setApiKey(trimmed);
      setInitialStatus(status);
      return true;
    } catch (error) {
      apiKeyRef.current = null;
      setApiKey(null);
      if (error instanceof ApiError) {
        setAuthError(error.message);
      } else {
        setAuthError("Authentication failed.");
      }
      return false;
    } finally {
      setIsAuthenticating(false);
    }
  }, []);

  const clearAuthError = useCallback(() => setAuthError(null), []);

  const value = useMemo<AuthContextValue>(
    () => ({
      isAuthenticated: apiKey !== null,
      isAuthenticating,
      authError,
      initialStatus,
      client,
      login,
      logout,
      clearAuthError,
    }),
    [apiKey, isAuthenticating, authError, initialStatus, client, login, logout, clearAuthError]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider.");
  }
  return ctx;
}
