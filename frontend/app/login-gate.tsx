"use client";

import { useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";

import { ActivityLogButton } from "./activity-log";
import {
  getServerSession,
  getSession,
  logout,
  saveSession,
  subscribeSession,
} from "./auth-session";
import { buildErrorMessage, fetchJson } from "./workspace-runtime";
import { ErrorBanner, TextField } from "./workspace-ui";

type LoginResponse = {
  access_token: string;
  token_type: string;
  expires_at: number;
  username: string;
};

export function useSession() {
  return useSyncExternalStore(subscribeSession, getSession, getServerSession);
}

// Shows the login screen until there is a valid session, then the app.
// When any API call answers 401 the session is dropped and this screen
// returns; the app below is unmounted, so in-memory state (AWS connection,
// results) does not carry over to the next login.
export function LoginGate({ children }: { children: ReactNode }) {
  const session = useSession();
  const hydrated = useSyncExternalStore(
    subscribeSession,
    () => true,
    () => false,
  );

  if (!hydrated) {
    return null;
  }
  return session ? <>{children}</> : <LoginScreen />;
}

function LoginScreen() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!username.trim() || !password) {
      setError("사용자 이름과 비밀번호를 입력하세요.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const response = await fetchJson<LoginResponse>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      saveSession({
        token: response.access_token,
        username: response.username,
        expiresAt: response.expires_at,
      });
    } catch (loginError) {
      setError(buildErrorMessage(loginError));
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="app-shell flex min-h-screen items-center justify-center px-4 py-10">
      <section className="glass-panel w-full max-w-md rounded-lg border border-[var(--color-line)] px-6 py-7">
        <span className="rounded-md border border-[var(--color-accent)] bg-[var(--color-accent-soft)] px-3 py-1 text-xs font-semibold uppercase tracking-[0.12em] text-[var(--color-accent)]">
          Border Checker
        </span>
        <h1 className="mt-4 text-2xl font-semibold tracking-tight text-[var(--color-ink)]">
          로그인
        </h1>
        <p className="mt-2 text-sm leading-7 text-[var(--color-muted)]">
          관리자가 만든 계정으로 로그인하세요. 계정은 서버에서{" "}
          <code className="text-xs">python scripts/manage_users.py add 이름</code> 으로 만듭니다.
        </p>

        <form onSubmit={submit} className="mt-6 grid gap-5" noValidate>
          <TextField
            label="사용자 이름"
            helper="소문자, 숫자, '.', '_', '-'"
            value={username}
            onChange={setUsername}
            autoComplete="username"
          />
          <TextField
            label="비밀번호"
            helper="10자 이상"
            value={password}
            onChange={setPassword}
            type="password"
            autoComplete="current-password"
          />
          {error ? <ErrorBanner message={error} /> : null}
          <button
            type="submit"
            disabled={busy}
            className="rounded-lg bg-[var(--color-accent)] px-4 py-2 text-sm font-semibold text-white transition hover:brightness-105 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {busy ? "로그인 중..." : "로그인"}
          </button>
        </form>
      </section>
    </main>
  );
}

export function SessionMenu() {
  const session = useSession();
  if (!session) {
    return null;
  }
  return (
    <div className="flex items-center gap-3 text-sm text-[var(--color-muted)]">
      <span>
        <span className="font-semibold text-[var(--color-ink)]">{session.username}</span> 로그인됨
      </span>
      <ActivityLogButton />
      <button
        type="button"
        onClick={logout}
        className="font-medium text-[var(--color-accent)] underline-offset-4 hover:underline"
      >
        로그아웃
      </button>
    </div>
  );
}
