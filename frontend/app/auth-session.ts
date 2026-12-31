// The logged-in user's access token.
//
// Kept in sessionStorage: it survives a page reload but not closing the tab,
// and it is never sent automatically like a cookie (the API helpers add it to
// the Authorization header), so other sites cannot make requests with it.

export type Session = {
  token: string;
  username: string;
  expiresAt: number; // unix seconds
};

const SESSION_KEY = "border-checker-session-v1";

// Answers saved in localStorage belong to whoever was logged in; an explicit
// logout removes them so the next person on this browser starts clean.
const USER_SCOPED_STORAGE_KEYS = ["border-checker-guided-flow-v2"];

const listeners = new Set<() => void>();
let cachedRaw: string | null | undefined;
let cachedSession: Session | null = null;
// Used when sessionStorage is blocked (some private modes): the login then
// lasts until the page is reloaded.
let memoryRaw: string | null = null;

function readRaw(): string | null {
  try {
    return window.sessionStorage.getItem(SESSION_KEY);
  } catch {
    return memoryRaw;
  }
}

function parse(raw: string | null): Session | null {
  if (!raw) {
    return null;
  }
  try {
    const value = JSON.parse(raw) as Partial<Session>;
    if (
      typeof value.token === "string" &&
      typeof value.username === "string" &&
      typeof value.expiresAt === "number"
    ) {
      return { token: value.token, username: value.username, expiresAt: value.expiresAt };
    }
  } catch {}
  return null;
}

function notify() {
  for (const listener of listeners) {
    listener();
  }
}

export function getSession(): Session | null {
  if (typeof window === "undefined") {
    return null;
  }
  const raw = readRaw();
  if (raw !== cachedRaw) {
    cachedRaw = raw;
    cachedSession = parse(raw);
  }
  if (cachedSession && cachedSession.expiresAt * 1000 <= Date.now()) {
    return null;
  }
  return cachedSession;
}

export function getServerSession(): Session | null {
  return null;
}

export function subscribeSession(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function saveSession(session: Session) {
  memoryRaw = JSON.stringify(session);
  try {
    window.sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
  } catch {}
  notify();
}

// Called when the server answers 401: the token expired or was revoked.
// Saved answers are kept so the same person can log in and continue.
export function endSession() {
  memoryRaw = null;
  try {
    window.sessionStorage.removeItem(SESSION_KEY);
  } catch {}
  notify();
}

export function logout() {
  for (const key of USER_SCOPED_STORAGE_KEYS) {
    try {
      window.localStorage.removeItem(key);
    } catch {}
  }
  endSession();
}

export function authorizationHeader(): Record<string, string> {
  const session = getSession();
  return session ? { Authorization: `Bearer ${session.token}` } : {};
}
