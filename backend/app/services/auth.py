"""User accounts, password checks and signed access tokens.

Only the Python standard library is used:

- Passwords are stored as scrypt hashes with a random salt
  (``backend/data/users.json`` by default, never committed).
- After a successful login the server returns a signed token
  (HMAC-SHA256 over a small JSON payload). The browser sends it back in the
  ``Authorization: Bearer`` header. No cookies are used, so CORS credentials
  stay disabled and there is no cross-site request forgery surface.
- Each token carries a fingerprint of the user's current password hash.
  Removing the user or changing the password therefore invalidates every
  token issued before, without a server-side session table.

Accounts are created by an operator with ``scripts/manage_users.py``;
there is no self sign-up.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

USERS_FILE_ENV = "BORDER_CHECKER_USERS_FILE"
AUTH_SECRET_ENV = "BORDER_CHECKER_AUTH_SECRET"
TOKEN_TTL_ENV = "BORDER_CHECKER_AUTH_TOKEN_TTL_SECONDS"

DEFAULT_USERS_FILE = Path(__file__).resolve().parents[2] / "data" / "users.json"
DEFAULT_TOKEN_TTL_SECONDS = 8 * 3600
MIN_SECRET_LENGTH = 32
MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 256

USERNAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,31}$")

# scrypt cost: about 16 MiB of memory and tens of milliseconds per check.
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32

# Login throttling: after MAX_FAILURES wrong passwords within FAILURE_WINDOW
# seconds, that username is locked for LOCK_SECONDS. Unknown usernames are
# counted the same way, so the lock does not reveal which accounts exist.
MAX_FAILURES = 5
FAILURE_WINDOW_SECONDS = 15 * 60
LOCK_SECONDS = 5 * 60
MAX_TRACKED_USERNAMES = 10_000

_STORE_LOCK = threading.RLock()
_FAILURES_LOCK = threading.Lock()
_FAILURES: Dict[str, Dict[str, float]] = {}
_PROCESS_SECRET = secrets.token_bytes(32)
_warned_about_secret = False


class LoginLocked(Exception):
    """Too many failed logins for this username; try again later."""


# --- users file ---------------------------------------------------------------


def users_file() -> Path:
    override = os.getenv(USERS_FILE_ENV, "").strip()
    return Path(override) if override else DEFAULT_USERS_FILE


def _read_users() -> Dict[str, Dict[str, str]]:
    path = users_file()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        logger.error("Users file %s is not valid JSON; no one can log in.", path)
        return {}
    return data if isinstance(data, dict) else {}


def _write_users(users: Dict[str, Dict[str, str]]) -> None:
    path = users_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_name(path.name + ".tmp")
    temp_path.write_text(json.dumps(users, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp_path, path)


def validate_username(username: str) -> str:
    if not USERNAME_PATTERN.fullmatch(username or ""):
        raise ValueError(
            "사용자 이름은 소문자, 숫자, '.', '_', '-' 로 3~32자이고 소문자나 숫자로 시작해야 합니다."
        )
    return username


def validate_password(password: str) -> str:
    if not (MIN_PASSWORD_LENGTH <= len(password or "") <= MAX_PASSWORD_LENGTH):
        raise ValueError(
            f"비밀번호는 {MIN_PASSWORD_LENGTH}~{MAX_PASSWORD_LENGTH}자여야 합니다."
        )
    return password


# --- password hashing ---------------------------------------------------------


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def _check_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = _unb64(digest)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=_unb64(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


# Used when the username does not exist, so a wrong username takes as long
# as a wrong password and response time does not reveal valid accounts.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


# --- account management (used by scripts/manage_users.py and tests) ------------


def set_user(username: str, password: str) -> None:
    """Create the user or replace their password."""
    validate_username(username)
    validate_password(password)
    with _STORE_LOCK:
        users = _read_users()
        users[username] = {"password_hash": hash_password(password)}
        _write_users(users)


def remove_user(username: str) -> bool:
    with _STORE_LOCK:
        users = _read_users()
        if username not in users:
            return False
        del users[username]
        _write_users(users)
        return True


def list_users() -> List[str]:
    with _STORE_LOCK:
        return sorted(_read_users())


def _password_hash(username: str) -> Optional[str]:
    with _STORE_LOCK:
        record = _read_users().get(username)
    if not isinstance(record, dict):
        return None
    value = record.get("password_hash")
    return value if isinstance(value, str) else None


# --- login throttling -----------------------------------------------------------


def _check_not_locked(username: str, now: float) -> None:
    with _FAILURES_LOCK:
        entry = _FAILURES.get(username)
        if entry and entry.get("locked_until", 0) > now:
            raise LoginLocked()


def _record_failure(username: str, now: float) -> None:
    with _FAILURES_LOCK:
        entry = _FAILURES.get(username)
        if entry is None or now - entry["first"] > FAILURE_WINDOW_SECONDS:
            if len(_FAILURES) >= MAX_TRACKED_USERNAMES:
                _FAILURES.clear()
            entry = {"first": now, "count": 0, "locked_until": 0}
            _FAILURES[username] = entry
        entry["count"] += 1
        if entry["count"] >= MAX_FAILURES:
            entry["locked_until"] = now + LOCK_SECONDS


def _clear_failures(username: str) -> None:
    with _FAILURES_LOCK:
        _FAILURES.pop(username, None)


def reset_login_throttle() -> None:
    with _FAILURES_LOCK:
        _FAILURES.clear()


def authenticate(username: str, password: str) -> bool:
    """Check a username and password. Raises ``LoginLocked`` when throttled."""
    now = time.time()
    _check_not_locked(username, now)
    stored = _password_hash(username)
    ok = _check_password(password, stored or _DUMMY_HASH) and stored is not None
    if ok:
        _clear_failures(username)
    else:
        _record_failure(username, now)
    return ok


# --- tokens ---------------------------------------------------------------------


def _secret() -> bytes:
    global _warned_about_secret
    configured = os.getenv(AUTH_SECRET_ENV, "")
    if len(configured) >= MIN_SECRET_LENGTH:
        return configured.encode("utf-8")
    if not _warned_about_secret:
        logger.warning(
            "%s is not set (or shorter than %d characters). Using a random key "
            "for this process: tokens stop working when the server restarts.",
            AUTH_SECRET_ENV,
            MIN_SECRET_LENGTH,
        )
        _warned_about_secret = True
    return _PROCESS_SECRET


def token_ttl_seconds() -> int:
    try:
        value = int(os.getenv(TOKEN_TTL_ENV, ""))
    except ValueError:
        return DEFAULT_TOKEN_TTL_SECONDS
    return value if value > 0 else DEFAULT_TOKEN_TTL_SECONDS


def _password_fingerprint(stored_hash: str) -> str:
    return hashlib.sha256(stored_hash.encode("utf-8")).hexdigest()[:16]


def _sign(payload_part: str) -> str:
    return _b64(hmac.new(_secret(), payload_part.encode("ascii"), hashlib.sha256).digest())


def issue_token(username: str, now: Optional[float] = None) -> Dict[str, object]:
    stored = _password_hash(username)
    if stored is None:
        raise ValueError("unknown user")
    issued = int(now if now is not None else time.time())
    expires = issued + token_ttl_seconds()
    payload = {
        "sub": username,
        "iat": issued,
        "exp": expires,
        "pwv": _password_fingerprint(stored),
    }
    payload_part = _b64(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    return {
        "access_token": f"{payload_part}.{_sign(payload_part)}",
        "expires_at": expires,
    }


def verify_token(token: str, now: Optional[float] = None) -> Optional[str]:
    """Return the username for a valid token, otherwise ``None``."""
    try:
        payload_part, signature = token.split(".")
    except (AttributeError, ValueError):
        return None
    if not hmac.compare_digest(signature, _sign(payload_part)):
        return None
    try:
        payload = json.loads(_unb64(payload_part))
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None

    username = payload.get("sub")
    expires = payload.get("exp")
    if not isinstance(username, str) or not isinstance(expires, int):
        return None
    if expires <= (now if now is not None else time.time()):
        return None

    stored = _password_hash(username)
    if stored is None or not hmac.compare_digest(
        str(payload.get("pwv", "")), _password_fingerprint(stored)
    ):
        return None
    return username
