"""Append-only audit log: who did what, when, from where, and how it ended.

Each entry is one JSON line in ``backend/data/audit_log.jsonl`` (or the file
named by ``BORDER_CHECKER_AUDIT_LOG_FILE``). Entries are chained: every entry
stores the SHA-256 of the previous entry, and its own hash covers that value.
Editing, deleting or reordering a line breaks the chain from that point on,
which ``verify_chain`` (and ``scripts/audit_log.py verify``) reports. The
chain shows tampering; it does not prevent someone with write access to the
file from rewriting the whole file, so the file should also be shipped to
storage the API server cannot modify when this runs in production.

What is never written: passwords, access tokens, AWS secret keys, session
tokens and ExternalIds. Callers pass only the details listed in the event and
``_clean`` drops anything that is not a short scalar or a list of them.

A failure to write the log is reported in the server log and does not fail
the user's request (see docs/SECURITY.md, remaining risks).
"""

import contextvars
import hashlib
import json
import logging
import os
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from fastapi import HTTPException

logger = logging.getLogger("border_checker.audit")

AUDIT_LOG_FILE_ENV = "BORDER_CHECKER_AUDIT_LOG_FILE"
DEFAULT_AUDIT_LOG_FILE = Path(__file__).resolve().parents[2] / "data" / "audit_log.jsonl"
GENESIS_HASH = "0" * 64
MAX_TEXT_LENGTH = 200
MAX_LIST_ITEMS = 20

OUTCOMES = {"success", "failure", "denied"}


class NotOwnedError(ValueError):
    """Someone else's resource. The caller gets the same message as for a
    missing one; only the audit log records that it was an ownership denial."""

# Request-scoped values set by the middleware in app/main.py.
request_context: contextvars.ContextVar[Dict[str, str]] = contextvars.ContextVar(
    "audit_request_context", default={}
)

_LOCK = threading.Lock()
# path -> (sequence number, hash) of the last entry written to that file
_TAIL: Dict[str, Tuple[int, str]] = {}


def audit_log_file() -> Path:
    override = os.getenv(AUDIT_LOG_FILE_ENV, "").strip()
    return Path(override) if override else DEFAULT_AUDIT_LOG_FILE


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _clean_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:MAX_TEXT_LENGTH]
    if isinstance(value, (list, tuple, set)):
        items = [_clean_value(item) for item in list(value)[:MAX_LIST_ITEMS]]
        return [item for item in items if item is not _DROP]
    return _DROP


_DROP = object()


def _clean(details: Dict[str, Any]) -> Dict[str, Any]:
    cleaned = {}
    for key, value in details.items():
        value = _clean_value(value)
        if value is not _DROP:
            cleaned[str(key)[:64]] = value
    return cleaned


def entry_hash(entry: Dict[str, Any]) -> str:
    """Hash of an entry without its own ``hash`` field (canonical JSON)."""
    body = {key: value for key, value in entry.items() if key != "hash"}
    canonical = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _read_tail(path: Path) -> Tuple[int, str]:
    """Sequence number and hash of the last entry in the file."""
    if not path.exists():
        return 0, GENESIS_HASH
    last_line = ""
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                last_line = line
    if not last_line:
        return 0, GENESIS_HASH
    try:
        last = json.loads(last_line)
        return int(last["seq"]), str(last["hash"])
    except (ValueError, KeyError, TypeError):
        # A broken last line is kept as evidence; new entries chain on from a
        # marker so verify_chain points at the broken line.
        return 0, "unreadable-previous-entry"


def record(
    action: str,
    user: Optional[str],
    outcome: str,
    **details: Any,
) -> Optional[Dict[str, Any]]:
    """Append one entry. Returns it, or ``None`` if writing failed."""
    if outcome not in OUTCOMES:
        raise ValueError(f"unknown audit outcome: {outcome}")
    context = request_context.get()
    path = audit_log_file()
    try:
        with _LOCK:
            key = str(path)
            if key not in _TAIL:
                _TAIL[key] = _read_tail(path)
            seq, previous = _TAIL[key]
            entry = {
                "seq": seq + 1,
                "time": _now(),
                "user": (user or None) and str(user)[:64],
                "action": action,
                "outcome": outcome,
                "client_ip": context.get("client_ip"),
                "request_id": context.get("request_id"),
                "details": _clean(details),
                "prev_hash": previous,
            }
            entry["hash"] = entry_hash(entry)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            _TAIL[key] = (entry["seq"], entry["hash"])
            return entry
    except OSError:
        logger.exception("Could not write audit log entry for %s", action)
        return None


def reset_cache() -> None:
    """Forget the cached tail (tests, or after the file was replaced)."""
    with _LOCK:
        _TAIL.clear()


@contextmanager
def audited(action: str, user: Optional[str], **details: Any) -> Iterator[Dict[str, Any]]:
    """Record ``action`` once the block ends.

    The block may add details (for example the decision) to the yielded dict.
    HTTP 401/403/429 and ownership refusals (``NotOwnedError``) count as
    ``denied``, any other error as ``failure``; the error is re-raised unchanged.
    """
    entry: Dict[str, Any] = dict(details)
    try:
        yield entry
    except HTTPException as error:
        not_owner = isinstance(error.__cause__, NotOwnedError)
        outcome = "denied" if not_owner or error.status_code in {401, 403, 429} else "failure"
        if not_owner:
            entry["reason"] = "not_owner"
        record(action, user, outcome, status_code=error.status_code, **entry)
        raise
    except Exception:
        record(action, user, "failure", status_code=500, **entry)
        raise
    else:
        record(action, user, "success", **entry)


def read_entries(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    path = path or audit_log_file()
    if not path.exists():
        return []
    entries = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                entries.append(json.loads(line))
            except ValueError:
                entries.append({"_unreadable": line.rstrip("\n")})
    return entries


def entries_for_user(user: str, limit: int = 50) -> List[Dict[str, Any]]:
    """Most recent entries of one user, newest first."""
    mine = [
        entry
        for entry in read_entries()
        if isinstance(entry, dict) and entry.get("user") == user and "_unreadable" not in entry
    ]
    return list(reversed(mine))[:limit]


def verify_chain(path: Optional[Path] = None) -> List[str]:
    """Return problems found in the chain; an empty list means intact."""
    problems: List[str] = []
    previous = GENESIS_HASH
    expected_seq = 1
    for line_number, entry in enumerate(read_entries(path), start=1):
        if "_unreadable" in entry:
            problems.append(f"line {line_number}: not valid JSON")
            previous = "unreadable-previous-entry"
            expected_seq += 1
            continue
        if entry.get("prev_hash") != previous:
            problems.append(f"line {line_number}: previous-hash link broken (entry edited, removed or reordered)")
        if entry.get("hash") != entry_hash(entry):
            problems.append(f"line {line_number}: content does not match its hash (entry edited)")
        if entry.get("seq") != expected_seq:
            problems.append(f"line {line_number}: sequence {entry.get('seq')} where {expected_seq} was expected")
        previous = str(entry.get("hash"))
        expected_seq = (entry.get("seq") if isinstance(entry.get("seq"), int) else expected_seq) + 1
    return problems
