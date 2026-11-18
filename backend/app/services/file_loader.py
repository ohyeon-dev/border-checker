import json
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Tuple

import yaml


def load_json_file(file_path: Path) -> Any:
    if not file_path.exists():
        # Only expose the file name, never the server's absolute path.
        raise FileNotFoundError(f"JSON file not found: {file_path.name}")

    with file_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def load_yaml_file(file_path: Path) -> Any:
    if not file_path.exists():
        raise FileNotFoundError(f"YAML file not found: {file_path.name}")

    with file_path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    return data or {}


# (cache name, resolved path) -> (mtime_ns, size, built value)
_FILE_CACHE: Dict[Tuple[str, str], Tuple[int, int, Any]] = {}
_FILE_CACHE_LOCK = threading.Lock()


def load_cached(
    file_path: Path,
    cache_name: str,
    builder: Callable[[Path], Any],
) -> Any:
    """Return ``builder(file_path)``, reusing the result while the file is unchanged.

    Policy packs and input schemas are read on every evaluation request.
    Parsing and validating the same 30-50 KB JSON each time was most of the
    request time, so the built object is kept and reused until the file's
    modification time or size changes. Editing a pack file therefore still
    takes effect on the next request without restarting the server.

    The cached object is shared between requests and must be treated as
    read-only by callers.
    """
    if not file_path.exists():
        raise FileNotFoundError(f"JSON file not found: {file_path.name}")

    stat = file_path.stat()
    key = (cache_name, str(file_path))

    with _FILE_CACHE_LOCK:
        cached = _FILE_CACHE.get(key)
        if cached and cached[0] == stat.st_mtime_ns and cached[1] == stat.st_size:
            return cached[2]

    value = builder(file_path)

    with _FILE_CACHE_LOCK:
        _FILE_CACHE[key] = (stat.st_mtime_ns, stat.st_size, value)

    return value


def clear_file_cache() -> None:
    with _FILE_CACHE_LOCK:
        _FILE_CACHE.clear()
