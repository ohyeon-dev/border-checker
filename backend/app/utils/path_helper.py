import os
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def get_backend_root() -> Path:
    # Resolving a path asks the operating system every time, and this runs on
    # every request, so the answer is computed once.
    return Path(__file__).resolve().parents[2]


@lru_cache(maxsize=32)
def _resolved_directory(directory: Path) -> Path:
    return directory.resolve()


POLICY_PACKS_DIR_ENV = "BORDER_CHECKER_POLICY_PACKS_DIR"


def get_policy_packs_root() -> Path:
    """Folder that holds one sub-folder per policy pack.

    ``BORDER_CHECKER_POLICY_PACKS_DIR`` points the server at a different
    folder (for example one with an extra in-house pack). The value comes from
    the server operator, never from a request.
    """
    override = os.getenv(POLICY_PACKS_DIR_ENV, "").strip()
    if override:
        return Path(override)
    return get_backend_root() / "policy_packs"


def get_policy_pack_path(pack_id: str = "gdpr") -> Path:
    return get_policy_packs_root() / pack_id


def get_sample_input_path() -> Path:
    return get_backend_root() / "sample_inputs"


def resolve_child_file(base_dir: Path, file_name: str) -> Path:
    """Resolve a user-supplied file name strictly inside ``base_dir``.

    Rejects absolute paths, directory components and anything that escapes
    the base directory (path traversal).
    """
    if not file_name or not isinstance(file_name, str):
        raise ValueError("File name must be a non-empty string.")

    candidate = Path(file_name)
    if (
        candidate.is_absolute()
        or candidate.anchor
        or len(candidate.parts) != 1
        or candidate.name in {".", ".."}
    ):
        raise ValueError(f"Invalid file name: {file_name}")

    base = _resolved_directory(base_dir)
    resolved = (base / candidate.name).resolve()
    if resolved.parent != base:
        raise ValueError(f"Invalid file name: {file_name}")
    return resolved
