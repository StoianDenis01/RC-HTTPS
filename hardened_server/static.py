"""Servirea fisierelor statice, cu protectie la path traversal."""
import os
from urllib.parse import unquote

from .config import Config
from .errors import HttpError
from .mime import MIME


def resolve(root: str, path: str):
    """Transforma un URL path intr-un fisier din `root` sau ridica HttpError."""
    path = unquote(path)
    if "\x00" in path or "\\" in path:
        raise HttpError(400)

    parts = [p for p in path.split("/") if p]
    if any(p.startswith(".") for p in parts):       # .., .env, .git
        raise HttpError(404)

    full = os.path.realpath(os.path.join(root, *parts))
    if full != root and not full.startswith(root + os.sep):
        raise HttpError(404)                        # traversal / symlink in afara

    if os.path.isdir(full):
        full = os.path.join(full, "index.html")     # fara directory listing

    ext = os.path.splitext(full)[1].lower()
    if ext not in MIME or not os.path.isfile(full):
        raise HttpError(404)
    return full, MIME[ext]


def load(root: str, path: str, cfg: Config):
    """Intoarce (continut, content_type)."""
    full, content_type = resolve(root, path)
    try:
        if os.path.getsize(full) > cfg.max_file_bytes:
            raise HttpError(413)
        with open(full, "rb") as f:
            return f.read(), content_type
    except OSError:
        raise HttpError(404)
