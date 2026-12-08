"""Servirea fisierelor statice, cu protectie la path traversal."""
import os
from urllib.parse import unquote

from .config import Config
from .errors import HttpError
from .mime import MIME


def resolve(root: str, path: str):
    """Transforma un URL path intr-un fisier din `root` sau ridica HttpError.

    Atacul "path traversal": cererea "GET /../../etc/passwd" incearca sa iasa din
    folderul public si sa citeasca fisiere private. Ne aparam in trei pasi.
    """
    # Pasul 1: decodam %XX, altfel "%2e%2e" (adica "..") ar trece de verificari
    path = unquote(path)
    if "\x00" in path or "\\" in path:
        raise HttpError(400)       # octet nul si backslash: trucuri clasice de ocolire

    # Pasul 2: impartim in segmente si refuzam orice segment care incepe cu "."
    # Asta blocheaza "..", dar si fisiere ascunse ca ".env" sau ".git".
    parts = [p for p in path.split("/") if p]
    if any(p.startswith(".") for p in parts):
        raise HttpError(404)       # 404, nu 403: nu confirmam ca fisierul exista

    # Pasul 3 (cel mai important): realpath rezolva ".." si symlink-urile, apoi
    # verificam ca rezultatul FINAL este tot in interiorul folderului public.
    # Adaugam os.sep ca "/public2" sa nu treaca drept "/public".
    full = os.path.realpath(os.path.join(root, *parts))
    if full != root and not full.startswith(root + os.sep):
        raise HttpError(404)

    # Un director cere index.html din el; NU listam niciodata continutul directoarelor
    if os.path.isdir(full):
        full = os.path.join(full, "index.html")

    # Whitelist: doar extensiile din mime.py, si doar daca fisierul exista
    ext = os.path.splitext(full)[1].lower()
    if ext not in MIME or not os.path.isfile(full):
        raise HttpError(404)
    return full, MIME[ext]


def load(root: str, path: str, cfg: Config):
    """Intoarce (continut, content_type) pentru fisierul cerut."""
    full, content_type = resolve(root, path)
    try:
        # Refuzam fisierele uriase: le-am citi integral in memorie
        if os.path.getsize(full) > cfg.max_file_bytes:
            raise HttpError(413)
        with open(full, "rb") as f:
            return f.read(), content_type
    except OSError:
        # fisier disparut intre verificare si citire, sau fara drepturi de citire
        raise HttpError(404)
