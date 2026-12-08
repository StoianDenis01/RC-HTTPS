"""Formularul POST: pagina, primirea datelor, salvarea in log."""
import html
from urllib.parse import parse_qs

from .config import Config
from .errors import HttpError
from .logger import FileLog
from .request import Request, read_body

FORM_PAGE = """<!doctype html>
<meta charset="utf-8">
<title>Formular</title>
<link rel="stylesheet" href="/style.css">
<h1>Formular</h1>
<form method="POST" action="/submit">
  <p><input name="nume" maxlength="50" placeholder="Nume"></p>
  <p><textarea name="mesaj" maxlength="500" placeholder="Mesaj"></textarea></p>
  <button>Trimite</button>
</form>
<p><a href="/">Inapoi</a></p>
"""

RESULT_PAGE = """<!doctype html>
<meta charset="utf-8">
<link rel="stylesheet" href="/style.css">
<h1>Multumim!</h1>
<p>Nume: {nume}</p>
<p>Mesaj: {mesaj}</p>
<a href="/">Inapoi</a>
"""


def parse_submission(conn, req: Request, cfg: Config):
    """Valideaza si citeste campurile (nume, mesaj)."""
    content_type = req.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        raise HttpError(415)
    body = read_body(conn, req, cfg)
    try:
        fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=20)
    except (UnicodeDecodeError, ValueError):
        raise HttpError(400)
    return fields.get("nume", [""])[0][:50], fields.get("mesaj", [""])[0][:500]


def save(form_log: FileLog, timestamp: str, nume: str, mesaj: str):
    clean = lambda s: "".join(c for c in s if c.isprintable())
    form_log.write("%s | %s | %s" % (timestamp, clean(nume), clean(mesaj)))


def render_result(nume: str, mesaj: str) -> bytes:
    # html.escape = protectie XSS
    return RESULT_PAGE.format(nume=html.escape(nume), mesaj=html.escape(mesaj)).encode()
