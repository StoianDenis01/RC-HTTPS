"""Formularul POST: pagina, primirea datelor, salvarea in log."""
import html
from urllib.parse import parse_qs

from .config import Config
from .errors import HttpError
from .logger import FileLog
from .request import Request, read_body

# Pagina cu formularul (servita la /form). Campurile au `maxlength` si pentru
# utilizator, dar NU ne bazam pe asta: serverul valideaza oricum tot, pentru ca un
# atacator nu foloseste browserul, trimite cereri direct.
FORM_PAGE = """<!doctype html>
<html lang="ro">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Formular de contact</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <main class="card">
    <h1>Trimite-ne un mesaj</h1>
    <p class="subtitle">Completează câmpurile de mai jos și apasă „Trimite".</p>

    <form method="POST" action="/submit">
      <div class="field">
        <label for="nume">Nume</label>
        <input id="nume" name="nume" type="text" maxlength="50" required
               autocomplete="name" placeholder="ex. Ana Popescu">
      </div>

      <div class="field">
        <label for="mesaj">Mesaj</label>
        <textarea id="mesaj" name="mesaj" maxlength="500" required
                  placeholder="Scrie mesajul tău aici..."></textarea>
        <small class="hint">Maximum 500 de caractere.</small>
      </div>

      <button class="btn" type="submit">Trimite mesajul</button>
    </form>

    <p class="back"><a href="/">&larr; Înapoi la pagina principală</a></p>
  </main>
</body>
</html>
"""

# Pagina de raspuns; {nume} si {mesaj} se completeaza cu text DEJA ESCAPAT
RESULT_PAGE = """<!doctype html>
<html lang="ro">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Mulțumim!</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <main class="card center">
    <div class="icon-ok">&#10003;</div>
    <h1>Mulțumim!</h1>
    <p class="subtitle">Mesajul tău a fost primit.</p>

    <dl class="summary">
      <dt>Nume</dt>
      <dd>{nume}</dd>
      <dt>Mesaj</dt>
      <dd>{mesaj}</dd>
    </dl>

    <a class="btn" href="/form">Trimite alt mesaj</a>
    <p class="back"><a href="/">&larr; Înapoi la pagina principală</a></p>
  </main>
</body>
</html>"""


def parse_submission(conn, req: Request, cfg: Config):
    """Valideaza si citeste campurile (nume, mesaj) din corpul cererii POST."""
    # Acceptam un singur format: cel trimis de un formular HTML obisnuit
    content_type = req.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        raise HttpError(415)
    body = read_body(conn, req, cfg)       # cu limita de marime (413) si timeout (408)
    try:
        # max_num_fields: limiteaza numarul de campuri (altfel un corp cu mii de
        # campuri mici ar consuma procesor)
        fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=20)
    except (UnicodeDecodeError, ValueError):
        raise HttpError(400)
    # Luam doar campurile asteptate si le taiem la lungimea maxima
    return fields.get("nume", [""])[0][:50], fields.get("mesaj", [""])[0][:500]


def save(form_log: FileLog, timestamp: str, nume: str, mesaj: str):
    """Salveaza trimiterea intr-o singura linie din submissions.log."""
    # Eliminam caracterele neprintabile (inclusiv newline), altfel cineva ar putea
    # inventa linii false in fisier (log injection)
    clean = lambda s: "".join(c for c in s if c.isprintable())
    form_log.write("%s | %s | %s" % (timestamp, clean(nume), clean(mesaj)))


def render_result(nume: str, mesaj: str) -> bytes:
    """Pagina de raspuns, cu datele utilizatorului escapate.

    Atacul XSS: cineva scrie <script>...</script> in mesaj. Daca l-am pune in pagina
    cum e, browserul l-ar executa. html.escape transforma "<" in "&lt;" etc., deci
    textul se afiseaza ca text si nu ruleaza.
    """
    return RESULT_PAGE.format(nume=html.escape(nume), mesaj=html.escape(mesaj)).encode()
