r"""Citirea si validarea cererilor HTTP (parsare manuala, cu limite).

O cerere HTTP/1.1 este text, de forma:

    GET /index.html HTTP/1.1\r\n          <- linia de cerere (metoda, cale, versiune)
    Host: localhost\r\n                   <- headere, unul pe linie: "Nume: valoare"
    User-Agent: curl\r\n
    \r\n                                  <- linie goala = sfarsitul headerelor
    (corpul, doar la POST)

Aici citim acest text de pe socket si il transformam intr-un obiect `Request`,
verificand strict fiecare regula. Orice abatere => HttpError cu codul potrivit.
"""
import socket
import ssl
import time
from dataclasses import dataclass, field

from .config import Config
from .errors import HttpError


@dataclass
class Request:
    """O cerere deja validata."""
    request_line: str       # linia completa, pastrata pentru log
    method: str             # GET, HEAD, POST...
    target: str             # adresa ceruta, ex. "/form?x=1"
    headers: dict = field(default_factory=dict)   # nume (litere mici) -> valoare
    # Cand citim headerele, e posibil sa fi primit deja si inceputul corpului in
    # acelasi pachet. Il pastram aici ca sa nu-l pierdem.
    leftover: bytes = b""

    @property
    def path(self) -> str:
        """Adresa fara ?parametri si fara #fragment."""
        return self.target.split("?", 1)[0].split("#", 1)[0]


def read_head(conn, cfg: Config):
    r"""Citeste de pe socket pana la \r\n\r\n (sfarsitul headerelor).

    Apara de: headere uriase (431/414) si de Slowloris (408), prin limita de marime
    si un deadline TOTAL (nu doar un timeout pe pachet).
    """
    # Momentul pana la care trebuie sa terminam. Ceasul porneste O SINGURA data, deci
    # un atacator care trimite un octet pe secunda nu il poate prelungi la infinit.
    deadline = time.monotonic() + cfg.header_deadline
    buf = b""
    while b"\r\n\r\n" not in buf:
        if time.monotonic() > deadline:
            raise HttpError(408)                      # a durat prea mult in total
        if len(buf) > cfg.max_header_bytes + cfg.max_request_line:
            raise HttpError(431)                      # prea multe date fara sfarsit de headere
        try:
            chunk = conn.recv(1024)                   # are si timeout propriu (recv_timeout)
        except (socket.timeout, ssl.SSLError):
            raise HttpError(408)                      # clientul a tacut prea mult
        if not chunk:
            raise ConnectionError("client inchis")    # clientul a inchis conexiunea
        buf += chunk
        # Daca inca nu am vazut un sfarsit de linie si avem deja prea mult text,
        # linia de cerere este prea lunga.
        if b"\r\n" not in buf and len(buf) > cfg.max_request_line:
            raise HttpError(414)
    # Despartim headerele de eventualul inceput de corp primit in acelasi pachet
    head, _, leftover = buf.partition(b"\r\n\r\n")
    return head, leftover


def parse_head(head: bytes, leftover: bytes, cfg: Config) -> Request:
    """Valideaza strict linia de cerere si headerele; intoarce un `Request`."""
    # HTTP-ul de baza e ASCII. Octeti ciudati = cerere suspecta sau stricata.
    try:
        text = head.decode("ascii")
    except UnicodeDecodeError:
        raise HttpError(400)

    lines = text.split("\r\n")
    request_line = lines[0]
    if len(request_line) > cfg.max_request_line:
        raise HttpError(414)

    # --- linia de cerere: exact trei parti separate prin spatiu ---
    parts = request_line.split(" ")
    if len(parts) != 3 or not all(parts):
        raise HttpError(400)                          # ex. "GARBAGE" sau spatii dublate
    method, target, version = parts
    if not version.startswith("HTTP/"):
        raise HttpError(400)
    if version != "HTTP/1.1":
        raise HttpError(505)                          # HTTP/1.0, HTTP/2 etc. nu sunt suportate
    if not target.startswith("/"):
        raise HttpError(400)                          # adresa trebuie sa inceapa cu /

    # --- limite pentru headere ---
    if len(lines) - 1 > cfg.max_headers:
        raise HttpError(431)                          # prea multe headere
    if len(text) - len(request_line) > cfg.max_header_bytes:
        raise HttpError(431)                          # headere prea mari in total

    # --- headerele, unul cate unul ---
    headers = {}
    for line in lines[1:]:
        # fiecare linie trebuie sa fie "Nume: valoare" si sa nu inceapa cu spatiu
        # (liniile care incep cu spatiu sunt o veche tehnica de ascundere a headerelor)
        if ":" not in line or line[0] in " \t":
            raise HttpError(400)
        name, value = line.split(":", 1)
        name = name.strip().lower()                   # numele nu tine cont de litere mari/mici
        if not name or " " in name:
            raise HttpError(400)
        # Un Content-Length sau Host dublat e ambiguu: un proxy si serverul ar putea
        # alege valori diferite (atac "request smuggling"). Il refuzam.
        if name in headers and name in ("content-length", "host"):
            raise HttpError(400)
        headers[name] = value.strip()

    if "host" not in headers:
        raise HttpError(400)                          # obligatoriu in HTTP/1.1
    if "transfer-encoding" in headers:
        # Nu implementam "chunked". Daca l-am ignora, serverul si un proxy ar putea
        # interpreta diferit unde se termina cererea (request smuggling). Refuzam.
        raise HttpError(400)

    return Request(request_line, method, target, headers, leftover)


def read_body(conn, req: Request, cfg: Config) -> bytes:
    """Citeste corpul cererii (la POST), cu limita de marime si deadline TOTAL."""
    length = req.headers.get("content-length")
    if length is None:
        raise HttpError(411)                          # POST trebuie sa spuna cat de mare e corpul
    if not length.isdigit():
        raise HttpError(400)                          # "-5", "abc", "1e9" etc.
    n = int(length)
    if n > cfg.max_body:
        raise HttpError(413)                          # refuzam INAINTE sa citim corpul

    # Ca la headere: un singur deadline pentru tot corpul (anti Slowloris)
    deadline = time.monotonic() + cfg.body_deadline
    body = req.leftover[:n]                           # o parte poate fi deja primita
    while len(body) < n:
        if time.monotonic() > deadline:
            raise HttpError(408)
        try:
            chunk = conn.recv(min(4096, n - len(body)))   # nu citim mai mult decat trebuie
        except (socket.timeout, ssl.SSLError):
            raise HttpError(408)
        if not chunk:
            raise HttpError(400)                      # clientul a inchis inainte sa trimita tot
        body += chunk
    return body
