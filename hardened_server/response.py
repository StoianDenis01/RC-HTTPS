r"""Construirea si trimiterea raspunsurilor HTTP.

Un raspuns HTTP/1.1 arata asa:

    HTTP/1.1 200 OK\r\n                  <- linia de stare (versiune, cod, text)
    Content-Type: text/html\r\n          <- headere
    Content-Length: 12\r\n
    \r\n                                 <- linie goala
    <h1>ok</h1>                          <- corpul
"""
import time

from .errors import REASONS

# Headere trimise pe FIECARE raspuns, care instruiesc browserul sa fie mai prudent:
#  - nosniff: nu ghici tipul fisierului; foloseste exact Content-Type-ul trimis
#  - X-Frame-Options: DENY: pagina nu poate fi pusa intr-un <iframe> (anti clickjacking)
#  - Referrer-Policy: nu trimite adresa paginii curente catre alte site-uri
#  - Content-Security-Policy: browserul incarca resurse doar de la noi (limiteaza XSS)
#  - Cross-Origin-Opener-Policy: izoleaza pagina de ferestre ale altor site-uri
SECURITY_HEADERS = (
    "X-Content-Type-Options: nosniff\r\n"
    "X-Frame-Options: DENY\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "Content-Security-Policy: default-src 'self'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'\r\n"
    "Cross-Origin-Opener-Policy: same-origin\r\n"
)

# HSTS: spune browserului "pentru urmatorul an, foloseste doar HTTPS pentru acest site".
# Se trimite NUMAI pe conexiuni HTTPS (pe HTTP simplu n-ar avea sens).
HSTS = "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"


class Responder:
    def __init__(self, use_tls: bool):
        self.use_tls = use_tls

    def send(self, conn, code: int, body: bytes = b"",
             content_type: str = "text/plain; charset=utf-8",
             head_only: bool = False, extra: str = "") -> int:
        """Trimite un raspuns complet si intoarce numarul de octeti din corp (pentru log).

        head_only=True se foloseste la HEAD: se trimit doar headerele, fara corp,
        dar Content-Length ramane cel real (asa cere standardul).
        """
        date = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime())
        head = (
            "HTTP/1.1 %d %s\r\n"
            "Date: %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %d\r\n"
            "Connection: close\r\n"        # o cerere = o conexiune (mai simplu si mai sigur)
            "Cache-Control: no-cache\r\n"
            "%s%s%s\r\n"                   # headere de securitate, HSTS (optional), extra, linia goala
        ) % (code, REASONS[code], date, content_type, len(body),
             SECURITY_HEADERS, HSTS if self.use_tls else "", extra)
        # NU trimitem un header "Server:", ca sa nu dam atacatorilor informatii despre versiune.
        conn.sendall(head.encode("ascii") + (b"" if head_only else body))
        return len(body)

    def error(self, conn, code: int, head_only: bool = False) -> int:
        """Raspuns de eroare minimal (text simplu, fara detalii despre server)."""
        extra = ""
        if code == 405:
            extra = "Allow: GET, HEAD, POST\r\n"   # standardul cere sa listam metodele permise
        elif code == 429:
            extra = "Retry-After: 1\r\n"           # spune clientului sa reincerce peste 1 secunda
        body = ("%d %s\n" % (code, REASONS[code])).encode()
        return self.send(conn, code, body, head_only=head_only, extra=extra)
