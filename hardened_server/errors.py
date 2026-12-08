"""Erori HTTP si textele standard ale codurilor de stare.

Idee de baza a proiectului: oriunde in cod apare o problema cu cererea, ridicam
`HttpError(cod)`. Nimeni nu trimite raspunsul de eroare direct; `handler.py` prinde
exceptia si construieste raspunsul. Asa codul ramane simplu si fara duplicari.
"""

# Codul numeric -> textul standard din linia de stare ("HTTP/1.1 404 Not Found").
REASONS = {
    200: "OK",                              # totul bine
    400: "Bad Request",                     # cerere malformata
    404: "Not Found",                       # fisierul nu exista / nu avem voie sa-l aratam
    405: "Method Not Allowed",              # metoda HTTP nepermisa (PUT, DELETE...)
    408: "Request Timeout",                 # clientul a trimis prea incet (Slowloris)
    411: "Length Required",                 # POST fara Content-Length
    413: "Payload Too Large",               # corp sau fisier prea mare
    414: "URI Too Long",                    # linia cu adresa e prea lunga
    415: "Unsupported Media Type",          # Content-Type nepermis la POST
    429: "Too Many Requests",               # rate limiting
    431: "Request Header Fields Too Large", # headere prea mari / prea multe
    505: "HTTP Version Not Supported",      # altceva decat HTTP/1.1
}


class HttpError(Exception):
    """Ridicata oriunde in cod; handler-ul o transforma in raspuns HTTP.

    Exemplu:  raise HttpError(404)   ->   clientul primeste "404 Not Found".
    """

    def __init__(self, code: int):
        super().__init__(code)
        self.code = code
