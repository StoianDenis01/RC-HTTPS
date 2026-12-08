"""Procesarea unei conexiuni: cerere -> rutare -> raspuns -> log.

Aici se leaga toate piesele. Pentru fiecare client conectat se ruleaza `handle`:
  1. rate limiting      (ratelimit.py)  -> 429 daca a cerut prea des
  2. citire + validare  (request.py)    -> 400/408/414/431/505 daca cererea e gresita
  3. rutare             (_route)        -> fisier static (static.py) sau formular (forms.py)
  4. raspuns            (response.py)
  5. log de acces       (logger.py)
Orice problema ridica HttpError; o prindem intr-un singur loc si raspundem cu codul potrivit.
"""
import socket
import ssl
import time

from . import forms, static
from .config import Config
from .errors import HttpError
from .logger import AccessLog, FileLog
from .ratelimit import RateLimiter
from .request import Request, parse_head, read_head
from .response import Responder


class ConnectionHandler:
    def __init__(self, cfg: Config, root: str, tls_ctx=None):
        self.cfg = cfg
        self.root = root                # folderul public, deja cu cale absoluta
        self.tls_ctx = tls_ctx          # None = HTTP simplu, altfel = HTTPS
        # Obiectele de mai jos sunt PARTAJATE intre toate thread-urile (de aceea au lock-uri)
        self.limiter = RateLimiter(cfg.rate, cfg.burst)
        self.access_log = AccessLog(cfg.log_dir)
        self.form_log = FileLog(cfg.log_dir, "submissions.log")
        self.responder = Responder(use_tls=tls_ctx is not None)

    def handle(self, conn, addr):
        """Ruleaza intr-un thread propriu pentru fiecare conexiune."""
        ip = addr[0]
        # Valori initiale pentru log, in caz ca eroarea apare inainte sa citim cererea
        request_line, status, size = "-", 0, 0
        try:
            # Timeout pe fiecare recv(): un client care tace nu blocheaza thread-ul la infinit
            conn.settimeout(self.cfg.recv_timeout)
            if self.tls_ctx:
                # HTTPS: imbracam socket-ul in TLS; de aici tot ce trece e criptat
                conn = self.tls_ctx.wrap_socket(conn, server_side=True)

            # 1. Rate limiting: verificam ULTIMUL pe IP, inainte sa cheltuim resurse
            if not self.limiter.allow(ip):
                status = 429
                size = self.responder.error(conn, 429)
                return

            # 2. Citim si validam cererea
            head, leftover = read_head(conn, self.cfg)
            req = parse_head(head, leftover, self.cfg)
            request_line = req.request_line

            # 3. + 4. Rutam si trimitem raspunsul
            status, size = self._route(conn, req)

        except HttpError as e:
            # Punctul UNIC unde erorile devin raspunsuri HTTP
            status = e.code
            try:
                size = self.responder.error(conn, e.code)
            except OSError:
                pass                    # clientul a plecat intre timp
        except (ConnectionError, OSError, ssl.SSLError):
            status = 0                  # client plecat / handshake TLS esuat: nu logam
        finally:
            # 5. Log (doar daca s-a ajuns la un raspuns), apoi inchidem conexiunea
            if status:
                self.access_log.record(ip, request_line, status, size)
            self._close(conn)

    @staticmethod
    def _close(conn):
        """Inchidere gratioasa: altfel un RST poate sterge raspunsul de eroare
        cand clientul inca trimitea date pe care nu le-am citit (413, 429...)."""
        try:
            # SHUT_WR = "nu mai trimit nimic": clientul primeste raspunsul complet
            conn.shutdown(socket.SHUT_WR)
            conn.settimeout(0.2)
            # Golim ce a mai trimis clientul (cel mult 64 KB, cel mult 0,5 secunde).
            # Limitele sunt importante: nu lasam un atacator sa ne tina blocati aici.
            drained, end = 0, time.monotonic() + 0.5
            while drained < 65536 and time.monotonic() < end:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                drained += len(chunk)
        except (OSError, ssl.SSLError):
            pass
        try:
            conn.close()
        except OSError:
            pass

    def _route(self, conn, req: Request):
        """Alege ce raspuns dam, in functie de metoda si adresa. Intoarce (cod, dimensiune)."""
        r = self.responder

        # GET (cere continut) si HEAD (cere doar headerele)
        if req.method in ("GET", "HEAD"):
            head_only = req.method == "HEAD"
            if "content-length" in req.headers:
                raise HttpError(400)   # GET/HEAD nu au corp
            if req.path == "/form":
                return 200, r.send(conn, 200, forms.FORM_PAGE.encode(),
                                   "text/html; charset=utf-8", head_only)
            # orice altceva = fisier static (static.load ridica 404/413 daca e cazul)
            data, ctype = static.load(self.root, req.path, self.cfg)
            return 200, r.send(conn, 200, data, ctype, head_only)

        # POST: singurul loc care primeste date este /submit
        if req.method == "POST":
            if req.path != "/submit":
                raise HttpError(404)
            nume, mesaj = forms.parse_submission(conn, req, self.cfg)
            forms.save(self.form_log, time.strftime("%Y-%m-%d %H:%M:%S"), nume, mesaj)
            return 200, r.send(conn, 200, forms.render_result(nume, mesaj),
                               "text/html; charset=utf-8")

        # PUT, DELETE, TRACE, OPTIONS... nu sunt permise
        raise HttpError(405)
