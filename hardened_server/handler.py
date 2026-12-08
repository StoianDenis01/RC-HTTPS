"""Procesarea unei conexiuni: cerere -> rutare -> raspuns -> log."""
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
        self.root = root
        self.tls_ctx = tls_ctx
        self.limiter = RateLimiter(cfg.rate, cfg.burst)
        self.access_log = AccessLog(cfg.log_dir)
        self.form_log = FileLog(cfg.log_dir, "submissions.log")
        self.responder = Responder(use_tls=tls_ctx is not None)

    def handle(self, conn, addr):
        ip = addr[0]
        request_line, status, size = "-", 0, 0
        try:
            conn.settimeout(self.cfg.recv_timeout)
            if self.tls_ctx:
                conn = self.tls_ctx.wrap_socket(conn, server_side=True)

            if not self.limiter.allow(ip):
                status = 429
                size = self.responder.error(conn, 429)
                return

            head, leftover = read_head(conn, self.cfg)
            req = parse_head(head, leftover, self.cfg)
            request_line = req.request_line
            status, size = self._route(conn, req)

        except HttpError as e:
            status = e.code
            try:
                size = self.responder.error(conn, e.code)
            except OSError:
                pass
        except (ConnectionError, OSError, ssl.SSLError):
            status = 0  # client a plecat / handshake esuat: nu logam
        finally:
            if status:
                self.access_log.record(ip, request_line, status, size)
            self._close(conn)

    @staticmethod
    def _close(conn):
        """Inchidere gratioasa: altfel un RST poate sterge raspunsul de eroare
        cand clientul inca trimitea date pe care nu le-am citit (413, 429...)."""
        try:
            conn.shutdown(socket.SHUT_WR)
            conn.settimeout(0.2)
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
        r = self.responder
        if req.method in ("GET", "HEAD"):
            head_only = req.method == "HEAD"
            if "content-length" in req.headers:
                raise HttpError(400)   # GET/HEAD nu au corp
            if req.path == "/form":
                return 200, r.send(conn, 200, forms.FORM_PAGE.encode(),
                                   "text/html; charset=utf-8", head_only)
            data, ctype = static.load(self.root, req.path, self.cfg)
            return 200, r.send(conn, 200, data, ctype, head_only)

        if req.method == "POST":
            if req.path != "/submit":
                raise HttpError(404)
            nume, mesaj = forms.parse_submission(conn, req, self.cfg)
            forms.save(self.form_log, time.strftime("%Y-%m-%d %H:%M:%S"), nume, mesaj)
            return 200, r.send(conn, 200, forms.render_result(nume, mesaj),
                               "text/html; charset=utf-8")

        raise HttpError(405)
