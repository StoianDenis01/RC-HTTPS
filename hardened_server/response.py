"""Construirea si trimiterea raspunsurilor HTTP."""
import time

from .errors import REASONS

SECURITY_HEADERS = (
    "X-Content-Type-Options: nosniff\r\n"
    "X-Frame-Options: DENY\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "Content-Security-Policy: default-src 'self'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'\r\n"
    "Cross-Origin-Opener-Policy: same-origin\r\n"
)
HSTS = "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"


class Responder:
    def __init__(self, use_tls: bool):
        self.use_tls = use_tls

    def send(self, conn, code: int, body: bytes = b"",
             content_type: str = "text/plain; charset=utf-8",
             head_only: bool = False, extra: str = "") -> int:
        date = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime())
        head = (
            "HTTP/1.1 %d %s\r\n"
            "Date: %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %d\r\n"
            "Connection: close\r\n"
            "Cache-Control: no-cache\r\n"
            "%s%s%s\r\n"
        ) % (code, REASONS[code], date, content_type, len(body),
             SECURITY_HEADERS, HSTS if self.use_tls else "", extra)
        conn.sendall(head.encode("ascii") + (b"" if head_only else body))
        return len(body)

    def error(self, conn, code: int, head_only: bool = False) -> int:
        extra = ""
        if code == 405:
            extra = "Allow: GET, HEAD, POST\r\n"
        elif code == 429:
            extra = "Retry-After: 1\r\n"
        body = ("%d %s\n" % (code, REASONS[code])).encode()
        return self.send(conn, code, body, head_only=head_only, extra=extra)
