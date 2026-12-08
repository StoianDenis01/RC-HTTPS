"""Citirea si validarea cererilor HTTP (parsare manuala, cu limite)."""
import socket
import ssl
import time
from dataclasses import dataclass, field

from .config import Config
from .errors import HttpError


@dataclass
class Request:
    request_line: str
    method: str
    target: str
    headers: dict = field(default_factory=dict)
    leftover: bytes = b""   # octeti din corp deja cititi odata cu headerele

    @property
    def path(self) -> str:
        return self.target.split("?", 1)[0].split("#", 1)[0]


def read_head(conn, cfg: Config):
    """Citeste pana la \\r\\n\\r\\n, cu limita de marime si deadline TOTAL."""
    deadline = time.monotonic() + cfg.header_deadline
    buf = b""
    while b"\r\n\r\n" not in buf:
        if time.monotonic() > deadline:
            raise HttpError(408)
        if len(buf) > cfg.max_header_bytes + cfg.max_request_line:
            raise HttpError(431)
        try:
            chunk = conn.recv(1024)
        except (socket.timeout, ssl.SSLError):
            raise HttpError(408)
        if not chunk:
            raise ConnectionError("client inchis")
        buf += chunk
        if b"\r\n" not in buf and len(buf) > cfg.max_request_line:
            raise HttpError(414)
    head, _, leftover = buf.partition(b"\r\n\r\n")
    return head, leftover


def parse_head(head: bytes, leftover: bytes, cfg: Config) -> Request:
    try:
        text = head.decode("ascii")
    except UnicodeDecodeError:
        raise HttpError(400)

    lines = text.split("\r\n")
    request_line = lines[0]
    if len(request_line) > cfg.max_request_line:
        raise HttpError(414)

    parts = request_line.split(" ")
    if len(parts) != 3 or not all(parts):
        raise HttpError(400)
    method, target, version = parts
    if not version.startswith("HTTP/"):
        raise HttpError(400)
    if version != "HTTP/1.1":
        raise HttpError(505)
    if not target.startswith("/"):
        raise HttpError(400)

    if len(lines) - 1 > cfg.max_headers:
        raise HttpError(431)
    if len(text) - len(request_line) > cfg.max_header_bytes:
        raise HttpError(431)

    headers = {}
    for line in lines[1:]:
        if ":" not in line or line[0] in " \t":
            raise HttpError(400)
        name, value = line.split(":", 1)
        name = name.strip().lower()
        if not name or " " in name:
            raise HttpError(400)
        # duplicate = ambiguitate (request smuggling)
        if name in headers and name in ("content-length", "host"):
            raise HttpError(400)
        headers[name] = value.strip()

    if "host" not in headers:
        raise HttpError(400)  # obligatoriu in HTTP/1.1
    if "transfer-encoding" in headers:
        raise HttpError(400)  # chunked nu e suportat; refuz = anti request smuggling

    return Request(request_line, method, target, headers, leftover)


def read_body(conn, req: Request, cfg: Config) -> bytes:
    """Citeste corpul cerintei, cu limita si deadline TOTAL."""
    length = req.headers.get("content-length")
    if length is None:
        raise HttpError(411)
    if not length.isdigit():
        raise HttpError(400)
    n = int(length)
    if n > cfg.max_body:
        raise HttpError(413)

    deadline = time.monotonic() + cfg.body_deadline
    body = req.leftover[:n]
    while len(body) < n:
        if time.monotonic() > deadline:
            raise HttpError(408)
        try:
            chunk = conn.recv(min(4096, n - len(body)))
        except (socket.timeout, ssl.SSLError):
            raise HttpError(408)
        if not chunk:
            raise HttpError(400)
        body += chunk
    return body
