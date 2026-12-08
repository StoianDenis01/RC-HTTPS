"""Log de acces si log pentru formulare."""
import os
import sys
import threading
import time


class FileLog:
    """Scrie linii intr-un fisier, thread-safe."""

    def __init__(self, directory: str, filename: str):
        os.makedirs(directory, exist_ok=True)
        self.path = os.path.join(directory, filename)
        self._lock = threading.Lock()

    def write(self, line: str, echo: bool = False):
        with self._lock:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
            if echo:
                sys.stdout.write(line + "\n")
                sys.stdout.flush()


def sanitize(text: str, limit: int = 200) -> str:
    """Elimina caractere de control (anti log injection)."""
    return "".join(c if c.isprintable() else "?" for c in text)[:limit]


class AccessLog(FileLog):
    def __init__(self, directory: str):
        super().__init__(directory, "access.log")

    def record(self, ip: str, request_line: str, status: int, size: int):
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S")
        self.write('%s - [%s] "%s" %d %d' % (ip, stamp, sanitize(request_line), status, size),
                   echo=True)
