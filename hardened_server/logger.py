"""Log de acces si log pentru formulare."""
import os
import sys
import threading
import time


class FileLog:
    """Scrie linii intr-un fisier, thread-safe."""

    def __init__(self, directory: str, filename: str):
        os.makedirs(directory, exist_ok=True)       # creeaza logs/ daca nu exista
        self.path = os.path.join(directory, filename)
        # Mai multe thread-uri scriu in acelasi fisier; lock-ul previne amestecarea
        # liniilor intre ele.
        self._lock = threading.Lock()

    def write(self, line: str, echo: bool = False):
        with self._lock:
            # "a" = append: adaugam la sfarsit, nu stergem ce era inainte
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
            if echo:                                # afisam si pe ecran, pentru demo
                sys.stdout.write(line + "\n")
                sys.stdout.flush()


def sanitize(text: str, limit: int = 200) -> str:
    """Elimina caractere de control (anti log injection).

    Atacul: clientul trimite o cerere cu un newline in ea, ca sa inventeze o linie
    falsa in log (de exemplu una care pare un acces legitim). Inlocuim orice caracter
    neprintabil cu "?" si taiem la `limit` caractere (un log nu trebuie sa creasca
    nelimitat dintr-o singura cerere).
    """
    return "".join(c if c.isprintable() else "?" for c in text)[:limit]


class AccessLog(FileLog):
    """Log de acces: o linie pentru fiecare cerere procesata."""

    def __init__(self, directory: str):
        super().__init__(directory, "access.log")

    def record(self, ip: str, request_line: str, status: int, size: int):
        # Format apropiat de "Common Log Format" folosit de Apache/nginx:
        # IP - [data] "METODA /cale HTTP/1.1" cod dimensiune
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S")
        self.write('%s - [%s] "%s" %d %d' % (ip, stamp, sanitize(request_line), status, size),
                   echo=True)
