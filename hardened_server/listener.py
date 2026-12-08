"""Socket-ul de ascultare, TLS si bucla de acceptare a conexiunilor."""
import os
import socket
import ssl
import threading

from .config import Config
from .handler import ConnectionHandler


class HttpServer:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        # realpath: cale absoluta, fara symlink-uri. static.py compara caile cu aceasta
        # valoare ca sa detecteze iesirea din folderul public.
        self.root = os.path.realpath(cfg.root)
        if not os.path.isdir(self.root):
            raise FileNotFoundError("Directorul %s nu exista" % cfg.root)

        self.tls_ctx = self._build_tls() if cfg.use_tls else None
        self.handler = ConnectionHandler(cfg, self.root, self.tls_ctx)

        # Semafor = contor de "locuri libere". Fiecare conexiune ia un loc cat timp
        # e procesata. Cand nu mai sunt locuri, conexiunile noi sunt refuzate.
        # Asa un atacator nu poate crea thread-uri nelimitat (ar epuiza memoria).
        self._slots = threading.BoundedSemaphore(cfg.max_connections)
        self._stop = threading.Event()   # semnal pentru oprirea serverului

        # Socket TCP: AF_INET = IPv4, SOCK_STREAM = TCP
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # SO_REUSEADDR: permite repornirea rapida pe acelasi port (altfel "Address already in use")
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((cfg.host, cfg.port))   # port 0 = sistemul alege unul liber (folosit in teste)
        self.sock.listen(128)                  # coada de conexiuni in asteptare
        self.sock.settimeout(0.5)              # ca accept() sa nu blocheze la infinit: putem opri serverul
        self.port = self.sock.getsockname()[1]  # portul real (util cand am cerut port 0)

    def _build_tls(self):
        """Pregateste contextul TLS (setarile de criptare) o singura data, la pornire."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2   # versiunile mai vechi au vulnerabilitati
        ctx.load_cert_chain(self.cfg.cert, self.cfg.key)
        return ctx

    def serve_forever(self):
        """Bucla principala: accepta clienti si da fiecaruia un thread."""
        while not self._stop.is_set():
            try:
                conn, addr = self.sock.accept()   # asteapta un client (max 0,5 s)
            except socket.timeout:
                continue                          # nimeni n-a venit; reverificam semnalul de oprire
            except OSError:
                break                             # socket inchis => oprire
            # Daca toate locurile sunt ocupate, inchidem imediat conexiunea noua
            if not self._slots.acquire(blocking=False):
                conn.close()
                continue
            # Un thread pe conexiune: un client lent nu il blocheaza pe altul.
            # daemon=True: thread-urile se opresc odata cu programul.
            threading.Thread(target=self._run, args=(conn, addr), daemon=True).start()

    def _run(self, conn, addr):
        try:
            self.handler.handle(conn, addr)
        finally:
            self._slots.release()   # eliberam locul, orice s-ar fi intamplat

    def shutdown(self):
        self._stop.set()
        self.sock.close()
