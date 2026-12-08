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
        self.root = os.path.realpath(cfg.root)
        if not os.path.isdir(self.root):
            raise FileNotFoundError("Directorul %s nu exista" % cfg.root)

        self.tls_ctx = self._build_tls() if cfg.use_tls else None
        self.handler = ConnectionHandler(cfg, self.root, self.tls_ctx)
        self._slots = threading.BoundedSemaphore(cfg.max_connections)
        self._stop = threading.Event()

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((cfg.host, cfg.port))
        self.sock.listen(128)
        self.sock.settimeout(0.5)   # ca sa putem opri serverul
        self.port = self.sock.getsockname()[1]

    def _build_tls(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.cfg.cert, self.cfg.key)
        return ctx

    def serve_forever(self):
        while not self._stop.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._slots.acquire(blocking=False):   # prea multe conexiuni
                conn.close()
                continue
            threading.Thread(target=self._run, args=(conn, addr), daemon=True).start()

    def _run(self, conn, addr):
        try:
            self.handler.handle(conn, addr)
        finally:
            self._slots.release()

    def shutdown(self):
        self._stop.set()
        self.sock.close()
