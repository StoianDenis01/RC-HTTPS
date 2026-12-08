"""Server HTTP/1.1 intarit, scris de la zero cu socket.

Pachetul exporta doar doua lucruri, cele de care are nevoie cine il foloseste:
  - Config      : setarile si limitele
  - HttpServer  : serverul propriu-zis

Exemplu de folosire din cod:
    server = HttpServer(Config(root="public", port=8080))
    server.serve_forever()
"""
from .config import Config
from .listener import HttpServer

__all__ = ["Config", "HttpServer"]
