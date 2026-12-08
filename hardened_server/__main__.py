"""Linia de comanda: python3 -m hardened_server --root public --port 8080

Aici doar citim argumentele, pregatim configuratia si pornim serverul.
Toata logica serverului este in celelalte module.
"""
import argparse
import sys

from .certs import CertError, ensure_self_signed
from .config import Config
from .listener import HttpServer


def main():
    d = Config()   # valorile implicite, folosite ca default pentru argumente
    ap = argparse.ArgumentParser(prog="hardened_server")
    ap.add_argument("--root", default=d.root)
    ap.add_argument("--host", default=d.host)
    ap.add_argument("--port", type=int, default=None,
                    help="implicit 8080 (HTTP) sau 8443 (HTTPS)")
    ap.add_argument("--https", action="store_true",
                    help="HTTPS cu certificat self-signed generat automat (in certs/)")
    ap.add_argument("--cert", help="fullchain.pem (activeaza HTTPS)")
    ap.add_argument("--key", help="privkey.pem")
    ap.add_argument("--log-dir", default=d.log_dir)
    a = ap.parse_args()

    # Validari ale combinatiilor de optiuni
    if bool(a.cert) != bool(a.key):
        sys.exit("Trebuie date si --cert si --key")
    if a.https and a.cert:
        sys.exit("Foloseste fie --https, fie --cert/--key, nu amandoua")

    # --https: generam (sau reutilizam) un certificat self-signed
    if a.https:
        try:
            a.cert, a.key = ensure_self_signed()
        except CertError as e:
            sys.exit(str(e))
        print("Certificat self-signed in certs/ (browserul va avertiza: e normal)",
              file=sys.stderr)

    # Portul implicit depinde de protocol: 8080 pentru HTTP, 8443 pentru HTTPS
    port = a.port if a.port is not None else (8443 if a.cert else d.port)
    cfg = Config(root=a.root, host=a.host, port=port, cert=a.cert, key=a.key,
                 log_dir=a.log_dir)
    try:
        server = HttpServer(cfg)
    except (OSError, ValueError) as e:
        # ex. port ocupat, folder inexistent, certificat invalid
        sys.exit("Eroare la pornire: %s" % e)

    if not cfg.use_tls:
        print("ATENTIE: fara TLS (foloseste --https sau --cert/--key)", file=sys.stderr)
    print("Servesc %s pe %s://%s:%d" % (server.root, "https" if cfg.use_tls else "http",
                                        cfg.host, server.port), file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass            # Ctrl+C = oprire normala
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
