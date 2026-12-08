"""Teste automate. Rulare: python3 -m unittest discover -s tests -v

Fiecare test porneste un server REAL pe un port liber si ii trimite cereri prin socket,
exact ca un client sau un atacator. Daca un test pica, o protectie nu mai functioneaza.
"""
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hardened_server import Config, HttpServer  # noqa: E402


# Porneste un server intr-un thread, pe un port liber (port=0 = alege sistemul unul).
# Rate limiting-ul e dat foarte sus ca sa nu strice celelalte teste; are un test separat.
def start(tmp, **overrides):
    cfg = Config(root=os.path.join(tmp, "public"), port=0, log_dir=os.path.join(tmp, "logs"),
                 rate=10000, burst=10000, **overrides)
    server = HttpServer(cfg)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


# Trimite octeti bruti si citeste tot raspunsul. Il folosim cand vrem cereri
# intentionat gresite, pe care o biblioteca client (curl, requests) nu le-ar trimite.
def raw(port, data: bytes, timeout=5) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(data)
        out = b""
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            out += chunk
    return out


# Scurtatura: o cerere GET valida, cu headere optionale in `extra`.
def get(port, path="/", extra=b""):
    return raw(port, b"GET " + path.encode() + b" HTTP/1.1\r\nHost: t\r\n" + extra + b"\r\n")


# Scurtatura: o cerere POST cu Content-Length calculat corect.
def post(port, body: bytes, ctype=b"application/x-www-form-urlencoded", path=b"/submit"):
    return raw(port, b"POST " + path + b" HTTP/1.1\r\nHost: t\r\nContent-Type: " + ctype +
               b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


# Extrage codul de stare din prima linie a raspunsului ("HTTP/1.1 404 Not Found" -> 404).
def status(resp: bytes) -> int:
    return int(resp.split(b" ", 2)[1])


# Testele principale: impart acelasi server, pornit o singura data (setUpClass).
class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        pub = os.path.join(cls.tmp.name, "public")
        os.makedirs(os.path.join(pub, "sub"))
        for name, text in {"index.html": "<h1>ok</h1>", "style.css": "a{}",
                           ".env": "secret", "sub/a.txt": "x"}.items():
            with open(os.path.join(pub, name), "w") as f:
                f.write(text)
        os.symlink("/etc/passwd", os.path.join(pub, "pw.txt"))
        with open(os.path.join(pub, "big.txt"), "w") as f:
            f.write("a" * 100)
        cls.server = start(cls.tmp.name, max_file_bytes=50)
        cls.port = cls.server.port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    # --- MVP ---
    # --- MVP ---
    # Pagina principala se serveste cu 200 si continutul corect.
    def test_index_200(self):
        r = get(self.port)
        self.assertEqual(status(r), 200)
        self.assertIn(b"<h1>ok</h1>", r)

    # Un fisier inexistent da 404.
    def test_404(self):
        self.assertEqual(status(get(self.port, "/nope")), 404)

    # O linie de cerere fara sens da 400.
    def test_400_bad_request_line(self):
        self.assertEqual(status(raw(self.port, b"GARBAGE\r\n\r\n")), 400)

    # Content-Type-ul se alege corect dupa extensie.
    def test_mime_types(self):
        self.assertIn(b"Content-Type: text/css", get(self.port, "/style.css"))
        self.assertIn(b"Content-Type: text/html", get(self.port, "/"))
        self.assertIn(b"Content-Type: text/plain", get(self.port, "/sub/a.txt"))

    # HEAD intoarce doar headerele, fara corp.
    def test_head_has_no_body(self):
        r = raw(self.port, b"HEAD / HTTP/1.1\r\nHost: t\r\n\r\n")
        self.assertEqual(status(r), 200)
        self.assertTrue(r.endswith(b"\r\n\r\n"))

    # 30 de clienti simultani primesc toti 200 (dovada ca serverul e multi-client).
    def test_many_clients_at_once(self):
        results = []
        def worker():
            results.append(status(get(self.port)))
        threads = [threading.Thread(target=worker) for _ in range(30)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(results, [200] * 30)

    # Cererea apare in access.log.
    def test_access_log_written(self):
        get(self.port, "/sub/a.txt")
        time.sleep(0.2)
        with open(os.path.join(self.tmp.name, "logs", "access.log")) as f:
            self.assertIn('"GET /sub/a.txt HTTP/1.1" 200', f.read())

    # --- Extensii ---
    # --- Extensii ---
    # Toate variantele de path traversal (simple, codificate, cu symlink, fisiere ascunse,
    # octet nul) trebuie respinse cu 400/404.
    def test_path_traversal(self):
        for p in ["/../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/..%2f..%2fetc/passwd",
                  "/.env", "/pw.txt", "/sub/../../etc/passwd", "/a%00.html"]:
            self.assertIn(status(get(self.port, p)), (400, 404), p)

    # Un director nu isi listeaza continutul.
    def test_no_directory_listing(self):
        self.assertEqual(status(get(self.port, "/sub/")), 404)

    # Metodele interzise primesc 405.
    def test_methods(self):
        for m in (b"PUT", b"DELETE", b"TRACE", b"OPTIONS", b"PATCH"):
            r = raw(self.port, m + b" / HTTP/1.1\r\nHost: t\r\n\r\n")
            self.assertEqual(status(r), 405, m)

    # Formularul merge, iar un <script> trimis in mesaj ajunge escapat (anti XSS).
    def test_form_page_and_post(self):
        self.assertEqual(status(get(self.port, "/form")), 200)
        r = post(self.port, b"nume=Ana&mesaj=%3Cscript%3Ex%3C%2Fscript%3E")
        self.assertEqual(status(r), 200)
        self.assertIn(b"&lt;script&gt;", r)
        self.assertNotIn(b"<script>x", r)   # escapat contra XSS

    # POST: corp prea mare (413), tip gresit (415), adresa gresita (404), fara lungime (411).
    def test_post_limits_and_validation(self):
        self.assertEqual(status(post(self.port, b"m=" + b"a" * 20000)), 413)
        self.assertEqual(status(post(self.port, b"x", ctype=b"text/plain")), 415)
        self.assertEqual(status(post(self.port, b"x", path=b"/altceva")), 404)
        r = raw(self.port, b"POST /submit HTTP/1.1\r\nHost: t\r\n"
                           b"Content-Type: application/x-www-form-urlencoded\r\n\r\n")
        self.assertEqual(status(r), 411)

    # Limite: header prea mare (431), prea multe headere (431), URL prea lung (414);
    # un header de dimensiune normala trece (200).
    def test_header_limits(self):
        self.assertEqual(status(get(self.port, extra=b"X: " + b"a" * 9000 + b"\r\n")), 431)
        self.assertEqual(status(get(self.port, extra=b"X: " + b"a" * 500 + b"\r\n")), 200)
        many = b"".join(b"H%d: v\r\n" % i for i in range(80))
        self.assertEqual(status(get(self.port, extra=many)), 431)
        self.assertEqual(status(get(self.port, "/" + "a" * 3000)), 414)

    # Un fisier mai mare decat limita este refuzat cu 413.
    def test_file_size_limit(self):
        self.assertEqual(status(get(self.port, "/big.txt")), 413)

    # Strictete de protocol: HTTP/1.0 (505), fara Host (400), Content-Length dublat (400),
    # Transfer-Encoding (400) - ultimele doua previn request smuggling.
    def test_protocol_strictness(self):
        self.assertEqual(status(raw(self.port, b"GET / HTTP/1.0\r\n\r\n")), 505)
        self.assertEqual(status(raw(self.port, b"GET / HTTP/1.1\r\n\r\n")), 400)  # fara Host
        dup = (b"POST /submit HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\n"
               b"Content-Length: 2\r\n\r\nab")
        self.assertEqual(status(raw(self.port, dup)), 400)
        te = b"POST /submit HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
        self.assertEqual(status(raw(self.port, te)), 400)

    # Headerele de securitate sunt prezente, nu dezvaluim versiunea serverului, iar HSTS
    # apare doar pe HTTPS.
    def test_security_headers_and_no_version(self):
        r = get(self.port)
        for h in (b"X-Content-Type-Options: nosniff", b"X-Frame-Options: DENY",
                  b"Content-Security-Policy:", b"Referrer-Policy:"):
            self.assertIn(h, r)
        self.assertNotIn(b"Server:", r)
        self.assertNotIn(b"Strict-Transport-Security", r)   # doar pe HTTPS


# Slowloris: un client trimite cate un header pe jumatate de secunda. Serverul trebuie sa
# il opreasca cu 408 dupa deadline-ul total, nu sa astepte la nesfarsit.
class SlowlorisTest(unittest.TestCase):
    def test_slow_headers_get_408(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "public"))
            server = start(tmp, header_deadline=2, recv_timeout=1)
            try:
                s = socket.create_connection(("127.0.0.1", server.port), timeout=10)
                start_t = time.monotonic()
                s.sendall(b"GET / HTTP/1.1\r\n")
                data = b""
                while time.monotonic() - start_t < 8 and not data:
                    try:
                        s.sendall(b"X-a: b\r\n")      # picura cate un header
                    except OSError:
                        break
                    s.settimeout(0.5)
                    try:
                        data = s.recv(4096)
                    except socket.timeout:
                        pass
                s.close()
                self.assertTrue(data.startswith(b"HTTP/1.1 408"), data)
                self.assertLess(time.monotonic() - start_t, 5)
            finally:
                server.shutdown()


# Rate limiting: dupa depasirea rafalei, acelasi IP primeste 429.
class RateLimitTest(unittest.TestCase):
    def test_429_after_burst(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "public"))
            cfg = Config(root=os.path.join(tmp, "public"), port=0,
                         log_dir=os.path.join(tmp, "logs"), rate=1, burst=5)
            server = HttpServer(cfg)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                codes = [status(get(server.port)) for _ in range(15)]
                self.assertIn(429, codes)
                self.assertEqual(codes[0], 404)   # primele trec (nu exista index)
            finally:
                server.shutdown()


# HTTPS: serverul raspunde peste TLS si trimite HSTS.
class TlsTest(unittest.TestCase):
    def test_https_and_hsts(self):
        import ssl
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
            try:
                subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                                "-keyout", key, "-out", cert, "-days", "1",
                                "-subj", "/CN=localhost"], check=True, capture_output=True)
            except (OSError, subprocess.CalledProcessError):
                self.skipTest("openssl indisponibil")
            os.makedirs(os.path.join(tmp, "public"))
            server = start(tmp, cert=cert, key=key)
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection(("127.0.0.1", server.port), timeout=5) as raw_s:
                    with ctx.wrap_socket(raw_s, server_hostname="localhost") as s:
                        s.sendall(b"GET /nope HTTP/1.1\r\nHost: t\r\n\r\n")
                        r = s.recv(65536)
                self.assertEqual(status(r), 404)
                self.assertIn(b"Strict-Transport-Security", r)
            finally:
                server.shutdown()


# --https: certificatul se genereaza o data, apoi e reutilizat.
class AutoCertTest(unittest.TestCase):
    def test_ensure_self_signed_generates_and_reuses(self):
        from hardened_server.certs import CertError, ensure_self_signed
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "certs")
            try:
                cert, key = ensure_self_signed(d)
            except CertError:
                self.skipTest("nici openssl, nici cryptography")
            self.assertTrue(os.path.isfile(cert) and os.path.isfile(key))
            mtime = os.path.getmtime(cert)
            self.assertEqual(ensure_self_signed(d), (cert, key))   # reutilizat
            self.assertEqual(os.path.getmtime(cert), mtime)


if __name__ == "__main__":
    unittest.main()
