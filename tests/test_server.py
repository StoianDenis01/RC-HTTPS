"""Teste automate. Rulare: python3 -m unittest discover -s tests -v"""
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hardened_server import Config, HttpServer  # noqa: E402


def start(tmp, **overrides):
    cfg = Config(root=os.path.join(tmp, "public"), port=0, log_dir=os.path.join(tmp, "logs"),
                 rate=10000, burst=10000, **overrides)
    server = HttpServer(cfg)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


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


def get(port, path="/", extra=b""):
    return raw(port, b"GET " + path.encode() + b" HTTP/1.1\r\nHost: t\r\n" + extra + b"\r\n")


def post(port, body: bytes, ctype=b"application/x-www-form-urlencoded", path=b"/submit"):
    return raw(port, b"POST " + path + b" HTTP/1.1\r\nHost: t\r\nContent-Type: " + ctype +
               b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def status(resp: bytes) -> int:
    return int(resp.split(b" ", 2)[1])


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
    def test_index_200(self):
        r = get(self.port)
        self.assertEqual(status(r), 200)
        self.assertIn(b"<h1>ok</h1>", r)

    def test_404(self):
        self.assertEqual(status(get(self.port, "/nope")), 404)

    def test_400_bad_request_line(self):
        self.assertEqual(status(raw(self.port, b"GARBAGE\r\n\r\n")), 400)

    def test_mime_types(self):
        self.assertIn(b"Content-Type: text/css", get(self.port, "/style.css"))
        self.assertIn(b"Content-Type: text/html", get(self.port, "/"))
        self.assertIn(b"Content-Type: text/plain", get(self.port, "/sub/a.txt"))

    def test_head_has_no_body(self):
        r = raw(self.port, b"HEAD / HTTP/1.1\r\nHost: t\r\n\r\n")
        self.assertEqual(status(r), 200)
        self.assertTrue(r.endswith(b"\r\n\r\n"))

    def test_many_clients_at_once(self):
        results = []
        def worker():
            results.append(status(get(self.port)))
        threads = [threading.Thread(target=worker) for _ in range(30)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(results, [200] * 30)

    def test_access_log_written(self):
        get(self.port, "/sub/a.txt")
        time.sleep(0.2)
        with open(os.path.join(self.tmp.name, "logs", "access.log")) as f:
            self.assertIn('"GET /sub/a.txt HTTP/1.1" 200', f.read())

    # --- Extensii ---
    def test_path_traversal(self):
        for p in ["/../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/..%2f..%2fetc/passwd",
                  "/.env", "/pw.txt", "/sub/../../etc/passwd", "/a%00.html"]:
            self.assertIn(status(get(self.port, p)), (400, 404), p)

    def test_no_directory_listing(self):
        self.assertEqual(status(get(self.port, "/sub/")), 404)

    def test_methods(self):
        for m in (b"PUT", b"DELETE", b"TRACE", b"OPTIONS", b"PATCH"):
            r = raw(self.port, m + b" / HTTP/1.1\r\nHost: t\r\n\r\n")
            self.assertEqual(status(r), 405, m)

    def test_form_page_and_post(self):
        self.assertEqual(status(get(self.port, "/form")), 200)
        r = post(self.port, b"nume=Ana&mesaj=%3Cscript%3Ex%3C%2Fscript%3E")
        self.assertEqual(status(r), 200)
        self.assertIn(b"&lt;script&gt;", r)
        self.assertNotIn(b"<script>x", r)   # escapat contra XSS

    def test_post_limits_and_validation(self):
        self.assertEqual(status(post(self.port, b"m=" + b"a" * 20000)), 413)
        self.assertEqual(status(post(self.port, b"x", ctype=b"text/plain")), 415)
        self.assertEqual(status(post(self.port, b"x", path=b"/altceva")), 404)
        r = raw(self.port, b"POST /submit HTTP/1.1\r\nHost: t\r\n"
                           b"Content-Type: application/x-www-form-urlencoded\r\n\r\n")
        self.assertEqual(status(r), 411)

    def test_header_limits(self):
        self.assertEqual(status(get(self.port, extra=b"X: " + b"a" * 9000 + b"\r\n")), 431)
        self.assertEqual(status(get(self.port, extra=b"X: " + b"a" * 500 + b"\r\n")), 200)
        many = b"".join(b"H%d: v\r\n" % i for i in range(80))
        self.assertEqual(status(get(self.port, extra=many)), 431)
        self.assertEqual(status(get(self.port, "/" + "a" * 3000)), 414)

    def test_file_size_limit(self):
        self.assertEqual(status(get(self.port, "/big.txt")), 413)

    def test_protocol_strictness(self):
        self.assertEqual(status(raw(self.port, b"GET / HTTP/1.0\r\n\r\n")), 505)
        self.assertEqual(status(raw(self.port, b"GET / HTTP/1.1\r\n\r\n")), 400)  # fara Host
        dup = (b"POST /submit HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\n"
               b"Content-Length: 2\r\n\r\nab")
        self.assertEqual(status(raw(self.port, dup)), 400)
        te = b"POST /submit HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n"
        self.assertEqual(status(raw(self.port, te)), 400)

    def test_security_headers_and_no_version(self):
        r = get(self.port)
        for h in (b"X-Content-Type-Options: nosniff", b"X-Frame-Options: DENY",
                  b"Content-Security-Policy:", b"Referrer-Policy:"):
            self.assertIn(h, r)
        self.assertNotIn(b"Server:", r)
        self.assertNotIn(b"Strict-Transport-Security", r)   # doar pe HTTPS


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
