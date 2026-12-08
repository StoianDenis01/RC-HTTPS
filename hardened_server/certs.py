"""Generare automata de certificat self-signed (pentru --https, doar la teste/prezentari).

Un certificat TLS contine cheia publica a serverului si identitatea lui. Unul real e
semnat de o autoritate de incredere (ex. Let's Encrypt). Unul "self-signed" e semnat
chiar de noi: criptarea functioneaza la fel, dar browserul nu poate verifica
identitatea si arata un avertisment. Pentru dezvoltare si demonstratii e suficient.

Biblioteca standard Python nu stie sa genereze certificate, deci incercam:
  1. comanda `openssl` (si locatiile uzuale de pe Windows, ex. Git for Windows)
  2. biblioteca `cryptography` (pip install cryptography), daca e instalata
"""
import datetime
import ipaddress
import os
import shutil
import subprocess

# Locuri unde Windows are de obicei openssl, desi nu e in PATH
WINDOWS_OPENSSL = [
    r"C:\Program Files\Git\usr\bin\openssl.exe",
    r"C:\Program Files (x86)\Git\usr\bin\openssl.exe",
    r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
]


class CertError(Exception):
    """Nu s-a putut genera certificatul (mesajul spune ce lipseste)."""


def _find_openssl():
    """Cauta executabilul openssl: intai in PATH, apoi in locurile uzuale de pe Windows."""
    found = shutil.which("openssl")
    if found:
        return found
    for path in WINDOWS_OPENSSL:
        if os.path.isfile(path):
            return path
    return None


def _with_openssl(exe, cert, key):
    """Genereaza certificatul apeland openssl. Intoarce True daca a reusit."""
    base = [exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
            "-out", cert, "-days", "365", "-subj", "/CN=localhost"]
    # subjectAltName: numele/adresele pentru care e valid certificatul. Browserele
    # moderne il cer; fara el ar refuza certificatul chiar si dupa ce il accepti.
    san = ["-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"]
    for cmd in (base + san, base):   # versiunile vechi de OpenSSL nu cunosc -addext
        try:
            subprocess.run(cmd, check=True, capture_output=True, timeout=60)
            return True
        except (OSError, subprocess.SubprocessError):
            continue
    return False


def _with_cryptography(cert, key):
    """Alternativa fara openssl: biblioteca `cryptography`. True daca a reusit."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError:
        return False                  # biblioteca nu e instalata
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)      # self-signed: emitent = subiect
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(private, hashes.SHA256())            # semnat cu propria cheie privata
    )
    with open(key, "wb") as f:
        f.write(private.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()))
    with open(cert, "wb") as f:
        f.write(certificate.public_bytes(serialization.Encoding.PEM))
    return True


def ensure_self_signed(cert_dir: str = "certs"):
    """Intoarce (cale_certificat, cale_cheie). Genereaza o singura data, apoi reutilizeaza."""
    os.makedirs(cert_dir, exist_ok=True)
    cert = os.path.join(cert_dir, "fullchain.pem")
    key = os.path.join(cert_dir, "privkey.pem")
    # Daca exista deja, le refolosim: nu schimbam certificatul la fiecare pornire
    # (browserul ar cere iar acceptarea avertismentului).
    if os.path.isfile(cert) and os.path.isfile(key):
        return cert, key

    exe = _find_openssl()
    ok = (exe and _with_openssl(exe, cert, key)) or _with_cryptography(cert, key)
    if not ok:
        raise CertError(
            "Nu pot genera certificatul. Instaleaza openssl (pe Windows vine cu "
            "Git for Windows) sau ruleaza: pip install cryptography")
    try:
        os.chmod(key, 0o600)    # cheia privata: citibila doar de proprietar
    except OSError:
        pass                    # pe unele sisteme (Windows) chmod nu are efect
    return cert, key
