"""Toate setarile si limitele serverului, intr-un singur loc.

Avantaj: cand vrem sa schimbam o limita (sau sa o explicam), stim exact unde sa
cautam. Nicio valoare "magica" nu e ascunsa prin restul codului.
"""
from dataclasses import dataclass
from typing import Optional


@dataclass
class Config:
    # --- unde si cum ruleaza ---
    root: str = "public"            # folderul cu fisiere statice (singurul servit)
    host: str = "127.0.0.1"         # 127.0.0.1 = doar local; 0.0.0.0 = accesibil din retea
    port: int = 8080
    cert: Optional[str] = None      # fullchain.pem (daca e dat impreuna cu key -> HTTPS)
    key: Optional[str] = None       # privkey.pem (cheia privata a certificatului)
    log_dir: str = "logs"

    # --- limite pentru cerere (apara memoria serverului) ---
    max_request_line: int = 2048    # octeti in "GET /cale HTTP/1.1"  (-> 414)
    max_header_bytes: int = 8192    # total headere                   (-> 431)
    max_headers: int = 50           # numar maxim de headere          (-> 431)
    max_body: int = 10 * 1024       # corp POST                       (-> 413)
    max_file_bytes: int = 5 * 1024 * 1024  # fisier servit            (-> 413)

    # --- timeout-uri (anti Slowloris) ---
    header_deadline: float = 10     # secunde TOTAL pentru headere (-> 408)
    body_deadline: float = 10       # secunde TOTAL pentru corp (-> 408)
    recv_timeout: float = 3         # secunde maxime de tacere intre doua pachete

    # --- abuz ---
    max_connections: int = 200      # conexiuni simultane (restul sunt refuzate)
    rate: float = 10                # cereri/secunda/IP (viteza medie permisa)
    burst: int = 20                 # rafala permisa inainte sa apara 429

    @property
    def use_tls(self) -> bool:
        """HTTPS se activeaza doar daca avem si certificat, si cheie."""
        return bool(self.cert and self.key)
