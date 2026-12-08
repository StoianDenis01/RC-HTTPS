"""Toate setarile si limitele serverului, intr-un singur loc."""
from dataclasses import dataclass
from typing import Optional


@dataclass
class Config:
    # --- unde si cum ruleaza ---
    root: str = "public"            # folderul cu fisiere statice
    host: str = "127.0.0.1"
    port: int = 8080
    cert: Optional[str] = None      # fullchain.pem (activeaza HTTPS)
    key: Optional[str] = None       # privkey.pem
    log_dir: str = "logs"

    # --- limite pentru cerere ---
    max_request_line: int = 2048    # octeti (-> 414)
    max_header_bytes: int = 8192    # total headere (-> 431)
    max_headers: int = 50           # numar headere (-> 431)
    max_body: int = 10 * 1024       # corp POST (-> 413)
    max_file_bytes: int = 5 * 1024 * 1024  # fisier servit (-> 413)

    # --- timeout-uri (anti Slowloris) ---
    header_deadline: float = 10     # secunde TOTAL pentru headere (-> 408)
    body_deadline: float = 10       # secunde TOTAL pentru corp (-> 408)
    recv_timeout: float = 3         # secunde de tacere intre pachete

    # --- abuz ---
    max_connections: int = 200      # conexiuni simultane
    rate: float = 10                # cereri/secunda/IP
    burst: int = 20                 # rafala permisa

    @property
    def use_tls(self) -> bool:
        return bool(self.cert and self.key)
