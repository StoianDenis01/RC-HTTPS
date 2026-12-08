"""Rate limiting pe IP (algoritmul "token bucket").

Atacul: un client trimite mii de cereri pe secunda ca sa suprasolicite serverul.

Cum functioneaza: fiecare IP are o "galeata" cu maxim `burst` jetoane. Galeata se
reumple cu `rate` jetoane pe secunda. Fiecare cerere consuma un jeton. Daca galeata
e goala, cererea e refuzata (429). Rezultat: rafale scurte sunt permise (un browser
normal cere 5-10 fisiere deodata), dar un flux sustinut de cereri e oprit.
"""
import threading
import time


class RateLimiter:
    def __init__(self, rate: float, burst: int):
        self.rate = rate      # jetoane noi pe secunda (viteza medie permisa)
        self.burst = burst    # capacitatea galetii (rafala maxima permisa)
        # Lock: serverul are mai multe thread-uri, iar toate citesc/scriu in acelasi
        # dictionar. Fara lock, doua thread-uri ar putea corupe datele.
        self._lock = threading.Lock()
        self._buckets = {}    # ip -> (jetoane_ramase, momentul_ultimei_actualizari)

    def allow(self, ip: str) -> bool:
        """True daca IP-ul are voie sa faca o cerere acum, False daca a depasit limita."""
        # monotonic = ceas care nu da inapoi (nu e afectat de schimbarea orei sistemului)
        now = time.monotonic()
        with self._lock:
            # IP nou -> porneste cu galeata plina
            tokens, last = self._buckets.get(ip, (self.burst, now))
            # Reumplem galeata proportional cu timpul scurs, dar nu peste capacitate
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            ok = tokens >= 1
            # Daca a fost permisa, consumam un jeton
            self._buckets[ip] = (tokens - 1 if ok else tokens, now)
            # Protectie de memorie: un atacator cu multe IP-uri false ar putea umple
            # dictionarul. Cand devine prea mare, stergem IP-urile inactive de 60s.
            if len(self._buckets) > 10000:
                cutoff = now - 60
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] > cutoff}
            return ok
