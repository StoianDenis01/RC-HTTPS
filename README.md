# Server HTTP intarit

Server web HTTP/1.1 scris de la zero (doar modulul `socket`, fara `http.server`), apoi intarit.
Necesita doar Python 3.8+. Nu are dependente externe.

## Pornire rapida

```bash
python3 run.py                         # http://127.0.0.1:8080
python3 run.py --port 9000 --root public
```

Pe Windows foloseste `python` in loc de `python3`. Paginile: `/` si `/form` (formularul POST).

### HTTPS

Cel mai simplu (certificat self-signed generat automat in `certs/`, reutilizat la urmatoarele porniri):

```bash
python3 run.py --https                 # https://127.0.0.1:8443
```

Are nevoie de `openssl` (pe Windows vine cu Git for Windows) sau de `pip install cryptography`.
Browserul va avertiza ca certificatul nu e de incredere: e normal pentru self-signed, continui.

Cu certificatele tale (de exemplu Let's Encrypt / certbot pe un server public):

```bash
python3 run.py --port 443 --cert fullchain.pem --key privkey.pem
```

### Teste

```bash
python3 -m unittest discover -s tests -v
```

## Structura proiectului

```
hardened-http-server/
├── run.py                    # scurtatura de pornire
├── hardened_server/
│   ├── __main__.py           # linia de comanda (argparse)
│   ├── config.py             # TOATE limitele si setarile
│   ├── listener.py           # socket, TLS, acceptare conexiuni, limita de conexiuni
│   ├── handler.py            # o conexiune: rate limit -> parsare -> rutare -> raspuns -> log
│   ├── request.py            # citire + validare cerere, limite, timeout-uri
│   ├── response.py           # raspunsuri HTTP + headere de securitate
│   ├── certs.py              # certificat self-signed automat (--https)
│   ├── static.py             # fisiere statice + protectie path traversal
│   ├── forms.py              # formularul POST
│   ├── ratelimit.py          # rate limiting pe IP (token bucket)
│   ├── logger.py             # log de acces + log formulare
│   ├── mime.py               # tipuri MIME permise
│   └── errors.py             # HttpError + texte coduri de stare
├── public/                   # site-ul servit (index.html, style.css)
├── tests/test_server.py      # 20 teste automate
└── logs/                     # creat la rulare: access.log, submissions.log
```

## Utilizarea instrumentelor AI

Instrumentele AI au fost folosite ca sprijin pentru anumite parti ale implementarii,
precum si pentru explicarea codului si intelegerea conceptelor folosite in proiect
(de exemplu socket-uri, HTTP, TLS si OpenSSL). AI-ul a fost utilizat si ca suport
pentru invatare, nu pentru generarea integrala a proiectului. Sugestiile au fost
analizate si adaptate la cerintele proiectului.

## Cerintele proiectului -> unde sunt

| Cerinta | Unde |
|---|---|
| HTTP/1.1, fisiere statice | `request.py`, `static.py`, `handler.py` |
| Coduri 200, 400, 404 | `handler.py`, `request.py`, `static.py` |
| Tipuri MIME corecte | `mime.py` |
| Log de acces | `logger.py` -> `logs/access.log` |
| Mai multi clienti deodata | `listener.py` (un thread/conexiune) |
| Formulare POST | `forms.py` (`/form` -> `/submit`) |
| Path traversal | `static.py` (`resolve`) |
| Limite headere / corp | `request.py` + `config.py` (431, 414, 413) |
| Timeout Slowloris | `request.py` (`read_head`, deadline TOTAL) -> 408 |
| Rate limiting pe IP | `ratelimit.py` -> 429 |
| HTTPS | `listener.py` (TLS 1.2+), HSTS in `response.py`, `certs.py` (`--https`) |

## Alte masuri de securitate

- Doar GET, HEAD, POST (restul: 405). Fara banner de versiune.
- Respinge HTTP/1.0 (505), lipsa `Host`, `Content-Length` duplicat si `Transfer-Encoding` (request smuggling).
- Fara directory listing, fisiere ascunse blocate, doar extensii din whitelist.
- Limita de dimensiune pe fisierul servit si pe numarul de conexiuni simultane.
- Headere: CSP, `nosniff`, `X-Frame-Options`, `Referrer-Policy`, COOP.
- Date din formular escapate in HTML (XSS) si curatate in log (log injection).
- Inchidere gratioasa a conexiunii, ca erorile (413, 429) sa ajunga la client.

## Limitari cunoscute

- O conexiune = o cerere (`Connection: close`), fara keep-alive.
- Sub un proxy, toti clientii apar cu IP-ul proxy-ului (rate limit-ul le-ar vedea ca unul).
- Logurile nu se rotesc.
- Un atacator poate ocupa cele 200 de conexiuni cu conexiuni lente (fiecare tinuta cel mult ~10s).
