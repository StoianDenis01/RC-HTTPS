"""Whitelist de tipuri servite. Orice alta extensie => 404.

Tipul MIME (Content-Type) spune browserului ce a primit: HTML, CSS, imagine etc.
Un tip gresit poate strica pagina sau chiar crea probleme de securitate.

Securitate: folosim o LISTA DE PERMISIUNI (whitelist). Daca extensia nu e aici
(de exemplu .py, .env, .sql, .bak), fisierul nu se serveste niciodata, chiar daca
cineva il pune din greseala in folderul public.
"""

MIME = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json",
    ".txt": "text/plain; charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".webp": "image/webp",
    ".pdf": "application/pdf",
    ".woff2": "font/woff2",
}
