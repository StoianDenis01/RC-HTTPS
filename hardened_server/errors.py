"""Erori HTTP si textele standard ale codurilor de stare."""

REASONS = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    408: "Request Timeout",
    411: "Length Required",
    413: "Payload Too Large",
    414: "URI Too Long",
    415: "Unsupported Media Type",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    505: "HTTP Version Not Supported",
}


class HttpError(Exception):
    """Ridicata oriunde in cod; handler-ul o transforma in raspuns HTTP."""

    def __init__(self, code: int):
        super().__init__(code)
        self.code = code
