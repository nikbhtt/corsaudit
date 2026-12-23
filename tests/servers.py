"""Tiny local HTTP servers that mimic common CORS behaviours, for probe tests."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TRUSTED = "https://app.example.com"


def make_handler(mode):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _cors(self):
            origin = self.headers.get("Origin")
            if mode == "reflect":
                allow = origin
            elif mode == "endswith":
                allow = origin if origin and origin.endswith("example.com") else None
            else:  # strict
                allow = origin if origin == TRUSTED else None
            if allow:
                self.send_header("Access-Control-Allow-Origin", allow)
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Vary", "Origin") if mode == "strict" else None
            return allow

        def do_GET(self):
            self.send_response(200)
            self._cors()
            self.end_headers()
            self.wfile.write(b"ok")

        def do_OPTIONS(self):
            self.send_response(204)
            if self._cors():
                self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE")
                self.send_header("Access-Control-Allow-Headers", "authorization, content-type")
            self.end_headers()
    return H


class Server:
    def __init__(self, mode):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(mode))
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/api"

    def __enter__(self):
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()
