
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Lock, Thread


ONION_HOST: str = "127.0.0.1"
ONION_PORT: int = 8091

VPN_HOST: str = "0.0.0.0"
VPN_PORT: int = 8090

last_token: bytes = b""
token_lock = Lock()


class OnionHandler(BaseHTTPRequestHandler):

    def do_GET(self) -> None:
        """Return HTTP 200 for the onion home page."""
        if self.path == "/":
            self.send_response(200)
            self.end_headers()

    def do_POST(self) -> None:
        """Store the token received at the onion claim endpoint."""
        global last_token

        if self.path == "/claim":
            content_length: int = int(self.headers["Content-Length"])
            body: bytes = self.rfile.read(content_length)

            with token_lock:
                last_token = body

            self.send_response(200)
            self.end_headers()


class VPNHandler(BaseHTTPRequestHandler):

    def do_GET(self) -> None:
        """Return the last received token as plain text."""
        if self.path == "/claim":

            with token_lock:
                body: bytes = last_token

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()

            self.wfile.write(body)


def main() -> None:
    """Run the onion backend and VPN server with shared state."""
    with (
        HTTPServer((ONION_HOST, ONION_PORT), OnionHandler) as onion_server,
        HTTPServer((VPN_HOST, VPN_PORT), VPNHandler) as vpn_server
    ):
        onion_thread = Thread(
            target=onion_server.serve_forever,
            daemon=True
        )

        onion_thread.start()

        print(f"Onion backend listening on {ONION_HOST}:{ONION_PORT}")
        print(f"VPN server listening on port {VPN_PORT}")

        vpn_server.serve_forever()


if __name__ == "__main__":
    main()
