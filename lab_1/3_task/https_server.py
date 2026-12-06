
import ssl
import json
import secrets
import threading

from pathlib import Path
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie


HOST = "0.0.0.0"
PORT = 8443
MTLS_PORT = 8444

BASE_DIR = Path(__file__).resolve().parent

CERT_FILE = BASE_DIR / "server.crt"
KEY_FILE = BASE_DIR / "server.key"
CA_FILE = BASE_DIR / "ca.crt"

sessions = {}
sessions_lock = threading.Lock()


# HTTPS: porta 8443
class RequestHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        # GET /
        if self.path == "/":
            self.send_response(200)
            self.end_headers()
            return

        # GET /me
        if self.path == "/me":

            cookies = SimpleCookie(
                self.headers.get("Cookie", "")
            )

            session_cookie = cookies.get("session_id")

            username = None

            if session_cookie is not None:
                with sessions_lock:
                    username = sessions.get(session_cookie.value)

            if username is None:
                self.send_response(401)
                self.end_headers()
                return

            response = {"user": username}
            body = json.dumps(response).encode("utf-8")

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()

            self.wfile.write(body)

    def do_POST(self):

        # POST /login
        if self.path == "/login":

            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)
            data = json.loads(body)

            if data["password"] != "netsec":
                self.send_response(401)
                self.end_headers()
                return

            session_id = secrets.token_urlsafe(32)

            with sessions_lock:
                sessions[session_id] = data["user"]

            self.send_response(200)

            self.send_header(
                "Set-Cookie",
                f"session_id={session_id}; Secure; HttpOnly; Path=/"
            )

            self.end_headers()


# mTLS: porta 8444
class MTLSHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        # GET /whoami
        if self.path == "/whoami":

            cert = self.connection.getpeercert()

            common_name = next(
                value
                for rdn in cert["subject"]
                for name, value in rdn
                if name == "commonName"
            )

            body = common_name.encode("utf-8")

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()

            self.wfile.write(body)


# Contesto TLS per la porta 8443
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

context.load_cert_chain(
    certfile=CERT_FILE,
    keyfile=KEY_FILE
)


# Contesto mTLS per la porta 8444
mtls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

mtls_context.load_cert_chain(
    certfile=CERT_FILE,
    keyfile=KEY_FILE
)

mtls_context.load_verify_locations(
    cafile=CA_FILE
)

mtls_context.verify_mode = ssl.CERT_REQUIRED


# Avvio dei due server
with ThreadingHTTPServer((HOST, PORT), RequestHandler) as https_server:

    https_server.socket = context.wrap_socket(
        https_server.socket,
        server_side=True
    )

    with ThreadingHTTPServer((HOST, MTLS_PORT), MTLSHandler) as mtls_server:

        mtls_server.socket = mtls_context.wrap_socket(
            mtls_server.socket,
            server_side=True
        )

        mtls_thread = threading.Thread(
            target=mtls_server.serve_forever,
            daemon=True
        )

        mtls_thread.start()

        print(f"HTTPS server in ascolto sulla porta {PORT}...")
        print(f"mTLS server in ascolto sulla porta {MTLS_PORT}...")

        https_server.serve_forever()
