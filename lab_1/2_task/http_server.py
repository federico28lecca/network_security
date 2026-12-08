
import json

from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs


HOST: str = "0.0.0.0"
PORT: int = 8080

notes: dict[int, str] = {}
next_id: int = 1


class RequestHandler(BaseHTTPRequestHandler):

    def send_json(self, status: int, data: dict[str, str | int]) -> None:
        """Send an HTTP response containing JSON data."""
        body = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()

        self.wfile.write(body)

    def do_GET(self) -> None:
        """Handle root, echo and note retrieval requests."""
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        if path == "/":
            self.send_response(200)
            self.end_headers()
            return

        if path == "/echo":
            params = parse_qs(parsed_url.query, keep_blank_values=True)
            message = params.get("msg", [""])[0]

            self.send_json(200, {"msg": message})
            return

        if path.startswith("/notes/"):
            note_id_str = path[len("/notes/"):]

            if not note_id_str.isdigit():
                self.send_response(404)
                self.end_headers()
                return

            note_id = int(note_id_str)

            if note_id not in notes:
                self.send_response(404)
                self.end_headers()
                return

            self.send_json(200, {"id": note_id, "text": notes[note_id]})
            return

        if path == "/notes":
            self.send_response(405)
        else:
            self.send_response(404)

        self.end_headers()

    def do_POST(self) -> None:
        """Create a note from a JSON request body."""
        global next_id

        if urlparse(self.path).path != "/notes":
            self.send_response(404)
            self.end_headers()
            return

        if self.headers.get_content_type() != "application/json":
            self.send_response(415)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)

        try:
            data = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_response(400)
            self.end_headers()
            return

        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            self.send_response(400)
            self.end_headers()
            return

        note_id = next_id
        next_id += 1

        notes[note_id] = data["text"]

        self.send_json(201, {"id": note_id})

    def do_DELETE(self) -> None:
        """Delete a note identified by its numeric ID."""
        path = urlparse(self.path).path

        if path == "/notes":
            self.send_response(405)
            self.end_headers()
            return

        if not path.startswith("/notes/"):
            self.send_response(404)
            self.end_headers()
            return

        note_id_str = path[len("/notes/"):]

        if not note_id_str.isdigit() or int(note_id_str) not in notes:
            self.send_response(404)
            self.end_headers()
            return

        del notes[int(note_id_str)]

        self.send_response(204)
        self.end_headers()

    def do_PUT(self) -> None:
        """Reject unsupported PUT requests on notes."""
        path = urlparse(self.path).path

        if path == "/notes" or (
            path.startswith("/notes/") and path[len("/notes/"):].isdigit()
        ):
            self.send_response(405)
        else:
            self.send_response(404)

        self.end_headers()

    def do_PATCH(self) -> None:
        """Reject unsupported PATCH requests on notes."""
        self.do_PUT()


def main() -> None:
    """Start the HTTP server on port 8080."""
    with HTTPServer((HOST, PORT), RequestHandler) as server:
        print(f"HTTP server listening on port {PORT}...")
        server.serve_forever()


if __name__ == "__main__":
    main()
