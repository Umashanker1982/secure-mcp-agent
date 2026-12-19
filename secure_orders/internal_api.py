"""A tiny stand-in for an internal shipping API (HTTP, localhost only), so the MCP server's
second tool makes a real HTTP call to another internal service. Requires a service API key header."""
import json, os, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

SHIPMENTS = {"NW-1001": {"carrier": "UPS", "status": "delivered", "eta": "2026-12-12"},
             "NW-1002": {"carrier": "FedEx", "status": "in_transit", "eta": "2026-12-21"},
             "NW-1003": {"carrier": "USPS", "status": "label_created", "eta": "2026-12-26"}}
PORT = 8766


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("X-Service-Key") != os.environ.get("SHIPPING_API_KEY", "dev-shipping-key"):
            self.send_response(401); self.end_headers(); return
        oid = self.path.rsplit("/", 1)[-1]
        body = SHIPMENTS.get(oid)
        self.send_response(200 if body else 404); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps(body or {"error": "not found"}).encode())

    def log_message(self, *a):  # keep demo output quiet
        pass


def start_background():
    srv = HTTPServer(("127.0.0.1", PORT), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
