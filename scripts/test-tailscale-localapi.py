"""Disposable tailscaled LocalAPI for compose.tailscale.yaml, inside the server container."""

import json
import os
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import socket
import socketserver
import subprocess
import threading
from urllib.parse import parse_qs, urlsplit


host = os.environ["OSHIOKI_RP_ID"]
ip = socket.gethostbyname(socket.gethostname())
port = urlsplit(os.environ["OSHIOKI_ORIGIN"]).port


# Start once with the shape returned before the node joins the tailnet.
# The server must keep waiting without ever opening an unbound listener.
starting = threading.Event()
starting.set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/localapi/v0/status" and query == {"peers": ["false"]}:
            if starting.is_set():
                starting.clear()
                body = json.dumps({
                    "BackendState": "Starting",
                    "Self": {"DNSName": "", "TailscaleIPs": None},
                }).encode()
            else:
                body = json.dumps({
                    "BackendState": "Running",
                    "Self": {"DNSName": host + ".", "TailscaleIPs": [ip]},
                }).encode()
        elif url.path == f"/localapi/v0/cert/{host}" and query.get("type") == ["pair"]:
            body = Path("/pair.pem").read_bytes()
        elif url.path == "/localapi/v0/whois":
            address, _, source_port = query["addr"][0].rpartition(":")
            # Only client containers are grant holders. A browser still uses
            # normal token and WebAuthn authentication.
            for service in ("requester", "other", "pam"):
                try:
                    client = socket.gethostbyname(service)
                except socket.gaierror:
                    continue
                if source_port.isdecimal() and client == address:
                    break
            else:
                self.send_error(403)
                return
            body = json.dumps({
                "Node": {"StableID": "test-" + service, "Addresses": [address + "/32"]},
                "CapMap": {"github.com/epsalmond/oshioki": [{"sudo": True, "tools": True}]},
            }).encode()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    with socketserver.UnixStreamServer("/run/tailscale/tailscaled.sock", Handler) as api:
        threading.Thread(target=api.serve_forever, daemon=True).start()
        os.environ["OSHIOKI_LISTEN"] = f"{ip}:{port}"
        raise SystemExit(subprocess.call(["oshioki-server"]))
