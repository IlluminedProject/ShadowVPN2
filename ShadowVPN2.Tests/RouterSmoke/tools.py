#!/usr/bin/env python3
import http.server
import json
import socketserver
import threading
import time


class State:
    lock = threading.Lock()
    names_by_ip = {
        "172.31.240.2": "entry",
        "172.31.240.3": "exit-a",
        "172.31.240.4": "exit-b",
    }
    profiles = {
        "primary": {
            "entry": {"delay_ms": 0, "failure": False},
            "exit-a": {"delay_ms": 10, "failure": False},
            "exit-b": {"delay_ms": 150, "failure": False},
        },
        "backup": {
            "entry": {"delay_ms": 0, "failure": False},
            "exit-a": {"delay_ms": 90, "failure": False},
            "exit-b": {"delay_ms": 20, "failure": False},
        },
    }


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/echo":
            self._json(200, {"sourceIp": self.client_address[0]})
            return

        if self.path.startswith("/probe/"):
            profile = self.path.split("?", 1)[0].rsplit("/", 1)[-1]
            node = State.names_by_ip.get(self.client_address[0], self.client_address[0])
            with State.lock:
                setting = dict(State.profiles.get(profile, {}).get(node, {"delay_ms": 0, "failure": True}))
            time.sleep(setting["delay_ms"] / 1000.0)
            self.send_response(503 if setting["failure"] else 204)
            self.end_headers()
            return

        self.send_error(404)
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/map":
            with State.lock:
                State.names_by_ip.update(payload)
        elif self.path == "/control":
            profile = payload["profile"]
            node = payload["node"]
            with State.lock:
                profile_state = State.profiles.setdefault(profile, {})
                current = profile_state.setdefault(node, {"delay_ms": 0, "failure": False})
                if "delayMs" in payload:
                    current["delay_ms"] = int(payload["delayMs"])
                if "failure" in payload:
                    current["failure"] = bool(payload["failure"])
        else:
            self.send_error(404)
            return
        self.send_response(204)
        self.end_headers()

    def _json(self, status, value):
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        _, sock = self.request
        sock.sendto(self.client_address[0].encode(), self.client_address)


class ThreadingUdpServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True


def main():
    threading.Thread(target=lambda: ThreadingUdpServer(("0.0.0.0", 8082), UdpEcho).serve_forever(), daemon=True).start()
    http.server.ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()


if __name__ == "__main__":
    main()
