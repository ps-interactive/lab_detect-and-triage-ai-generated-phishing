#!/usr/bin/env python3
"""Local stand-in for a WHOIS-style domain registration lookup.

GET /health              -> 200
GET /lookup/<domain>     -> registration record as JSON
"""
import json
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

RECORDS = Path(__file__).resolve().parent.parent / "data" / "domains.json"


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, payload):
        body = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, {"status": "ok"})
        if not self.path.startswith("/lookup/"):
            return self.reply(404, {"error": "use /lookup/<domain>"})
        domain = self.path[len("/lookup/"):].strip("/").lower()
        record = json.loads(RECORDS.read_text(encoding="utf-8")).get(domain)
        if record is None:
            return self.reply(404, {"error": "no registration record", "domain": domain})
        record["age_days"] = (date.today() - date.fromisoformat(record["created"])).days
        return self.reply(200, record)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8081), Handler).serve_forever()
