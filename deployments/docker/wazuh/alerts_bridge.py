#!/usr/bin/env python3
"""
Read-only HTTP bridge over Wazuh Manager's real /var/ossec/logs/alerts/alerts.json.
Exposes /health, /alerts?search=...&limit=25, and OpenSearch-compatible /wazuh-alerts-*/_search.
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ALERTS_FILE = os.environ.get("WAZUH_ALERTS_FILE", "/var/ossec/logs/alerts/alerts.json")
PORT = int(os.environ.get("PORT", "9200"))


def load_matching_alerts(search: str, limit: int):
    if not os.path.exists(ALERTS_FILE):
        return []
    needle = (search or "").strip().lower()
    matched = []
    # Read lines and scan newest-first so recent detections return immediately.
    with open(ALERTS_FILE, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    for raw_line in reversed(lines):
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except Exception:
            continue
        if needle:
            mitre_ids = item.get("rule", {}).get("mitre", {}).get("id", []) or []
            mitre_techs = item.get("rule", {}).get("mitre_techniques", []) or []
            haystack = " ".join([
                str(item.get("id", "")),
                str(item.get("rule", {}).get("id", "")),
                str(item.get("rule", {}).get("description", "")),
                " ".join(str(m) for m in mitre_ids),
                " ".join(str(m) for m in mitre_techs),
                str(item.get("agent", {}).get("id", "")),
                str(item.get("agent", {}).get("name", "")),
                str(item.get("agent", {}).get("ip", "")),
                str(item.get("full_log", "")),
                json.dumps(item.get("syscheck", {})),
            ]).lower()
            if needle not in haystack:
                continue
        matched.append(item)
        if len(matched) >= limit:
            break
    return matched


class WazuhAlertsBridgeHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, data: dict):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/health", "/healthz"):
            exists = os.path.exists(ALERTS_FILE)
            count = 0
            if exists:
                with open(ALERTS_FILE, "r", encoding="utf-8", errors="replace") as fh:
                    count = sum(1 for _ in fh)
            return self._send_json(200, {
                "status": "UP",
                "alerts_file": ALERTS_FILE,
                "alerts_file_exists": exists,
                "total_alerts": count,
            })

        if parsed.path == "/alerts":
            qs = parse_qs(parsed.query)
            search = qs.get("search", [""])[0]
            try:
                limit = max(1, min(200, int(qs.get("limit", ["25"])[0])))
            except ValueError:
                limit = 25
            items = load_matching_alerts(search, limit)
            return self._send_json(200, {
                "data": {
                    "affected_items": items,
                    "total_affected_items": len(items),
                }
            })

        return self._send_json(404, {"error": f"endpoint {parsed.path} not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path.endswith("/_search"):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}
            limit = int(body.get("size", 25))
            query_str = (
                body.get("query", {})
                .get("query_string", {})
                .get("query", "")
            )
            items = load_matching_alerts(str(query_str), max(1, min(200, limit)))
            hits = [{"_id": it.get("id", ""), "_source": it} for it in items]
            return self._send_json(200, {
                "hits": {
                    "total": {"value": len(hits)},
                    "hits": hits,
                }
            })
        return self._send_json(404, {"error": f"endpoint {parsed.path} not found"})

    def log_message(self, format, *args):
        sys.stderr.write(f"[WAZUH-ALERTS-BRIDGE] {self.address_string()} - {format % args}\n")


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), WazuhAlertsBridgeHandler)
    sys.stderr.write(f"[WAZUH-ALERTS-BRIDGE] Listening on 0.0.0.0:{PORT} reading {ALERTS_FILE}\n")
    srv.serve_forever()
