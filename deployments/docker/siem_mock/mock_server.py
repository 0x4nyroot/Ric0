#!/usr/bin/env python3
"""
Rric00 Multi-Provider EDR/SIEM Mock Server.
Provides realistic simulated REST endpoints for:
  - CrowdStrike Falcon (OAuth2 + alerts query/entity)
  - Microsoft Defender for Endpoint (Graph security alerts_v2)
  - Splunk Enterprise (Search jobs & results)
Zero external dependencies (uses standard library http.server).
"""

import json
import os
import sys
import time
import uuid
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

PORT = int(os.environ.get("PORT", "8088"))
RECEIVED_ALERTS = []

class MockEDRSIEMHandler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, data: dict):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path in ("/health", "/healthz"):
            return self._send_json(200, {
                "status": "UP",
                "providers": ["crowdstrike", "defender", "splunk"],
                "total_alerts_stored": len(RECEIVED_ALERTS)
            })

        # CrowdStrike Falcon: /alerts/queries/alerts/v2
        if "/alerts/queries/alerts/v2" in path:
            alert_id = f"cs-alert-{uuid.uuid4().hex[:12]}"
            return self._send_json(200, {
                "meta": {"query_time": 0.005, "pagination": {"total": 1}},
                "resources": [alert_id],
                "errors": []
            })

        # Microsoft Defender: /v1.0/security/alerts_v2
        if "/v1.0/security/alerts_v2" in path or "/security/alerts" in path:
            alert_id = f"def-alert-{uuid.uuid4().hex[:12]}"
            return self._send_json(200, {
                "@odata.count": 1,
                "value": [{
                    "id": alert_id,
                    "title": "Simulated Malicious Activity Detected",
                    "severity": "high",
                    "status": "resolved",
                    "category": "DefenseEvasion",
                    "createdDateTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "mitreTechniques": ["T1059", "T1053", "T1548"]
                }]
            })

        # Splunk: search jobs
        if "/services/search" in path:
            return self._send_json(200, {
                "results": [{
                    "_raw": "type=EDR_ALERT action=blocked severity=high host=rric00-target",
                    "_time": time.time(),
                    "host": "rric00-target-linux",
                    "signature": "Rric00 Probe Triggered"
                }]
            })

        return self._send_json(404, {"error": f"Endpoint {path} not found on mock server"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        content_len = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_len) if content_len > 0 else b""

        # CrowdStrike OAuth2: /oauth2/token
        if "/oauth2/token" in path:
            return self._send_json(201, {
                "access_token": f"mock_falcon_jwt_{uuid.uuid4().hex}",
                "token_type": "bearer",
                "expires_in": 1800
            })

        # CrowdStrike Falcon: /alerts/entities/alerts/v2
        if "/alerts/entities/alerts/v2" in path:
            alert_id = f"cs-alert-{uuid.uuid4().hex[:12]}"
            return self._send_json(200, {
                "resources": [{
                    "composite_id": alert_id,
                    "tactic": "Execution",
                    "technique": "T1059",
                    "status": "closed",
                    "behavior_id": f"behav-{uuid.uuid4().hex[:8]}",
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                }],
                "errors": []
            })

        # Generic webhook ingestion for testing
        if "/webhook/alert" in path or "/api/v1/alerts" in path:
            try:
                alert_payload = json.loads(body.decode("utf-8")) if body else {}
            except Exception:
                alert_payload = {"raw": body.decode("utf-8", errors="replace")}
            alert_payload["_received_at"] = time.time()
            RECEIVED_ALERTS.append(alert_payload)
            return self._send_json(200, {"status": "accepted", "id": len(RECEIVED_ALERTS)})

        return self._send_json(200, {"status": "ok", "path": path})

    def log_message(self, format, *args):
        # Silent or concise logging
        sys.stderr.write(f"[SIEM-MOCK] {self.address_string()} - {format % args}\n")

if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", PORT), MockEDRSIEMHandler)
    sys.stderr.write(f"[SIEM-MOCK] Listening on 0.0.0.0:{PORT}...\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
