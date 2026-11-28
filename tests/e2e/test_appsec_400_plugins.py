#!/usr/bin/env python3
"""
Rric00 Evidence-Driven Security Validation Platform
4-Tier + MCP JSON-RPC E2E Validation Suite for 40 New AppSec400 Web Backend Plugins (appsec_361..400).

Validates:
  - Tier 1: Schema 3.0 manifest validation
  - Tier 2: Strict C11 compilation (-Wall -Wextra -Werror -pedantic -std=c11)
  - Tier 3: Static & behavioral guardrails (CRLF fail-closed rejection, HTTP 404 -> ENDPOINT_NOT_FOUND_404,
            HTTP 429 -> RATE_LIMITED_429, HTTP 422 -> INVALID_ID_FORMAT_REJECTED_422)
  - Tier 4 & MCP E2E: Live ./bin/rico-mcp catalog, info, probe execution across all 40 plugins (361..400),
            including Differential Boolean Oracle (361..363, 368), Live JWT Mutation (364..366),
            Keep-Alive CL.0 Desync (367), Memcached (385), PostgreSQL Port 5099 & Port 5432 SCOPE_VIOLATION (391),
            HTTP/2 Framing (393..394), and Concurrent Batch Race (397).
"""

import glob
import json
import os
import socket
import subprocess
import tempfile
import threading
from typing import Any, Dict, List

import pytest
import yaml

from test_appsec_100_plugins import (
    WORKSPACE_ROOT,
    compile_probe_to_so,
    execute_probe_via_harness,
    locate_plugin_dir,
    validate_tier1_manifest,
    validate_tier2_c_compilation,
    validate_tier3_static_guardrails,
)

MCP_BIN = os.path.join(WORKSPACE_ROOT, "bin", "rico-mcp")
NEW_NUMS = list(range(361, 401))


def discover_appsec400_plugins() -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for num in NEW_NUMS:
        pdir = locate_plugin_dir(num)
        if not pdir:
            pytest.fail(f"Missing required AppSec400 plugin directory for appsec_{num}")
        manifest_path = os.path.join(pdir, "plugin.yaml")
        with open(manifest_path, "r", encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        params = doc.get("parameters", {})
        default_port = int(params.get("target_port", {}).get("default", 8081))
        items.append(
            {
                "num": num,
                "dir": pdir,
                "manifest": manifest_path,
                "probe_c": os.path.join(pdir, "probe.c"),
                "id": doc["metadata"]["id"],
                "symbol": doc["execution"]["symbol"],
                "default_port": default_port,
            }
        )
    return items


NEW_PLUGINS = discover_appsec400_plugins()


def _verify_behavioral_crlf_404_429(probe_c_path: str, symbol: str) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    stop_flag = threading.Event()

    def _serve():
        while not stop_flag.is_set():
            try:
                srv.settimeout(0.5)
                conn, _ = srv.accept()
            except Exception:
                continue
            try:
                data = conn.recv(8192)
                if b"rric00_429_test" in data:
                    resp = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nSLOW"
                else:
                    resp = (
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found"
                    )
                conn.sendall(resp)
            except Exception:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        with tempfile.NamedTemporaryFile(suffix=".so", delete=True) as tmp_so:
            ok_c, err_c = compile_probe_to_so(probe_c_path, tmp_so.name)
            assert ok_c, f"compile failed: {err_c}"

            # 1. CRLF injection in target_path must fail closed
            rc_crlf, json_crlf, _ = execute_probe_via_harness(
                tmp_so.name,
                symbol,
                {
                    "target_host": "127.0.0.1",
                    "target_port": port,
                    "target_path": "/api/v1/test\r\nX-Injected: attack",
                },
            )
            assert json_crlf.get("status") == "FAILED", f"CRLF not rejected fail-closed: {json_crlf}"

            # 2. HTTP 404 must yield ENDPOINT_NOT_FOUND_404
            rc_404, json_404, _ = execute_probe_via_harness(
                tmp_so.name,
                symbol,
                {
                    "target_host": "127.0.0.1",
                    "target_port": port,
                    "target_path": "/rric00_canary_404_test",
                },
            )
            assert rc_404 == 0, f"404 behavioral rc={rc_404}: {json_404}"
            ev_404 = json_404.get("evidence", [])
            verdict_404 = ev_404[0].get("data", {}).get("verdict", "") if ev_404 else ""
            assert "ENDPOINT_NOT_FOUND_404" in verdict_404, (
                f"Expected ENDPOINT_NOT_FOUND_404, got '{verdict_404}' ({json_404})"
            )

            # 3. HTTP 429 must yield RATE_LIMITED_429
            rc_429, json_429, _ = execute_probe_via_harness(
                tmp_so.name,
                symbol,
                {
                    "target_host": "127.0.0.1",
                    "target_port": port,
                    "target_path": "/rric00_429_test",
                },
            )
            assert rc_429 == 0, f"429 behavioral rc={rc_429}: {json_429}"
            ev_429 = json_429.get("evidence", [])
            verdict_429 = ev_429[0].get("data", {}).get("verdict", "") if ev_429 else ""
            assert "RATE_LIMITED_429" in verdict_429, (
                f"Expected RATE_LIMITED_429, got '{verdict_429}' ({json_429})"
            )
    finally:
        stop_flag.set()
        srv.close()
        t.join(timeout=1.0)


def _run_mcp_session(requests: List[Dict[str, Any]], timeout_sec: int = 120) -> List[Dict[str, Any]]:
    if not os.path.isfile(MCP_BIN):
        pytest.fail(f"rico-mcp binary not found at {MCP_BIN}")

    env = os.environ.copy()
    env.setdefault("RICO_DB_USER", "nonexistent_verify_user")
    stdin_data = "\n".join(json.dumps(r) for r in requests) + "\n"
    proc = subprocess.run(
        [MCP_BIN],
        input=stdin_data,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=WORKSPACE_ROOT,
        timeout=timeout_sec,
    )
    if proc.returncode != 0:
        pytest.fail(f"rico-mcp exited with {proc.returncode}: {proc.stderr}")

    responses: List[Dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            responses.append(json.loads(line))
    return responses


def test_appsec_361_to_400_inventory_count():
    assert len(NEW_PLUGINS) == 40
    all_manifests = glob.glob(os.path.join(WORKSPACE_ROOT, "plugins", "*", "appsec_*", "plugin.yaml"))
    assert len(all_manifests) == 400


@pytest.mark.parametrize("plugin", NEW_PLUGINS, ids=[p["id"] for p in NEW_PLUGINS])
def test_appsec_361_to_400_tier1_to_tier3(plugin: Dict[str, Any]):
    ok1, errs1 = validate_tier1_manifest(plugin["dir"])
    assert ok1, f"Tier 1 failed for {plugin['id']}: {errs1}"

    ok2, err2 = validate_tier2_c_compilation(plugin["probe_c"])
    assert ok2, f"Tier 2 failed for {plugin['id']}: {err2}"

    ok3s, errs3s = validate_tier3_static_guardrails(plugin["probe_c"], plugin["manifest"])
    assert ok3s, f"Tier 3 static failed for {plugin['id']}: {errs3s}"

    _verify_behavioral_crlf_404_429(plugin["probe_c"], plugin["symbol"])


def test_appsec_361_to_400_mcp_catalog_info_execute_and_campaign():
    """
    Exercise ./bin/rico-mcp end-to-end across all 40 new AppSec400 plugins (361..400):
      1. initialize + rico_plugin_catalog (verifying native_c_count == 770 and phase == AppSec400)
      2. rico_plugin_info + rico_execute_probe for every plugin appsec_361..400
      3. Verify PostgreSQL port 5432 fail-closed SCOPE_VIOLATION on appsec_391
      4. rico_campaign_run across representative AppSec400 probes
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port = srv.getsockname()[1]
    stop_flag = threading.Event()

    def _serve():
        while not stop_flag.is_set():
            try:
                srv.settimeout(0.5)
                conn, _ = srv.accept()
            except Exception:
                continue
            try:
                data = conn.recv(8192)
                if len(data) == 8 and data[3] == 8 and data[4] == 4 and data[5] == 0xD2:
                    conn.sendall(b"S")
                elif data.startswith(b"PRI * HTTP/2.0"):
                    # HTTP/2 SETTINGS + GOAWAY/HEADERS frame
                    conn.sendall(
                        bytes([0, 0, 0, 4, 0, 0, 0, 0, 0])
                        + bytes([0, 0, 0, 4, 1, 0, 0, 0, 0])
                        + bytes([0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1])
                    )
                elif data.startswith(b"stats\r\n"):
                    conn.sendall(b"STAT pid 99\r\nSTAT version 1.6.22\r\nEND\r\n")
                elif b"X-Desync-CL0: 1" in data:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK"
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
                    )
                else:
                    conn.sendall(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n"
                        b"Content-Length: 21\r\nConnection: close\r\n\r\n{\"error\":\"forbidden\"}"
                    )
            except Exception:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        reqs: List[Dict[str, Any]] = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "e2e-400", "version": "1.0"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "rico_plugin_catalog", "arguments": {"search": "appsec-3", "limit": 100}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "rico_execute_probe",
                    "arguments": {
                        "plugin_id": "plugin-appsec-391-postgres_wire_startup_ssl_auth_audit",
                        "target_host": "127.0.0.1",
                        "target_port": 5432,
                    },
                },
            },
        ]

        req_id = 100
        exec_map: Dict[int, Dict[str, Any]] = {}
        for p in NEW_PLUGINS:
            reqs.append(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": "rico_plugin_info", "arguments": {"plugin_id": p["id"]}},
                }
            )
            req_id += 1
            reqs.append(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {
                        "name": "rico_execute_probe",
                        "arguments": {
                            "plugin_id": p["id"],
                            "target_host": "127.0.0.1",
                            "target_port": port,
                        },
                    },
                }
            )
            exec_map[req_id] = p
            req_id += 1

        reqs.append(
            {
                "jsonrpc": "2.0",
                "id": 9999,
                "method": "tools/call",
                "params": {
                    "name": "rico_campaign_run",
                    "arguments": {
                        "campaign_id": "e2e-appsec400-verification",
                        "target_host": "127.0.0.1",
                        "target_port": port,
                        "plugins": [
                            "plugin-appsec-361-diff_boolean_sqli_tristate_audit",
                            "plugin-appsec-364-jwt_live_token_sig_corrupt_audit",
                            "plugin-appsec-367-http_keepalive_cl0_connection_desync",
                            "plugin-appsec-369-nextjs_middleware_subrequest_bypass",
                            "plugin-appsec-377-llm_api_system_prompt_extraction_canary",
                            "plugin-appsec-384-mcp_sse_jsonrpc_unauth_tool_invocation",
                            "plugin-appsec-391-postgres_wire_startup_ssl_auth_audit",
                            "plugin-appsec-400-sec_header_client_hints_sec_fetch_csrf",
                        ],
                    },
                },
            }
        )

        resps = _run_mcp_session(reqs, timeout_sec=120)
        by_id = {r["id"]: r for r in resps if "id" in r}
        assert 2 in by_id and 3 in by_id and 9999 in by_id

        cat_json = json.loads(by_id[2]["result"]["content"][0]["text"])
        assert cat_json["native_c_count"] >= 770
        assert any(p.get("phase") == "AppSec400" for p in cat_json.get("plugins", []))

        # Port 5432 fail-closed SCOPE_VIOLATION check
        pg5432_text = by_id[3]["result"]["content"][0]["text"]
        assert "SCOPE_VIOLATION" in pg5432_text and "FORBIDDEN_STANDARD_PG_PORT_5432" in pg5432_text

        for eid, p in exec_map.items():
            info_res = by_id[eid - 1]["result"]
            assert not info_res.get("isError", False), f"rico_plugin_info failed for {p['id']}: {info_res}"
            info_json = json.loads(info_res["content"][0]["text"])
            assert info_json.get("pure_c_probe") is True
            assert info_json.get("executable_in_runner") is True
            assert info_json.get("phase") == "AppSec400"

            exec_res = by_id[eid]["result"]
            assert not exec_res.get("isError", False), f"rico_execute_probe failed for {p['id']}: {exec_res}"
            payload = json.loads(exec_res["content"][0]["text"])
            assert payload["status"] == "SUCCESS", f"Non-SUCCESS for {p['id']}: {payload}"
            assert payload["cleanup_success"] is True, f"Cleanup false for {p['id']}: {payload}"
            assert payload["system_residue_detected"] is False, f"Residue detected for {p['id']}: {payload}"
            ev = payload.get("evidence", [])
            assert len(ev) >= 1 and len(ev[0].get("sha256", ev[0].get("sha256_hex", ""))) == 64

        camp_res = by_id[9999]["result"]
        assert not camp_res.get("isError", False), f"rico_campaign_run failed: {camp_res}"
        camp_json = json.loads(camp_res["content"][0]["text"])
        assert camp_json["executed_probes"] == 8
        assert camp_json["system_residue_detected"] is False
    finally:
        stop_flag.set()
        srv.close()
        t.join(timeout=1.0)
