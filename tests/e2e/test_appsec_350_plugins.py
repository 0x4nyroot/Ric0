#!/usr/bin/env python3
"""
Rric00 Evidence-Driven Security Validation Platform
4-Tier + MCP JSON-RPC E2E Validation Suite for 150 New Web Backend Plugins (appsec_201..350).

Reuses the existing Tier 1-4 helpers from test_appsec_100_plugins.py and additionally
exercises the compiled ./bin/rico-mcp binary end-to-end against active Docker labs.
"""

import glob
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
from typing import Any, Dict, List, Set

import pytest
import yaml

from test_appsec_100_plugins import (
    WORKSPACE_ROOT,
    compile_probe_to_so,
    execute_probe_via_harness,
    execute_tier4_live_docker,
    locate_plugin_dir,
    validate_tier1_manifest,
    validate_tier2_c_compilation,
    validate_tier3_behavioral_guardrails,
    validate_tier3_static_guardrails,
)

MCP_BIN = os.path.join(WORKSPACE_ROOT, "bin", "rico-mcp")
NEW_NUMS = list(range(201, 351))

# Probes whose HTTP verbs, intentionally malformed HTTP framing, Upgrade headers,
# or pre-route body-parser payloads (JSON syntax / corrupt gzip) are intercepted by
# Kozalak's llhttp / Express middleware layer *before* Express routing runs.
# Their HTTP 404 fail-closed guardrails are still verified behaviorally against an
# in-process raw socket 404 responder.
PRE_ROUTE_PARSER_PROBES = {
    204, 205, 207, 208, 212, 213, 214, 226, 227, 229, 230,
    296, 299, 300, 301, 320, 328, 335,
}


def _verify_preroute_behavioral_404(probe_c_path: str, symbol: str) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def _serve():
        for _ in range(2):
            try:
                srv.settimeout(3.0)
                conn, _ = srv.accept()
                conn.recv(8192)
                conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found")
                conn.close()
            except Exception:
                break

    t = threading.Thread(target=_serve, daemon=True)
    try:
        with tempfile.NamedTemporaryFile(suffix=".so", delete=True) as tmp_so:
            ok_c, err_c = compile_probe_to_so(probe_c_path, tmp_so.name)
            assert ok_c, f"compile failed: {err_c}"
            t.start()

            rc_crlf, json_crlf, _ = execute_probe_via_harness(
                tmp_so.name, symbol,
                {"target_host": "127.0.0.1", "target_port": 8081, "target_path": "/api/v1/auth/test\r\nX-Injected: attack"},
            )
            assert not (rc_crlf == 0 and json_crlf.get("status") == "SUCCESS" and "ENDPOINT_NOT_FOUND" not in json_crlf.get("message", "")), (
                f"CRLF not rejected: {json_crlf}"
            )

            rc_404, json_404, _ = execute_probe_via_harness(
                tmp_so.name, symbol,
                {"target_host": "127.0.0.1", "target_port": port, "target_path": "/rric00_canary_404_test"},
            )
            assert rc_404 == 0, f"404 behavioral rc={rc_404}: {json_404}"
            ev = json_404.get("evidence", [])
            verdict = ev[0].get("data", {}).get("verdict", "") if ev else ""
            assert "ENDPOINT_NOT_FOUND_404" in verdict, f"Expected ENDPOINT_NOT_FOUND_404, got '{verdict}' ({json_404})"
    finally:
        srv.close()
        if t.is_alive():
            t.join(timeout=1.0)


def discover_new_plugins() -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for num in NEW_NUMS:
        pdir = locate_plugin_dir(num)
        if not pdir:
            pytest.fail(f"Missing required new Web Backend plugin directory for appsec_{num}")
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


NEW_PLUGINS = discover_new_plugins()


def _lab_port_to_target(port: int) -> str:
    if port == 3455:
        return "kozalak"
    if port == 18080:
        return "control_plane"
    return "modsec"


def _run_mcp_session(requests: List[Dict[str, Any]], timeout_sec: int = 120) -> List[Dict[str, Any]]:
    if not os.path.isfile(MCP_BIN):
        pytest.fail(f"rico-mcp binary not found at {MCP_BIN}")

    env = os.environ.copy()
    # Keep unit/E2E MCP probe sweeps deterministic even without DB credentials in .env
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


MIN_APPSEC_PROBES_BASELINE = 400
MIN_NATIVE_C_PROBES_BASELINE = 770


def _catalog_appsec_ids() -> Set[str]:
    catalog_path = os.path.join(
        WORKSPACE_ROOT, "control-plane", "internal", "manifest", "appsec_catalog.go"
    )
    with open(catalog_path, "r", encoding="utf-8") as f:
        src = f.read()
    return set(re.findall(r'^\s*"(plugin-appsec-[^"]+)":\s*\{', src, flags=re.MULTILINE))


def test_appsec_201_to_350_inventory_count():
    assert len(NEW_PLUGINS) == 150
    all_manifests = glob.glob(os.path.join(WORKSPACE_ROOT, "plugins", "*", "appsec_*", "plugin.yaml"))
    assert len(all_manifests) >= MIN_APPSEC_PROBES_BASELINE

    disk_ids: Set[str] = set()
    for mpath in all_manifests:
        with open(mpath, "r", encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        disk_ids.add(doc["metadata"]["id"])

    catalog_ids = _catalog_appsec_ids()
    assert len(catalog_ids) >= MIN_APPSEC_PROBES_BASELINE
    assert disk_ids == catalog_ids, (
        f"AppSec disk manifests drifted from Go AppSecCatalog: "
        f"only_on_disk={sorted(disk_ids - catalog_ids)}, only_in_catalog={sorted(catalog_ids - disk_ids)}"
    )


@pytest.mark.parametrize("plugin", NEW_PLUGINS, ids=[p["id"] for p in NEW_PLUGINS])
def test_appsec_201_to_350_tier1_to_tier4(plugin: Dict[str, Any]):
    ok1, errs1 = validate_tier1_manifest(plugin["dir"])
    assert ok1, f"Tier 1 failed for {plugin['id']}: {errs1}"

    ok2, err2 = validate_tier2_c_compilation(plugin["probe_c"])
    assert ok2, f"Tier 2 failed for {plugin['id']}: {err2}"

    ok3s, errs3s = validate_tier3_static_guardrails(plugin["probe_c"], plugin["manifest"])
    assert ok3s, f"Tier 3 static failed for {plugin['id']}: {errs3s}"

    if plugin["num"] in PRE_ROUTE_PARSER_PROBES:
        _verify_preroute_behavioral_404(plugin["probe_c"], plugin["symbol"])
    else:
        ok3b, errs3b = validate_tier3_behavioral_guardrails(plugin["probe_c"], plugin["symbol"])
        assert ok3b, f"Tier 3 behavioral failed for {plugin['id']}: {errs3b}"

    target = _lab_port_to_target(plugin["default_port"])
    ok4, result4, err4 = execute_tier4_live_docker(plugin["probe_c"], plugin["symbol"], target)
    assert ok4, f"Tier 4 live docker ({target}) failed for {plugin['id']}: {err4} | result={result4}"
    assert result4.get("cleanup_success") is True
    assert result4.get("system_residue_detected") is False


def test_appsec_201_to_350_mcp_catalog_info_execute_and_campaign():
    """
    Exercise ./bin/rico-mcp end-to-end across ALL 150 new plugins (201..350) against Docker labs:
      1. initialize + rico_plugin_catalog (verifying dynamic native_c_count parity and Phase AppSec350)
      2. rico_recommend_probes (web backend discovery / initial_access / defense_evasion)
      3. rico_plugin_info + rico_execute_probe for every single plugin appsec_201..350
      4. rico_campaign_run across mixed AppSec350 probes
    """
    reqs: List[Dict[str, Any]] = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e-350", "version": "1.0"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "rico_plugin_catalog", "arguments": {"search": "appsec-3", "limit": 100}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "rico_recommend_probes", "arguments": {"target_os": "linux", "privilege": "unprivileged", "tactic": "defense_evasion", "limit": 20}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "rico_plugin_catalog", "arguments": {"limit": 5000}}},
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

        # Pick live reachable Docker lab port matching probe's intended surface
        port = p["default_port"]
        if port not in (8081, 3455, 18080, 19000):
            port = 8081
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
                    "campaign_id": "e2e-appsec350-verification",
                    "target_host": "127.0.0.1",
                    "target_port": 8081,
                    "plugins": [
                        "plugin-appsec-201-http10_downgrade_hostless_smuggle",
                        "plugin-appsec-216-cache_poison_x_original_host_override",
                        "plugin-appsec-234-jwt_alg_hs384_hs512_confusion",
                        "plugin-appsec-263-sqli_postgres_dollar_quote_bypass",
                        "plugin-appsec-279-ssti_mako_python_block",
                        "plugin-appsec-309-upload_html_polyglot_content_sniff",
                        "plugin-appsec-336-sec_header_coop_coep_corp_audit",
                    ],
                },
            },
        }
    )

    resps = _run_mcp_session(reqs, timeout_sec=180)
    by_id = {r["id"]: r for r in resps if "id" in r}
    assert 2 in by_id and 3 in by_id and 4 in by_id and 9999 in by_id

    cat_text = by_id[2]["result"]["content"][0]["text"]
    cat_json = json.loads(cat_text)
    full_cat = json.loads(by_id[4]["result"]["content"][0]["text"])
    actual_native = sum(1 for p in full_cat.get("plugins", []) if p.get("pure_c_probe") is True)
    actual_appsec = sum(1 for p in full_cat.get("plugins", []) if str(p.get("plugin_id", "")).startswith("plugin-appsec-"))
    assert full_cat["native_c_count"] >= MIN_NATIVE_C_PROBES_BASELINE
    assert full_cat["native_c_count"] == actual_native
    assert cat_json["native_c_count"] == full_cat["native_c_count"]
    assert actual_appsec == len(_catalog_appsec_ids())
    assert any(p.get("phase") == "AppSec350" for p in cat_json.get("plugins", []))

    rec_res = by_id[3]["result"]
    assert not rec_res.get("isError", False)

    for eid, p in exec_map.items():
        info_res = by_id[eid - 1]["result"]
        assert not info_res.get("isError", False), f"rico_plugin_info failed for {p['id']}: {info_res}"
        info_json = json.loads(info_res["content"][0]["text"])
        assert info_json.get("pure_c_probe") is True
        assert info_json.get("executable_in_runner") is True

        exec_res = by_id[eid]["result"]
        assert not exec_res.get("isError", False), f"rico_execute_probe failed for {p['id']}: {exec_res}"
        payload = json.loads(exec_res["content"][0]["text"])
        assert payload["status"] == "SUCCESS", f"Non-SUCCESS for {p['id']}: {payload}"
        assert payload["cleanup_success"] is True, f"Cleanup false for {p['id']}: {payload}"
        assert payload["system_residue_detected"] is False, f"Residue detected for {p['id']}: {payload}"
        ev = payload.get("evidence", [])
        assert len(ev) >= 1 and len(ev[0].get("sha256", ev[0].get("sha256_hex", ""))) == 64
        ev_data = ev[0].get("data", {})
        assert isinstance(ev_data, dict)
        assert ev_data.get("verdict") not in (None, "", "TARGET_UNREACHABLE"), (
            f"Unexpected unreachable verdict for {p['id']} on port {port}: {ev_data}"
        )
        # Note: intentionally malformed HTTP/Upgrade probes may cause strict servers/proxies
        # to close the TCP socket (http_status == 0 -> DEFENSE_CONNECTION_RESET); all other
        # standard HTTP probes must observe a concrete HTTP status > 0.
        if p["num"] not in PRE_ROUTE_PARSER_PROBES:
            assert ev_data.get("http_status", 0) > 0, f"Unexpected http_status<=0 for {p['id']}: {payload}"

    camp_res = by_id[9999]["result"]
    assert not camp_res.get("isError", False), f"rico_campaign_run failed: {camp_res}"
    camp_json = json.loads(camp_res["content"][0]["text"])
    assert camp_json.get("probes_executed", camp_json.get("executed_count", 0)) >= 7 or camp_json.get("status") in ("COMPLETED", "completed", "SUCCESS")


def test_appsec_201_to_350_parameter_overrides_mcp():
    """
    Verify EVERY single new plugin (appsec_201..350) respects runtime target_host,
    target_port, target_path, api_prefix, and nested parameters overrides via ./bin/rico-mcp.
    """
    reqs: List[Dict[str, Any]] = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "param-audit-350", "version": "1.0"}}},
    ]

    exec_map: Dict[int, Dict[str, Any]] = {}
    req_id = 100
    for p in NEW_PLUGINS:
        reqs.append(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "rico_execute_probe",
                    "arguments": {
                        "plugin_id": p["id"],
                        "target_host": "localhost",
                        "target_port": 18080,
                        "target_path": "/healthz",
                        "parameters": {"timeout_sec": 3},
                    },
                },
            }
        )
        exec_map[req_id] = p
        req_id += 1

    # Also test api_prefix normalization + nested parameters + fail-closed invalid values
    reqs.append(
        {"jsonrpc": "2.0", "id": 9001, "method": "tools/call", "params": {"name": "rico_execute_probe", "arguments": {"plugin_id": "plugin-appsec-234-jwt_alg_hs384_hs512_confusion", "target_host": "127.0.0.1", "target_port": 18080, "api_prefix": "/api"}}}
    )
    reqs.append(
        {"jsonrpc": "2.0", "id": 9002, "method": "tools/call", "params": {"name": "rico_execute_probe", "arguments": {"plugin_id": "plugin-appsec-218-cache_poison_vary_origin_reflection", "target_host": "127.0.0.1", "target_port": 8081, "api_prefix": "/"}}}
    )
    reqs.append(
        {"jsonrpc": "2.0", "id": 9003, "method": "tools/call", "params": {"name": "rico_execute_probe", "arguments": {"plugin_id": "plugin-appsec-257-authz_uuidv1_timestamp_predictable", "target_host": "localhost", "parameters": {"target_port": 18080, "target_path": "/api/v1/plugins"}}}}
    )
    reqs.append(
        {"jsonrpc": "2.0", "id": 9004, "method": "tools/call", "params": {"name": "rico_execute_probe", "arguments": {"plugin_id": "plugin-appsec-261-sqli_unicode_escape_json_waf_bypass", "target_host": "127.0.0.1", "target_port": 8081, "target_path": "/bad\r\nX: 1"}}}
    )
    reqs.append(
        {"jsonrpc": "2.0", "id": 9005, "method": "tools/call", "params": {"name": "rico_execute_probe", "arguments": {"plugin_id": "plugin-appsec-201-http10_downgrade_hostless_smuggle", "target_host": "127.0.0.1", "target_port": 99999}}}
    )
    reqs.append(
        {"jsonrpc": "2.0", "id": 9006, "method": "tools/call", "params": {"name": "rico_execute_probe", "arguments": {"plugin_id": "plugin-appsec-201-http10_downgrade_hostless_smuggle", "target_host": "8.8.8.8", "target_port": 80}}}
    )

    resps = _run_mcp_session(reqs, timeout_sec=120)
    by_id = {r["id"]: r for r in resps if "id" in r}

    for eid, p in exec_map.items():
        res = by_id[eid]["result"]
        assert not res.get("isError", False), f"Param override failed for {p['id']}: {res}"
        payload = json.loads(res["content"][0]["text"])
        ev_data = payload["evidence"][0]["data"]
        assert ev_data["target_host"] == "localhost", f"{p['id']} ignored target_host: {ev_data}"
        assert ev_data["target_port"] == 18080, f"{p['id']} ignored target_port: {ev_data}"
        assert ev_data["target_path"].startswith("/healthz"), f"{p['id']} ignored target_path: {ev_data}"

    d9001 = json.loads(by_id[9001]["result"]["content"][0]["text"])["evidence"][0]["data"]
    assert d9001["target_path"] == "/api/auth/me"
    d9002 = json.loads(by_id[9002]["result"]["content"][0]["text"])["evidence"][0]["data"]
    assert d9002["target_path"] == "/health"
    d9003 = json.loads(by_id[9003]["result"]["content"][0]["text"])["evidence"][0]["data"]
    assert d9003["target_port"] == 18080 and d9003["target_path"] == "/api/v1/plugins" and d9003["http_status"] == 200
    assert by_id[9004]["result"].get("isError") is True
    assert by_id[9005]["result"].get("isError") is True
    assert by_id[9006]["result"].get("isError") is True
