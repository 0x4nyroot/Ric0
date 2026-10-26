import importlib.util
import json
import os
import socket
import struct
import sys
import threading
import pytest

from rico_validation_sdk import PluginStatus

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))


def load_plugin(rel_path: str, class_name: str):
    abs_path = os.path.join(PROJECT_ROOT, rel_path)
    module_name = f"test_c2_{class_name.lower()}"
    spec = importlib.util.spec_from_file_location(module_name, abs_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return getattr(mod, class_name)


def test_t1071_004_suite_lifecycle_and_dns_cap():
    cls = load_plugin(
        "plugins/c2/t1071_004_dns_tunneling/plugin.py", "DNSTunnelingProbe"
    )

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv_sock.bind(("127.0.0.1", 0))
    server_port = srv_sock.getsockname()[1]
    stop_event = threading.Event()

    def responder():
        srv_sock.settimeout(0.5)
        while not stop_event.is_set():
            try:
                data, addr = srv_sock.recvfrom(512)
                if len(data) >= 12:
                    qid = struct.unpack(">H", data[:2])[0]
                    resp = struct.pack(">HHHHHH", qid, 0x8180, 1, 0, 0, 0) + data[12:]
                    srv_sock.sendto(resp, addr)
            except socket.timeout:
                continue
            except Exception:
                break
        srv_sock.close()

    t = threading.Thread(target=responder, daemon=True)
    t.start()

    try:
        plugin = cls(
            parameters={
                "dns_server": "127.0.0.1",
                "dns_port": server_port,
                "max_queries": 3,
            }
        )
        out = plugin.run_safe("test-dns-suite")
        res = json.loads(out)
        assert res["status"] == PluginStatus.SUCCESS
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False

        data = res["evidence"][0]["data"]
        assert data["queries_executed"] == 3
        assert data["queries_capped"] is True
        assert plugin.verify_zero_residue() is True
    finally:
        stop_event.set()
        t.join(timeout=1.0)
