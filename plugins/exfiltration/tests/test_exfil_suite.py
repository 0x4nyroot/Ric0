import importlib.util
import json
import os
import socket
import sys
import threading
import time
import pytest

from rico_validation_sdk import PluginStatus

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))


def load_plugin(rel_path: str, class_name: str):
    abs_path = os.path.join(PROJECT_ROOT, rel_path)
    module_name = f"test_exfil_{class_name.lower()}"
    spec = importlib.util.spec_from_file_location(module_name, abs_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return getattr(mod, class_name)


def test_t1048_suite_lifecycle_and_packet_integrity():
    cls = load_plugin(
        "plugins/exfiltration/t1048_alternative_protocol/plugin.py",
        "AlternativeProtocolExfiltrationProbe",
    )

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_port = srv_sock.getsockname()[1]
    stop_event = threading.Event()
    received = []

    def server():
        srv_sock.settimeout(0.5)
        while not stop_event.is_set():
            try:
                data, _ = srv_sock.recvfrom(512)
                received.append(data)
            except socket.timeout:
                continue
            except Exception:
                break
        srv_sock.close()

    t = threading.Thread(target=server, daemon=True)
    t.start()

    try:
        plugin = cls(
            parameters={
                "target_host": "127.0.0.1",
                "target_port": srv_port,
                "packet_count": 1,
            }
        )
        out = plugin.run_safe("test-exfil-suite")
        res = json.loads(out)
        assert res["status"] == PluginStatus.SUCCESS
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False

        data = res["evidence"][0]["data"]
        assert data["payload_size"] == 32
        assert data["packets_transmitted"] == 1
        assert plugin.verify_zero_residue() is True
    finally:
        stop_event.set()
        t.join(timeout=1.0)
