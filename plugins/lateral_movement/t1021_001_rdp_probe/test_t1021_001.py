import importlib.util
import json
import os
import socket
import threading
import time
import pytest

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1021_001_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
RDPPortProbe = mod.RDPPortProbe


def _run_mock_rdp_server(ready_evt, stop_evt, port_holder):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port_holder[0] = srv.getsockname()[1]
    srv.listen(1)
    srv.settimeout(2.0)
    ready_evt.set()

    try:
        conn, _ = srv.accept()
        conn.settimeout(2.0)
        # Read X.224 CR
        data = conn.recv(128)
        if data:
            # Send X.224 CC (Connection Confirm)
            conn.sendall(b"\x03\x00\x00\x0b\x06\xd0\x00\x00\x12\x34\x00")
        time.sleep(0.05)
        conn.close()
    except Exception:
        pass
    finally:
        srv.close()


def test_t1021_001_mock_rdp_server_success():
    ready = threading.Event()
    stop = threading.Event()
    port_box = [0]
    t = threading.Thread(target=_run_mock_rdp_server, args=(ready, stop, port_box), daemon=True)
    t.start()
    ready.wait(timeout=2.0)

    plugin = RDPPortProbe(parameters={"target_host": "127.0.0.1", "target_port": port_box[0]})
    out = plugin.run_safe("test-rdp-success")
    res = json.loads(out)

    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    assert res["evidence"][0]["data"]["rdp_handshake_status"]["connected"] is True
    assert res["evidence"][0]["data"]["rdp_handshake_status"]["response_received"] is True
    assert res["evidence"][0]["data"]["tcp_rst_emitted"] is True


def test_t1021_001_connection_refused_blocked_by_defense():
    # Probe closed/unbound port
    plugin = RDPPortProbe(parameters={"target_host": "127.0.0.1", "target_port": 1})
    out = plugin.run_safe("test-rdp-refused")
    res = json.loads(out)

    assert res["status"] == PluginStatus.BLOCKED_BY_DEFENSE
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    assert res["evidence"][0]["data"]["rdp_handshake_status"]["connected"] is False
