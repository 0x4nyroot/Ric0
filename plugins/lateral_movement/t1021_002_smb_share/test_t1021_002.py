import importlib.util
import json
import os
import socket
import struct
import threading
import time
import pytest

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1021_002_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
SMBShareProbe = mod.SMBShareProbe


def _run_mock_smb_server(ready_evt, stop_evt, port_holder):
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
        data = conn.recv(256)
        if data and len(data) >= 8 and data[4:8] == b"\xfeSMB":
            # Form minimal synthetic SMB2 negotiate response (length 100)
            resp = bytearray(b"\x00\x00\x00\x50\xfeSMB" + b"\x00" * 80)
            # Dialect at offset 72: 0x0210 (SMB 2.1)
            resp[72:74] = struct.pack("<H", 0x0210)
            conn.sendall(resp)
        time.sleep(0.05)
        conn.close()
    except Exception:
        pass
    finally:
        srv.close()


def test_t1021_002_mock_smb_server_success():
    ready = threading.Event()
    stop = threading.Event()
    port_box = [0]
    t = threading.Thread(target=_run_mock_smb_server, args=(ready, stop, port_box), daemon=True)
    t.start()
    ready.wait(timeout=2.0)

    plugin = SMBShareProbe(parameters={"target_host": "127.0.0.1", "target_port": port_box[0]})
    out = plugin.run_safe("test-smb-success")
    res = json.loads(out)

    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    assert res["evidence"][0]["data"]["smb_probe_status"]["connected"] is True
    assert res["evidence"][0]["data"]["smb_probe_status"]["smb_response_received"] is True
    assert res["evidence"][0]["data"]["negotiate_dialect"] == "0x0210"


def test_t1021_002_connection_refused_blocked_by_defense():
    plugin = SMBShareProbe(parameters={"target_host": "127.0.0.1", "target_port": 1})
    out = plugin.run_safe("test-smb-refused")
    res = json.loads(out)

    assert res["status"] == PluginStatus.BLOCKED_BY_DEFENSE
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
