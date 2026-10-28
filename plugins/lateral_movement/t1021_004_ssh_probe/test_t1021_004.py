import importlib.util
import json
import os
import socket
import threading
import time
from unittest.mock import patch

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1021_004_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
SSHProbe = mod.SSHProbe


def _run_mock_ssh_server(ready_evt, stop_evt, port_holder):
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
        # Send OpenSSH banner
        conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
        # Read client probe banner
        conn.recv(128)
        time.sleep(0.05)
        conn.close()
    except Exception:
        pass
    finally:
        srv.close()


def test_t1021_004_mock_ssh_server_success():
    ready = threading.Event()
    stop = threading.Event()
    port_box = [0]
    t = threading.Thread(target=_run_mock_ssh_server, args=(ready, stop, port_box), daemon=True)
    t.start()
    ready.wait(timeout=2.0)

    plugin = SSHProbe(parameters={"target_host": "127.0.0.1", "target_port": port_box[0]})
    out = plugin.run_safe("test-ssh-success")
    res = json.loads(out)

    assert res["status"] == PluginStatus.SUCCESS
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False
    assert res["evidence"][0]["data"]["ssh_service_status"]["connected"] is True
    assert "OpenSSH_9.6p1" in res["evidence"][0]["data"]["remote_banner"]


def test_t1021_004_connection_refused_blocked_by_defense():
    plugin = SSHProbe(parameters={"target_host": "127.0.0.1", "target_port": 1})
    out = plugin.run_safe("test-ssh-refused")
    res = json.loads(out)

    assert res["status"] == PluginStatus.BLOCKED_BY_DEFENSE
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False


def test_t1021_004_agent_socket_detection(tmp_path):
    mock_sock = tmp_path / "mock_agent.sock"
    # Create fake unix domain socket
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(str(mock_sock))

    try:
        params = {"target_host": "127.0.0.1", "target_port": 1, "audit_agent_socket": True}
        plugin = SSHProbe(parameters=params)
        with patch.dict(os.environ, {"SSH_AUTH_SOCK": str(mock_sock)}):
            plugin._audit_local_agent_socket()
            assert plugin.ssh_auth_sock_detected is True
            assert plugin.ssh_auth_sock_path == str(mock_sock)
    finally:
        s.close()
        mock_sock.unlink(missing_ok=True)
