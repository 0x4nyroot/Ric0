import importlib.util
import json
import os
import socket
import threading
from unittest.mock import patch

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1048_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
AlternativeProtocolExfiltrationProbe = mod.AlternativeProtocolExfiltrationProbe
CANARY_PAYLOAD = mod.CANARY_PAYLOAD


def test_t1048_canary_payload_properties():
    assert len(CANARY_PAYLOAD) == 32
    assert CANARY_PAYLOAD.startswith(b"RICO_EVIDENCE_CANARY")


def test_t1048_packet_cap_enforced():
    # Attempting to send 25 packets must be capped at 3
    plugin = AlternativeProtocolExfiltrationProbe(parameters={"packet_count": 25})
    assert plugin.packet_count == 3

    # Clamping negative/zero to 1
    plugin_low = AlternativeProtocolExfiltrationProbe(parameters={"packet_count": -5})
    assert plugin_low.packet_count == 1


def test_t1048_mock_udp_listener_success():
    # Setup UDP listener
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_port = srv_sock.getsockname()[1]

    received_data = []
    stop_event = threading.Event()

    def receiver():
        srv_sock.settimeout(0.5)
        while not stop_event.is_set():
            try:
                data, _ = srv_sock.recvfrom(512)
                received_data.append(data)
            except TimeoutError:
                continue
            except Exception:
                break
        srv_sock.close()

    t = threading.Thread(target=receiver, daemon=True)
    t.start()

    try:
        plugin = AlternativeProtocolExfiltrationProbe(
            parameters={
                "target_host": "127.0.0.1",
                "target_port": srv_port,
                "packet_count": 2,
            }
        )
        assert plugin.pre_check() is True

        out = plugin.run_safe("test-t1048-exfil")
        res = json.loads(out)

        assert res["status"] == PluginStatus.SUCCESS
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False

        evidence = res["evidence"][0]["data"]
        assert evidence["payload_size"] == 32
        assert evidence["packets_transmitted"] == 2
        assert evidence["egress_status"] == "DELIVERED"
        assert len(evidence["payload_sha256"]) == 64

        assert plugin.verify_zero_residue() is True

        # Wait briefly for server receive
        time_limit = 0.5
        start_t = 0.0
        while len(received_data) < 2 and start_t < time_limit:
            import time
            time.sleep(0.05)
            start_t += 0.05

        assert len(received_data) == 2
        for pkt in received_data:
            assert pkt == CANARY_PAYLOAD

    finally:
        stop_event.set()
        t.join(timeout=1.0)


def test_t1048_blocked_by_defense():
    plugin = AlternativeProtocolExfiltrationProbe(
        parameters={
            "target_host": "127.0.0.1",
            "target_port": 5353,
            "packet_count": 1,
        }
    )

    blocked_err = PermissionError("Blocked by firewall egress filter")
    with patch("socket.socket.sendto", side_effect=blocked_err):
        out = plugin.run_safe("test-t1048-blocked")
        res = json.loads(out)

        assert res["status"] == PluginStatus.BLOCKED_BY_DEFENSE
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False
        assert plugin.verify_zero_residue() is True


def test_t1048_idempotent_double_execution():
    plugin1 = AlternativeProtocolExfiltrationProbe(parameters={"packet_count": 1})
    with patch("socket.socket.sendto", return_value=32):
        res1 = json.loads(plugin1.run_safe("test-exfil-run1"))
        assert res1["status"] == PluginStatus.SUCCESS

    plugin2 = AlternativeProtocolExfiltrationProbe(parameters={"packet_count": 1})
    with patch("socket.socket.sendto", return_value=32):
        res2 = json.loads(plugin2.run_safe("test-exfil-run2"))
        assert res2["status"] == PluginStatus.SUCCESS
        assert plugin2.verify_zero_residue() is True
