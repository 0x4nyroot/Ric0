import importlib.util
import json
import os
import socket
import struct
import threading
import time
from unittest.mock import MagicMock, patch
import pytest

from rico_validation_sdk import PluginStatus

PLUGIN_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "plugin.py"))
spec = importlib.util.spec_from_file_location("rico_t1071_004_mod", PLUGIN_PATH)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
DNSTunnelingProbe = mod.DNSTunnelingProbe
calculate_shannon_entropy = mod.calculate_shannon_entropy
build_dns_query = mod.build_dns_query


def test_shannon_entropy_calculation():
    # Empty string
    assert calculate_shannon_entropy("") == 0.0
    # Single repeating character has 0 entropy
    assert calculate_shannon_entropy("aaaaaaa") == 0.0
    # High-entropy random Base32 string should exceed 3.0
    val = "w3kx7m9pqz2a4c6e"
    entropy = calculate_shannon_entropy(val)
    assert entropy > 3.0


def test_t1071_004_strict_n3_cap_enforced():
    # Attempting to request 50 queries must be clamped to 3
    plugin = DNSTunnelingProbe(parameters={"max_queries": 50})
    assert plugin.max_queries == 3

    # Negative or 0 queries clamped to 1
    plugin_low = DNSTunnelingProbe(parameters={"max_queries": 0})
    assert plugin_low.max_queries == 1


def test_t1071_004_mock_dns_server_success():
    # Set up mock UDP DNS server on localhost
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv_sock.bind(("127.0.0.1", 0))
    server_port = srv_sock.getsockname()[1]

    stop_event = threading.Event()

    def udp_responder():
        srv_sock.settimeout(0.5)
        while not stop_event.is_set():
            try:
                data, addr = srv_sock.recvfrom(512)
                if len(data) >= 12:
                    qid = struct.unpack(">H", data[:2])[0]
                    # Response: QR=1, AA=1, RA=1, RCODE=0 (NOERROR)
                    flags = 0x8180
                    resp = struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 0) + data[12:]
                    srv_sock.sendto(resp, addr)
            except socket.timeout:
                continue
            except Exception:
                break
        srv_sock.close()

    t = threading.Thread(target=udp_responder, daemon=True)
    t.start()

    try:
        plugin = DNSTunnelingProbe(
            parameters={
                "dns_server": "127.0.0.1",
                "dns_port": server_port,
                "max_queries": 3,
            }
        )
        assert plugin.pre_check() is True

        out = plugin.run_safe("test-dns-tunneling")
        res = json.loads(out)

        assert res["status"] == PluginStatus.SUCCESS
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False

        evidence = res["evidence"][0]["data"]
        assert evidence["queries_executed"] == 3
        assert evidence["queries_capped"] is True
        assert len(evidence["query_records"]) == 3
        for rec in evidence["query_records"]:
            assert rec["status"] == "SUCCESS"
            assert rec["entropy"] > 2.5
            assert rec["rtt_ms"] >= 0.0

        assert plugin.verify_zero_residue() is True

    finally:
        stop_event.set()
        t.join(timeout=1.0)


def test_t1071_004_connection_refused_blocked_by_defense():
    # Use a dummy closed UDP port
    plugin = DNSTunnelingProbe(
        parameters={
            "dns_server": "127.0.0.1",
            "dns_port": 59999,
            "max_queries": 2,
        }
    )
    # Mock sendto to simulate immediate ConnectionRefusedError
    with patch("socket.socket.sendto", side_effect=ConnectionRefusedError("ICMP Port Unreachable")):
        out = plugin.run_safe("test-dns-blocked")
        res = json.loads(out)

        assert res["status"] == PluginStatus.BLOCKED_BY_DEFENSE
        assert res["cleanup_success"] is True
        assert res["system_residue_detected"] is False
        assert plugin.verify_zero_residue() is True


def test_t1071_004_idempotent_double_execution():
    plugin1 = DNSTunnelingProbe(parameters={"max_queries": 2})
    with patch("socket.socket.sendto", return_value=30), patch("socket.socket.recvfrom", return_value=(b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00", ("127.0.0.1", 53))):
        res1 = json.loads(plugin1.run_safe("test-c2-idem-run1"))
        assert res1["status"] == PluginStatus.SUCCESS

    plugin2 = DNSTunnelingProbe(parameters={"max_queries": 2})
    with patch("socket.socket.sendto", return_value=30), patch("socket.socket.recvfrom", return_value=(b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00", ("127.0.0.1", 53))):
        res2 = json.loads(plugin2.run_safe("test-c2-idem-run2"))
        assert res2["status"] == PluginStatus.SUCCESS
        assert plugin2.verify_zero_residue() is True
