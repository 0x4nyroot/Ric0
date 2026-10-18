import json
import os
import sys

# Ensure SDK is on Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../sdk/python")))
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from plugin import NetworkConfigDiscovery


def test_t1016_network_discovery_success():
    plugin = NetworkConfigDiscovery(parameters={"inspect_routes": True, "inspect_dns": True})
    assert plugin.pre_check() is True

    raw_json = plugin.run_safe("test-mitre-t1016")
    res = json.loads(raw_json)

    assert res["plugin_id"] == "test-mitre-t1016"
    assert res["status"] == "SUCCESS"
    assert res["cleanup_success"] is True
    assert res["system_residue_detected"] is False

    identifiers = [e["identifier"] for e in res["evidence"]]
    assert "network_interfaces" in identifiers
    assert "routing_table" in identifiers
    assert "dns_configuration" in identifiers

    # Verify loopback interface is found
    iface_art = next(e for e in res["evidence"] if e["identifier"] == "network_interfaces")
    assert "lo" in iface_art["data"]["interfaces"]


def test_t1016_selective_parameters():
    plugin = NetworkConfigDiscovery(parameters={"inspect_routes": False, "inspect_dns": False})
    raw_json = plugin.run_safe("test-mitre-t1016-selective")
    res = json.loads(raw_json)

    assert res["status"] == "SUCCESS"
    route_art = next(e for e in res["evidence"] if e["identifier"] == "routing_table")
    assert route_art["data"]["length"] == 0
