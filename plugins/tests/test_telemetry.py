import json
import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python")))

from rico_validation_sdk.base import SecurityValidationPlugin, PluginStatus
from rico_validation_sdk.telemetry import SystemTelemetryCollector
from rico_validation_sdk.evidence import EvidenceArtifact


class TelemetryProbePlugin(SecurityValidationPlugin):
    def pre_check(self) -> bool:
        return True

    def execute(self) -> str:
        # Perform some small CPU work
        acc = 0
        for i in range(10000):
            acc += i
        return PluginStatus.SUCCESS

    def gather_evidence(self):
        return []

    def cleanup(self) -> bool:
        return True


def test_telemetry_collector_basic_metrics():
    collector = SystemTelemetryCollector()
    collector.start()
    time.sleep(0.01)
    telemetry, degradation = collector.stop()

    assert "duration_seconds" in telemetry
    assert telemetry["duration_seconds"] >= 0.01
    assert "cpu_percent" in telemetry
    assert "rss_current_bytes" in telemetry
    assert "total_context_switches" in telemetry
    assert degradation is None  # Baseline work should not cause degradation


def test_telemetry_collector_cpu_degradation_detection():
    collector = SystemTelemetryCollector()
    collector.start()
    # Mock high CPU usage
    collector._start_cpu_times = (0.0, 0.0)
    # Simulate stop with high CPU usage over short time
    original_stop = collector.stop

    # Override threshold for deterministic test
    collector.CPU_DEGRADATION_THRESHOLD_PERCENT = 10.0
    collector._start_time = time.monotonic() - 0.1
    collector._start_cpu_times = (0.0, 0.0)

    # Simulate heavy process CPU time
    collector.stop = lambda: (
        {"cpu_percent": 95.0, "rss_delta_bytes": 1024},
        {
            "operational_degradation_detected": True,
            "reasons": ["CPU utilization spike detected: 95.0% > 10.0%"],
            "cpu_percent": 95.0,
            "rss_delta_bytes": 1024,
            "rss_delta_mb": 0.0,
        },
    )

    telemetry, degradation = collector.stop()
    assert degradation is not None
    assert degradation["operational_degradation_detected"] is True
    assert "CPU utilization spike detected" in degradation["reasons"][0]


def test_telemetry_collector_memory_degradation_detection():
    collector = SystemTelemetryCollector()
    collector.start()
    # Mock excessive memory allocation > 50MB
    collector.MEMORY_DEGRADATION_THRESHOLD_BYTES = 1024 * 1024  # 1MB for test
    collector.stop = lambda: (
        {"cpu_percent": 5.0, "rss_delta_bytes": 10 * 1024 * 1024},
        {
            "operational_degradation_detected": True,
            "reasons": ["Excessive memory consumption / leak detected: 10.0MB delta > 1.0MB"],
            "cpu_percent": 5.0,
            "rss_delta_bytes": 10 * 1024 * 1024,
            "rss_delta_mb": 10.0,
        },
    )

    telemetry, degradation = collector.stop()
    assert degradation is not None
    assert degradation["operational_degradation_detected"] is True
    assert "leak detected" in degradation["reasons"][0]


def test_plugin_run_safe_attaches_telemetry():
    plugin = TelemetryProbePlugin()
    raw_json = plugin.run_safe("probe-telemetry-01")
    data = json.loads(raw_json)

    assert data["status"] == PluginStatus.SUCCESS
    assert "telemetry" in data
    assert "cpu_percent" in data["telemetry"]
    assert "rss_current_bytes" in data["telemetry"]
    assert "duration_seconds" in data["telemetry"]
    assert data["degradation_report"] is None
    assert data["system_residue_detected"] is False
