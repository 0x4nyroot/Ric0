import hashlib
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../sdk/python")))

from rico_validation_sdk.evidence import (
    ArtifactType,
    EvidenceArtifact,
    EvidenceCollector,
    ValidationResult,
)


def test_stdout_and_stderr_artifacts():
    collector = EvidenceCollector()
    art_out = collector.add_stdout_artifact("cmd_stdout", "Hello Rric00 Security Validation")
    art_err = collector.add_stderr_artifact("cmd_stderr", "Permission denied: /root/.ssh")

    assert art_out.artifact_type == ArtifactType.STDOUT
    assert art_out.identifier == "cmd_stdout"
    expected_out_hash = hashlib.sha256("Hello Rric00 Security Validation".encode("utf-8")).hexdigest()
    assert art_out.sha256 == expected_out_hash
    assert art_out.data["length"] == len("Hello Rric00 Security Validation")

    assert art_err.artifact_type == ArtifactType.STDERR
    expected_err_hash = hashlib.sha256("Permission denied: /root/.ssh".encode("utf-8")).hexdigest()
    assert art_err.sha256 == expected_err_hash


def test_file_artifact_streaming_hash():
    collector = EvidenceCollector()

    # Create a temporary file larger than 64KB (e.g. 150KB) to verify chunk streaming
    content = b"A" * (150 * 1024)
    expected_hash = hashlib.sha256(content).hexdigest()

    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(content)
        temp_path = tf.name

    try:
        art = collector.add_file_artifact(temp_path, identifier="large_file_check")
        assert art.artifact_type == ArtifactType.FILE_DIGEST
        assert art.identifier == "large_file_check"
        assert art.sha256 == expected_hash
        assert art.data["size_bytes"] == 150 * 1024
        assert "mode" in art.data
    finally:
        os.remove(temp_path)


def test_socket_artifact():
    collector = EvidenceCollector()
    art = collector.add_socket_artifact("tcp", "127.0.0.1:44321", "127.0.0.1:5099", state="ESTABLISHED")

    assert art.artifact_type == ArtifactType.NETWORK_SOCKET
    assert art.data["proto"] == "tcp"
    assert art.data["raddr"] == "127.0.0.1:5099"
    assert len(art.sha256) == 64


def test_kernel_log_artifact():
    collector = EvidenceCollector()
    snippet = "[ 1234.5678 ] audit: type=1400 avc: denied { read } for comm=\"probe\""
    art = collector.add_kernel_log_artifact("selinux_denial", snippet)

    assert art.artifact_type == ArtifactType.KERNEL_LOG
    assert art.identifier == "selinux_denial"
    assert art.sha256 == hashlib.sha256(snippet.encode("utf-8")).hexdigest()


def test_process_tree_artifact():
    collector = EvidenceCollector()
    procs = [
        {"pid": 100, "ppid": 1, "cmd": "/sbin/init"},
        {"pid": 500, "ppid": 100, "cmd": "/usr/bin/python3 probe.py"},
    ]
    art = collector.add_process_tree_artifact("system_procs", procs)

    assert art.artifact_type == ArtifactType.PROCESS_TREE
    assert art.data["count"] == 2
    assert len(art.sha256) == 64


def test_evidence_collector_worm_ledger_compatibility():
    collector = EvidenceCollector()
    collector.add_stdout_artifact("probe_output", "PASS")
    artifacts = collector.get_artifacts()
    assert len(artifacts) == 1

    res = ValidationResult(
        plugin_id="plugin-t1082",
        status="SUCCESS",
        start_time=100.0,
        end_time=101.0,
        duration_ms=1000.0,
        evidence=artifacts,
        cleanup_success=True,
    )
    raw_json = res.to_json()
    data = json.loads(raw_json)

    assert data["plugin_id"] == "plugin-t1082"
    assert data["status"] == "SUCCESS"
    assert len(data["evidence"]) == 1
    assert data["evidence"][0]["sha256"] == hashlib.sha256(b"PASS").hexdigest()
