import os
import resource
import time
from typing import Any, Dict, Optional, Tuple


class SystemTelemetryCollector:
    """
    Measures CPU, memory, and context switch deltas during plugin execution.
    Enforces GEMINI.md Rule 2.4 / Rule 4:
    Detects and reports measurable operational degradation (e.g. CPU > 80% or RSS leak > 50MB)
    so that operational disruption is transparently reported as degradation rather than success.
    """

    CPU_DEGRADATION_THRESHOLD_PERCENT = 80.0
    MEMORY_DEGRADATION_THRESHOLD_BYTES = 50 * 1024 * 1024  # 50 MB

    def __init__(self):
        self._start_time: float = 0.0
        self._start_rusage: Optional[resource.struct_rusage] = None
        self._start_mem_available_kb: Optional[int] = None
        self._start_cpu_times: Optional[Tuple[float, float]] = None

    def _read_mem_available_kb(self) -> Optional[int]:
        """Read MemAvailable from /proc/meminfo if on Linux."""
        try:
            if os.path.exists("/proc/meminfo"):
                with open("/proc/meminfo", "r") as f:
                    for line in f:
                        if line.startswith("MemAvailable:"):
                            parts = line.split()
                            if len(parts) >= 2:
                                return int(parts[1])
        except Exception:
            pass
        return None

    def _read_system_cpu_ticks(self) -> Optional[Tuple[int, int]]:
        """Read total and idle CPU ticks from /proc/stat if on Linux."""
        try:
            if os.path.exists("/proc/stat"):
                with open("/proc/stat", "r") as f:
                    first_line = f.readline()
                    if first_line.startswith("cpu "):
                        parts = [int(p) for p in first_line.split()[1:]]
                        idle = parts[3]
                        total = sum(parts)
                        return total, idle
        except Exception:
            pass
        return None

    def start(self) -> None:
        """Capture initial baseline metrics."""
        self._start_time = time.monotonic()
        self._start_rusage = resource.getrusage(resource.RUSAGE_SELF)
        self._start_mem_available_kb = self._read_mem_available_kb()
        self._start_cpu_times = (os.times().user, os.times().system)

    def stop(self) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        """
        Capture final metrics, compute deltas, evaluate degradation,
        and return (telemetry_dict, degradation_report).
        """
        end_time = time.monotonic()
        end_rusage = resource.getrusage(resource.RUSAGE_SELF)
        end_cpu_times = (os.times().user, os.times().system)
        end_mem_available_kb = self._read_mem_available_kb()

        elapsed = max(end_time - self._start_time, 0.0001)

        # 1. Process CPU Delta Calculation
        user_delta = max(end_cpu_times[0] - self._start_cpu_times[0], 0.0)
        sys_delta = max(end_cpu_times[1] - self._start_cpu_times[1], 0.0)
        cpu_time_total = user_delta + sys_delta
        # Normalized CPU percent across duration and available cores
        cpu_count = os.cpu_count() or 1
        cpu_percent = round((cpu_time_total / (elapsed * cpu_count)) * 100.0, 2)

        # 2. Process Memory (RSS) Delta
        # ru_maxrss is in KB on Linux
        start_rss_bytes = (self._start_rusage.ru_maxrss or 0) * 1024
        end_rss_bytes = (end_rusage.ru_maxrss or 0) * 1024
        rss_delta_bytes = max(end_rss_bytes - start_rss_bytes, 0)

        # 3. Context Switches Delta
        vol_csw = end_rusage.ru_nvcsw - self._start_rusage.ru_nvcsw
        invol_csw = end_rusage.ru_nivcsw - self._start_rusage.ru_nivcsw
        total_csw = vol_csw + invol_csw

        # 4. System Available Memory Delta (if available)
        mem_avail_delta_bytes = None
        if self._start_mem_available_kb is not None and end_mem_available_kb is not None:
            mem_avail_delta_bytes = (end_mem_available_kb - self._start_mem_available_kb) * 1024

        telemetry: Dict[str, Any] = {
            "duration_seconds": round(elapsed, 4),
            "cpu_percent": cpu_percent,
            "cpu_user_seconds": round(user_delta, 4),
            "cpu_system_seconds": round(sys_delta, 4),
            "rss_current_bytes": end_rss_bytes,
            "rss_delta_bytes": rss_delta_bytes,
            "voluntary_context_switches": vol_csw,
            "involuntary_context_switches": invol_csw,
            "total_context_switches": total_csw,
        }
        if mem_avail_delta_bytes is not None:
            telemetry["mem_available_delta_bytes"] = mem_avail_delta_bytes

        # 5. Evaluate Operational Degradation Thresholds (GEMINI.md Rule 4)
        reasons = []
        # Minimum CPU time threshold (50ms) to avoid sampling quantization false positives on micro tasks
        if cpu_time_total >= 0.05 and cpu_percent > self.CPU_DEGRADATION_THRESHOLD_PERCENT:
            reasons.append(
                f"CPU utilization spike detected: {cpu_percent}% > {self.CPU_DEGRADATION_THRESHOLD_PERCENT}%"
            )

        if rss_delta_bytes > self.MEMORY_DEGRADATION_THRESHOLD_BYTES:
            delta_mb = round(rss_delta_bytes / (1024 * 1024), 2)
            thresh_mb = round(self.MEMORY_DEGRADATION_THRESHOLD_BYTES / (1024 * 1024), 2)
            reasons.append(
                f"Excessive memory consumption / leak detected: {delta_mb}MB delta > {thresh_mb}MB"
            )

        degradation_report: Optional[Dict[str, Any]] = None
        if reasons:
            degradation_report = {
                "operational_degradation_detected": True,
                "reasons": reasons,
                "cpu_percent": cpu_percent,
                "rss_delta_bytes": rss_delta_bytes,
                "rss_delta_mb": round(rss_delta_bytes / (1024 * 1024), 2),
            }

        return telemetry, degradation_report
