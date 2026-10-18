# 🧩 Rric00 (Rico) — Eklenti Sözleşmesi ve Modül Mimarisi (Plugin Contract)

> **Katmanlar:** YAML Manifest (Declaratif Tanım) + Python Execution Engine (İcra & Kanıt Toplama)  
> **Standart:** MITRE ATT&CK Enterprise Matrix v15  
> **Felsefe:** Güvenli, tersine çevrilebilir (reversible), adli seviyede kanıt üreten atomik testler  
> **Dürüstlük ve Mühendislik Kuralları:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. İki Katmanlı Eklenti Tasarım Felsefesi

Rric00'da güvenlik doğrulama testleri iki bileşenden oluşur:
1. **YAML Manifest (`plugin.yaml`):** Güvenlik analistinin veya orkestratörün kodu çalıştırmadan önce neyle karşılaşacağını (gerekli izinler, potansiyel risk, hedef işletim sistemi, zaman aşımı ve zorunlu temizlik adımları) statik olarak denetlediği bildirimsel (declarative) sözleşmedir.
2. **Python Yürütme Motoru (`plugin.py`):** Hedef sistemde çalışan, standart bir SDK (`rico_validation_sdk`) üzerinden atomik testi icra eden, telemetri toplayan ve yapılandırılmış JSON kanıtı üreten icracı katmandır.

```mermaid
flowchart TD
    subgraph Stage1 ["1. Modüler Eklenti Paketi"]
        Manifest["plugin.yaml<br/>(Manifest & MITRE Spesifikasyonu)"]
        Code["plugin.py<br/>(ValidationPlugin & Cleanup Mantığı)"]
    end

    subgraph Stage2 ["2. Control Plane Statik Doğrulama"]
        SchemaCheck["YAML / JSON Şema Denetimi"]
        ScopeCheck["Kapsam & Yetki İncelemesi"]
        Manifest --> SchemaCheck
        Code --> SchemaCheck
        SchemaCheck --> ScopeCheck
    end

    subgraph Stage3 ["3. Hedef Yürütme Kovanı (Sandbox)"]
        SDK["Rico Validation SDK Runtime"]
        TargetSys["Hedef Sistem & Savunmalar (EDR/SIEM)"]
        EvidenceOut["Yapılandırılmış Kanıt Paketi (JSON)"]
        
        ScopeCheck -->|"Onaylı Paket"| SDK
        SDK <-->|"Atomik Test & Zorunlu Temizlik"| TargetSys
        TargetSys -->|"Sistem Telemetrisi"| EvidenceOut
    end
```

---

## 2. YAML Manifest Şeması (Spesifikasyon)

Her eklenti kök dizininde standart bir `plugin.yaml` dosyası bulundurmak zorundadır:

```yaml
schema_version: "3.0"
metadata:
  id: "plugin-mitre-t1082-sysinfo"
  name: "System Information Discovery Validation"
  version: "1.2.0"
  author: "Rric00 Core Security Engineering"
  description: "EDR ve denetim loglarının sistem bilgi toplama komutlarını tespit edip etmediğini test eder."
  category: "Discovery"

mitre_attack:
  tactic: "TA0007 - Discovery"
  technique_id: "T1082"
  subtechnique_id: null
  matrix: "Enterprise"

requirements:
  target_os:
    - "linux"
  architectures:
    - "x86_64"
    - "aarch64"
  privileges_required: "user" # 'user' | 'root' | 'system'
  binaries_required:
    - "uname"
    - "cat"

safety_contract:
  timeout_seconds: 15
  reversibility: "full" # 'full' | 'partial' | 'read_only'
  impact_level: "low"   # 'low' | 'medium' | 'high'
  requires_network: false

parameters:
  inspect_cpu_info:
    type: "boolean"
    default: true
    description: "/proc/cpuinfo dosyasının okunup okunmayacağı"
  inspect_os_release:
    type: "boolean"
    default: true
    description: "/etc/os-release dosyasının incelenip incelenmeyeceği"

cleanup:
  mandatory: true
  action_type: "in_situ"
  description: "Test salt-okunur (read-only) olduğundan geçici bellek tamponları sıfırlanır."

evidence_contract:
  expected_keys:
    - "kernel_version"
    - "distribution"
    - "cpu_model"
  sha256_hashing: true
```

---

## 3. Python Execution SDK ve Doğrulama Sınıfı

Eklentiler `rico_validation_sdk.SecurityValidationPlugin` temel sınıfından türetilir. Bu yapı, analistin rastgele düzensiz kod yazmasını önler ve tek tip çıktı üretir:

```python
"""
Rric00 Python Validation Plugin Specification
Modül: plugin.py
"""

from dataclasses import dataclass, field
import hashlib
import json
import os
import subprocess
import time
from typing import Any, Dict, List


@dataclass
class EvidenceArtifact:
    artifact_type: str  # 'stdout', 'file_digest', 'telemetry', 'network_socket'
    identifier: str
    sha256: str
    data: Dict[str, Any]


@dataclass
class ValidationResult:
    plugin_id: str
    status: str  # 'SUCCESS', 'FAILED', 'BLOCKED_BY_DEFENSE', 'ERROR'
    start_time: float
    end_time: float
    duration_ms: float
    evidence: List[EvidenceArtifact] = field(default_factory=list)
    cleanup_success: bool = False
    system_residue_detected: bool = False
    message: str = ""


class SecurityValidationPlugin:
    """Tüm Rric00 eklentilerinin miras alması gereken soyut temel sınıf."""

    def __init__(self, parameters: Dict[str, Any]):
        self.parameters = parameters
        self.evidence_list: List[EvidenceArtifact] = []

    def pre_check(self) -> bool:
        """Hedef ortamın önkoşulları sağlayıp sağlamadığını doğrular."""
        raise NotImplementedError

    def execute(self) -> str:
        """Atomik güvenlik doğrulama testini icra eder."""
        raise NotImplementedError

    def gather_evidence(self) -> List[EvidenceArtifact]:
        """Test esnasında üretilen çıktıları adli delil olarak toplar."""
        raise NotImplementedError

    def cleanup(self) -> bool:
        """Sistemi test öncesi orijinal durumuna getirir (Idempotent)."""
        raise NotImplementedError

    def run_safe(self, plugin_id: str) -> str:
        """Yaşam döngüsünü güvenli bir şekilde yönetir ve tek tip JSON döndürür."""
        import dataclasses
        start = time.time()
        status = "FAILED"
        msg = ""
        cleanup_ok = False
        evidence: List[EvidenceArtifact] = []

        try:
            if not self.pre_check():
                end = time.time()
                result = ValidationResult(
                    plugin_id=plugin_id,
                    status="PRECHECK_FAILED",
                    start_time=start,
                    end_time=end,
                    duration_ms=(end - start) * 1000.0,
                    evidence=[],
                    cleanup_success=True,
                    system_residue_detected=False,
                    message="Önkoşullar sağlanamadı."
                )
                return json.dumps(dataclasses.asdict(result), indent=2)

            status = self.execute()
            evidence = self.gather_evidence()
            self.evidence_list = evidence
        except Exception as ex:
            status = "ERROR"
            msg = str(ex)
        finally:
            try:
                cleanup_ok = self.cleanup()
            except Exception as ex:
                cleanup_ok = False
                msg += f" [Cleanup error: {ex}]"

        end = time.time()
        result = ValidationResult(
            plugin_id=plugin_id,
            status=status,
            start_time=start,
            end_time=end,
            duration_ms=(end - start) * 1000.0,
            evidence=evidence,
            cleanup_success=cleanup_ok,
            system_residue_detected=False,
            message=msg
        )
        return json.dumps(dataclasses.asdict(result), indent=2)
```

---

## 4. Örnek Referans Eklenti: `T1082 - System Information Discovery`

```python
# plugins/discovery/t1082_sysinfo/plugin.py
import os
import platform
import subprocess
import hashlib
from rico_validation_sdk import SecurityValidationPlugin, EvidenceArtifact


class SystemInfoDiscovery(SecurityValidationPlugin):
    def pre_check(self) -> bool:
        return platform.system().lower() == "linux"

    def execute(self) -> str:
        # EDR tarafından gözlemlenen tipik sistem keşif çağrısı
        res = subprocess.run(["uname", "-a"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.uname_output = res.stdout.strip()
        return "SUCCESS" if res.returncode == 0 else "FAILED"

    def gather_evidence(self):
        sha = hashlib.sha256(self.uname_output.encode("utf-8")).hexdigest()
        return [
            EvidenceArtifact(
                artifact_type="stdout",
                identifier="uname_-a",
                sha256=sha,
                data={"raw_output": self.uname_output, "length": len(self.uname_output)}
            )
        ]

    def cleanup(self) -> bool:
        # Salt-okunur işlem olduğu için silinecek dosya yok
        self.uname_output = ""
        return True
```

---

## 5. Doğrulama ve Güvenlik Sınırları

1. **İçerik İzolasyonu:** Python kodları harici `pip` paketlerine bağımlı olamaz; sadece Python 3.12 standart kütüphanesini ve platform SDK'sını kullanabilir.
2. **Korumalı Builtin'ler:** Yürütme motoru, rastgele dosya indirmeyi veya yetkisiz soket açmayı engelleyen kısıtlanmış bir runtime ortamında başlatılır.
3. **Kalıntı Denetimi:** Her test sonrasında geçici dizinler taranır; yeni bir artık dosya tespit edilirse `system_residue_detected: true` bayrağı ile alarm üretilir.
