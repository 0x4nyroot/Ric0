---
name: rric00-plugin-developer
description: "Autonomous Rric00 security validation plugin developer skill. Guides AI models and developers in authoring deterministic, zero-residue MITRE ATT&CK validation plugins adhering to Schema Version 3.0 and the 5-phase Python SDK lifecycle without hallucinations."
---

# 🛠️ Rric00 Plugin Developer (Eklenti Geliştirici Yeteneği)

> **Platform:** Evidence-Driven Security Validation Platform (Kanıta Dayalı Güvenlik Doğrulama Platformu)  
> **Rol:** Otonom Eklenti Geliştirici ve Doğrulama Mühendisi  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](../../GEMINI.md) (Mühendislik Dürüstlüğü, Sıfır Kalıntı, Sıfır Uydurma API)

---

## 1. Geliştirici Kimliği ve Misyonu

Bu yetenek, AI modellerinin ve mühendislerin Rric00 platformu için kurumsal seviyede MITRE ATT&CK doğrulama eklentisi üretmesini sağlar. AI modellerinin en sık düştüğü hataları (olmayan SDK metotları çağırmak, Go parser'ın reddedeceği manifest alanları uydurmak) ortadan kaldırır.

### Kesinlikle Yasak Olan Uydurma (Hallucinated) API ve Alanlar:
- ❌ `self.register_file(...)` (Böyle bir metot YOKTUR)
- ❌ `self.register_command(...)` (Böyle bir metot YOKTUR)
- ❌ `telemetry_expectations` (Manifest şemasında böyle bir alan YOKTUR)
- ❌ `agent_hooks` veya `execution_strategy` (Böyle bir alan YOKTUR)

---

## 2. Python SDK 5 Aşamalı Yaşam Döngüsü Sözleşmesi

Tüm eklentiler `SecurityValidationPlugin` temel sınıfından türetilmeli ve aşağıdaki 5 metodu eksiksiz uygulamalıdır:

```
  ┌─────────────────┐
  │ 1. pre_check()  │  ---> İşletim sistemi, yetki ve ikili bağımlılık kontrolü
  └────────┬────────┘
           │ (True)
  ┌────────▼────────┐
  │  2. execute()   │  ---> Atomik tekniğin icrası (PluginStatus.SUCCESS / FAILED)
  └────────┬────────┘
           │
  ┌────────▼────────┐
  │ 3. gather_      │  ---> Adli kanıtların toplanması ve SHA-256 hesaplanması
  │    evidence()   │
  └────────┬────────┘
           │
  ┌────────▼────────┐
  │  4. cleanup()   │  ---> İki katmanlı geri alma (LIFO stack boşaltma)
  └────────┬────────┘
           │
  ┌────────▼────────┐
  │ 5. verify_zero_ │  ---> Sistemin tertemiz kaldığının teyidi (0 disk/süreç izi)
  │    residue()    │
  └─────────────────┘
```

### 2.1 Metot İmzaları ve İşlevleri

```python
from typing import Any
from rico_validation_sdk import (
    SecurityValidationPlugin,
    PluginStatus,
    EvidenceArtifact,
)

class MyValidationPlugin(SecurityValidationPlugin):
    """Eklenti açıklaması ve MITRE ATT&CK eşleşmesi."""

    def __init__(self, parameters: dict[str, Any] | None = None, timeout_seconds: int = 30):
        super().__init__(parameters=parameters, timeout_seconds=timeout_seconds)

    def validate_parameters(self) -> bool:
        """(İsteğe bağlı) Parametre tiplerini ve sınırlarını doğrula."""
        return True

    def pre_check(self) -> bool:
        """
        Gereksinimleri ve hedef ortamı kontrol eder.
        Dönüş: True (uygun) veya False (icra edilmez).
        """
        ...

    def execute(self) -> str:
        """
        Atomik tekniği icra eder.
        Dönüş: PluginStatus.SUCCESS, PluginStatus.FAILED, veya PluginStatus.BLOCKED_BY_DEFENSE
        """
        ...

    def gather_evidence(self) -> list[EvidenceArtifact]:
        """
        Toplanan adli kanıtları listeler. Her kanıtın sha256 alanı 64 karakter hex olmalıdır.
        """
        ...

    def cleanup(self) -> bool:
        """
        Hedef sistemde yapılan geçici değişiklikleri geri alır.
        Kesinlikle idempotent olmalıdır.
        Dönüş: True (başarılı).
        """
        ...

    def verify_zero_residue(self) -> bool:
        """
        Sistemde herhangi bir artık (dosya, soket, süreç) kalmadığını doğrular.
        Dönüş: True (sıfır kalıntı onaylandı).
        """
        ...
```
