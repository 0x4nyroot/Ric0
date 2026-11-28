---
name: rric00-plugin-developer
description: "Autonomous Rric00 security validation plugin developer skill. Guides AI models and developers in authoring deterministic, zero-residue MITRE ATT&CK and domain-family native C11 validation plugins adhering to Schema Version 3.1 and C11 SDK v4 (rico_probe_v4.h) without mocks or stubs."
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

---

## 3. İki Katmanlı LIFO Temizlik Kancaları ve Sıfır Kalıntı Politikası

Rric00 platformunda her eklenti **Zero-Residue Policy (Sıfır Kalıntı Politikası)** ile bağlanmıştır.

### 3.1 Katman 1: Python In-Situ LIFO Geri Alma (Rollback Hooks)
Eklenti geçici bir dosya, port dinleyicisi veya işlem başlattığında bunu **anında** LIFO kancasına kaydetmelidir:

```python
# DOĞRU KULLANIM:
self.cleanup_coordinator.register_hook(
    os.remove, temp_file_path, name=f"remove_temp_file_{temp_file_path}"
)

# Veya özel bir temizleme fonksiyonu:
def _kill_subproc():
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=2)

self.cleanup_coordinator.register_hook(_kill_subproc, name="terminate_canary_proc")
```

> [!IMPORTANT]
> `CleanupCoordinator` kancaları **LIFO (Last-In, First-Out / Son Giren İlk Çıkar)** mantığıyla işletir. Örneğin dosya oluşturulmadan önce açılan dizin kancası daha önce kaydedilmişse, önce dosya silinir, ardından dizin temizlenir.

### 3.2 Katman 2: OS Seviyesi C Ephemeral Runner HAL Temizliği
Eğer Python süreci segfault veya beklenmeyen bir çökme yaşarsa, C Runner `plugin.yaml` içerisindeki `cleanup.cleanup_commands` listesini icra eder:

```yaml
cleanup:
  mandatory: true
  action_type: "command"
  description: "Remove ephemeral canary file and restore default posture"
  cleanup_commands:
    - "rm -f /tmp/rric00_canary_*.tmp"
```

---

## 4. Sıfır Kalıntı Doğrulama Sözleşmesi (`verify_zero_residue`)

`cleanup()` çağrıldıktan sonra `verify_zero_residue()` metodu devreye girer:
1. Oluşturulan tüm geçici dosyaların diskte bulunmadığı teyit edilir (`os.path.exists == False`).
2. Açılan tüm ağ soketlerinin kapandığı doğrulanır.
3. Başlatılan alt süreçlerin öldüğü teyit edilir (`poll() is not None`).
4. Eğer sistemde tek bir artık dosya dahi kalmışsa, metot `False` dönmeli ve `ValidationResult` içinde `system_residue_detected = True` olarak işaretlenmelidir.

---

## 5. Çift Döngülü Doğrulama Şartı (Double-Cycle Idempotency Gate)

Yeni yazılan veya güncellenen bir eklenti, mevcut 69 eklentilik katalogla birlikte iki kez art arda test edilir:
```bash
pytest -v plugins/tests/test_all_plugins.py
```
- **Kabul Eşiği:** 69 eklenti × 2 döngü = **138 testin tamamı başarılı** (`138 passed`) olmalıdır.
- İlk çalıştırmanın ardından ikinci çalıştırmada herhangi bir durum kirliliği (state residue / pollution) veya kilitlenme oluşmamalıdır.

