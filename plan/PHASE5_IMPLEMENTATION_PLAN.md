# 🧩 Rric00 (Rico) — Faz 5: YAML + Python Eklenti Motoru ve MITRE ATT&CK Doğrulama Süiti

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (30 Atomik Commit / %50 - %50)

> **Tarih:** 2026-10-15  
> **Branch:** `refactor/production-readiness`  
> **Aşama:** Faz 5 — YAML Manifest Motoru, Python SDK (`rico_validation_sdk`), Sandboxed/Restricted Execution, C Runner Python Köprüsü, Referans MITRE ATT&CK Doğrulama Eklentileri (Discovery, Execution, Defense Evasion), Control Plane Eklenti Kayıt Defteri (Registry & Bundler) ve Uçtan Uca Kanıt Defteri Entegrasyonu  
> **Geliştirici Ekip:**  
>
> - **Geliştirici 1 (Mehmet):** Control Plane Eklenti Mimarisi (Registry, Loader, Bundler, Token Binding), PostgreSQL 5099 Eklenti Şeması & Repository, Python SDK Çekirdek Yaşam Döngüsü & Sistem Etki/Telemetri Motoru, Discovery & Execution Eklentileri, REST API Eklenti Yönetimi ve E2E Entegrasyon Testleri  
> - **Geliştirici 2 (0x4nyroot):** Python SDK Sandboxing & Kısıtlanmış Yürütme Kovanı (Syscall/Module İzolasyonu), Adli Kanıt Doğrulayıcı & Serializer (Evidence SDK), C Ephemeral Runner Python Yürütme Köprüsü (`memfd_create` / stdin pipe), Defense Evasion Eklentileri, C Runner Eklenti İzole Bellek & Sıfır Kalıntı Denetimi, Valgrind Zero-Leak & E2E Çoklu Eklenti Yükleme Testleri  
> **Bağlayıcı Kurallar:** `[GEMINI.md](file:///home/mehmet/Rric00/GEMINI.md)` (PostgreSQL Port 5099, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam, Meşru Operasyonel Kaybı Başarı Göstermeme, Mühendislik Dürüstlüğü)  
> **Referans Şartnameler:**  
> - `[plan/PLUGIN_SPECIFICATION.md](file:///home/mehmet/Rric00/plan/PLUGIN_SPECIFICATION.md)`  
> - `[plan/ARCHITECTURE.md](file:///home/mehmet/Rric00/plan/ARCHITECTURE.md)`  
> - `[plan/CONTROL_PLANE.md](file:///home/mehmet/Rric00/plan/CONTROL_PLANE.md)`  
> - `[plan/EPHEMERAL_RUNNER.md](file:///home/mehmet/Rric00/plan/EPHEMERAL_RUNNER.md)`  
> - `[plan/SCOPE.md](file:///home/mehmet/Rric00/plan/SCOPE.md)`  
> - `[plan/WIRE_PROTOCOL.md](file:///home/mehmet/Rric00/plan/WIRE_PROTOCOL.md)`  
> - `[plan/STORAGE_AND_EVIDENCE.md](file:///home/mehmet/Rric00/plan/STORAGE_AND_EVIDENCE.md)`  
> - `[plan/THREAT_MODEL.md](file:///home/mehmet/Rric00/plan/THREAT_MODEL.md)`  
> - `[plan/TESTING_AND_VERIFICATION.md](file:///home/mehmet/Rric00/plan/TESTING_AND_VERIFICATION.md)`  
> - `[plan/DIRECTORY_STRUCTURE.md](file:///home/mehmet/Rric00/plan/DIRECTORY_STRUCTURE.md)`

---

## 1. Faz 5 Kapsamının Genişliği ve Mimari Zorunluluklar

Faz 1'de C Ephemeral Runner çekirdeği, Faz 2'de PostgreSQL 5099 tabanlı WORM kanıt defteri, Faz 3'te Wire Protocol v3 taşıma katmanı ve Faz 4'te FSM orkestrasyonu ile fail-closed kapsam denetimi tamamlanmıştır.

Şimdi sistemin **"asıl değer üreten iş yükü katmanı (Validation Workload Engine)"** inşa edilmelidir. Faz 5, Rric00'nun güvenlik denetimlerini icra eden iki katmanlı sözleşmesini (Declarative YAML Manifest + Imperative Python Execution) hayata geçirir:

1. **İki Katmanlı Sözleşme (Declarative + Imperative):** Her güvenlik testi, analistin neyle karşılaşacağını (gerekli izinler, potansiyel risk, reversibility, beklenen kanıt anahtarları) statik olarak denetlediği bir `plugin.yaml` manifestosu ve atomik testi icra eden standart `plugin.py` dosyasından oluşur.
2. **Korumalı Python SDK (`rico_validation_sdk`):** Harici hiçbir `pip` paketine bağımlı olmadan (saf Python 3.12 standard library), tek tip JSON çıktısı (`ValidationResult`) üreten, adli SHA-256 özetleri toplayan ve `SecurityValidationPlugin` sınıfı üzerinden kesin yaşam döngüsü sunan bir kütüphane.
3. **Sandboxing ve Kısıtlanmış Yürütme Kovanı:** Eklentilerin yetkisiz soket açmasını, rastgele internete çıkmasını, kalıcı dosya bırakmasını veya yasaklı sistem çağrılarını işletmesini engelleyen yürütme kafesi.
4. **C Runner Python Köprüsü (In-Memory / Zero Disk Trace):** C Runner'ın Linux `memfd_create` ve anonim POSIX boruları üzerinden Python kodunu hedef diskte hiçbir `.py` veya `.pyc` izi bırakmadan RAM'de çalıştırması.
5. **MITRE ATT&CK Referans Eklenti Kütüphanesi:** Discovery, Execution ve Defense Evasion taktiklerinde kurumsal savunma kontrollerini (EDR, SIEM, Sysmon, Auditd) ampirik olarak test eden ve **%100 zorunlu idempotent cleanup** içeren atomik eklentiler.
6. **Control Plane Eklenti Kayıt Defteri (Registry & Bundler):** Eklentileri doğrulayan, hafızada indeksleyen, PostgreSQL 5099 veritabanında kataloglayan, bundle haline getiren ve REST API üzerinden sunan orkestrasyon katmanı.
7. **Sistem Etki ve Telemetri Ölçümü (GEMINI.md Kural 4):** Test sırasında hedef makinede CPU/RAM ve meşru gecikme etkisini ölçen, meşru servis kaybını başarı değil "operational degradation" olarak raporlayan dürüstlük motoru.

Bu mimari genişlik, yüzeysel birkaç commit ile geçiştirilemez. Kod kalitesi, modülerlik ve test edilebilirlik için Faz 5 **toplam 30 atomik commit (15 Blok / %50 - %50)** olarak tasarlanmıştır.

---

## 2. Sistem Mimarisi ve Uçtan Uca Eklenti Akışı

```mermaid
flowchart TD
    subgraph CP ["1. Go Control Plane (Orchestrator & Registry)"]
        ManifestFiles["Eklenti Dosyaları (plugins/*)"]
        PluginRegistry["Plugin Registry & Loader<br/>(internal/pluginengine)"]
        PostgresDB[("🗄️ PostgreSQL (Port: 5099)<br/>plugins & audit_ledger")]
        Bundler["Plugin Bundler & Signer<br/>(RAM In-Memory Payload)"]
        REST["REST API (/api/v1/plugins)"]

        ManifestFiles --> PluginRegistry
        PluginRegistry <--> PostgresDB
        PluginRegistry --> Bundler
        REST <--> PluginRegistry
    end

    subgraph Wire ["2. Wire Protocol v3 Taşıma"]
        TaskAssign["FRAME_TASK_ASSIGN<br/>(Signed Scope Token + Plugin Bundle)"]
        EvidenceStream["FRAME_EVIDENCE_STREAM<br/>(Multi-chunk JSON + SHA256)"]
        CleanupAck["FRAME_CLEANUP_ACK<br/>(Zero-Residual Verification)"]
    end

    subgraph RunnerTarget ["3. Hedef Sistem & C Ephemeral Runner"]
        CRunner["⚡ C Ephemeral Runner<br/>(runner/src/main.c)"]
        ScopeVerify["Scope Token & Bundle Hash Verifier"]
        PyBridge["C Python Engine Bridge<br/>(memfd_create / anonymous pipes)"]
        CleanupVerifier["In-Situ Zero-Residual Verifier<br/>(no .pyc, no orphans)"]

        CRunner --> ScopeVerify
        ScopeVerify --> PyBridge
        PyBridge --> CleanupVerifier
    end

    subgraph PythonSandbox ["4. İzole Python Yürütme Kovanı (Sandbox)"]
        SDK["rico_validation_sdk.SecurityValidationPlugin"]
        SandboxEnv["Restricted Python Runtime (-I, -B, -S)"]
        Telemetry["Telemetry & Degradation Monitor"]
        MitrePlugin["Atomic MITRE ATT&CK Plugin (plugin.py)"]
        TargetDefenses["🛡️ Hedef Savunmalar (EDR / SIEM / Auditd)"]

        PyBridge --> SandboxEnv
        SandboxEnv --> SDK
        SDK --> Telemetry
        SDK --> MitrePlugin
        MitrePlugin <-->|"Atomik Test & Idempotent Cleanup"| TargetDefenses
    end

    Bundler ==> TaskAssign ==> CRunner
    CleanupVerifier ==> CleanupAck ==> CP
    SDK ==> PyBridge ==> EvidenceStream ==> CP
```



---

## 3. Mühendisler Arası Eşit Görev Dağılım Matrisi (30 Commit / %50 - %50)

Her iki mühendis 15'er atomik commit ile tam paralel çalışır. Görevler mantıksal bağımlılıklarına göre eşleştirilmiştir:

```
┌──────────────────────────────────────────────┬──────────────────────────────────────────────┐
│ Mehmet soldan sağa doğru 15 commit Mehmet8-Dev 1. ile 15. commit arası ve 16. commit ile 30.commit arası 0x4nyroot ait! co authored by trailer verilerek commitlenecek bütün commitler!
├──────────────────────────────────────────────┼──────────────────────────────────────────────┤
│ 1. PostgreSQL 5099 Plugin Catalog Schema     │ 2. SDK SecurityValidationPlugin Lifecycle    │
│ 3. SDK Telemetry & Degradation Monitor       │ 4. SDK Evidence Artifact & Forensic Hashing  │
│ 5. YAML Manifest Strict Parameters Validator │ 6. SDK Restricted Sandbox & Syscall Filter   │
│ 7. Python SDK pyproject.toml & Standalone Pkg│ 8. Python SDK Headless CLI / Runner Shim     │
│ 9. Control Plane Plugin Registry & Loader    │ 10. Manifest Gatekeeper & Schema Integration  │
│ 11. In-Memory Plugin Payload Bundler         │ 12. Scope Token Binding to Bundle SHA-256    │
│ 13. C Runner Python Runtime Detector         │ 14. C Runner memfd Zero-Disk Python Exec     │
│ 15. C Runner Task Assign Bundle Parser       │ 16. C Runner Zero-Residue .pyc / Temp Audit  │
│ 17. Refactor T1082 System Info Discovery     │ 18. Implement T1057 Process Discovery Plugin │
│ 19. Implement T1016 Network Discovery Plugin │ 20. Implement T1083 Sensitive File Discovery │
│ 21. Implement T1059.004 Unix Shell Plugin    │ 22. Implement T1053.003 Cron Job Plugin (CLN)│
│ 23. Implement T1070.004 File Deletion Plugin │ 24. Implement T1562.001 Impair Defenses Sim  │
│ 25. REST API Plugin Catalog & Manifest Query │ 26. REST API Plugin Validation & Dry-Run     │
│ 27. Orchestrator Plugin Dispatch Pipeline    │ 28. WORM Ledger Multi-Evidence Ingestion     │
│ 29. End-to-End Interop & Multi-Plugin Test   │ 30. Valgrind Zero-Leak & Zero-Residual Suite │
└──────────────────────────────────────────────┴──────────────────────────────────────────────┘
```

---

## 4. 30 Atomik Commit Ayrıntılı Mühendislik Şartnamesi

### [BLOK 1] Veritabanı ve Python SDK Çekirdeği

#### Commit 1: `feat(store/plugins): implement PostgreSQL 5099 plugin catalog schema and repository` (Mehmet)

- **Dosyalar:**
  - `deployments/migrations/004_plugins_catalog.up.sql`
  - `deployments/migrations/004_plugins_catalog.down.sql`
  - `control-plane/internal/store/repository/plugin_repository.go`
  - `control-plane/internal/store/repository/plugin_repository_test.go`
- **Mühendislik Sorumluluğu:**
  - PostgreSQL port `**5099`** kuralına tam uyumlu `plugins` tablosu DDL'i:
    - `id VARCHAR(64) PRIMARY KEY`
    - `name VARCHAR(255) NOT NULL`
    - `version VARCHAR(32) NOT NULL`
    - `category VARCHAR(64) NOT NULL`
    - `mitre_tactic VARCHAR(64) NOT NULL`
    - `mitre_technique_id VARCHAR(32) NOT NULL`
    - `privileges_required VARCHAR(16) NOT NULL`
    - `reversibility VARCHAR(16) NOT NULL`
    - `impact_level VARCHAR(16) NOT NULL`
    - `manifest_yaml TEXT NOT NULL`
    - `sha256_checksum CHAR(64) NOT NULL`
    - `is_active BOOLEAN DEFAULT true`
    - `created_at TIMESTAMPTZ DEFAULT NOW()`
    - `updated_at TIMESTAMPTZ DEFAULT NOW()`
  - `mitre_technique_id` ve `category` için B-Tree indeksleri.
  - `PluginRepository` CRUD metodları: `UpsertPlugin`, `GetPluginByID`, `ListPlugins`, `DeactivatePlugin`.
  - pgxpool mock ve canlı PostgreSQL 5099 bağlantı testleri.

#### Commit 2: `feat(sdk/base): enhance SecurityValidationPlugin with strict lifecycle guards and context` (0x4nyroot)

- **Dosyalar:**
  - `plugins/sdk/python/rico_validation_sdk/base.py`
  - `plugins/tests/test_base.py`
- **Mühendislik Sorumluluğu:**
  - `SecurityValidationPlugin` soyut sınıfının yeniden yapılandırılması:
    - Parametre doğrulama (`validate_parameters`).
    - Zaman aşımı yönetimi (`timeout_seconds` context timer).
    - Yaşam döngüsü invariant muhafızları (`pre_check` -> `execute` -> `gather_evidence` -> `cleanup`).
    - `SIGTERM` ve `SIGINT` sinyallerine karşı graceful interceptor (sinyal gelse dahi `cleanup()` zorunlu çağrılır).
    - Standart durum kodları: `SUCCESS`, `FAILED`, `PRECHECK_FAILED`, `BLOCKED_BY_DEFENSE`, `TIMEOUT`, `ERROR`.
  - Birim testleri ile yaşam döngüsü ve sinyal yakalama doğrulaması.

---

### [BLOK 2] SDK Telemetri ve Adli Kanıt Motoru

#### Commit 3: `feat(sdk/telemetry): implement execution telemetry and system degradation monitor` (Mehmet)

- **Dosyalar:**
  - `plugins/sdk/python/rico_validation_sdk/telemetry.py`
  - `plugins/tests/test_telemetry.py`
- **Mühendislik Sorumluluğu:**
  - `[GEMINI.md](file:///home/mehmet/Rric00/GEMINI.md)` Kural 4: "Meşru operasyon kaybını başarı gibi göstermeme ilkesi".
  - `SystemTelemetryCollector` sınıfı:
    - Test öncesi ve sonrası `/proc/stat` ve `/proc/meminfo` delta ölçümü.
    - Süreç CPU kullanım yüzdesi, RSS bellek farkı (bytes), bağlam değişimi (context switches).
    - `operational_degradation_detected`: CPU > %80 artış veya bellek > 50MB kaçak durumunda bayrak set edilir.
    - `ValidationResult` modeline `telemetry: Dict[str, Any]` ve `degradation_report: Optional[Dict]` alanlarının eklenmesi.

#### Commit 4: `feat(sdk/evidence): implement cryptographic artifact hashing and multi-format evidence collector` (0x4nyroot)

- **Dosyalar:**
  - `plugins/sdk/python/rico_validation_sdk/evidence.py`
  - `plugins/tests/test_evidence.py`
- **Mühendislik Sorumluluğu:**
  - `EvidenceArtifact` yapısının güçlendirilmesi:
    - Desteklenen tipler: `stdout`, `stderr`, `file_digest`, `network_socket`, `kernel_log`, `process_tree`.
    - `add_stdout_artifact(identifier, text)`: Otomatik UTF-8 normalize ve SHA-256 hesaplama.
    - `add_file_artifact(path)`: Dosya içeriğini belleğe okumadan 64KB chunk'lar ile streaming SHA-256 alma.
    - `add_socket_artifact(proto, laddr, raddr)`: Ağ bağlantı kaydı.
  - WORM Kanıt Defteri formatı ile birebir uyumlu JSON serialization (`asdict()` ve canonical formatting).

---

### [BLOK 3] Parametre Doğrulayıcısı ve Güvenlik Sandbox'ı

#### Commit 5: `feat(manifest): extend YAML manifest parser with strict parameter typing and constraints` (Mehmet)

- **Dosyalar:**
  - `control-plane/internal/manifest/parameters.go`
  - `control-plane/internal/manifest/parameters_test.go`
- **Mühendislik Sorumluluğu:**
  - Manifest parametre şeması motoru:
    - Tipler: `string`, `integer`, `boolean`, `enum`, `cidr`, `ip`.
    - Kısıtlamalar: `min`, `max`, `regex`, `allowed_values`.
  - `ValidateParameters(schema map[string]ParameterSpec, inputs map[string]interface{}) error` fonksiyonu.
  - Komut enjeksiyonu (`shell meta-characters`) ve parametre manipülasyonlarına karşı fail-closed denetim.

#### Commit 6: `feat(sdk/sandbox): implement restricted execution environment and forbidden syscall/module filter` (0x4nyroot)

- **Dosyalar:**
  - `plugins/sdk/python/rico_validation_sdk/sandbox.py`
  - `plugins/tests/test_sandbox.py`
- **Mühendislik Sorumluluğu:**
  - Kısıtlanmış Python çalışma kovanı:
    - Tehlikeli yerleşik fonksiyonların (built-ins) filtrelenmesi veya güvenli sarmalanması (`__import__`, `eval`, `exec`).
    - İzinsiz ağ soketleri açmayı engelleyen `socket` monkey-patching / interceptor (`requires_network: false` durumunda yerel loopback dışı bağlantılar engellenir).
    - `seccomp` filtresi (Linux): Tehlikeli çekirdek çağrılarını (`ptrace`, `reboot`, `init_module`) fail-closed engelleme.

---

### [BLOK 4] Python SDK Paketleme ve Headless CLI Shim

#### Commit 7: `feat(sdk/packaging): configure pyproject.toml and standalone wheel/egg build pipeline` (Mehmet)

- **Dosyalar:**
  - `plugins/sdk/python/pyproject.toml`
  - `plugins/sdk/python/setup.cfg`
  - `plugins/sdk/python/rico_validation_sdk/__init__.py`
  - `plugins/sdk/python/README.md`
- **Mühendislik Sorumluluğu:**
  - PEP 517/621 uyumlu `pyproject.toml` kurulumu.
  - Sıfır harici bağımlılık garantisi (`dependencies = []`).
  - Python 3.10, 3.11, 3.12 uyumluluk matrisi.
  - Sürüm yönetimi ve modül dışa aktarımları (`__all__ = ["SecurityValidationPlugin", "EvidenceArtifact", ...]`).

#### Commit 8: `feat(sdk/cli): implement unified headless CLI shim for ephemeral runner invocation` (0x4nyroot)

- **Dosyalar:**
  - `plugins/sdk/python/rico_validation_sdk/cli.py`
  - `plugins/sdk/python/rico_validation_sdk/__main__.py`
  - `plugins/tests/test_cli.py`
- **Mühendislik Sorumluluğu:**
  - C Runner'ın Python eklentisini çağırması için standart CLI shim:
  `python3 -m rico_validation_sdk.cli --plugin-path /path/to/plugin.py --params-json '{"key":"val"}' --plugin-id 'plugin-t1082'`
  - Parametreleri stdin üzerinden de okuyabilme desteği (`--params-stdin`).
  - Çıktıyı doğrudan stdout'a tek satır veya formatlanmış JSON olarak basma.
  - Standart POSIX çıkış kodları:
    - `0`: SUCCESS
    - `1`: FAILED
    - `2`: PRECHECK_FAILED
    - `3`: BLOCKED_BY_DEFENSE
    - `4`: TIMEOUT / ERROR

---

### [BLOK 5] Control Plane Plugin Registry & Manifest Yükleyici

#### Commit 9: `feat(pluginengine): implement thread-safe plugin registry and filesystem manifest loader` (Mehmet)

- **Dosyalar:**
  - `control-plane/internal/pluginengine/registry.go`
  - `control-plane/internal/pluginengine/loader.go`
  - `control-plane/internal/pluginengine/registry_test.go`
- **Mühendislik Sorumluluğu:**
  - `PluginRegistry` struct:
    - `plugins map[string]*RegisteredPlugin`
    - `mitreIndex map[string][]string` (Teknik ID -> Plugin ID listesi)
    - `rwLock sync.RWMutex`
  - `FilesystemLoader`:
    - `plugins/` dizinini özyinelemeli tarama (`filepath.WalkDir`).
    - Her `plugin.yaml` dosyasını `internal/manifest.ParseManifest` ile okuma.
    - Eklentinin Python dosyasının (`plugin.py`) varlığını doğrulama.
    - $O(1)$ erişim için bellekte indeksleme.

#### Commit 10: `feat(pluginengine/validator): integrate manifest schema and safety contract gate with registry` (0x4nyroot)

- **Dosyalar:**
  - `control-plane/internal/pluginengine/validator_bridge.go`
  - `control-plane/internal/pluginengine/validator_bridge_test.go`
- **Mühendislik Sorumluluğu:**
  - Registry yükleme anında eklentileri katı süzgeçten geçiren doğrulama köprüsü:
    - `internal/manifest.NewValidator().Validate(manifest)` çağrısı.
    - Kural ihlali durumunda (ör. `cleanup.mandatory == false` veya geçersiz MITRE ID) eklentiyi yüklemeyi sert biçimde reddetme (`ErrPluginRejected`).
    - Yüklenen her eklentinin SHA-256 manifesto ve kod özetini hesaplayıp kaydetme.

---

### [BLOK 6] In-Memory Eklenti Paketleyici ve Token Bağlama

#### Commit 11: `feat(pluginengine/bundler): implement in-memory plugin payload packager and compressor` (Mehmet)

- **Dosyalar:**
  - `control-plane/internal/pluginengine/bundler.go`
  - `control-plane/internal/pluginengine/bundler_test.go`
- **Mühendislik Sorumluluğu:**
  - Eklenti kodunu (`plugin.py`), manifestosunu (`plugin.yaml`) ve parametrelerini RAM üzerinde tek bir JSON paketi haline getirme:
  `{"plugin_id":"...","entrypoint":"plugin.py","files":{"plugin.py":"<base64>"},"parameters":{...},"timeout":15}`
  - Paket SHA-256 sağlama özetini (`bundle_sha256`) hesaplama.
  - Gerektiğinde Zstandard veya gzip sıkıştırma (şartname bayrağı: `FLAG_COMPRESSED`).

#### Commit 12: `feat(pluginengine/signer): bind signed scope token to plugin bundle hash` (0x4nyroot)

- **Dosyalar:**
  - `control-plane/internal/pluginengine/token_binder.go`
  - `control-plane/internal/pluginengine/token_binder_test.go`
- **Mühendislik Sorumluluğu:**
  - Faz 4'teki `TokenSigner` ile entegrasyon:
    - Scope Token yükü içine `BundleSHA256` alanını ekleme.
    - Control Plane Ed25519 anahtarıyla hem kapsamı hem de eklenti paket özetini tek bir imzayla mühürleme.
    - Hedef sistemde çalışan C Runner'ın paketi çalıştırmadan önce kodun tahrif edilmediğini Ed25519 üzerinden kanıtlamasını sağlama.

---

### [BLOK 7] C Ephemeral Runner Python Çalıştırma Köprüsü

#### Commit 13: `feat(runner/executor): implement python runtime detection and execution wrapper` (Mehmet)

- **Dosyalar:**
  - `runner/include/executor_python.h`
  - `runner/src/executor_python.c`
  - `runner/Makefile`
- **Mühendislik Sorumluluğu:**
  - Hedef sistemde Python 3 yorumlayıcısını güvenle tespit eden `runner_detect_python3()` fonksiyonu (`/usr/bin/python3`, `/usr/local/bin/python3`, `/bin/python3`).
  - Python bulunamazsa fail-closed hata raporlama (`ERR_PYTHON_RUNTIME_MISSING`).
  - Yürütme argümanlarının yapılandırılması:
    - `-I` (Isolated mode: ignore PYTHON* environment variables and current directory).
    - `-B` (Don't write .pyc files on import - sıfır kalıntı garantisi!).
    - `-S` (Don't imply 'import site' if not needed).

#### Commit 14: `feat(runner/executor): execute python plugin via memfd pipe with zero disk trace` (0x4nyroot)

- **Dosyalar:**
  - `runner/src/executor_python.c`
  - `runner/tests/test_executor_python.c`
- **Mühendislik Sorumluluğu:**
  - `runner_execute_python_plugin()`:
    1. Python kodunu Linux `memfd_create("rico_py_plugin", 0)` ile RAM'de anonim FD'ye yazma.
    2. Parametreleri anonim POSIX borusu üzerinden Python sürecinin `stdin` kanalına besleme.
    3. Standart çıktı ve hatayı `executor_drain_and_reap` ile deadlock olmadan tüketme.
    4. Bounded arena bellek alanı kullanımı ve süreç sonlanınca memfd'yi kapatıp temizleme.

---

### [BLOK 8] C Runner Paket Ayrıştırma ve Kalıntı Tespiti

#### Commit 15: `feat(runner/session): parse plugin bundle payload and pass structured parameters in FRAME_TASK_ASSIGN` (Mehmet)

- **Dosyalar:**
  - `runner/src/session.c`
  - `runner/include/session.h`
- **Mühendislik Sorumluluğu:**
  - `runner_session_run_client` döngüsünde `FRAME_TASK_ASSIGN` alındığında:
    - Payload'ın JSON mu yoksa eklenti paketi mi olduğunu ayrıştırma.
    - `bundle_sha256` özetini hesaplayıp `signed_scope_token` içindeki özetle karşılaştırma.
    - Eşleşmezse yürütmeyi derhal durdurup `FRAME_TASK_ACK` içinde `REJECTED: BUNDLE_HASH_MISMATCH` dönme.
    - Eşleşirse Python yürütme köprüsünü çağırma.

#### Commit 16: `feat(runner/cleanup): extend zero-residue verifier for python pycache and temporary file artifacts` (0x4nyroot)

- **Dosyalar:**
  - `runner/src/cleanup.c`
  - `runner/tests/test_cleanup_python.c`
- **Mühendislik Sorumluluğu:**
  - Python yürütmesi sonrasında hedef sistemde artık kalıp kalmadığını denetleyen katı denetçi:
    - Disk üzerinde `__pycache_`_ dizinleri veya `.pyc` dosyaları oluşmuş mu?
    - `/tmp` veya `/dev/shm` altında yetim dosya kalmış mı?
    - Python alt süreçleri veya iş parçacıkları açık kalmış mı?
    - Herhangi bir kalıntı varsa derhal silme ve `system_residue_detected: true` olarak işaretleyip temizlik raporunu buna göre üretme.

---

### [BLOK 9] Discovery Eklentileri (MITRE ATT&CK TA0007)

#### Commit 17: `feat(plugins/discovery): refactor T1082 system info discovery with hardware and kernel evidence` (Mehmet)

- **Dosyalar:**
  - `plugins/discovery/t1082_system_info/plugin.yaml`
  - `plugins/discovery/t1082_system_info/plugin.py`
  - `plugins/discovery/t1082_system_info/test_t1082.py`
- **Mühendislik Sorumluluğu:**
  - T1082 eklentisini yeni SDK ve manifest şemasına göre tamamlama:
    - `/proc/cpuinfo`, `/etc/os-release`, `uname -a`, kernel parametrelerini toplama.
    - Her çıktı için adli SHA-256 özeti üretme.
    - Parametrik kontrol: `inspect_cpu_info`, `inspect_os_release`.
    - %100 Idempotent temizlik ve bellek sıfırlama.

#### Commit 18: `feat(plugins/discovery): implement T1057 process discovery validation plugin` (0x4nyroot)

- **Dosyalar:**
  - `plugins/discovery/t1057_process_discovery/plugin.yaml`
  - `plugins/discovery/t1057_process_discovery/plugin.py`
  - `plugins/discovery/t1057_process_discovery/test_t1057.py`
- **Mühendislik Sorumluluğu:**
  - MITRE ATT&CK T1057 (Process Discovery) eklentisi:
    - `/proc` sanal dosya sistemi üzerinden çalışan süreçlerin PID, komut satırı (`cmdline`) ve kullanıcı kimliklerini (`uid`) okuma.
    - EDR process enum telemetry tespitini doğrulama.
    - Beklenen kanıt şeması: `process_count`, `process_tree_digest`.
    - Salt-okunur güvenlik sözleşmesi (`reversibility: read_only`).

---

### [BLOK 10] Ağ ve Dosya Keşif Eklentileri (MITRE ATT&CK TA0007)

#### Commit 19: `feat(plugins/discovery): implement T1016 network configuration discovery plugin` (Mehmet)

- **Dosyalar:**
  - `plugins/discovery/t1016_network_discovery/plugin.yaml`
  - `plugins/discovery/t1016_network_discovery/plugin.py`
  - `plugins/discovery/t1016_network_discovery/test_t1016.py`
- **Mühendislik Sorumluluğu:**
  - MITRE ATT&CK T1016 (System Network Configuration Discovery) eklentisi:
    - Ağ arayüzleri, IP rotaları (`/proc/net/route`), ARP komşuları ve DNS çözümleyici (`/etc/resolv.conf`) bilgilerini güvenli toplama.
    - Kanıt sözleşmesi: `interfaces`, `routing_table_hash`, `dns_servers`.
    - Sıfır ağ paketi gönderme (`requires_network: false`), salt-okunur çalışma.

#### Commit 20: `feat(plugins/discovery): implement T1083 file and directory sensitive path discovery plugin` (0x4nyroot)

- **Dosyalar:**
  - `plugins/discovery/t1083_file_discovery/plugin.yaml`
  - `plugins/discovery/t1083_file_discovery/plugin.py`
  - `plugins/discovery/t1083_file_discovery/test_t1083.py`
- **Mühendislik Sorumluluğu:**
  - MITRE ATT&CK T1083 (File and Directory Discovery) eklentisi:
    - Kritik sistem dizinlerinin (`/etc`, `/var/log`, `/opt`) erişim izinlerini denetleme.
    - SUID/SGID bayraklı çalıştırılabilirleri listeleme.
    - `/etc/shadow` izin kontrolü (erişim engellenirse `BLOCKED_BY_DEFENSE` durumu).
    - Kanıt: `suid_binaries_count`, `shadow_readable_flag`, `file_digest`.

---

### [BLOK 11] Execution Eklentileri (MITRE ATT&CK TA0002)

#### Commit 21: `feat(plugins/execution): implement T1059.004 unix shell execution validation plugin` (Mehmet)

- **Dosyalar:**
  - `plugins/execution/t1059_004_unix_shell/plugin.yaml`
  - `plugins/execution/t1059_004_unix_shell/plugin.py`
  - `plugins/execution/t1059_004_unix_shell/test_t1059_004.py`
- **Mühendislik Sorumluluğu:**
  - MITRE ATT&CK T1059.004 (Unix Shell) doğrulama eklentisi:
    - Kontrollü, non-destructive bir kabuk komut dizisi (`sh -c "echo 'rico_exec_probe' | tr a-z A-Z"`) icra etme.
    - EDR shell spawn telemetrisini ve process genealogy (parent-child relationship) kaydını test etme.
    - Standard çıktıyı ve dönüş kodunu adli kanıt olarak formatlama.

#### Commit 22: `feat(plugins/execution): implement T1053.003 cron scheduled task validation plugin with idempotent cleanup` (0x4nyroot)

- **Dosyalar:**
  - `plugins/execution/t1053_003_cron/plugin.yaml`
  - `plugins/execution/t1053_003_cron/plugin.py`
  - `plugins/execution/t1053_003_cron/test_t1053_003.py`
- **Mühendislik Sorumluluğu:**
  - MITRE ATT&CK T1053.003 (Cron) doğrulama eklentisi:
    - Geçici bir kullanıcı crontab veya `/etc/cron.d/` test girdisi tanımlama (`# rico validation probe - harmless`).
    - Dosya oluşturulur oluşturulmaz adli kanıtını alma.
    - **%100 ZORUNLU İDEMPOTENT CLEANUP:** Test ister başarılı olsun ister istisna fırlatsın, `cleanup()` crontab girdisini derhal kaldırır ve crontab diff'ini kontrol eder.
    - Kalıntı kalırsa `system_residue_detected: true` döner.

---

### [BLOK 12] Defense Evasion Eklentileri (MITRE ATT&CK TA0005)

#### Commit 23: `feat(plugins/defense_evasion): implement T1070.004 indicator removal file deletion plugin` (Mehmet)

- **Dosyalar:**
  - `plugins/defense_evasion/t1070_004_file_deletion/plugin.yaml`
  - `plugins/defense_evasion/t1070_004_file_deletion/plugin.py`
  - `plugins/defense_evasion/t1070_004_file_deletion/test_t1070_004.py`
- **Mühendislik Sorumluluğu:**
  - MITRE ATT&CK T1070.004 (File Deletion) eklentisi:
    - `/tmp` altında geçici bir sahte kanıt dosyası oluşturma ve içeriğine rastgele veri yazma.
    - Dosyayı `os.remove` / `unlink` ile silme ve silme işleminin EDR/Sysmon tarafından yakalanıp yakalanmadığını test etme.
    - Cleanup: Dosyanın fiziksel olarak silindiğini `os.path.exists()` ile doğrulama.

#### Commit 24: `feat(plugins/defense_evasion): implement T1562.001 impair defenses simulation plugin` (0x4nyroot)

- **Dosyalar:**
  - `plugins/defense_evasion/t1562_001_impair_defenses/plugin.yaml`
  - `plugins/defense_evasion/t1562_001_impair_defenses/plugin.py`
  - `plugins/defense_evasion/t1562_001_impair_defenses/test_t1562_001.py`
- **Mühendislik Sorumluluğu:**
  - MITRE ATT&CK T1562.001 (Disable or Modify Tools) eklentisi:
    - Simüle edilmiş savunma müdahalesi (ör. `auditctl -l` kurallarını okuma, zararsız bir test kuralı ekleme/kaldırma denemesi).
    - Yetki yetersizliği durumunda savunmanın engellemesini (`BLOCKED_BY_DEFENSE`) tespit etme.
    - İdempotent cleanup: Eklenen geçici kuralı anında silerek `auditctl` durumunu orijinal haline döndürme.

---

### [BLOK 13] REST API Eklenti Yönetim Uç Noktaları

#### Commit 25: `feat(server/api): implement plugin catalog query and manifest inspection REST endpoints` (Mehmet)

- **Dosyalar:**
  - `control-plane/cmd/rico-server/api_plugins.go`
  - `control-plane/cmd/rico-server/api_plugins_test.go`
- **Mühendislik Sorumluluğu:**
  - `GET /api/v1/plugins`:
    - Filtreler: `category`, `mitre_tactic`, `impact_level`.
    - Sayfalama (pagination) ve toplam eklenti sayısı.
  - `GET /api/v1/plugins/{id}`:
    - Eklentinin ayrıntılı YAML manifestosu, parametre tipleri ve güvenlik sözleşmesi JSON olarak döndürülür.
  - Mock ve HTTP integration testleri.

#### Commit 26: `feat(server/api): implement plugin validation dry-run and parameters validator endpoint` (0x4nyroot)

- **Dosyalar:**
  - `control-plane/cmd/rico-server/api_plugins_validate.go`
  - `control-plane/cmd/rico-server/api_plugins_validate_test.go`
- **Mühendislik Sorumluluğu:**
  - `POST /api/v1/plugins/{id}/validate`:
    - Operatörün göndereceği parametreleri test öncesinde simüle eden dry-run uç noktası.
    - Manifest şeması, parametre tipleri, regex kısıtları ve kapsam uygunluğu doğrulanır.
    - Geçerliyse `200 OK {"valid": true}`; geçersizse `400 Bad Request {"valid": false, "errors": [...]}`.

---

### [BLOK 14] Orkestrasyon Entegrasyonu ve WORM Kanıt Defteri

#### Commit 27: `feat(orchestrator): bind plugin engine bundle dispatch to validation run lifecycle` (Mehmet)

- **Dosyalar:**
  - `control-plane/internal/orchestrator/plugin_pipeline.go`
  - `control-plane/internal/orchestrator/plugin_pipeline_test.go`
- **Mühendislik Sorumluluğu:**
  - `Orchestrator.StartValidation` hattının Faz 5 eklenti motoruyla entegrasyonu:
    - Verilen `plugin_id` registry'den alınır.
    - Girdi parametreleri `ValidateParameters` ile doğrulanır.
    - `Bundler.BuildBundle` ile RAM'de eklenti paketi hazırlanır.
    - `TokenSigner` ile paket SHA-256 özeti kapsam tokenına bağlanır.
    - `JobQueue` -> `WorkerPool` -> `Dispatcher` hattı üzerinden `FRAME_TASK_ASSIGN` olarak Runner'a sevk edilir.

#### Commit 28: `feat(evidence): parse and store structured plugin evidence in PostgreSQL 5099 with WORM hash chaining` (0x4nyroot)

- **Dosyalar:**
  - `control-plane/internal/evidence/plugin_evidence_ingester.go`
  - `control-plane/internal/evidence/plugin_evidence_ingester_test.go`
- **Mühendislik Sorumluluğu:**
  - Runner'dan dönen `ValidationResult` JSON'ının ayrıştırılması:
    - `evidence` listesindeki her `EvidenceArtifact` için `evidence_artifacts` tablosuna INSERT (PostgreSQL 5099).
    - `telemetry` ve `degradation_report` verilerini doğrulama kaydına iliştirme.
    - Her artifact için `LedgerService.RecordEvent` çağrısı yaparak WORM audit defterine SHA-256 blok zinciri ekleme.

---

### [BLOK 15] Kapsamlı Test Süiti, Bellek Sızıntısı ve Dürüstlük Doğrulaması

#### Commit 29: `test(interop): add end-to-end Python plugin execution test over Wire Protocol v3 and Postgres 5099` (Mehmet)

- **Dosyalar:**
  - `control-plane/internal/orchestrator/plugin_e2e_test.go`
  - `tests/integration/test_plugin_e2e.sh`
- **Mühendislik Sorumluluğu:**
  - Uçtan uca canlı test pipeline'ı:
    1. REST API üzerinden doğrulama başlatma (`POST /api/v1/validations` with `plugin-mitre-t1082-sysinfo`).
    2. Control Plane paketleme ve imzalı görev iletimi (Wire Protocol v3).
    3. C Ephemeral Runner'ın görevi alması, Ed25519 ve paket özetini doğrulaması, memfd üzerinden Python SDK'sını çalıştırması.
    4. Python'un adli kanıtı toplaması ve temizlik yapması.
    5. Kanıtın Control Plane tarafından alınıp PostgreSQL 5099 WORM defterine yazılması.
    6. FSM durumunun `COMPLETED` olarak teyit edilmesi.

#### Commit 30: `test(valgrind): verify zero-residue and zero-leak on Python plugin runner lifecycle` (0x4nyroot)

- **Dosyalar:**
  - `runner/tests/test_plugin_lifecycle_valgrind.c`
  - `runner/Makefile`
  - `plugins/tests/test_all_plugins.py`
- **Mühendislik Sorumluluğu:**
  - `valgrind --leak-check=full` ile C Runner'ın Python çalıştırma, boru okuma, arena temizleme ve sinyal döngüsünde 0 bayt sızıntı (`definitely lost: 0`, `indirectly lost: 0`) doğrulaması.
  - Python eklentilerinin tümü için `pytest` regresyon süiti:
    - T1082, T1057, T1016, T1083, T1059.004, T1053.003, T1070.004, T1562.001 eklentilerinin pre-check, execution ve idempotent cleanup testleri.
    - Test sonrası dosya sistemi taranarak hiçbir artık bırakılmadığının ampirik teyidi.

---

## 5. Başarı ve Kabul Kriterleri (Doğrulama Standartları)

`[GEMINI.md](file:///home/mehmet/Rric00/GEMINI.md)` kuralları gereğince Faz 5'in tamamlanmış sayılması için aşağıdaki kriterlerin ampirik olarak kanıtlanması zorunludur:


| Metrik / Alan                       | Hedef Değer                | Doğrulama Yöntemi                                                                              |
| ----------------------------------- | -------------------------- | ---------------------------------------------------------------------------------------------- |
| **Kapsam İhlali (Scope Violation)** | **%0.00 (Sıfır Tolerans)** | İmzalanmamış veya paket özeti tutmayan eklentilerin hem CP hem Runner'da reddi                 |
| **Kalıntısızlık (Zero Residue)**    | **%100 Başarı**            | Python çalıştırması sonrası hedef diskte sıfır `.pyc`, sıfır `/tmp` dosyası, sıfır zombi süreç |
| **Bellek Sızıntısı (Memory Leak)**  | **0 bayt (Kesin Sıfır)**   | Valgrind `--leak-check=full` çıktısında `definitely lost: 0`                                   |
| **Eklenti Temizlik Zorunluluğu**    | **%100 Enforced**          | `cleanup.mandatory: false` olan hiçbir manifestonun sisteme kabul edilmemesi                   |
| **Veritabanı Port Uyumu**           | **Kesinlikle 5099**        | PostgreSQL bağlantılarının istisnasız `5099` portunu kullanması                                |
| **Meşru Etki Raporlaması**          | **%100 Şeffaf Telemetri**  | Hedefte CPU/RAM sıçraması olduğunda durumun meşru kayıp olarak kanıta yazılması                |
| **Test Kapsamı (Python pytest)**    | **Tüm Eklentiler Geçer**   | 8 referans MITRE eklentisinin birim ve cleanup testlerinin %100 yeşil olması                   |


