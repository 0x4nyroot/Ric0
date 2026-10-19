# 📁 Rric00 (Rico) — Modüler Kod Tabanı Dizin ve Dosya Mimarisi (Directory Layout)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Hedef Mimari:** Modüler, Tek Sorumluluk İlkesi (SRP), Go + C + Python + SQL  
> **Dürüstlük ve Mühendislik Kuralları:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. Hedef Kod Tabanı Hiyerarşisi (Target Repository Tree)

Rric00'nun refactor sonrası modüler üretim yapısı aşağıda detaylandırılmıştır:

```
Rric00/
├── GEMINI.md                       # Dürüstlük, benchmark ve port 5099 kuralları
├── README.md                       # Platform genel tanıtımı ve hızlı başlangıç
├── SCOPE.md                        # [DEPRECATED] Tarihsel v1/v2 kapsam arşivi
├── Makefile                        # Çoklu dil (Go, C, Python) orkestrasyonu
│
├── plan/                           # Modüler Mimari ve Mühendislik Planları
│   ├── README.md                   # Master Mimari Blueprint ve Rehber
│   ├── SCOPE.md                    # Yeni Üretim Seviyesi Kapsam ve Yol Haritası
│   ├── ARCHITECTURE.md             # C4 Sistem Mimarisi ve Uçtan Uca Akış
│   ├── CONTROL_PLANE.md            # Go Control Plane, FSM, Orchestrator
│   ├── EPHEMERAL_RUNNER.md         # C Ephemeral Runner, Arena Allocator, Cleanup
│   ├── PLUGIN_SPECIFICATION.md     # YAML Manifest + Python SDK Sözleşmesi
│   ├── WIRE_PROTOCOL.md            # Wire Protocol v3 İkili Çerçeve ve Kripto
│   ├── THREAT_MODEL.md             # STRIDE Tehdit Modeli ve Scope Gatekeeper
│   ├── STORAGE_AND_EVIDENCE.md     # PostgreSQL 5099 DDL ve Kanıt Defteri
│   ├── TESTING_AND_VERIFICATION.md # Çok Katmanlı Test ve Valgrind/ASan Stratejisi
│   ├── DIRECTORY_STRUCTURE.md      # Bu dosya: Dizin ve Dosya Organizasyonu
│   ├── ENTERPRISE_WORM_OBJECT_STORAGE.md     # WORM Nesne Depolama & DB BLOB Ayrıştırma
│   ├── FAIL_CLOSED_SCOPE_SPECIFICATION.md    # Fail-Closed Kapsam Motoru & Port 5099 Güvencesi
│   ├── CROSS_PLATFORM_RUNNER_HAL.md          # Çapraz Platform Ephemeral Runner HAL (Linux musl & Windows)
│   ├── MEMORY_SAFETY_AND_ASAN_PIPELINE.md    # Valgrind XML Eşik Kapısı & ASan/UBSan Pipeline
│   ├── EXTENDED_MITRE_ATTACK_MATRIX.md       # Genişletilmiş MITRE ATT&CK Matrisi & Rollback Probları
│   └── END_TO_END_ENCRYPTION_AND_INTEGRITY.md # Uçtan Uca Şifreleme (E2EE), 20B AAD & Attestation
│
├── api/                            # Paylaşılan Arayüz ve Şema Tanımları
│   ├── proto/
│   │   └── v3/
│   │       ├── orchestrator.proto  # Control Plane <-> Runner gRPC sözleşmesi
│   │       └── evidence.proto      # Kanıt veri yapıları
│   └── openapi/
│       └── rico_v3.yaml            # REST API OpenAPI 3.0 spesifikasyonu
│
├── bin/                            # Derlenmiş platform ikilileri (rico, rico-server, rico-runner)
│
├── control-plane/                  # Go Control Plane (Orchestrator & State Machine)
│   ├── go.mod
│   ├── go.sum
│   ├── cmd/
│   │   ├── rico/                   # Birleşik operatör CLI aracı
│   │   │   ├── main.go             # Komut sevk edici
│   │   │   ├── root.go             # Global afiş, yardım ve dizin bulucu
│   │   │   ├── server.go           # Sunucu başlatma sarmalayıcısı
│   │   │   ├── runner.go           # C Ephemeral Runner prob yöneticisi
│   │   │   ├── test.go             # Tek satır eklenti yürütücüsü
│   │   │   ├── plugin.go           # Eklenti kataloğu ve manifest denetleyicisi
│   │   │   └── db.go               # PostgreSQL 5099 konteyner ve migrasyon yöneticisi
│   │   └── rico-server/
│   │       ├── main.go             # Control Plane binary giriş noktası
│   │       └── health.go           # /healthz ve profil uç noktaları
│   ├── internal/
│   │   ├── api/                    # REST ve gRPC API sunucuları
│   │   ├── orchestrator/           # Görev dağıtım ve durum yönetimi
│   │   ├── statemachine/           # FSM motoru ve geçiş kuralları
│   │   ├── scope/                  # Fail-closed CIDR ve imza denetimi
│   │   ├── jobqueue/               # Öncelikli kuyruk ve token bucket limiter
│   │   ├── evidence/               # Kanıt ayrıştırma ve SHA-256 defter motoru
│   │   └── store/                  # pgxpool PostgreSQL bağlantısı (Port 5099)
│   └── pkg/
│       ├── proto/                  # Üretilmiş gRPC kodları
│       └── protocol/               # Wire Protocol v3 Go encoder/decoder
│
├── runner/                         # C Ephemeral Runner (Probe)
│   ├── Makefile                    # Musl-static derleyici bayrakları
│   ├── include/
│   │   ├── arena.h                 # Bounded memory arena tahsisatı
│   │   ├── crypto.h                # Minimal Ed25519 / ChaCha20-Poly1305
│   │   ├── executor.h              # Fork/execve izole yürütme kovanı
│   │   ├── protocol.h              # Wire Protocol v3 binary parser
│   │   └── cleanup.h               # explicit_bzero ve güvenli çıkış
│   └── src/
│       ├── main.c                  # Runner giriş noktası ve watchdog
│       ├── arena.c                 # Bellek havuzu implementasyonu
│       ├── crypto.c                # Gömülü bağımsız kriptografi
│       ├── network.c               # mTLS / TCP soket yönetimi
│       ├── protocol.c              # Paket ayrıştırma ve CRC/Tag doğrulama
│       ├── executor.c              # Eklenti çalıştırma ve pipe yönlendirme
│       └── cleanup.c               # İz silme ve bellek sıfırlama
│
├── plugins/                        # Doğrulama Eklentileri (YAML + Python)
│   ├── sdk/
│   │   └── python/
│   │       ├── pyproject.toml
│   │       └── rico_validation_sdk/
│   │           ├── __init__.py
│   │           ├── base.py         # SecurityValidationPlugin temel sınıfı
│   │           ├── evidence.py     # Kanıt toplama yardımcıları
│   │           └── sandbox.py      # Güvenli yürütme kısıtlayıcıları
│   ├── discovery/
│   │   └── t1082_system_info/
│   │       ├── plugin.yaml         # MITRE T1082 Manifestosu
│   │       └── plugin.py           # Yürütme ve kanıt toplama kodu
│   ├── execution/
│   │   └── t1059_004_unix_shell/
│   │       ├── plugin.yaml         # MITRE T1059.004 Manifestosu
│   │       └── plugin.py
│   └── defense_evasion/
│       └── t1562_001_impair_defenses/
│           ├── plugin.yaml         # MITRE T1562.001 Manifestosu
│           └── plugin.py
│
├── deployments/                    # Dağıtım ve Altyapı Dosyaları
│   ├── docker/
│   │   ├── docker-compose.yml      # Postgres 5099 + Control Plane ortamı
│   │   ├── Dockerfile.control_plane
│   │   └── Dockerfile.runner
│   └── migrations/                 # PostgreSQL Veritabanı Şemaları
│       ├── 001_init_schema.up.sql  # Port 5099 uyumlu DDL tabloları
│       └── 001_init_schema.down.sql
│
├── legacy/v2/                      # Tarihsel v1/v2 C2 ve test arşivi
│   ├── src/ & include/             # Eski C2 kaynak kodları
│   ├── generator/                  # Obfuscator ve payload derleyicisi
│   └── tests/                      # Tarihsel C birim testleri
│
└── tests/                          # Test ve Doğrulama Ortamı
    ├── e2e/                        # Physical ve Zero-DB E2E entegrasyon testleri
    ├── integration/                # Netns ve Docker entegrasyon testleri
    ├── fuzz/                       # Protocol v3 ikili fuzzer testleri
    └── security/                   # THREAT_MODEL saldırı yüzeyi testleri
```

---

## 2. Modüler Sorumluluk Matrisi (Separation of Concerns)

| Dizin | Sorumluluk | Bağımlılık Politikası |
| :--- | :--- | :--- |
| `api/` | Dil bağımsız sözleşmeler (gRPC / OpenAPI) | Sıfır iç bağımlılık |
| `control-plane/` | Durum yönetimi, kapsam doğrulaması, PostgreSQL 5099 bağlantısı | Saf Go (1.23+), C koduna bağımlılığı yoktur |
| `runner/` | Hedef sistemde çalışan geçici (ephemeral) probe | Saf C (C11), harici libc / so bağımlılığı yoktur (`musl -static`) |
| `plugins/` | MITRE ATT&CK doğrulama teknikleri | Standart Python 3.12 ve yerel SDK |
| `deployments/` | Konteyner ve PostgreSQL 5099 altyapısı | Docker Compose v2 |
| `tests/` | Valgrind, netns, fuzzing ve yarış koşulu testleri | Bağımsız test araçları |

---

## 3. Eski Monolitik Kod Tabanından Geçiş Stratejisi

Mevcut repodaki dosyaların yeni yapıya taşınma stratejisi:
- `src/server/` ve `src/main_server.c` -> `control-plane/` dizininde Go diliyle yeniden yazılacak (Faz 1-4).
- `src/client/` ve `src/main_client.c` -> `runner/` dizininde C Ephemeral Runner yapısına dönüştürülecek.
- `generator/` -> Gelecekteki dinamik Runner binary derleyicisi için `runner/builder/` veya `tools/` altına entegre edilecek.
- `include/protocol.h` -> `api/proto/` ve `runner/include/protocol.h` olarak v3 spesifikasyonuna yükseltilecek.
- `docker/docker-compose.yml` -> `deployments/docker/` altına taşınacak ve PostgreSQL servisi kesinlikle `5099` portuna bağlanacak.
