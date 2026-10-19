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
│   ├── END_TO_END_ENCRYPTION_AND_INTEGRITY.md # Uçtan Uca Şifreleme (E2EE), 20B AAD & Attestation
│   ├── PHASE8_IMPLEMENTATION_PLAN.md         # Faz 8 Aktif Uygulama Planı (Wire v3 E2EE & AAD Mühürleme / 16 Commit)
│   └── [PHASE3..7]_IMPLEMENTATION_PLAN.md    # Tamamlanan Faz 3-7 Uygulama Planları Arşivi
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
│   │   │   ├── db.go               # PostgreSQL 5099 konteyner ve migrasyon yöneticisi
│   │   │   ├── evidence.go         # WORM kanıt teftiş ve imza doğrulayıcısı
│   │   │   └── scope.go            # Kapsam ve NIC eşleşme denetleyicisi
│   │   └── rico-server/
│   │       ├── main.go             # Control Plane binary giriş noktası
│   │       └── health.go           # /healthz ve profil uç noktaları
│   ├── internal/
│   │   ├── api/                    # REST ve gRPC API sunucuları
│   │   ├── orchestrator/           # Görev dağıtım ve durum yönetimi
│   │   ├── statemachine/           # FSM motoru ve geçiş kuralları
│   │   ├── scope/                  # Fail-closed CIDR, imza ve NIC denetimi
│   │   ├── jobqueue/               # Öncelikli kuyruk ve token bucket limiter
│   │   ├── evidence/               # Streaming Ingest, Attestation ve SHA-256 defteri
│   │   └── store/                  # pgxpool PostgreSQL (Port 5099) ve WORM S3 istemcisi
│   │       └── worm/               # MinIO/S3 Compliance Lock WORM istemcisi
│   └── pkg/
│       ├── proto/                  # Üretilmiş gRPC kodları
│       └── protocol/               # Wire Protocol v3 Go encoder/decoder (20B AAD)
│
├── runner/                         # C Ephemeral Runner (HAL Destekli Probe)
│   ├── Makefile                    # Fail-fast ve katı bellek bayrakları
│   ├── Makefile.win                # Windows MSVC derleme kuralı
│   ├── include/
│   │   ├── arena.h                 # Bounded memory arena tahsisatı
│   │   ├── crypto.h                # Minimal Ed25519 / ChaCha20-Poly1305
│   │   ├── executor.h              # Fork/execve izole yürütme kovanı
│   │   ├── protocol.h              # Wire Protocol v3 binary parser
│   │   ├── cleanup.h               # explicit_bzero ve güvenli çıkış
│   │   ├── attestation.h           # Ephemeral Ed25519 imza motoru
│   │   └── hal/                    # C11 Donanım Soyutlama Katmanı (HAL)
│   │       ├── rico_hal.h          # Ana HAL başlığı
│   │       ├── rico_hal_process.h  # Süreç yönetimi (memfd / Win32 Jobs)
│   │       ├── rico_hal_net.h      # Soket I/O ve non-blocking ağ
│   │       ├── rico_hal_memory.h   # Güvenli bellek sıfırlama
│   │       ├── rico_hal_time.h     # Monotonik zaman
│   │       └── rico_hal_interface.h# Yerel NIC IP sorgulama
│   └── src/
│       ├── main.c                  # Runner giriş noktası ve watchdog
│       ├── arena.c                 # Bellek havuzu implementasyonu
│       ├── crypto.c                # Gömülü bağımsız kriptografi
│       ├── network.c               # mTLS / TCP soket yönetimi
│       ├── protocol.c              # Paket ayrıştırma ve 20B AAD doğrulama
│       ├── executor.c              # Eklenti çalıştırma ve pipe yönlendirme
│       ├── cleanup.c               # İz silme ve bellek sıfırlama
│       ├── attestation.c           # Ephemeral Ed25519 imza üretimi
│       └── hal/                    # HAL Platform Gerçekleştirmeleri
│           ├── linux/              # memfd_create, getifaddrs, explicit_bzero
│           └── windows/            # Win32 Job Objects, Winsock2, SecureZeroMemory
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
│   ├── discovery/                  # Keşif Teknikleri (T1082)
│   ├── execution/                  # Yürütme Teknikleri (T1059)
│   ├── defense_evasion/            # Savunma Atlama Teknikleri (T1562)
│   ├── credential_access/          # Kimlik Bilgisi Erişimi (T1003.001, T1003.008, T1555)
│   ├── lateral_movement/           # Yanal Hareket (T1021.001 RDP, T1021.002 SMB)
│   ├── persistence/                # Kalıcılık Denetimi (T1543 Systemd, T1547 Registry)
│   └── c2_exfiltration/            # C2 & Veri Sızıntısı (T1071.004 DNS, T1048 ICMP)
│
├── deployments/                    # Dağıtım ve Altyapı Dosyaları
│   ├── docker/
│   │   ├── docker-compose.yml      # Postgres 5099 + MinIO WORM + CP ortamı
│   │   ├── Dockerfile.control_plane
│   │   └── Dockerfile.runner
│   └── migrations/                 # PostgreSQL Veritabanı Şemaları (Port 5099)
│       ├── 001_init_schema.up.sql
│       ├── 002_constraints_and_indexes.up.sql
│       ├── 003_ledger_enhancement.up.sql
│       ├── 004_plugins_catalog.up.sql
│       ├── 005_fix_artifact_sha_type.up.sql
│       ├── 006_worm_object_storage.up.sql
│       └── 007_scope_revocation.up.sql
│
├── scripts/                        # Otomasyon ve Doğrulama Betikleri
│   ├── physical_smoke_test.sh      # Faz 7 E2E duman testi
│   ├── valgrind_threshold_gate.py  # Katı Valgrind XML 0-sızıntı kapısı
│   └── phase8_acceptance_smoke_test.sh # Faz 8 kabul ve sertleştirme testi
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
