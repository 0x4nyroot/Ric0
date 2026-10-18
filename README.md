<p align="center">
  <img src="assets/banner.png" alt="Rric00" width="220" />
</p>

# Rric00 (Rico) — Evidence-Driven Security Validation Platform

> **Mimari Sürüm:** v3.0-Production-Readiness  
> **Dal (Branch):** `refactor/production-readiness`  
> **Mühendislik & Dürüstlük İlkeleri:** [GEMINI.md](file:///home/mehmet/Rric00/GEMINI.md)  
> **Mimari Şartnameler:** [plan/](file:///home/mehmet/Rric00/plan/) | [plan/SCOPE.md](file:///home/mehmet/Rric00/plan/SCOPE.md)

---

## 1. Proje Genel Bakışı

Rric00 (Rico), kurumsal savunma kontrollerinin (EDR, SIEM, WAF, DLP ve ağ segmentasyonu) gerçek saldırı tekniklerine karşı etkinliğini ampirik, deterministik ve kalıntısız testlerle denetleyen bir **Kanıta Dayalı Güvenlik Doğrulama Platformu (Evidence-Driven Security Validation Platform)** altyapısıdır.

Geleneksel Command and Control (C2) botnet veya exploit çerçevelerinden farklı olarak Rico; sistemlere yetkisiz kalıcı erişim sağlamak için değil, güvenlik testlerini planlanabilir, doğrulanabilir, denetlenebilir ve tekrarlanabilir kılmak için tasarlanmıştır.

### Temel Mühendislik İlkeleri

- **Evidence-First:** Her doğrulama işlemi kriptografik olarak imzalanmış kanıt kovanı (evidence envelope) ve SHA-256 zincirli WORM defteri üretir.
- **Fail-Closed Kapsam:** Yetkilendirilmemiş IP, CIDR veya zaman penceresine yönelik hiçbir işlem çalıştırılamaz; sistem belirsizlik anında işlemi derhal durdurur.
- **Zero-Residue (Sıfır Kalıntı):** Hedef sistemde çalışan çalıştırıcı (runner) geçicidir (ephemeral); test tamamlandığında veya beklenmeyen sinyal alındığında belleği sıfırlayıp tüm süreçleri sonlandırarak temiz biçimde çıkar.
- **Deterministik İş Akışları:** Test senaryoları girdi, önkoşul, yürütme ve doğrulama aşamalarını birbirinden ayıran açık durum makineleri (FSM) ile yönetilir.

---

## 2. Sistem Mimarisi

Rico, üç temel katmandan oluşan dağıtık ve modüler bir mimariye sahiptir:

```mermaid
flowchart LR
    subgraph CP ["Control Plane (Go)"]
        API["API Gateway / CLI"]
        Scope["Scope Gatekeeper"]
        FSM["Validation FSM"]
        Ledger["WORM Evidence Ledger"]
    end

    subgraph Storage ["Storage Layer"]
        DB[("PostgreSQL\nPort 5099")]
    end

    subgraph Target ["Target Host"]
        Runner["Ephemeral Runner (C)"]
        Plugin["Validation Plugin (Python)"]
        Defenses["Security Controls\n(EDR / SIEM / WAF)"]
    end

    API --> Scope --> FSM --> Ledger
    Ledger <--> DB
    FSM <-- "Wire Protocol v3\n(mTLS / AEAD)" --> Runner
    Runner --> Plugin --> Defenses
    Plugin -- "Evidence Artifacts" --> Runner
```

### Katman Sorumlulukları

| Bileşen | Teknoloji | Temel Görevi |
| :--- | :--- | :--- |
| **Control Plane** | Go 1.22+ | Test orkestrasyonu, FSM durum yönetimi, fail-closed kapsam bekçisi, gRPC/REST API, token-bucket alt ağ hız sınırlayıcısı. |
| **Ephemeral Runner** | C11 (musl-static) | Hedef host üzerinde in-memory/in-situ çalışan, sıfır harici kütüphane bağımlılığına sahip, arena allocator ve watchdog ile korunan geçici probe. |
| **Validation Plugins** | YAML + Python | MITRE ATT&CK tekniklerine eşleşen deklaratif manifestolar ve kısıtlı yürütme ortamında çalışan standartlaştırılmış doğrulama motoru. |
| **Data & Evidence** | PostgreSQL (Port 5099) | Durum kalıcılığı, WORM (Write Once, Read Many) SHA-256 blokzincir kanıt defteri ve denetim kayıtları. |

---

## 3. Temel Mimari Bileşenler

### 3.1. Control Plane (Go)
Orkestrasyon merkezi, testlerin deterministik bir durum makinesi üzerinden akmasını sağlar:
- **Doğrulama Durum Makinesi:** `PENDING` -> `SCOPE_VALIDATING` -> `QUEUED` -> `DISPATCHED` -> `RUNNING` -> `EVIDENCE_COLLECTED` -> `CLEANUP_ORDERED` -> `COMPLETED` geçiş kurallarını işletir. Temizlik adımı doğrulanmadan hiçbir test tamamlanamaz.
- **Scope Gatekeeper:** İzin verilen CIDR bloklarını, kara listeye alınmış hassas host'ları ve yürütme zaman pencerelerini işlem öncesinde doğrular.
- **Alt Ağ Hız Sınırlayıcı:** IPv4 (/24) ve IPv6 (/64) bazında token-bucket algoritması ile hedef altyapıların aşırı yüklenmesini önler.
- **Veritabanı Entegrasyonu:** PostgreSQL bağlantıları proje kuralı gereği kesinlikle **Port 5099** üzerinden kurulur.

### 3.2. Ephemeral Runner (C)
Hedef üzerinde çalışan ajan, geleneksel bir kalıcı arka kapı değil, denetim koşucusudur:
- **Sıfır Bağımlılık:** Statik derleme ile harici runtime (glibc, Python, OpenSSL) aramaksızın POSIX/Win32 sistem çağrılarıyla çalışır.
- **Bellek Arenası:** Bounded Memory Arena Allocator ile dinamik bellek parçalanması ve sızıntısı önlenir; tamsayı taşmalarına karşı korunur.
- **Watchdog & Güvenli Temizlik:** Beklenmeyen `SIGINT`/`SIGTERM` durumunda alt süreçleri (`kill(-pid, SIGKILL)`) imha eder ve bellek alanlarını `explicit_bzero` ile sıfırlar.
- **Wire Protocol v3:** ChaCha20-Poly1305 AEAD şifreleme, RFC 8439 deterministik nonce türetimi ve RFC 6479 kayar pencereli anti-replay mekanizması ile iletişim kurar.

### 3.3. Eklenti Sözleşmesi (YAML + Python)
Doğrulama senaryoları platform çekirdeğinden bağımsız olarak geliştirilir:
- **YAML Manifest:** Görevin MITRE ATT&CK ID'si, yetki seviyesi, zaman aşımı ve temizleme adımları deklaratif olarak tanımlanır.
- **Python SDK (`rico_validation_sdk`):** `pre_check()`, `execute()`, `gather_evidence()` ve `cleanup()` adımlarını içeren, hata durumunda dahi tek tip `ValidationResult` JSON şeması üreten sözleşme tabanlı yapı.

---

## 4. Dizin Yapısı

Proje, Tek Sorumluluk İlkesi (SRP) doğrultusunda modüler hale getirilmiştir:

```
Rric00/
├── GEMINI.md                       # Bağlayıcı mühendislik ve benchmark dürüstlük kuralları
├── README.md                       # Platform genel tanıtım ve mimari özeti
├── SCOPE.md                        # [DEPRECATED] Tarihsel v1/v2 kapsam arşivi
├── Makefile                        # Çok dilli (Go, C, Python) orkestrasyon ve test hedefleri
│
├── plan/                           # Modüler mimari şartnameler ve mühendislik planları
│   ├── README.md                   # Master mimari blueprint ve bileşen indeksi
│   ├── SCOPE.md                    # v3 Üretim seviyesi kapsam ve 6 fazlı yol haritası
│   ├── ARCHITECTURE.md             # C4 model diyagramları, ağ topolojisi ve sequence flow
│   ├── CONTROL_PLANE.md            # Go Control Plane, FSM, orchestrator mimarisi
│   ├── EPHEMERAL_RUNNER.md         # C Ephemeral Runner, arena allocator, watchdog
│   ├── PLUGIN_SPECIFICATION.md     # YAML manifest şeması ve Python SDK sözleşmesi
│   ├── WIRE_PROTOCOL.md            # Wire Protocol v3 ikili çerçeve ve AEAD taşıma
│   ├── THREAT_MODEL.md             # STRIDE tehdit analizi ve fail-closed güvenlik sınırları
│   ├── STORAGE_AND_EVIDENCE.md     # PostgreSQL 5099 DDL tabloları ve WORM kanıt defteri
│   ├── TESTING_AND_VERIFICATION.md # Çok katmanlı test piramidi ve netns izolasyon planı
│   └── DIRECTORY_STRUCTURE.md      # Dizin hiyerarşisi ve sorumluluk matrisi
│
├── api/                            # Protokol ve API sözleşmeleri
│   ├── proto/v3/                   # Protobuf v3 tanımları (orchestrator, evidence)
│   └── openapi/                    # OpenAPI 3.0 REST spesifikasyonu
├── bin/                            # Derlenmiş üretim ikilileri (rico, rico-server, rico-runner)
├── control-plane/                  # Go Control Plane çekirdeği ve CLI
│   ├── cmd/rico/                   # Birleşik operatör CLI aracı (rico)
│   ├── cmd/rico-server/            # Control Plane sunucu giriş noktası
│   ├── go.mod                      # Go modül tanımı (Go 1.23+)
│   ├── internal/                   # FSM, gatekeeper, jobqueue, evidence, store paketleri
│   └── tests/e2e/                  # Zero-DB ve Canlı PostgreSQL 5099 E2E testleri
│
├── runner/                         # C11 Ephemeral Runner (Probe)
│   ├── include/ & src/             # Arena allocator, cleanup, wire protocol implementasyonu
│   ├── tests/                      # Birim ve taşma testleri
│   └── Makefile                    # Musl/GCC C11 derleme yapılandırması
│
├── plugins/                        # Doğrulama eklenti sistemi
│   ├── sdk/python/                 # Python SDK (ValidationResult, EvidenceArtifact)
│   ├── discovery/                  # MITRE ATT&CK keşif eklentileri (T1082, T1016, T1057, T1083)
│   ├── execution/                  # Yürütme eklentileri (T1053, T1059)
│   ├── defense_evasion/            # Savunma atlatma eklentileri (T1562, T1070)
│   └── tests/                      # SDK yaşam döngüsü testleri
│
├── deployments/                    # Dağıtım ve altyapı
│   ├── docker/                     # PostgreSQL (Port 5099) docker-compose tanımı
│   └── migrations/                 # PostgreSQL DDL şeması (up/down SQL göçleri 1-5)
│
├── legacy/v2/                      # Tarihsel v1/v2 C2 kodları ve testleri arşivi
└── tests/                          # Platform düzeyinde entegrasyon ve güvenlik testleri
```

---

## 5. Kurulum, Derleme ve Hızlı Başlangıç (DevEx)

### Gereksinimler

- **Go:** 1.23 veya üzeri
- **C Derleyici:** `gcc` (veya `musl-gcc`), `make`
- **Python:** 3.10 veya üzeri (ve `pytest`)
- **Docker:** PostgreSQL Port 5099 için (opsiyonel, `--dev` modunda DB gerekmez)

### Tek Komutla Derleme

```bash
make all
```
Bu komut `bin/` dizini altında üç temel ikiliyi derler:
- `bin/rico`: Birleşik operatör ve doğrulama yönetim CLI aracı
- `bin/rico-server`: Go Control Plane merkezi orkestratörü
- `bin/rico-runner`: C Ephemeral Runner güvenlik probu

### Hızlı Başlangıç Senaryoları

```bash
# 1. Hızlı Yerel Test (Zero-DB In-Memory Modu):
# Veritabanı kurmadan Control Plane'i anında bellekte başlatır:
./bin/rico server start --dev

# 2. Üretim Modu (PostgreSQL Port 5099):
# PostgreSQL 16 konteynerini başlatır ve göçleri uygular:
./bin/rico db up
./bin/rico db migrate
./bin/rico server start

# 3. Tek Komutla MITRE Eklentisi Doğrulama:
# PYTHONPATH veya karmaşık parametreler girmeden eklentiyi çalıştırır:
./bin/rico test run --plugin t1082

# 4. Ephemeral Runner Doğrulaması:
./bin/rico runner test
./bin/rico runner start --server 127.0.0.1 --port 8443

# 5. Eklenti Kataloğu İnceleme & Şema Denetimi:
./bin/rico plugin list
./bin/rico plugin validate plugins/discovery/t1082_system_info/plugin.yaml
```

### Tüm Testlerin Koşturulması

```bash
make test
```

---

## 6. Mühendislik Standartları ve Dürüstlük İlkeleri

Bu proje, [GEMINI.md](file:///home/mehmet/Rric00/GEMINI.md) belgesinde tanımlanan katı mühendislik prensiplerine tabidir:
- **Aşama Durumu:** Faz 7 — Mimari Ayrım ve Birleşik DevEx Entegrasyonu tamamlanmıştır.
- **Metrik Kesinliği:** Tüm benchmark ve doğrulama metrikleri toplam işlem hacmine oranlanarak kesin hesaplanır; başarısızlıklar örtbas edilemez.
- **Veritabanı Port Kuralı:** Veritabanı yapılandırmalarında `5099` portu dışındaki portlar kesinlikle kabul edilmez.
- **Kalıntısızlık:** Test edilen sistemlerde geriye kalıcı yetki yükseltme veya servis bırakılması mimari olarak yasaklanmıştır (`explicit_bzero` + idempotent cleanup).

---

## 7. Tarihsel v1/v2 Kod Tabanı Notu

Eski C2 botnet prototipine ait kaynak kodlar ve testler `legacy/v2/` dizini altına tamamen izole edilmiştir. Kök dizin sadece saf v3 doğrulama platformuna aittir. Geriye dönük incelemeler için `legacy/v2/` dizinine bakınız.

---

## 8. Yasal Uyarı

Bu yazılım yalnızca yetkili güvenlik testleri, akademik araştırmalar ve savunma kontrollerinin doğrulanması amacıyla geliştirilmektedir. Yazılımın üçüncü taraf sistemlere karşı yetkisiz kullanımı yasa dışıdır. Geliştiriciler yazılımın kötüye kullanımından sorumlu tutulamaz.
