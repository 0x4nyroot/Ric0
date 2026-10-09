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
│
├── control-plane/                  # Go Control Plane çekirdeği
│   ├── cmd/rico-server/            # Sunucu giriş noktası
│   ├── go.mod                      # Go modül tanımı (Go 1.22+)
│   └── internal/                   # FSM, gatekeeper, jobqueue, evidence, store paketleri
│
├── runner/                         # C11 Ephemeral Runner (Probe)
│   ├── include/ & src/             # Arena allocator, cleanup, wire protocol implementasyonu
│   ├── tests/                      # Birim ve taşma testleri
│   └── Makefile                    # Musl/GCC C11 derleme yapılandırması
│
├── plugins/                        # Doğrulama eklenti sistemi
│   ├── sdk/python/                 # Python SDK (ValidationResult, EvidenceArtifact)
│   ├── discovery/t1082/            # Örnek MITRE ATT&CK T1082 sistem keşif eklentisi
│   └── tests/                      # SDK yaşam döngüsü testleri
│
├── deployments/                    # Dağıtım ve altyapı
│   ├── docker/                     # PostgreSQL (Port 5099) docker-compose tanımı
│   └── migrations/                 # PostgreSQL DDL şeması (up/down SQL)
│
├── generator/                      # [Legacy v2] Payload derleyici ve builder aracı
├── include/ & src/                 # [Legacy v1/v2] Eski C2 çekirdek kaynak kodları
└── tests/                          # [Legacy v1/v2] C ve Python generator testleri
```

---

## 5. Kurulum, Derleme ve Test

### Gereksinimler

- **Go:** 1.22 veya üzeri
- **C Derleyici:** `gcc` (veya `musl-gcc`), `make`
- **Python:** 3.10 veya üzeri (ve `pytest`)
- **Docker & Compose:** Dağıtım ve veritabanı servisleri için (opsiyonel)

### Tüm Testlerin Koşturulması

Platformun tüm katmanları (Go paketleri, C runner, Python SDK ve legacy C testleri) tek bir make hedefi ile doğrulanır:

```bash
make test_all
```

Bu hedef sırasıyla şunları çalıştırır:
1. `test_modular`: Go Control Plane birim testleri (FSM, gatekeeper, rate limiter, ledger, store).
2. `test_runner`: C Ephemeral Runner arena, protocol ve anti-replay testleri (`-Wall -Wextra -Werror -pedantic`).
3. `test_plugins`: Python SDK ve örnek eklenti sözleşme testleri (`pytest plugins/tests`).
4. `test`: Legacy v1/v2 C birim ve stres testleri (IPC kuyruğu, session manager).

### Bireysel Modül Testleri

```bash
# Sadece Go Control Plane testleri
make test_control_plane

# Sadece C Ephemeral Runner testleri
make test_runner

# Sadece Python Eklenti SDK testleri
make test_plugins
```

---

## 6. Mühendislik Standartları ve Dürüstlük İlkeleri

Bu proje, [GEMINI.md](file:///home/mehmet/Rric00/GEMINI.md) belgesinde tanımlanan katı mühendislik prensiplerine tabidir:
- **Aşama Durumu:** Proje şu anda mimari dönüşüm ve refactor aşamasındadır (`refactor/production-readiness` dalı).
- **Metrik Kesinliği:** Tüm benchmark ve doğrulama metrikleri toplam işlem hacmine oranlanarak kesin hesaplanır; başarısızlıklar örtbas edilemez.
- **Veritabanı Port Kuralı:** Veritabanı yapılandırmalarında `5099` portu dışındaki portlar kesinlikle kabul edilmez.
- **Kalıntısızlık:** Test edilen sistemlerde geriye kalıcı yetki yükseltme veya servis bırakılması mimari olarak yasaklanmıştır.

---

## 7. Tarihsel v1/v2 Kod Tabanı Notu

Kök dizindeki `src/`, `include/` ve `generator/` dizinleri, projenin tarihsel C tabanlı ters kabuk prototipine (v1/v2) aittir. Bu kodlar geriye dönük uyumluluk ve referans amacıyla muhafaza edilmektedir; projenin üretim seviyesi geleceği `control-plane/`, `runner/`, `plugins/` ve `api/` dizinleri üzerinde inşa edilmektedir. Eski planlar için [SCOPE.md](file:///home/mehmet/Rric00/SCOPE.md) arşivine bakınız.

---

## 8. Yasal Uyarı

Bu yazılım yalnızca yetkili güvenlik testleri, akademik araştırmalar ve savunma kontrollerinin doğrulanması amacıyla geliştirilmektedir. Yazılımın üçüncü taraf sistemlere karşı yetkisiz kullanımı yasa dışıdır. Geliştiriciler yazılımın kötüye kullanımından sorumlu tutulamaz.
