# 🎯 Rric00 (Rico) — Proje Kapsam Dokümanı (Scope v3)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Mimari Sürüm:** v3.0-Production-Readiness  
> **Tarih:** 2026-10-09  
> **Durum:** 🟢 Aktif Mimari ve Yol Haritası  
> **Önceki Sürüm:** Kök dizindeki [DEPRECATED SCOPE.md](file:///home/mehmet/Rric00/SCOPE.md) arşive kaldırılmıştır.  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. Giriş ve Proje Misyonu

**Rric00 (Rico)**, kurumların savunma katmanlarını (EDR, SIEM, SOC, Network IDS/IPS, WAF, DLP ve Micro-segmentation) gerçekçi saldırgan teknikleriyle test eden, ampirik ve adli kanıt toplayan, hedef sistemlerde sıfır kalıntı bırakan ve matematiksel kesinlikle rapor üreten **Kanıta Dayalı Güvenlik Doğrulama Platformu'dur (Evidence-Driven Security Validation Platform)**.

### Temel Hedefler
1. **Deterministik Doğrulama:** Bir güvenlik denetiminin (ör. LSASS bellek okuma girişimi, DNS tünelleme, yanal hareket) savunma araçları tarafından tespit edilip edilmediğini kesin log ve telemetri kanıtlarıyla doğrulamak.
2. **Kapsam Güvenliği (Fail-Closed Scope):** İmzalanmış ve kriptografik olarak yetkilendirilmiş ağ ve zaman sınırları (CIDR, domain, time window) dışına tek bir bayt dahi sızdırmamak.
3. **Sıfır Kalıntı (Zero Residual):** Test tamamlandığında veya hata durumunda hedef sistemde hiçbir proses, dosya, servis, kayıt anahtarı veya bellek izi bırakmamak.
4. **Modüler Genişletilebilirlik:** Yeni saldırı senaryolarını YAML manifestosu ve bağımsız Python doğrulama betikleriyle dakikalar içinde platforma entegre edebilmek.

---

## 2. Kapsam Sınırları (In-Scope vs. Out-of-Scope)

```mermaid
flowchart TB
    subgraph InScope ["✅ Dahil Olan Kapsam (In-Scope / Mimari Bileşenler)"]
        direction TB
        A1["Go Control Plane (Orchestrator, API, FSM)"]
        A2["C Ephemeral Runner (Saf C11, In-Memory, Musl-Static)"]
        A3["YAML Manifest + Python Sandbox Eklenti Motoru"]
        A4["PostgreSQL (Port 5099) & WORM Kanıt Defteri"]
        A5["Wire Protocol v3 (mTLS / ChaCha20-Poly1305)"]
        A6["Fail-Closed Kapsam Denetleyicisi (Scope Gatekeeper)"]
    end

    subgraph OutOfScope ["🛑 Kapsam Dışı ve Yasaklı Unsurlar (Out-of-Scope)"]
        direction TB
        B1["Kalıcı Arka Kapılar (Persistence / Services / Run Keys)"]
        B2["Çekirdek Seviyesi Rootkit veya Hooking Araçları"]
        B3["Kapsam Dışı IP/Ağlara Yönelik İzinsiz İşlemler"]
        B4["Geri Alınamayan / Yıkıcı İstismar Kodları"]
        B5["Gerçek Donanımsız Sahte 'Production-Grade' İddiaları"]
    end

    InScope -.->|"Sıkı Güvenlik Sınırı (Fail-Closed)"| OutOfScope
```

### Dahil Olan Bileşenler (In-Scope)
- **Go Control Plane:**
  - REST API ve gRPC arayüzleri.
  - Merkezi Sonlu Durum Makinesi (Finite State Machine - FSM).
  - Katı Kapsam Denetleyicisi (Scope Gatekeeper) ve Token İmzalama.
  - Öncelikli İş Kuyruğu (Priority Job Queue) ve Hız Sınırlayıcı (Token Bucket Rate Limiting).
  - Kanıt Toplama, Doğrulama ve Defter (Audit Ledger) Yönetimi.
- **C Ephemeral Runner:**
  - Saf C11 ile yazılmış, Linux x86_64 ve arm64 mimarilerinde çalışan, bağımlılıksız (musl-static uyumlu) hafif yürütücü.
  - Bellek içi (in-memory) çalışma ve görev tamamlandığında kendini sıfırlayıp sonlandırma (`explicit_bzero` + `exit`).
  - Görev imza doğrulaması ve yerel güvenlik kafesi (sandbox/restricted execution).
- **Eklenti ve Senaryo Motoru:**
  - YAML Tabanlı Tanımlama: MITRE ATT&CK eşleşmesi, yetki gereksinimleri, girdi şemaları, temizlik kuralları.
  - Python Yürütme Motoru: Korumalı çalışma ortamı, telemetri toplama, yapılandırılmış JSON kanıt çıktısı.
- **Veri ve Depolama Katmanı:**
  - PostgreSQL (Zorunlu Port: **5099**).
  - Kriptografik kanıt zinciri (SHA-256 hash chaining / WORM yaklaşımı).
- **Protokol:**
  - Wire Protocol v3: İkili çerçeveli, replay korumalı, oturum anahtarlı güvenli taşıma protokolü.

### Kapsam Dışı (Out-of-Scope)
- Hedef sistemde yeniden başlatma sonrası ayakta kalan (persistence) mekanizmalar (servis yükleme, cronjob oluşturma, registry run key ekleme vb.).
- Çekirdek (kernel) modülleri veya kök-kiti (rootkit) yerleştirme.
- Geri alınamayan (non-reversible) veya hedef sistemde veri kaybına yol açabilecek yıkıcı payload'lar.
- Kapsam onayı bulunmayan üçüncü taraf ağlara yönelik herhangi bir ağ trafiği.

---

## 3. Faz Bazlı Geliştirme Yol Haritası (Phased Roadmap)

```mermaid
gantt
    title Rric00 v3 Üretim Seviyesi Yol Haritası
    dateFormat  YYYY-MM-DD
    section Faz 1: Temel Mimari
    Modüler Dizin ve Go İskeleti        :done, 2026-10-09, 2026-10-16
    C Ephemeral Runner Çekirdeği        :done, 2026-10-10, 2026-10-11
    section Faz 2: Veri Katmanı
    PostgreSQL 5099 DDL & Migrations    :active, 2026-10-12, 2026-10-30
    Kriptografik Kanıt Defteri          :2026-10-26, 2026-11-06
    section Faz 3: Ağ & Protokol
    Wire Protocol v3 & mTLS/AEAD        :2026-11-02, 2026-11-16
    Replay & Framing Testleri           :2026-11-12, 2026-11-23
    section Faz 4: Orkestrasyon
    Go FSM & Scope Gatekeeper           :2026-11-19, 2026-12-04
    Job Queue & Rate Limiter            :2026-11-26, 2026-12-11
    section Faz 5: Eklenti Sistemi
    YAML Manifest Şeması                :2026-12-07, 2026-12-18
    Python Sandbox & SDK                :2026-12-14, 2026-12-28
    Örnek MITRE ATT&CK Eklentileri      :2026-12-21, 2027-01-08
    section Faz 6: Doğrulama & Sertleştirme
    Valgrind / ASan Bellek Denetimleri  :2027-01-04, 2027-01-18
    Uçtan Uca Entegrasyon & Stres Testi :2027-01-15, 2027-01-29
```

### Faz 1: Modüler İskelet ve Ephemeral Runner Temeli (Tamamlandı)
- Go Control Plane modüler paket iskeletinin (`cmd/`, `internal/`) kurulması. (Tamamlandı)
- C Ephemeral Runner temel bellek yönetiminin (arena allocator, `explicit_bzero`, `memfd_create` RAM yürütme kovanı) oluşturulması. (Tamamlandı)
- Paylaşılan Protobuf sözleşmelerinin ve Go kod üretiminin (`pkg/proto/v3`, `pkg/protocol`) hazırlanması. (Tamamlandı)


### Faz 2: Veritabanı ve Kriptografik Kanıt Modeli (Port 5099)
- PostgreSQL Docker ve bağlantı havuzu konfigürasyonunun `5099` portunda ayağa kaldırılması.
- DDL tablolarının (Workspaces, Scopes, Targets, Campaigns, Validations, EvidenceArtifacts, AuditLedger) oluşturulması.
- SHA-256 hash zinciri ile kurcalanamaz (tamper-evident) denetim defteri mekanizmasının kodlanması.

### Faz 3: Wire Protocol v3 ve Güvenli Taşıma Katmanı
- İkili çerçeve ayrıştırıcı (binary frame parser) ve doğrulayıcılarının yazılması.
- Ed25519 el sıkışması ve ChaCha20-Poly1305 simetrik şifreleme motorunun Go ve C tarafında eşleştirilmesi.
- Kayar pencereli anti-replay ve zaman damgası doğrulaması.

### Faz 4: Orkestrasyon, Kapsam Denetimi ve Sonlu Durum Makinesi
- Fail-Closed Scope Gatekeeper implementasyonu (CIDR, IP, Regex, Time-Window denetimi).
- Görev yaşam döngüsü FSM'si (`PENDING` -> `SCOPE_VERIFIED` -> `DISPATCHED` -> `RUNNING` -> `EVIDENCE_COLLECTED` -> `CLEANED_UP` -> `COMPLETED`).
- Token Bucket algoritmasıyla hedef başına hız sınırlama.

### Faz 5: YAML + Python Eklenti Motoru
- YAML manifest JSON şema doğrulayıcısının hazırlanması.
- Python SDK (`rico.validation`) temel sınıflarının ve sandboxed execution ortamının geliştirilmesi.
- Temel MITRE ATT&CK test senaryolarının (Discovery, Execution, Defense Evasion kontrolleri) kodlanması.

### Faz 6: Üretim Seviyesi Doğrulama, Bellek Güvenliği ve CI/CD
- Valgrind ve AddressSanitizer ile sıfır sızıntı doğrulamasının yapılması.
- İzole ağ ortamlarında (Docker + Linux netns) eşzamanlı yük ve hata enjeksiyonu testleri.
- Otomatik CI/CD test pipeline'ının tamamlanması.

### Faz 7: Mimari Ayrım (v2/v3), Birleşik DevEx (CLI) ve Fiziksel Üretim Entegrasyonu
- Tarihsel v1/v2 C2 kod tabanının ve testlerinin `legacy/v2/` altına izole edilmesi; kök dizinin saf v3 mimarisine kavuşturulması.
- PostgreSQL 5099 `CHAR(64)` blank-padding bug'ının `VARCHAR(64)` ve `strings.TrimSpace` ile giderilmesi; canlı veritabanında Genesis ve WORM defter açılış testlerinin doğrulanması.
- Birleşik Go Operatör CLI aracının (`cmd/rico`) geliştirilmesi (`rico server`, `rico runner`, `rico test run`, `rico db`, `rico plugin`).
- Zero-DB Local Dev modunun (`--dev` / in-memory WORM ledger) geliştirilerek veritabanı olmadan anında çalışabilme yeteneğinin kazandırılması.
- GitHub Actions CI/CD iş akışının saf v3 ve canlı PostgreSQL 5099 matrixine yükseltilmesi.

---

## 4. Ölçülebilir Başarı Kriterleri ve KPI'lar

[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) dürüstlük prensiplerine uygun olarak başarı kriterleri matematiksel ve somuttur:

| Metrik | Hedef Değer | Doğrulama Yöntemi |
| :--- | :--- | :--- |
| **Kapsam İhlali (Scope Violation)** | **%0.00 (Sıfır Tolerans)** | Kapsam dışı IP/CIDR/Domain isteklerinin derhal reddedilmesi testi |
| **Bellek Sızıntısı (Memory Leak)** | **0 bayt (Kesin Sıfır)** | Valgrind `--leak-check=full` ve LLVM AddressSanitizer testleri |
| **Kalıntı Bırakmama (Zero Residue)** | **%100 Başarı** | Test sonrası hedef dosya sistemi ve süreç tablosunun tam diff denetimi |
| **Kanıt Doğruluk Derecesi (Evidence Fidelity)** | **%100 Kriptografik İmza** | Tüm kanıt artifact'larının SHA-256 hash'lerinin defterde doğrulanması |
| **Veritabanı Port Uyumu** | **Kesinlikle 5099** | Kod, konfigürasyon ve Docker port taramalarında 5099 dışı port bulunmaması |
| **Görev Başına Ek Yük (Overhead)** | **< 15 ms (Runner Başlatma)** | In-memory runner'ın yüklenme ve işe başlama süresinin mikrosaniye profili |

---

## 5. Mühendislik Çözüm Özeti

Bu kapsam belgesi, Rric00'nun geleceğini modern güvenlik operasyonları ve kırmızı takım doğrulamaları için endüstri standardı bir platform olarak konumlandırmaktadır. Proje artık rastgele komut çalıştıran bir ters kabuk değil; her adımı denetlenebilen, kanıtı adli seviyede sunabilen, kurumsal risk oluşturmayan sağlam bir mühendislik ürünüdür.
