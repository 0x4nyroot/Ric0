# 🧭 Rric00 (Rico) — Architecture & Production-Readiness Master Blueprint

> **Platform:** Evidence-Driven Security Validation Platform (Kanıta Dayalı Güvenlik Doğrulama Platformu)  
> **Status:** Production-Readiness Refactor & Engineering Transformation  
> **Branch:** `refactor/production-readiness`  
> **Compliance & Engineering Rules:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. Executive Summary & Paradigm Shift

Rric00 (Rico), geleneksel monolitik C tabanlı bir Ters Kabuk / C2 (Command & Control) PoC çerçevesinden, kurumsal standartlarda **"Evidence-Driven Security Validation Platform" (Kanıta Dayalı Güvenlik Doğrulama Platformu)** mimarisine dönüştürülmektedir.

### Mimari Dönüşüm Karşılaştırması

| Boyut | Eski Yapı (Legacy v1/v2) | Yeni Mimari (v3 Production-Ready) |
| :--- | :--- | :--- |
| **Rol & Amaç** | Ters kabuk yönetimi, C2 komut icrası | Kurumsal güvenlik kontrollerini (EDR, SIEM, WAF, DLP) test eden, kanıt üreten doğrulama platformu |
| **Control Plane** | C ile yazılmış monolitik TCP listener (`src/server/`) | **Go** tabanlı; modüler, yüksek eşzamanlılıklı (goroutines), FSM orkestratör, gRPC/REST API |
| **Agent / Probe** | Kalıcı (persistent) bağlantı bekleyen C istemcisi | **C Ephemeral Runner**; in-memory/in-situ, sıfır harici bağımlılık, görev bitiminde kendini sıfırlayıp yok eden geçici probe |
| **Eklenti Sistemi** | C koduna gömülü hardcoded komutlar | **YAML Manifest** (şema, yetki, MITRE ATT&CK) + **Python Execution** (kapsamlı doğrulama ve kanıt toplama mantığı) |
| **Veritabanı & Durum** | Bellek içi dizi (in-memory struct dizisi) | **PostgreSQL (Port: 5099)**; ACID garantili, kriptografik kanıt zincirli (audit ledger) ilişkisel veri modeli |
| **Kapsam Güvenliği** | Yok (bağlanan her makinede tam komut icrası) | **Fail-Closed Scope Gatekeeper**; imzalı yetki tokenları, CIDR/zaman penceresi ve katı sınır denetimi |
| **Protokol & Kripto** | Özel paket (`0xGH`) + AES-CBC (Pre-shared key) | **Wire Protocol v3**; mTLS 1.3 / ChaCha20-Poly1305 + Ed25519 / X25519, replay pencereli, TLV çerçeveleme |
| **Kalıntı Politikası** | Hedefte süreç ve soket açık kalır | **Zero-Residue Policy**; bellek silme (`explicit_bzero`), sıfır disk izi, zorunlu idempotent cleanup |

---

## 2. Modüler Dokümantasyon İndeksi (`plan/`)

Aşağıda, sistemin tüm katmanlarını bilgisayar, ağ ve red team mühendisliği derinliğinde ele alan modüler dokümantasyon planı yer almaktadır:

```
plan/
├── README.md                   # Bu dosya: Master Mimari ve Dizin Haritası
├── SCOPE.md                    # Yeni Kapsam Dokümanı, Fazlar, Kabul Kriterleri (Eski kök SCOPE.md yerine)
├── ARCHITECTURE.md             # Genel Sistem Mimarisi, C4 Şemaları, Ağ Topolojisi, Uçtan Uca Akış
├── CONTROL_PLANE.md            # Go Control Plane: Paket yapısı, FSM, Orchestrator, Job Queue, API
├── EPHEMERAL_RUNNER.md         # C Ephemeral Runner: Sıfır bağımlılık, bellek güvenliği, yaşam döngüsü, cleanup
├── PLUGIN_SPECIFICATION.md     # Eklenti Sözleşmesi: YAML Manifest Şeması + Python Execution SDK
├── WIRE_PROTOCOL.md            # Wire Protocol v3: İkili çerçeve düzeni, el sıkışma, AEAD, anti-replay
├── THREAT_MODEL.md             # Tehdit Modeli: STRIDE analizi, Scope Enforcement, Fail-closed prensipleri
├── STORAGE_AND_EVIDENCE.md     # PostgreSQL (Port 5099) Şeması, DDL, Kriptografik Kanıt Zinciri
├── TESTING_AND_VERIFICATION.md # Çok Katmanlı Test Stratejisi: Birim, Entegrasyon, Valgrind/ASan, Fuzzing
└── DIRECTORY_STRUCTURE.md      # Hedef Kod Tabanı Modüler Dizin ve Dosya Hiyerarşisi
```

### Hızlı Erişim Bağlantıları

1. 🎯 [**`plan/SCOPE.md`**](file:///home/mehmet/Rric00/plan/SCOPE.md): Yeni nesil güvenlik doğrulama kapsamı, faz yol haritası ve ölçülebilir başarı hedefleri.
2. 🏛️ [**`plan/ARCHITECTURE.md`**](file:///home/mehmet/Rric00/plan/ARCHITECTURE.md): Sistem genel mimarisi, C4 konteyner ve bileşen diyagramları, uçtan uca veri hattı.
3. ⚙️ [**`plan/CONTROL_PLANE.md`**](file:///home/mehmet/Rric00/plan/CONTROL_PLANE.md): Go dilinde orkestrasyon, state machine, job queue, gRPC/REST gateway.
4. ⚡ [**`plan/EPHEMERAL_RUNNER.md`**](file:///home/mehmet/Rric00/plan/EPHEMERAL_RUNNER.md): C dili ile yazılmış sıfır kalıntılı, in-memory, kendi kendini yok eden ephemeral probe.
5. 🧩 [**`plan/PLUGIN_SPECIFICATION.md`**](file:///home/mehmet/Rric00/plan/PLUGIN_SPECIFICATION.md): YAML manifest ve Python doğrulama motoru sözleşmesi, MITRE ATT&CK eşleşmesi.
6. 📡 [**`plan/WIRE_PROTOCOL.md`**](file:///home/mehmet/Rric00/plan/WIRE_PROTOCOL.md): v3 İkili ağ protokolü, şifreleme katmanı, el sıkışma FSM'si.
7. 🛡️ [**`plan/THREAT_MODEL.md`**](file:///home/mehmet/Rric00/plan/THREAT_MODEL.md): STRIDE analizi, fail-closed kapsam bekçisi, güvenlik sınırları.
8. 🗄️ [**`plan/STORAGE_AND_EVIDENCE.md`**](file:///home/mehmet/Rric00/plan/STORAGE_AND_EVIDENCE.md): PostgreSQL (Port 5099) ilişkisel modeli ve WORM kanıt defteri.
9. 🧪 [**`plan/TESTING_AND_VERIFICATION.md`**](file:///home/mehmet/Rric00/plan/TESTING_AND_VERIFICATION.md): ASan, Valgrind, netns, stres ve benchmarking metodolojisi.
10. 📁 [**`plan/DIRECTORY_STRUCTURE.md`**](file:///home/mehmet/Rric00/plan/DIRECTORY_STRUCTURE.md): Refactor sonrası hedeflenen temiz, modüler dizin ve dosya mimarisi.

---

## 3. Sistem Bileşenlerinin Yüksek Düzey Etkileşim Şeması

```mermaid
flowchart TB
    subgraph Management ["Yönetim & Kontrol Katmanı"]
        Operator["Red / Purple Team Operatörü"]
        CLI_UI["Rico CLI / REST Console"]
    end

    subgraph ControlPlane ["Go Control Plane (Orchestrator)"]
        APIGateway["API Gateway (REST & gRPC)"]
        ScopeEngine["Scope Enforcement Engine (Fail-Closed)"]
        FSM["Validation State Machine"]
        JobQueue["Priority Job Queue & Rate Limiter"]
        EvidenceIngest["Evidence Ingestion & Verification"]
    end

    subgraph DataStore ["Veri Katmanı (Port: 5099)"]
        PostgresDB[("PostgreSQL Database\n(Port: 5099)\nACID + Tamper Ledger")]
    end

    subgraph ExecutionNode ["Hedef Test Ortamı / Ajan Katmanı"]
        Runner["C Ephemeral Runner\n(Zero-Dependency, In-Memory)"]
        PluginRuntime["Python Plugin Engine\n(Sandbox Execution)"]
        YAMLManifest["YAML Validation Manifest\n(MITRE ATT&CK Specs)"]
    end

    subgraph Defenses ["Hedef Savunma Kontrolleri (Doğrulanan Katman)"]
        EDR["EDR / XDR Telemetry"]
        SIEM["SIEM Correlation"]
        NetFw["Network Segmentation / Firewall"]
    end

    Operator --> CLI_UI
    CLI_UI --> APIGateway
    APIGateway --> ScopeEngine
    ScopeEngine -- "Onaylı Kapsam" --> JobQueue
    JobQueue --> FSM
    FSM --> PostgresDB
    EvidenceIngest --> PostgresDB

    FSM -- "Wire Protocol v3 (mTLS / AEAD)" --> Runner
    Runner --> YAMLManifest
    Runner --> PluginRuntime
    PluginRuntime -- "Atomik Doğrulama Testi" --> Defenses
    PluginRuntime -- "Toplanan Kanıt Çıktıları" --> Runner
    Runner -- "Kriptografik Kanıt & Temizlik Onayı" --> EvidenceIngest
    Runner -. "Kendini Yok Etme (Zero Residue)" .-> Runner
```

---

## 4. Mühendislik ve Benchmark Dürüstlük Taahhüdü

Bu mimari tasarım ve gelecekteki kodlama aşamaları, kök dizinde bulunan [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) kurallarına %100 riayet eder:
1. **Prod-Grade İddiası Şartı:** Tüm bileşenler uçtan uca ağ testlerinden, Linux netns izole ortamlarından, Valgrind bellek kaçak denetimlerinden ve fuzzing testlerinden sıfır hata ile geçmeden asla "production-grade" ilan edilmeyecektir.
2. **PostgreSQL 5099:** Tüm Docker, servis ve konfigürasyon yapılarında veritabanı portu istisnasız `5099` olacaktır.
3. **Zararsızlık ve Kalıntısızlık:** Test edilen hedef kurumsal sistemlerde hiçbir kalıcı arka kapı bırakılamaz; başarısız testler dahi zorunlu geri alma (cleanup) protokolüne tabidir.
