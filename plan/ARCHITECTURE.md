# 🏛️ Rric00 (Rico) — Sistem Genel Mimarisi (Architecture Blueprint)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Mimari Sürüm:** v3.0  
> **Dürüstlük ve Mühendislik Kuralları:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. C4 Model — Mimari Katmanlar

### Seviye 1: Sistem Bağlam Şeması (System Context)

```mermaid
C4Context
    title Sistem Bağlamı - Rric00 Güvenlik Doğrulama Ekosistemi

    Person(operator, "Güvenlik Operatörü", "Red / Purple Team mühendisi veya Güvenlik Denetçisi")
    System(rico_cp, "Rric00 Control Plane (Go)", "Doğrulama senaryolarını orkestre eden, kapsamı denetleyen ve kanıtları toplayan merkezi beyin.")
    SystemDb(rico_db, "PostgreSQL (Port 5099)", "ACID işlemleri, state durumu ve kurcalanamaz kanıt defterini tutan veri tabanı.")
    System_Ext(target_host, "Hedef Test Sunucusu", "Kurumsal ağdaki test hedefi (Linux / Windows).")
    System_Ext(defenses, "Kurumsal Savunmalar (EDR/SIEM/SOC)", "Saldırı tekniklerine karşı tepkisi ölçülen güvenlik altyapısı.")

    Rel(operator, rico_cp, "Doğrulama planı başlatır, rapor inceler", "HTTPS / CLI / gRPC")
    Rel(rico_cp, rico_db, "Kampanya ve kanıt kayıtlarını saklar", "PostgreSQL TCP / Port 5099")
    Rel(rico_cp, target_host, "Ephemeral Runner konuşlandırır ve yönetir", "Wire Protocol v3 (mTLS)")
    Rel(target_host, defenses, "Simüle edilmiş atomik teknikleri tetikler", "Sistem Çağrıları / Ağ Paketleri")
    Rel(defenses, operator, "Alarm, log ve telemetri üretir", "SIEM Konsolu / EDR Telemetrisi")
```

---

### Seviye 2: Konteyner Diyagramı (Container Diagram)

```mermaid
C4Container
    title Konteyner Mimarisi - Rric00 Bileşenleri ve İletişim Kanalları

    Person(analyst, "Güvenlik Analisti", "Doğrulama testlerini yöneten uzman")

    Container_Boundary(cp_boundary, "Control Plane Katmanı")
        Container(api_gateway, "API Gateway", "Go / Chi / gRPC", "REST ve gRPC uç noktaları, JWT yetkilendirme, hız sınırlama.")
        Container(orchestrator, "Orchestrator & FSM", "Go", "Görev yaşam döngüsünü, durum geçişlerini ve kuyruğu yönetir.")
        Container(scope_guard, "Scope Gatekeeper", "Go", "CIDR, zaman, imza ve yetki sınırlarını fail-closed denetler.")
        Container(ledger, "Evidence Ledger Engine", "Go", "Kriptografik SHA-256 hash zinciri ile adli kanıt bütünlüğü sağlar.")
    end

    ContainerDb(postgres, "PostgreSQL Veritabanı", "PostgreSQL 16 (Port 5099)", "İş durumu, yetkilendirmeler ve değiştirilemez denetim logları.")

    Container_Boundary(runner_boundary, "Hedef Yürütme Katmanı (Target Host)")
        Container(c_runner, "C Ephemeral Runner", "Saf C11 (musl-static)", "Sıfır bağımlılıklı, in-memory, kendi kendini yok eden geçici probe.")
        Container(py_engine, "Python Plugin Engine", "Python 3.12 (Sandbox)", "YAML manifestolarına göre atomik doğrulama yürüten motor.")
        Container(plugin_repo, "Plugin Repository", "YAML + Python", "MITRE ATT&CK tekniklerini temsil eden doğrulanmış modüller.")
    end

    Rel(analyst, api_gateway, "Yönetim İstekleri", "REST / JSON & gRPC")
    Rel(api_gateway, scope_guard, "Kapsam Denetimi", "Bellek İçi Çağrı")
    Rel(scope_guard, orchestrator, "Onaylı Görevler", "Go Kanalları")
    Rel(orchestrator, postgres, "State Okuma/Yazma", "pgxpool TCP:5099")
    Rel(ledger, postgres, "Kanıt Kaydı", "pgxpool TCP:5099")

    Rel(orchestrator, c_runner, "Görev Paketi & Tetikleme", "Wire Protocol v3 (TCP/TLS)")
    Rel(c_runner, py_engine, "Eklenti Yürütme", "Standart Girdi/Çıktı & IPC")
    Rel(py_engine, plugin_repo, "Manifest ve Kod Yükleme", "Salt Okunur Bellek")
    Rel(c_runner, ledger, "Kanıt ve Temizlik Telemetrisi", "Wire Protocol v3")
```

---

### Seviye 3: Bileşen Diyagramları (Component Breakdown)

#### A. Go Control Plane İç Bileşenleri

```mermaid
flowchart TD
    subgraph ControlPlaneInternals ["Go Control Plane İç Yapısı"]
        direction TB
        HTTP_Handler["HTTP/REST API Handler\n(pkg/api/rest)"]
        gRPC_Handler["gRPC Transport Server\n(pkg/api/grpc)"]
        AuthMid["mTLS & JWT Auth Middleware\n(internal/auth)"]
        
        ScopeVal["Scope Validation Gatekeeper\n(internal/scope)\n• CIDR check\n• Time window\n• Cryptographic Token"]
        
        FSM["Finite State Machine Core\n(internal/statemachine)"]
        Queue["Priority Job Queue\n(internal/jobqueue)\n• Token bucket rate limiter"]
        
        Dispatcher["Protocol Dispatcher\n(internal/transport)\n• Wire Protocol v3 encoder"]
        
        EvidenceProc["Evidence Ingestion & Verifier\n(internal/evidence)\n• SHA-256 Hash Chainer"]
        
        DBRepo["PostgreSQL Data Access Layer\n(internal/store)\n• pgxpool on port 5099"]
    end

    HTTP_Handler --> AuthMid
    gRPC_Handler --> AuthMid
    AuthMid --> ScopeVal
    ScopeVal -- "Geçerli" --> Queue
    ScopeVal -- "Geçersiz" --> ScopeErr["Fail-Closed\nSCOPE_VIOLATION"]
    Queue --> FSM
    FSM --> Dispatcher
    Dispatcher --> WireOut["Target Ephemeral Runner"]
    WireIn["Evidence Inbound Stream"] --> EvidenceProc
    EvidenceProc --> DBRepo
    FSM --> DBRepo
```

#### B. C Ephemeral Runner İç Bileşenleri

```mermaid
flowchart TD
    subgraph CRunnerInternals ["C Ephemeral Runner İç Mimarisi"]
        direction TB
        Entry["Süreç Girişi / Bellek İçi Başlatıcı\n(main / entrypoint)"]
        
        ArenaAlloc["Sınırlı Bellek Alanı Tahsisatı\n(Memory Arena Allocator)"]
        
        NetCore["Ağ & Taşıma Çekirdeği\n(network.c / transport.c)\n• mTLS / ChaCha20-Poly1305"]
        
        ProtoParser["Wire Protocol v3 Ayrıştırıcı\n(protocol.c)\n• Frame CRC/Tag & Sequence Check"]
        
        SigVerifier["İmza & Kapsam Doğrulayıcı\n(verifier.c)\n• Ed25519 Control Plane Key"]
        
        ExecHarness["Korumalı Yürütme Kovanı\n(executor.c)\n• Python / Subprocess Runner"]
        
        EvidenceCollector["Kanıt Toplayıcı & Tamper Pack\n(evidence.c)\n• Stdout/Stderr/Syscall Capture"]
        
        SecureWipe["Güvenli Sıfırlayıcı & Çıkış\n(cleanup.c)\n• explicit_bzero()\n• FD Kapatma & Çıkış"]
    end

    Entry --> ArenaAlloc
    ArenaAlloc --> NetCore
    NetCore --> ProtoParser
    ProtoParser --> SigVerifier
    SigVerifier -- "Doğrulandı" --> ExecHarness
    SigVerifier -- "İmza Hatalı" --> SecureWipe
    ExecHarness --> EvidenceCollector
    EvidenceCollector --> NetCore
    NetCore -- "Kanıt İletildi" --> SecureWipe
    SecureWipe --> Exit["Temiz Çıkış (exit 0)"]
```

---

## 2. Uçtan Uca Doğrulama Akış Şeması (End-to-End Sequence Diagram)

Aşağıdaki şema, bir güvenlik analistinin bir doğrulama senaryosu başlatmasından, kanıtın PostgreSQL 5099 defterine işlenmesine ve runner'ın kendini sıfırlayıp yok etmesine kadar geçen deterministik döngüyü gösterir:

```mermaid
sequenceDiagram
    autonumber
    actor Analist as Güvenlik Analisti
    participant CP as Go Control Plane
    participant DB as PostgreSQL (Port 5099)
    participant Runner as C Ephemeral Runner
    participant Plugin as Python Plugin Engine
    participant TargetOS as Hedef İşletim Sistemi / Savunma

    Analist->>CP: POST /api/v1/validations (CampaignID, Target, PluginID)
    CP->>CP: Scope Gatekeeper: CIDR, Zaman Penceresi ve İmza Kontrolü
    alt Kapsam Dışı İstek (Fail-Closed)
        CP-->>Analist: 403 Forbidden (SCOPE_VIOLATION_REJECTED)
    else Kapsam İçi Geçerli İstek
        CP->>DB: INSERT INTO validation_runs (Status='SCHEDULED')
        CP->>CP: Görev Paketi Hazırla & Ed25519 ile İmzala
        CP->>Runner: Wire Protocol v3: FRAME_TASK_ASSIGN (Signed Payload)
        
        Runner->>Runner: İmzayı Doğrula & Yerel Kapsam Kontrolü Yap
        Runner->>CP: FRAME_TASK_ACK (SequenceID, Nonce)
        
        Runner->>Plugin: Yürütme Başlat (YAML Manifest + Parametreler)
        Plugin->>TargetOS: Atomik Test Tekniğini Çalıştır (Örn: T1082)
        TargetOS-->>Plugin: Çıktı / Hata / Telemetri
        
        Plugin->>Plugin: Kanıt Topla (stdout, stderr, exit_code, hash)
        Plugin->>TargetOS: Zorunlu Temizlik (Cleanup) Adımlarını Yürüt
        TargetOS-->>Plugin: Temizlik Onayı
        Plugin-->>Runner: Yapılandırılmış Kanıt JSON + Temizlik Durumu
        
        Runner->>CP: FRAME_EVIDENCE_STREAM (Encrypted Evidence Payload)
        CP->>CP: Kanıt SHA-256 Hash Hesapla & Önceki Kayıtla Zincirle
        CP->>DB: INSERT INTO evidence_artifacts & audit_ledger
        
        Runner->>Runner: explicit_bzero() ile Hassas Belleği Sıfırla
        Runner->>CP: FRAME_TERMINATE (Zero Residue Confirmation)
        Runner->>Runner: Süreci Sonlandır (exit 0)
        
        CP->>DB: UPDATE validation_runs SET Status='COMPLETED'
        CP-->>Analist: 200 OK (Validation Completed, Evidence Hash Verified)
    end
```

---

## 3. Ağ Topolojisi ve İletişim Güvenliği

```mermaid
flowchart LR
    subgraph ManagementVLAN ["Yönetim VLAN (10.100.0.0/24)"]
        CP_Host["Go Control Plane Node\nIP: 10.100.0.10\nAPI: 8443 / gRPC: 9443"]
        DB_Host["PostgreSQL Sunucusu\nIP: 10.100.0.15\nPort: 5099 (Zorunlu)"]
    end

    subgraph FirewalledBoundary ["Kurumsal Güvenlik Duvarı / DMZ"]
        FW["Next-Gen Firewall / mTLS Proxy\nStrict Egress & Ingress Rules"]
    end

    subgraph TargetVLAN ["Test VLAN / Kurumsal Uç Noktalar (192.168.50.0/24)"]
        Target1["Hedef Sunucu A\nC Ephemeral Runner"]
        Target2["Hedef Sunucu B\nC Ephemeral Runner"]
    end

    CP_Host -- "PostgreSQL TCP:5099" --> DB_Host
    CP_Host <== "Wire Protocol v3 (Mutual TLS 1.3)" ==> FW
    FW <== "Şifreli Doğrulama Tüneli" ==> Target1
    FW <== "Şifreli Doğrulama Tüneli" ==> Target2
```

### Güvenlik Sınırları ve İzolasyon Standartları
1. **İki Yönlü Kimlik Doğrulama (mTLS 1.3):** Control Plane ve her bir Runner örneği, karşılıklı X.509 sertifikası veya Ed25519 düğüm anahtarı ile birbirini doğrular.
2. **Kapsam Çiti (Scope Fencing):** Control Plane dışındaki hiçbir kaynaktan gelen görev kabul edilmez. Runner yalnızca kendisine tahsis edilen hedef port ve IP sınırları içinde soket açabilir.
3. **PostgreSQL İzolasyonu:** PostgreSQL veritabanı doğrudan dış ağa kapalıdır; yalnızca Control Plane'in bulunduğu yönetim arayüzünden ve kesinlikle **5099** portu üzerinden erişilebilir.
