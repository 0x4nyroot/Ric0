# 🏛️ Rric00 (Rico) — Sistem Genel Mimarisi (Architecture Blueprint)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Mimari Sürüm:** v3.0  
> **Dürüstlük ve Mühendislik Kuralları:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. C4 Model — Mimari Katmanlar

### Seviye 1: Sistem Bağlam Şeması (System Context)

```mermaid
flowchart TB
    Operator["🧑‍💻 Güvenlik Operatörü<br/>(Red / Purple Team Mühendisi / Denetçi)"]

    subgraph CorePlatform ["Rric00 Doğrulama Platformu"]
        CP["⚙️ Go Control Plane<br/>(Orkestratör, Kapsam Denetimi & Kanıt Motoru)"]
        DB[("🗄️ PostgreSQL (Port: 5099)<br/>State, Audit Ledger & Değiştirilemez Defter")]
    end

    subgraph TargetEnv ["Kurumsal Test Ortamı"]
        TargetHost["🎯 Hedef Test Sunucusu<br/>(Linux / Windows Ephemeral Runner)"]
        Defenses["🛡️ Kurumsal Savunmalar<br/>(EDR / SIEM / SOC Telemetrisi)"]
    end

    Operator -->|"1. Doğrulama planı başlatır & rapor inceler<br/>[HTTPS / CLI / gRPC]"| CP
    CP <-->|"2. State & kanıt okuma/yazma<br/>[TCP :5099 pgxpool]"| DB
    CP -->|"3. Ephemeral Runner yönetimi<br/>[Wire Protocol v3 / mTLS]"| TargetHost
    TargetHost -->|"4. Atomik teknikleri tetikler<br/>[Syscall / Ağ Paketleri]"| Defenses
    Defenses -.->|"5. Alarm, log & telemetri üretir"| Operator
    TargetHost -->|"6. Kriptografik kanıt & temizlik onayı"| CP
```

---

### Seviye 2: Konteyner Diyagramı (Container Diagram)

```mermaid
flowchart TB
    Analyst["🧑‍💻 Güvenlik Analisti"]

    subgraph CP ["Control Plane Katmanı (Go Core)"]
        Gateway["API Gateway<br/>(REST & gRPC / JWT Auth)"]
        ScopeGuard["Scope Gatekeeper<br/>(Fail-Closed Kapsam Denetimi)"]
        Orchestrator["Orchestrator & FSM<br/>(Durum & İş Kuyruğu)"]
        Ledger["Evidence Ledger Engine<br/>(SHA-256 Hash Chainer)"]
    end

    DB[("🗄️ PostgreSQL Veritabanı<br/>Port: 5099 (State & WORM Ledger)")]

    subgraph Host ["Hedef Yürütme Katmanı (Target Host)"]
        Runner["C Ephemeral Runner<br/>(Saf C11 / In-Memory / Zero-Residue)"]
        PyEngine["Python Plugin Engine<br/>(Sandbox Runtime)"]
        PluginRepo["Plugin Repository<br/>(YAML Manifest + Kod)"]
    end

    Analyst -->|"Yönetim İstekleri (REST/gRPC)"| Gateway
    Gateway -->|"Kapsam Doğrulama"| ScopeGuard
    ScopeGuard -->|"Onaylı Görevler"| Orchestrator
    Orchestrator <-->|"State Okuma/Yazma"| DB
    Ledger -->|"Kanıt Defter Kaydı"| DB

    Orchestrator ==>|"Wire Protocol v3 (TCP/mTLS)"| Runner
    Runner -->|"IPC / Pipe"| PyEngine
    PluginRepo -.->|"Manifest Yükle"| PyEngine
    PyEngine -->|"Kanıt Telemetrisi"| Runner
    Runner ==>|"Kriptografik Kanıt & Temizlik"| Ledger
```

---

### Seviye 3: Bileşen Diyagramları (Component Breakdown)

#### A. Go Control Plane İç Bileşenleri

```mermaid
flowchart TD
    subgraph IngressLayer ["1. API & Kimlik Doğrulama"]
        HTTP_Handler["REST API Handler<br/>(pkg/api/rest)"]
        gRPC_Handler["gRPC Transport Server<br/>(pkg/api/grpc)"]
        AuthMid["Auth Middleware<br/>(mTLS & JWT Doğrulama)"]
    end

    subgraph ScopeLayer ["2. Kapsam Denetimi & Öncelikli Kuyruk"]
        ScopeVal{"Scope Gatekeeper<br/>(CIDR / Zaman / Ed25519)"}
        ScopeErr["🛑 Fail-Closed<br/>SCOPE_VIOLATION"]
        Queue["Priority Job Queue<br/>(Token Bucket Rate Limiter)"]
    end

    subgraph CoreLayer ["3. Durum Makinesi & Dağıtıcı"]
        FSM["FSM Orchestrator<br/>(internal/statemachine)"]
        Dispatcher["Protocol Dispatcher<br/>(Wire Protocol v3 Encoder)"]
        EvidenceProc["Evidence Ingestion<br/>(SHA-256 Hash Chainer)"]
    end

    subgraph DataLayer ["4. Kalıcı Depolama (Port 5099)"]
        DBRepo[("PostgreSQL Repository<br/>Port: 5099 (pgxpool)")]
    end

    HTTP_Handler --> AuthMid
    gRPC_Handler --> AuthMid
    AuthMid --> ScopeVal
    
    ScopeVal -->|"Geçersiz"| ScopeErr
    ScopeVal -->|"Onaylandı"| Queue
    
    Queue --> FSM
    FSM --> Dispatcher
    FSM --> DBRepo
    
    Dispatcher -->|"İmzalı Görev"| WireTarget["📡 Ephemeral Runner"]
    WireTarget -->|"Kanıt Akışı"| EvidenceProc
    EvidenceProc --> DBRepo
```

#### B. C Ephemeral Runner İç Bileşenleri

```mermaid
flowchart TD
    subgraph Phase1 ["1. Başlatma & Bellek Tahsisi"]
        Entry["Süreç Girişi<br/>(In-Memory Başlatıcı)"]
        ArenaAlloc["Bounded Memory Arena<br/>(4 MB Sabit Tahsis)"]
    end

    subgraph Phase2 ["2. Taşıma & İmza Doğrulama"]
        NetIn["Ağ Taşıma Modülü<br/>(mTLS / ChaCha20-Poly1305)"]
        SigVerifier{"Ed25519 İmza &<br/>Kapsam Doğrulayıcı"}
    end

    subgraph Phase3 ["3. Korumalı Yürütme & Kanıt Toplama"]
        ExecHarness["İzole Yürütme Kovanı<br/>(fork + pipe + execve)"]
        EvidenceColl["Kanıt Toplayıcı<br/>(Stdout / Stderr / Syscall)"]
        NetOut["Şifreli Kanıt Gönderimi<br/>(Wire Protocol v3 Stream)"]
    end

    subgraph Phase4 ["4. Güvenli Temizlik & Çıkış"]
        SecureWipe["Bellek Sıfırlayıcı<br/>(explicit_bzero + FD Kapatma)"]
        ExitSuccess["🏁 Temiz Çıkış<br/>(exit 0)"]
        ExitFail["🛑 Kapsam Hatası<br/>(exit 1)"]
    end

    Entry --> ArenaAlloc
    ArenaAlloc --> NetIn
    NetIn --> SigVerifier

    SigVerifier -->|"İmza Geçerli"| ExecHarness
    SigVerifier -->|"Geçersiz İmza"| ExitFail

    ExecHarness --> EvidenceColl
    EvidenceColl --> NetOut
    NetOut --> SecureWipe

    ExitFail --> SecureWipe
    SecureWipe --> ExitSuccess
```

---

## 2. Uçtan Uca Doğrulama Akış Şeması (End-to-End Sequence Diagram)

Aşağıdaki şema, bir güvenlik analistinin bir doğrulama senaryosu başlatmasından, kanıtın PostgreSQL 5099 defterine işlenmesine ve runner'ın kendini sıfırlayıp yok etmesine kadar geçen deterministik döngüyü gösterir:

```mermaid
sequenceDiagram
    autonumber
    actor Analist as Operatör
    participant CP as Control Plane
    participant DB as Postgres (5099)
    participant Runner as C Runner
    participant Plugin as Plugin Engine
    participant TargetOS as Hedef / EDR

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
flowchart TB
    subgraph ManagementVLAN ["Yönetim VLAN (10.100.0.0/24)"]
        CP_Host["Go Control Plane Node<br/>IP: 10.100.0.10 | API: 8443"]
        DB_Host[("PostgreSQL Sunucusu<br/>IP: 10.100.0.15 | Port: 5099")]
        CP_Host <-->|"pgxpool TCP:5099"| DB_Host
    end

    subgraph FirewalledBoundary ["Kurumsal Güvenlik Duvarı Sınırı (DMZ)"]
        FW["Next-Gen Firewall / mTLS Proxy<br/>Strict Egress & Ingress Kuralları"]
    end

    subgraph TargetVLAN ["Hedef VLAN / Uç Noktalar (192.168.50.0/24)"]
        Target1["Hedef Sunucu A<br/>C Ephemeral Runner"]
        Target2["Hedef Sunucu B<br/>C Ephemeral Runner"]
    end

    CP_Host <==>|"Wire Protocol v3 (Mutual TLS 1.3)"| FW
    FW <==>|"Şifreli Doğrulama Tüneli"| Target1
    FW <==>|"Şifreli Doğrulama Tüneli"| Target2
```

### Güvenlik Sınırları ve İzolasyon Standartları
1. **İki Yönlü Kimlik Doğrulama (mTLS 1.3):** Control Plane ve her bir Runner örneği, karşılıklı X.509 sertifikası veya Ed25519 düğüm anahtarı ile birbirini doğrular.
2. **Kapsam Çiti (Scope Fencing):** Control Plane dışındaki hiçbir kaynaktan gelen görev kabul edilmez. Runner yalnızca kendisine tahsis edilen hedef port ve IP sınırları içinde soket açabilir.
3. **PostgreSQL İzolasyonu:** PostgreSQL veritabanı doğrudan dış ağa kapalıdır; yalnızca Control Plane'in bulunduğu yönetim arayüzünden ve kesinlikle **5099** portu üzerinden erişilebilir.
