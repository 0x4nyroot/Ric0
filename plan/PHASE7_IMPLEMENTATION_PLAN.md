# 🚀 Rric00 (Rico) — Faz 7: Mimari Ayrım (v2/v3), Birleşik DevEx (CLI) ve Fiziksel Üretim Entegrasyonu

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (20 Atomik Commit / %50 - %50)

> **Tarih:** 2026-10-18  
> **Branch:** `feature/phase7-unified-devex` (veya `refactor/production-readiness`)  
> **Aşama:** Faz 7 — v2 Legacy İzolasyonu (`legacy/v2/`), PostgreSQL 5099 Gerçek Entegrasyon ve `CHAR(64)` Hash Düzeltmesi, Birleşik `cmd/rico` CLI Geliştirmesi, Kök Makefile Dönüşümü, Local Dev / In-Memory Modu ve Uçtan Uca Fiziksel Doğrulama  
> **Geliştirici Ekip:**  
>
> - **Geliştirici 1 (0x4nyroot):** 1. ile 10. commit arası (v2 Legacy Arşivleme, Kök Makefile v3 Dönüşümü, PostgreSQL `CHAR(64)` Blank-Padding Düzeltmesi, WORM Ledger Hash Doğrulama Yaması, Docker SSLMode Akıllı Fallback Mekanizması, Gerçek DB Entegrasyon Testleri, `cmd/rico` CLI Çekirdeği, `rico server` ve `rico test run` Alt Komutları)  
> - **Geliştirici 2 (Mehmet8-Dev):** 11. ile 20. commit arası (Zero-DB Local Dev / In-Memory Modu, `rico runner` Sarmalayıcısı, `rico db` Yönetim Paketi, `rico plugin` Katalog Araçları, In-Memory Mod Entegrasyon Testi, Canlı PostgreSQL 5099 E2E Testi, CI/CD Pipeline v3 Güncellemesi, Kök Test Dizini Temizliği, Dokümantasyon & Master Harita ve Nihai Kabul Smoke Testi)  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (PostgreSQL Port 5099, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam, Meşru Operasyonel Kaybı Başarı Göstermeme, Mühendislik Dürüstlüğü)  
> **Referans Şartnameler:**  
> - [`plan/README.md`](file:///home/mehmet/Rric00/plan/README.md)  
> - [`plan/DIRECTORY_STRUCTURE.md`](file:///home/mehmet/Rric00/plan/DIRECTORY_STRUCTURE.md)  
> - [`plan/ARCHITECTURE.md`](file:///home/mehmet/Rric00/plan/ARCHITECTURE.md)  
> - [`plan/CONTROL_PLANE.md`](file:///home/mehmet/Rric00/plan/CONTROL_PLANE.md)  
> - [`plan/EPHEMERAL_RUNNER.md`](file:///home/mehmet/Rric00/plan/EPHEMERAL_RUNNER.md)  
> - [`plan/PLUGIN_SPECIFICATION.md`](file:///home/mehmet/Rric00/plan/PLUGIN_SPECIFICATION.md)  
> - [`plan/STORAGE_AND_EVIDENCE.md`](file:///home/mehmet/Rric00/plan/STORAGE_AND_EVIDENCE.md)  
> - [`plan/WIRE_PROTOCOL.md`](file:///home/mehmet/Rric00/plan/WIRE_PROTOCOL.md)  
> - [`plan/THREAT_MODEL.md`](file:///home/mehmet/Rric00/plan/THREAT_MODEL.md)

---

## 1. Faz 7 Kapsamının Gerekçesi ve Mimari Zorunluluklar

Faz 1 ile Faz 6 arasında Rric00 platformunun çekirdek algoritmaları, kriptografik el sıkışmaları, FSM orkestrasyonu, eklenti SDK'sı ve bellek güvenliği testleri kağıt üzerinde ve izole birim testlerde tamamlanmıştır. Ancak platform **fiziksel gerçeklikte** çalıştırılmak istendiğinde ciddi entegrasyon tıkanıklıkları ve kullanıcı deneyimi (DevEx) zorluklarıyla karşılaşılmıştır:

1. **v2/v3 Mimari Şizofrenisi:**
   - Kök dizinde eski 2024 model C2 botnet kodları (`src/`, `include/`, `generator/`, `docker/`) durmakta; kök `Makefile` varsayılan olarak eski `main_server.c` ve `main_client.c` dosyalarını derlemektedir.
   - Proje dışarıdan bakıldığında yeni bir güvenlik doğrulama platformu gibi görünse de kök dizini hala geleneksel bir C2 botnet projesinin izlerini taşımaktadır. `GEMINI.md` prensiplerine tam uyum için v2 kodları acilen `legacy/v2/` altına izole edilmelidir.
2. **PostgreSQL 5099 ve `CHAR(64)` Blank-Padding Çökmesi:**
   - `003_ledger_enhancement.up.sql` dosyasında `artifact_sha CHAR(64)` olarak tanımlanmıştır. PostgreSQL standartları gereği `CHAR(64)` alanına boş string yazıldığında bunu 64 adet boşluk karakteriyle (`0x20`) doldurmaktadır.
   - Go Control Plane Genesis bloğunu bellekte `""` ile hashleyip DB'ye yazmakta, fakat sunucu açılışındaki `RunStartupSelfTest` DB'den 64 adet boşluk okuduğu için hash tutarsızlığı (`LEDGER_DATA_MUTATED`) vermekte ve sunucu ölümcül hatayla (`FATAL`) çökmektedir.
   - Go birim testleri gerçek veritabanı yerine `memoryAuditLedgerRepo` kullandığı için bu fiziksel hata gizli kalmıştır.
3. **SSL/TLS Varsayılan Mod Uyuşmazlığı:**
   - `store.Config` varsayılan olarak `sslmode=verify-full` istemektedir; ancak yerel Docker ortamındaki PostgreSQL TLS sertifikası sunmamaktadır. Yerel geliştirme ve CI için akıllı bir fallback mekanizması zorunludur.
4. **Dağınık ve İşkenceye Dönüşen Geliştirici Deneyimi (DevEx):**
   - Kullanıcının bir eklenti test etmek veya sistemi ayağa kaldırmak için 4 farklı dile ait düzinelerce ortam değişkeni, port ve bayrak girmesi gerekmektedir (`PYTHONPATH=...`, `--cp-key=...`, `--stream-id=...`).
   - Platformun tek bir birleştirici Go komut satırı arayüzü (`bin/rico`) bulunmamaktadır.
5. **Veritabanı Olmadan Hızlı Test İmkansızlığı (Zero-DB Dev Mode):**
   - Basit bir eklenti veya protokol denemesi yapmak isteyen bir operatör, mutlaka PostgreSQL 5099 ayağa kaldırmak zorunda bırakılmaktadır. Sisteme bellek içi (in-memory) çalışan bir `--dev` modu kazandırılmalıdır.

Faz 7; bu 5 kritik darboğazı çözerek platformu teorik bir kod yığınından, **tek komutla derlenen, tek komutla ayağa kalkan ve fiziksel olarak eksiksiz çalışan bir ürüne** dönüştürür.

---

## 2. Hedef Mimari ve Birleşik Çalışma Akışı

```mermaid
flowchart TD
    subgraph Legacy ["1. Legacy v2 İzolasyonu"]
        V2Src["src/ & include/"] --> LegacyDir["legacy/v2/src/\nlegacy/v2/include/"]
        V2Gen["generator/"] --> LegacyDir2["legacy/v2/generator/"]
        V2Docker["docker/ (v2)"] --> LegacyDir3["legacy/v2/docker/"]
    end

    subgraph CoreV3 ["2. Saf v3 Kök Mimarisi"]
        MakeRoot["Kök Makefile\n(make all / make test)"]
        CPBin["bin/rico-server\n(Go Control Plane)"]
        RunnerBin["bin/rico-runner\n(C Ephemeral Runner)"]
        RicoCLI["bin/rico\n(Birleşik Go CLI)"]
        MakeRoot --> CPBin
        MakeRoot --> RunnerBin
        MakeRoot --> RicoCLI
    end

    subgraph DataLayer ["3. PostgreSQL 5099 & Dev Mode"]
        DBFix["005_fix_artifact_sha_type.up.sql\n(VARCHAR 64 & TrimSpace)"]
        RealDB[("PostgreSQL Port 5099\nACID WORM Ledger")]
        DevMemory[("In-Memory Mock Store\n(--dev modu / Zero-DB)")]
        DBFix --> RealDB
    end

    subgraph CLIExperience ["4. Tekil DevEx Akışı (rico)"]
        RicoCLI -->|"rico server start [--dev]"| CPBin
        RicoCLI -->|"rico runner start"| RunnerBin
        RicoCLI -->|"rico test run --plugin <id>"| PluginBridge["Python SDK Runner Köprüsü"]
        RicoCLI -->|"rico db up/migrate/status"| DBControl["Postgres 5099 Orkestratörü"]
    end

    CPBin --> RealDB
    CPBin --> DevMemory
```

---

## 3. Mühendisler Arası Eşit Görev Dağılım Matrisi (20 Commit / %50 - %50)

| 0x4nyroot (1. - 10. commitler) | Mehmet8-Dev (11. - 20. commitler) |
| :--- | :--- |
| **1.** `refactor(arch): migrate legacy v2 C2 codebase, headers and generator to legacy/v2/` | **11.** `feat(control-plane/dev): implement zero-db in-memory mode for rapid local validation without PostgreSQL` |
| **2.** `build(make): refactor root Makefile to build purely v3 binaries (rico-server, rico-runner, rico)` | **12.** `feat(cli/runner): implement 'rico runner start' wrapper for C ephemeral runner probe` |
| **3.** `fix(store/migrations): alter audit_ledger.artifact_sha to VARCHAR(64) to eliminate blank-padding hash corruption` | **13.** `feat(cli/db): implement 'rico db' subcommand suite (up, down, migrate, status) targeting port 5099` |
| **4.** `fix(evidence/ledger): trim whitespace in artifact_sha scanning and harden genesis block derivation against real PostgreSQL` | **14.** `feat(cli/plugin): implement 'rico plugin list' and 'rico plugin validate' catalog tooling` |
| **5.** `feat(store/config): enable smart SSLMode fallback for local containerized PostgreSQL` | **15.** `test(integration/dev): verify complete end-to-end execution flow in zero-db in-memory mode` |
| **6.** `test(store/integration): implement real PostgreSQL 5099 startup self-test and migration suite` | **16.** `test(integration/real-db): execute full validation lifecycle against live PostgreSQL on port 5099` |
| **7.** `feat(cli/root): scaffold unified Go operator CLI binary cmd/rico with Cobra/subcommands` | **17.** `ci(pipeline): update GitHub Actions workflow for pure v3 architecture, unified CLI and real DB matrix` |
| **8.** `feat(cli/server): implement 'rico server start' with automated migrations and health telemetry` | **18.** `refactor(tests): migrate legacy tests to legacy/v2/tests/ and establish clean v3 top-level tests/ directory` |
| **9.** `feat(cli/test): implement 'rico test run' single-command plugin execution bridge` | **19.** `docs(architecture): update README.md, DIRECTORY_STRUCTURE.md and SCOPE.md with unified DevEx and Faz 7 specification` |
| **10.** `test(cli): implement unit and integration test harness for unified rico CLI subcommands` | **20.** `test(smoke): execute end-to-end physical smoke test script and sign off on Phase 7 production readiness` |

---

## 4. 20 Atomik Commit Ayrıntılı Mühendislik Şartnamesi

### [BLOK 1] Legacy v2 İzolasyonu ve Kök Derleme Dönüşümü

#### Commit 1: `refactor(arch): migrate legacy v2 C2 codebase, headers and generator to legacy/v2/` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `legacy/v2/src/*` (kök `src/` taşınır)
  - `legacy/v2/include/*` (kök `include/` taşınır)
  - `legacy/v2/generator/*` (kök `generator/` taşınır)
  - `legacy/v2/docker/*` (kök `docker/` taşınır)
  - `legacy/v2/Makefile` (eski C2 yapısını derleyen izole Makefile)
- **Mühendislik Sorumluluğu:**
  - Kök dizindeki eski C2 botnet dosyalarını tamamen izole edilmiş bir `legacy/v2/` arşiv dizinine taşımak.
  - Kök dizini sadece saf v3 platform bileşenlerine (`control-plane/`, `runner/`, `plugins/`, `api/`, `deployments/`) bırakmak.
  - `legacy/v2/Makefile` oluşturarak geriye dönük inceleme yapmak isteyenlerin v2'yi kendi alt dizininde derleyebilmesini sağlamak.

#### Commit 2: `build(make): refactor root Makefile to build purely v3 binaries (rico-server, rico-runner, rico)` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `Makefile` (kök)
- **Mühendislik Sorumluluğu:**
  - Kök `Makefile` dosyasını sıfırdan düzenleyerek varsayılan hedefleri (`all`, `test`, `clean`) saf v3 haline getirmek:
    - `make all`: `bin/rico-server` (Go), `bin/rico-runner` (C) ve `bin/rico` (Go CLI) ikililerini derleyerek kök `bin/` içine koymalıdır.
    - `make test`: Sırasıyla Runner C birim testlerini, Control Plane Go birim testlerini ve Python plugin testlerini tek komutla koşmalıdır.
    - `make db_up` / `make db_down`: Kesinlikle `deployments/docker/docker-compose.yml` (Port 5099) dosyasını referans almalıdır.
    - `make clean`: `bin/` dizinini ve derleme artıklarını temizlemelidir.

---

### [BLOK 2] PostgreSQL 5099 `CHAR(64)` Blank-Padding ve Genesis Hash Düzeltmesi

#### Commit 3: `fix(store/migrations): alter audit_ledger.artifact_sha to VARCHAR(64) to eliminate blank-padding hash corruption` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `deployments/migrations/005_fix_artifact_sha_type.up.sql`
  - `deployments/migrations/005_fix_artifact_sha_type.down.sql`
  - `deployments/migrations/003_ledger_enhancement.up.sql`
- **Mühendislik Sorumluluğu:**
  - `audit_ledger` tablosundaki `artifact_sha` sütununun tipini `CHAR(64)` yerine `VARCHAR(64)` olarak değiştiren 005 numaralı göç dosyasını hazırlamak.
  - Mevcut veritabanında daha önce blank-padded (64 boşluk) olarak kaydedilmiş satırları temizleyen `UPDATE audit_ledger SET artifact_sha = TRIM(artifact_sha)` sorgusunu eklemek.
  - `003_ledger_enhancement.up.sql` dosyasındaki yeni kurulum şemasını da doğrudan `VARCHAR(64)` olarak güncellemek.

#### Commit 4: `fix(evidence/ledger): trim whitespace in artifact_sha scanning and harden genesis block derivation against real PostgreSQL` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/internal/store/repository/audit_ledger.go`
  - `control-plane/internal/evidence/ledger.go`
  - `control-plane/internal/evidence/ledger_service.go`
- **Mühendislik Sorumluluğu:**
  - `scanAuditLedgerRow` fonksiyonunda `entry.ArtifactSHA = strings.TrimSpace(entry.ArtifactSHA)` temizliği ekleyerek veritabanından gelebilecek her türlü boşluklu veriyi normalize etmek.
  - `ComputeNextLedgerHash` fonksiyonunda `artifactSHA` parametresini `strings.TrimSpace` işlemine tabi tutarak hash hesaplamasında determinizmi garanti altına almak.
  - `EnsureGenesis` fonksiyonunda genesis bloğu oluşturulurken kullanılan zaman damgası ve hash türetiminin gerçek PostgreSQL `TIMESTAMPTZ` ile bit-düzeyinde uyuşmasını sağlamak.

---

### [BLOK 3] Veritabanı SSL/TLS Modu ve Canlı Entegrasyon Doğrulaması

#### Commit 5: `feat(store/config): enable smart SSLMode fallback for local containerized PostgreSQL` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/internal/store/config.go`
  - `control-plane/cmd/rico-server/main.go`
  - `.env.example`
- **Mühendislik Sorumluluğu:**
  - `store.Config` içinde `RICO_DB_SSLMODE` belirtilmediğinde veya yerel ortamda (`127.0.0.1` / `localhost`) çalışıldığında varsayılanı güvenli ancak yerel docker ile uyumlu `disable` veya `prefer` moduna alan akıllı fallback mekanizması kurmak.
  - Üretim ortamları (`RICO_ENV=production`) için katı `verify-full` kuralını korurken geliştirici ortamında Docker'ın anında bağlanabilmesini sağlamak.
  - `.env.example` dosyasını `RICO_DB_PORT=5099` ve `RICO_DB_SSLMODE=disable` ile güncellemek.

#### Commit 6: `test(store/integration): implement real PostgreSQL 5099 startup self-test and migration suite` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/internal/store/startup_self_test.go`
  - `control-plane/cmd/rico-server/main_test.go`
- **Mühendislik Sorumluluğu:**
  - `RunStartupSelfTest` fonksiyonunu mock repo yerine **fiziksel PostgreSQL 5099** üzerinde uçtan uca test eden entegrasyon testi yazmak.
  - Göçlerin (1'den 5'e kadar) sıfırdan uygulanması, genesis bloğunun oluşturulması, `InlineVerify` ile ilk 10 bloğun kesintisiz doğrulanması adımlarını canlı veritabanında test etmek ve sıfır hata ile geçmesini sağlamak.

---

### [BLOK 4] Birleşik Operatör CLI Çekirdeği (`cmd/rico`)

#### Commit 7: `feat(cli/root): scaffold unified Go operator CLI binary cmd/rico with Cobra/subcommands` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/cmd/rico/main.go`
  - `control-plane/cmd/rico/root.go`
  - `control-plane/cmd/rico/version.go`
- **Mühendislik Sorumluluğu:**
  - Operatörün tüm platformu tek elden yönetebileceği modern Go CLI iskeletini (`cmd/rico`) kurmak.
  - `rico version`, `rico status`, `--config` ve global bayrakları (JSON loglama, sessiz mod, verbose mod) tanımlamak.
  - Kullanıcıya interaktif ve temiz bir ASCII afişi ile komut yardım menüsü sunmak.

#### Commit 8: `feat(cli/server): implement 'rico server start' with automated migrations and health telemetry` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/cmd/rico/server.go`
- **Mühendislik Sorumluluğu:**
  - `rico server start` komutunu hayata geçirmek:
    - PostgreSQL 5099 bağlantısını doğrulamak, göçleri otomatik uygulamak.
    - Wire Protocol TCP listener'ı (`:8443`) ve REST API HTTP sunucusunu (`:8080`) başlatmak.
    - Başlatma öncesi `RunStartupSelfTest` sonucunu konsolda renkli/yapılandırılmış olarak raporlamak.
    - Graceful shutdown (`SIGINT`/`SIGTERM`) sinyallerini düzgün yakalayıp kaynakları serbest bırakmak.

---

### [BLOK 5] Eklenti Yürütme Köprüsü (`rico test run`)

#### Commit 9: `feat(cli/test): implement 'rico test run' single-command plugin execution bridge` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/cmd/rico/test.go`
  - `control-plane/internal/cli/plugin_runner.go`
- **Mühendislik Sorumluluğu:**
  - Kullanıcıyı upuzun `PYTHONPATH=... python3 -m ...` parametrelerini yazmaktan kurtaran `rico test run --plugin <id>` komutunu geliştirmek.
  - Eklentinin YAML manifestosunu okumak, Python SDK sanal ortamını/yolunu otomatik çözmek, eklentiyi izole alt süreç olarak çalıştırmak.
  - Üretilen JSON kanıt çıktısını terminalde renkli, okunabilir özet tablo ve opsiyonel ham JSON (`--json`) olarak sunmak.
  - Başarısızlık durumunda zorunlu `cleanup` çıktısını denetleyip ekrana basmak.

#### Commit 10: `test(cli): implement unit and integration test harness for unified rico CLI subcommands` (0x4nyroot)
- **Etkilenen Dosyalar:**
  - `control-plane/cmd/rico/root_test.go`
  - `control-plane/cmd/rico/server_test.go`
  - `control-plane/cmd/rico/test_test.go`
- **Mühendislik Sorumluluğu:**
  - `cmd/rico` altındaki tüm CLI komutlarının bayrak ayrıştırma, varsayılan değer atama ve hata yakalama mantığını birim testlerle kapsamak.
  - Yanlış bayrak veya geçersiz eklenti ID'si verildiğinde fail-closed olarak doğru çıkış kodlarıyla (exit codes: 1, 2) sonlandığını doğrulamak.

---

### [BLOK 6] Zero-DB Local Dev / In-Memory Modu

#### Commit 11: `feat(control-plane/dev): implement zero-db in-memory mode for rapid local validation without PostgreSQL` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `control-plane/internal/store/memory_store.go`
  - `control-plane/cmd/rico-server/main.go`
  - `control-plane/cmd/rico/server.go`
- **Mühendislik Sorumluluğu:**
  - Operatörün veya geliştiricinin PostgreSQL konteyneri başlatmadan, doğrudan hafıza üzerinde çalışabilmesi için `--dev` (veya `--in-memory`) bayrağını eklemek.
  - Tüm 7 repository arayüzünü (`store.Repositories`) thread-safe bellek içi map'lerle taklit eden `MemoryStore` motorunu entegre etmek.
  - Bellek içi WORM ledger zincirini hafızada kurup `InlineVerify` ile tam uyumlu çalıştırmak.
  - Konsolda belirgin bir `[WARN] RUNNING IN EPHEMERAL IN-MEMORY DEV MODE (ZERO PERSISTENCE)` uyarısı basmak.

#### Commit 12: `feat(cli/runner): implement 'rico runner start' wrapper for C ephemeral runner probe` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `control-plane/cmd/rico/runner.go`
- **Mühendislik Sorumluluğu:**
  - C diliyle derlenmiş `bin/rico-runner` ikilisini arka planda veya ön planda yöneten Go sarmalayıcısını yazmak.
  - Control Plane'in Ed25519 master public anahtarını ve bağlantı portunu (`:8443`) otomatik olarak `rico-runner` argümanlarına beslemek.
  - Hedef sistemde Runner'ın PID'sini, bellek tüketimini ve bağlantı durumunu konsoldan canlı izlenebilir kılmak.

---

### [BLOK 7] Altyapı ve Veritabanı Yönetim Araçları

#### Commit 13: `feat(cli/db): implement 'rico db' subcommand suite (up, down, migrate, status) targeting port 5099` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `control-plane/cmd/rico/db.go`
- **Mühendislik Sorumluluğu:**
  - Operatörün karmaşık Docker Compose komutlarını ezberlemesine gerek bırakmayan `rico db` komut setini yazmak:
    - `rico db up`: `deployments/docker/docker-compose.yml` üzerinden PostgreSQL 5099 konteynerini başlatır ve sağlık durumunu bekler (`pg_isready`).
    - `rico db down`: Veritabanını temiz bir şekilde durdurur.
    - `rico db migrate`: SQL göçlerini (1-5) 5099 portuna uygular ve aktif şema versiyonunu yazar.
    - `rico db status`: PostgreSQL bağlantısını, portu (5099 zorunluluğu) ve WORM defter blok sayısını listeler.

#### Commit 14: `feat(cli/plugin): implement 'rico plugin list' and 'rico plugin validate' catalog tooling` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `control-plane/cmd/rico/plugin.go`
- **Mühendislik Sorumluluğu:**
  - `rico plugin list`: `plugins/` dizinini tarayarak yüklü tüm MITRE ATT&CK eklentilerini (T1082, T1059, vb.), taksonomilerini ve yetki gereksinimlerini tablo halinde listeler.
  - `rico plugin validate <path>`: Verilen bir eklentinin `plugin.yaml` manifestosunu JSON şemasına ve Python giriş sınıfına göre statik olarak denetler; eksik cleanup veya manifest hatalarını raporlar.

---

### [BLOK 8] Entegrasyon ve Test Doğrulamaları

#### Commit 15: `test(integration/dev): verify complete end-to-end execution flow in zero-db in-memory mode` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `control-plane/tests/e2e/dev_mode_e2e_test.go`
- **Mühendislik Sorumluluğu:**
  - Zero-DB dev modunun uçtan uca çalıştığını kanıtlayan entegrasyon testi:
    - Control Plane `--dev` bayrağı ile başlatılır.
    - C Runner bağlanır ve karşılıklı Ed25519 el sıkışması tamamlanır.
    - Bir doğrulama görevi (örneğin T1082) atanır, çalıştırılır, kanıt toplanır.
    - Görev bitiminde bellek içi ledger'da blokların tutarlılığı doğrulanır.

#### Commit 16: `test(integration/real-db): execute full validation lifecycle against live PostgreSQL on port 5099` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `control-plane/tests/e2e/physical_postgres_e2e_test.go`
- **Mühendislik Sorumluluğu:**
  - Canlı Docker PostgreSQL konteyneri (Port 5099) üzerinde tam yaşam döngüsünün çalıştığını ispatlayan test:
    - Migrasyonlar uygulanır.
    - Sunucu `RunStartupSelfTest` aşamasını sıfır hatayla geçer.
    - Gerçek WORM ledger'a yeni kanıt blokları yazılır ve SHA-256 zincirinin kırılmadığı `VerifyFullChain` ile doğrulanır.

---

### [BLOK 9] CI/CD Pipeline ve Kök Test Temizliği

#### Commit 17: `ci(pipeline): update GitHub Actions workflow for pure v3 architecture, unified CLI and real DB matrix` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `.github/workflows/ci.yml`
- **Mühendislik Sorumluluğu:**
  - GitHub Actions iş akışını eski v2 adımlarından tamamen arındırmak.
  - Pipeline adımlarını saf v3'e uyarlamak:
    - Adım 1: `make all` ile `bin/rico`, `bin/rico-server` ve `bin/rico-runner` derlemesi.
    - Adım 2: PostgreSQL 16 (Port 5099) servisi başlatma ve `rico db migrate` testi.
    - Adım 3: `make test` ile C runner, Go race detector ve Python pytest suite'lerinin çalıştırılması.
    - Adım 4: `rico test run --plugin t1082` ile duman testi (smoke test).

#### Commit 18: `refactor(tests): migrate legacy tests to legacy/v2/tests/ and establish clean v3 top-level tests/ directory` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `legacy/v2/tests/*` (kök `tests/` içindeki eski C testleri taşınır)
  - `tests/e2e/*` (saf v3 sistem ve duman testleri yerleştirilir)
- **Mühendislik Sorumluluğu:**
  - Kök `tests/` dizinindeki eski C2 testlerini (`test_protocol.c`, `test_session.c`, vb.) `legacy/v2/tests/` altına taşımak.
  - Kök `tests/` dizinini yalnızca platform düzeyindeki uçtan uca (E2E), sistem ve duman testlerine ayırmak.

---

### [BLOK 10] Dokümantasyon, Mimari Harita ve Nihai Kabul Smoke Testi

#### Commit 19: `docs(architecture): update README.md, DIRECTORY_STRUCTURE.md and SCOPE.md with unified DevEx and Faz 7 specification` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `README.md` (kök)
  - `plan/DIRECTORY_STRUCTURE.md`
  - `plan/README.md`
  - `plan/SCOPE.md`
- **Mühendislik Sorumluluğu:**
  - Kök `README.md` dosyasını baştan yazarak kullanıcıya yeni `rico` CLI kullanım kılavuzunu (Hızlı Başlangıç, `rico server start`, `rico test run`) sunmak.
  - `plan/DIRECTORY_STRUCTURE.md` dosyasını `legacy/v2/` ve `cmd/rico` bileşenlerini yansıtacak şekilde güncellemek.
  - Faz 7 başarı kriterlerini ve mimari kazanımlarını dokümantasyona işlemek.

#### Commit 20: `test(smoke): execute end-to-end physical smoke test script and sign off on Phase 7 production readiness` (Mehmet8-Dev)
- **Etkilenen Dosyalar:**
  - `scripts/physical_smoke_test.sh`
  - `CHANGELOG.md`
- **Mühendislik Sorumluluğu:**
  - Tek satırda çalışan `scripts/physical_smoke_test.sh` kabul betiğini yazmak:
    - `make clean && make all`
    - `rico db up && rico db migrate`
    - `rico server start --daemon` (arka planda)
    - `rico test run --plugin t1082`
    - `rico db status`
    - `rico server stop && rico db down`
  - Tüm sürecin sıfır hata ve sıfır artık ile tamamlandığını terminalde kanıtlamak ve Faz 7'yi production-ready olarak mühürlemek.

---

## 5. Fiziksel Doğrulama ve Kabul Kriterleri (Definition of Done)

Faz 7 tamamlandığında projenin karşılaması zorunlu kesin mühendislik kriterleri:

1. **Sıfır v2 Kalıntısı:** Kök dizinde hiçbir v2 C2 dosyası (`src/main_server.c`, `generator/`, `docker/Dockerfile.server`, vb.) bulunmayacak; tüm eski kodlar `legacy/v2/` altında izole edilmiş olacaktır.
2. **Tek Hamlede Derleme:** Kök dizinde sadece `make all` yazıldığında Go Control Plane, C Ephemeral Runner ve Go Birleşik CLI derlenip `bin/` altında kullanıma hazır hale gelecektir.
3. **Gerçek PostgreSQL 5099 Uyumluluğu:** `rico db up && rico server start` dendiğinde hiçbir TLS veya `CHAR(64)` hash mismatch hatası alınmayacak; genesis bloğu ve WORM zinciri canlı veritabanında doğrulanacaktır.
4. **Zero-DB Local Dev Deneyimi:** Veritabanı kurmak istemeyen bir geliştirici `rico server start --dev` diyerek platformu anında bellekte çalıştırabilecektir.
5. **Tek Satırda Eklenti Doğrulaması:** `rico test run --plugin t1082` komutu tek başına tüm ortam değişkenlerini ve SDK bağımlılıklarını yöneterek yapılandırılmış JSON kanıt çıktısı üretecektir.
6. **Mühendislik Dürüstlüğü:** Tüm metrikler ve test sonuçları gerçek çıktılar üzerinden raporlanacak; sahte mock başarı iddialarına asla yer verilmeyecektir.
