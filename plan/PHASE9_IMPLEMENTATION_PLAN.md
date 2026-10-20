# 🗄️ Rric00 (Rico) — Faz 9: Kurumsal WORM Nesne Depolama & PostgreSQL 5099 BLOB Ayrıştırması

## Bütünleşik Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (16 Atomik Commit / 8 Blok / %50 - %50)

> **Tarih:** 2026-10-20  
> **Branch:** `feature/phase9-enterprise-worm-storage`  
> **Aşama:** Faz 9 — Kurumsal WORM Nesne Depolama (MinIO / S3 Object Lock COMPLIANCE Modu), PostgreSQL 5099 BLOB Yükünün Kaldırılması (Migrasyon 006), Go Sıfır Kopyalamalı (Zero-Copy) Streaming Ingest Hattı (`io.Pipe`), Defter Referans Ayrıştırması ve Kurcalanamaz Kanıt Kasası  
> **Geliştirici Ekip:**  
> - **Geliştirici 1 (0x4nyroot):** 1. ile 8. commit arası (MinIO/S3 WORM İstemcisi, WORM Yapılandırması, `io.Pipe` Sıfır Kopyalamalı Streaming Ingest Motoru, Evidence Ingester Entegrasyonu, PostgreSQL 5099 006 Migrasyonu, Model Evrimi, Evidence Repository WORM Güncellemesi ve In-Memory Dev Store Adaptasyonu).  
> - **Geliştirici 2 (Mehmet8-Dev):** 9. ile 16. commit arası (Audit Ledger BLOB Ayrıştırması, Ledger Bütünlük Testleri, Depolama Arıza & Tahrifat Güvenlik Kapıları, MinIO WORM İmmutability Testleri, Docker Compose MinIO Entegrasyonu, `rico evidence` CLI Komutları, E2E Wire-to-WORM Entegrasyon Testi ve Faz 9 Kabul Duman Testi).  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (PostgreSQL Port 5099 İstisnasız Kuralı, Sıfır Kalıntı / Zero-Residue, Fail-Closed Kapsam, Mühendislik Dürüstlüğü, Matematiksel Kesinlik)  
> **Referans Şartname:** [`plan/ENTERPRISE_WORM_OBJECT_STORAGE.md`](file:///home/mehmet/Rric00/plan/ENTERPRISE_WORM_OBJECT_STORAGE.md) ve [`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md)

---

## 1. Faz 9 Kapsamının Gerekçesi ve Mimari Dönüşüm (The 4 Crises)

Rric00 platformunun önceki fazlarında toplanan tüm adli kanıt çıktıları (`stdout`, `stderr`, `pcap`, bellek özetleri ve tasdik imzaları), doğrudan PostgreSQL veritabanındaki `evidence_artifacts.raw_output TEXT` sütununa yazılmaktaydı. Bu durum kurumsal ortamlarda 4 kritik operasyonel ve adli krize yol açmaktadır:

1. **WAL (Write-Ahead Logging) Şişmesi ve Çarpan Etkisi:**  
   PostgreSQL, satır içi veya TOAST (The Oversized-Attribute Storage Technique) ile saklanan metin/ikili BLOB'lar için tam sayfa yazma (Full Page Writes) mekanizması nedeniyle 2x-3x oranında yazma amplifikasyonuna yol açar. 100 GB kanıt verisi diske 250+ GB WAL olarak yansımakta ve replikasyonu kilitlemektedir.
2. **VACUUM ve Tablo Şişmesi (Table Bloat):**  
   Büyük BLOB sütunları içeren tablolarda `autovacuum` süreçleri I/O darboğazına girer, disk tüketimi efektif verinin 3-5 katına fırlar.
3. **Paylaşılan Bellek (Buffer Cache) Kirlenmesi:**  
   Büyük bir kanıt dosyasını çeken tek bir sorgu, PostgreSQL `shared_buffers` alanındaki FSM ve indeks sayfalarını tahliye ederek orkestrasyon motorunu yavaşlatır.
4. **Adli ve Yasal Değiştirilemezlik (WORM) Eksikliği:**  
   Veritabanı yöneticisi (DBA/Superuser) doğrudan SQL ile `UPDATE evidence_artifacts` çalıştırabilir. Gerçek adli bilişim ve kurumsal regülasyonlar (SEC Rule 17a-4, NIST SP 800-86, ISO/IEC 27037), donanımsal/protokol seviyesinde değiştirilemez **WORM (Write-Once-Read-Many)** nesne depolaması zorunlu kılar.

---

## 2. Faz 9 Hedef Hibrit Depolama ve Akış Mimarisi

```mermaid
sequenceDiagram
    autonumber
    participant Runner as C Ephemeral Runner
    participant CP as Go CP Ingest Receiver
    participant S3 as MinIO / S3 WORM Vault (Port 9000)
    participant DB as PostgreSQL (Port 5099)
    participant Ledger as Audit Ledger Engine

    Note over Runner, CP: 1. Wire v3 E2EE İmzalı Kanıt Akışı (Faz 8)
    Runner->>CP: FRAME_EVIDENCE_STREAM (Chunk 1..N + Ephemeral Ed25519 Attest)
    
    Note over CP, S3: 2. Sıfır Kopyalama ile io.Pipe Streaming Multipart Upload
    CP->>CP: io.TeeReader (Stream -> S3 & Stream -> In-Flight SHA256)
    CP->>S3: PutObjectStreaming (Object Lock COMPLIANCE, Retention: 365 Days)
    S3-->>CP: 200 OK (ETag, VersionID, ObjectKey)
    
    Note over CP, DB: 3. SHA-256 Eşleşme Doğrulaması ve BLOB'suz Metadata Kaydı
    CP->>CP: Verify In-Flight SHA256 == Attested SHA256
    CP->>DB: INSERT INTO evidence_artifacts (object_key, sha256_digest, size_bytes, retention_until, storage_backend='s3_worm')
    CP->>Ledger: AppendBlock(run_id, sha256_digest, object_key, attest_sig)
    Ledger->>DB: INSERT INTO audit_ledger (prev_hash, current_hash, artifact_sha, object_key)
    
    Note over CP, Runner: 4. Güvenli Doğrulama Onayı
    CP->>Runner: FRAME_EVIDENCE_ACK (Status: SECURED, SHA256)
```

---

## 3. PostgreSQL 5099 Şema Evrimi Sözleşmesi (Migrasyon 006)

PostgreSQL `evidence_artifacts` tablosundaki `raw_output TEXT` sütunu tamamen kaldırılarak yerine kurcalanamaz nesne referansları eklenir:

```sql
-- deployments/migrations/006_worm_object_storage.up.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Compliance)

BEGIN;

ALTER TABLE evidence_artifacts
    DROP COLUMN IF EXISTS raw_output,
    ADD COLUMN storage_backend VARCHAR(32) NOT NULL DEFAULT 's3_worm',
    ADD COLUMN bucket_name VARCHAR(128) NOT NULL DEFAULT 'rric00-evidence-vault',
    ADD COLUMN object_key VARCHAR(512) NOT NULL DEFAULT '',
    ADD COLUMN content_type VARCHAR(64) NOT NULL DEFAULT 'application/octet-stream',
    ADD COLUMN size_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN s3_etag VARCHAR(64) NOT NULL DEFAULT '',
    ADD COLUMN s3_version_id VARCHAR(128),
    ADD COLUMN worm_retention_until TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '365 days'),
    ADD COLUMN worm_lock_mode VARCHAR(32) NOT NULL DEFAULT 'COMPLIANCE',
    ADD COLUMN legal_hold_active BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE evidence_artifacts
    ADD CONSTRAINT uq_evidence_object_key UNIQUE (bucket_name, object_key);

CREATE INDEX idx_evidence_retention ON evidence_artifacts(worm_retention_until);
CREATE INDEX idx_evidence_storage_backend ON evidence_artifacts(storage_backend);

COMMIT;
```

---

## 4. 16 Atomik Commit / 8 Blok Uygulama Planı (Yukarıdan Aşağıya Dağılım)

### [BÖLÜM 1: 0x4nyroot] Commit 1 - 8: WORM İstemcisi, Sıfır Kopyalamalı Streaming Ingest & DB Ayrıştırması

#### Blok 1: MinIO / S3 WORM İstemci Katmanı ve Yapılandırma

- [ ] **Commit 1 (0x4nyroot):** `feat(store/worm): implement MinIO/S3 Object Lock COMPLIANCE storage client`
  - [`control-plane/internal/store/worm/client.go`](file:///home/mehmet/Rric00/control-plane/internal/store/worm/client.go) dosyasının oluşturulması (`minio.Client` wrapper).
  - Kova başlatma, otomatik `COMPLIANCE` modu Object Lock etkinleştirme ve varsayılan saklama (365 gün) kurallarının kodlanması.
  - Streaming `PutObject` ve `GetObjectStream` fonksiyonlarının yazılması; Legal Hold (`PutObjectLegalHold`) bayrağı desteği.
  - Birim test: [`control-plane/internal/store/worm/client_test.go`](file:///home/mehmet/Rric00/control-plane/internal/store/worm/client_test.go) (mock S3 API ile).
- [ ] **Commit 2 (0x4nyroot):** `feat(store/config): add WORM S3 configuration and environment variables`
  - [`control-plane/internal/store/config.go`](file:///home/mehmet/Rric00/control-plane/internal/store/config.go) içine S3 yapılandırma alanlarının eklenmesi: `RICO_S3_ENDPOINT` (varsayılan: `127.0.0.1:9000`), `RICO_S3_BUCKET` (`rric00-evidence-vault`), `RICO_S3_ACCESS_KEY`, `RICO_S3_SECRET_KEY`, `RICO_S3_USE_SSL`, `RICO_S3_RETENTION_DAYS` (365).
  - Port 5099 PostgreSQL konfigürasyonu ile WORM konfigürasyonunun ayrıştırılması.
  - Birim test: [`control-plane/internal/store/config_test.go`](file:///home/mehmet/Rric00/control-plane/internal/store/config_test.go) güncellenmesi.

#### Blok 2: Sıfır Kopyalamalı (Zero-Copy) Streaming Ingestion Motoru

- [ ] **Commit 3 (0x4nyroot):** `feat(evidence/worm): implement StreamingIngester with io.Pipe and in-flight SHA-256`
  - [`control-plane/internal/evidence/worm_streamer.go`](file:///home/mehmet/Rric00/control-plane/internal/evidence/worm_streamer.go) dosyasının kodlanması.
  - `io.TeeReader` ile gelen soket akışının aynı anda hem `sha256.New()` motoruna hem de `io.PipeWriter` üzerinden MinIO/S3 aktarımına yönlendirilmesi.
  - Hata durumunda `pipeWriter.CloseWithError(err)` ile S3 yüklemesinin derhal iptal ettirilmesi (fail-closed stream).
  - Birim test: [`control-plane/internal/evidence/worm_streamer_test.go`](file:///home/mehmet/Rric00/control-plane/internal/evidence/worm_streamer_test.go).
- [ ] **Commit 4 (0x4nyroot):** `feat(evidence/ingester): integrate StreamingIngester into EvidenceIngester workflow`
  - [`control-plane/internal/evidence/ingester.go`](file:///home/mehmet/Rric00/control-plane/internal/evidence/ingester.go) içerisindeki `raw_output` RAM tamponlamasının kaldırılması.
  - Tek parçalı (single-chunk) ve çok parçalı (multi-chunk) kanıtların RAM'de devasa byte dilimleri tutulmadan streaming olarak WORM deposuna aktarılması.
  - İmzalı kanıt tasdiki (Ed25519) ile canlı in-flight SHA-256 özetinin doğrulanması.
  - Birim test: [`control-plane/internal/evidence/ingester_test.go`](file:///home/mehmet/Rric00/control-plane/internal/evidence/ingester_test.go) güncellenmesi.

#### Blok 3: PostgreSQL 5099 Şema Evrimi (Migrasyon 006) ve Model Güncellemesi

- [ ] **Commit 5 (0x4nyroot):** `feat(migrations): create 006_worm_object_storage SQL migration for Port 5099`
  - [`deployments/migrations/006_worm_object_storage.up.sql`](file:///home/mehmet/Rric00/deployments/migrations/006_worm_object_storage.up.sql) ve `006_worm_object_storage.down.sql` dosyalarının oluşturulması.
  - `raw_output` sütununun kaldırılması, WORM nesne referansları (`storage_backend`, `bucket_name`, `object_key`, `size_bytes`, `s3_etag`, `worm_retention_until`, `worm_lock_mode`) eklenmesi.
  - İndeksler ve benzersizlik kısıtlarının (`uq_evidence_object_key`) tanımlanması.
- [ ] **Commit 6 (0x4nyroot):** `feat(store/models): update EvidenceArtifact entity for WORM decoupled references`
  - [`control-plane/internal/store/models.go`](file:///home/mehmet/Rric00/control-plane/internal/store/models.go) içindeki `EvidenceArtifact` yapısından `RawOutput` alanının çıkartılması, yeni WORM metaveri alanlarının (`ObjectKey`, `BucketName`, `StorageBackend`, `SizeBytes`, `S3ETag`, `RetentionUntil`, vb.) eklenmesi.
  - JSON etiketleri, serileştirme ve model doğrulayıcılarının güncellenmesi.
  - Birim test: [`control-plane/internal/store/models_test.go`](file:///home/mehmet/Rric00/control-plane/internal/store/models_test.go).

#### Blok 4: Repository ve Bellek İçi (Dev Mode) Katmanlarının Güncellenmesi

- [ ] **Commit 7 (0x4nyroot):** `feat(store/repository): refactor EvidenceRepository for WORM metadata persistence`
  - [`control-plane/internal/store/repository/evidence.go`](file:///home/mehmet/Rric00/control-plane/internal/store/repository/evidence.go) içerisindeki `INSERT` ve `SELECT` SQL sorgularının yeni WORM şemasına uyarlanması.
  - PostgreSQL 5099 üzerinde BLOB yazımının kesin olarak sonlandırılması.
  - Birim test: [`control-plane/internal/store/repository/evidence_test.go`](file:///home/mehmet/Rric00/control-plane/internal/store/repository/evidence_test.go).
- [ ] **Commit 8 (0x4nyroot):** `feat(store/memory): adapt MemoryStore for Zero-DB dev mode WORM emulation`
  - [`control-plane/internal/store/memory_store.go`](file:///home/mehmet/Rric00/control-plane/internal/store/memory_store.go) içinde WORM alanlarının simüle edilmesi (`--dev` Zero-DB modunun kesintisiz çalışması için).
  - Bellek içi WORM referans sözlüğünün oluşturulması.
  - Birim test: [`control-plane/internal/store/memory_store_test.go`](file:///home/mehmet/Rric00/control-plane/internal/store/memory_store_test.go).

---

### [BÖLÜM 2: Mehmet8-Dev] Commit 9 - 16: Audit Ledger Ayrıştırması, Güvenlik Kapıları, CLI & E2E Doğrulama

#### Blok 5: Kurcalanamaz Denetim Defteri (Audit Ledger) Ayrıştırması & Hash Bağlama

- [ ] **Commit 9 (Mehmet8-Dev):** `feat(evidence/ledger): decouple payload data from audit_ledger and bind S3 WORM digests`
  - [`control-plane/internal/evidence/ledger_service.go`](file:///home/mehmet/Rric00/control-plane/internal/evidence/ledger_service.go) ve [`ledger.go`](file:///home/mehmet/Rric00/control-plane/internal/evidence/ledger.go) güncellenmesi.
  - `audit_ledger` tablosuna devasa ham metin yazılması yerine yalnızca `s3://` URI referansı ve SHA-256 özetinin bağlanması; mikrosaniye hassasiyetli deterministik zincirin korunması.
- [ ] **Commit 10 (Mehmet8-Dev):** `test(evidence/ledger): verify microsecond ledger integrity with decoupled WORM references`
  - [`control-plane/internal/evidence/ledger_service_test.go`](file:///home/mehmet/Rric00/control-plane/internal/evidence/ledger_service_test.go) ve `ledger_test.go` içine WORM referans zincirleme testlerinin eklenmesi.
  - Tahrif edilmiş nesne anahtarı veya SHA-256 uyuşmazlığında zincir kırılmasının (`LEDGER_INTEGRITY_BREACH`) ampirik olarak doğrulanması.

#### Blok 6: Arıza Modları, Geriye Basınç (Backpressure) ve Tahrifat Savunması

- [ ] **Commit 11 (Mehmet8-Dev):** `feat(evidence/guard): implement storage down fail-closed backpressure and corruption tagging`
  - [`control-plane/internal/evidence/worm_streamer.go`](file:///home/mehmet/Rric00/control-plane/internal/evidence/worm_streamer.go) içinde MinIO/S3 servisi erişilemez olduğunda `ErrStorageDown` ile TCP soketine geriye basınç (backpressure) uygulanması; sınırsız RAM birikiminin engellenmesi (16 MB katı tavan).
  - SHA-256 hash uyuşmazlığında nesnenin S3 üzerinde `x-rric00-corrupted: true` olarak etiketlenmesi, DB kaydının iptali ve deftere `CORRUPTED_EVIDENCE_REJECTED` kaydı düşülmesi.
- [ ] **Commit 12 (Mehmet8-Dev):** `test(evidence/security): add in-flight checksum mismatch and WORM immutability tests`
  - MinIO Object Lock `COMPLIANCE` modunda saklanan bir nesnenin silinmeye (`DeleteObject`) veya üzerine yazılmaya çalışıldığında S3 API'sinin sertçe `403 Forbidden` döndürdüğünün test edilmesi.
  - Canlı akışta 1 bit manipüle edildiğinde `ErrChecksumMismatch` fırlatıldığının doğrulanması.

#### Blok 7: Konteyner Altyapısı, Ortam Değişkenleri & Operatör CLI

- [ ] **Commit 13 (Mehmet8-Dev):** `feat(deployments/docker): add MinIO service with Object Lock compliance to docker-compose`
  - [`deployments/docker/docker-compose.yml`](file:///home/mehmet/Rric00/deployments/docker/docker-compose.yml) ve `docker-compose.e2e.yml` içerisine `minio:RELEASE.2024` servisinin eklenmesi (Portlar: `9000:9000` S3 API, `9001:9001` Konsol).
  - MinIO başlatma komutunda Object Lock'un aktif edilmesi (`--object-lock-enabled-for-bucket`).
  - PostgreSQL 5099 ile MinIO servislerinin aynı izole ağda eşzamanlı ayağa kaldırılması.
- [ ] **Commit 14 (Mehmet8-Dev):** `feat(cli/evidence): add 'rico evidence' CLI commands for WORM inspection and fetch`
  - [`control-plane/cmd/rico/evidence.go`](file:///home/mehmet/Rric00/control-plane/cmd/rico/evidence.go) ve `evidence_test.go` dosyalarının oluşturulması.
  - Alt komutlar: `rico evidence list`, `rico evidence get <artifact-id>`, `rico evidence verify <artifact-id>` (S3'teki dosya ile DB SHA-256 ve defter zincirini karşılaştıran adli teftiş aracı).

#### Blok 8: Faz 9 Uçtan Uca Entegrasyon, Benchmark & Kabul Duman Testi

- [ ] **Commit 15 (Mehmet8-Dev):** `test(e2e/worm): verify end-to-end evidence streaming from runner to MinIO WORM and Postgres 5099`
  - [`control-plane/tests/e2e/worm_storage_test.go`](file:///home/mehmet/Rric00/control-plane/tests/e2e/worm_storage_test.go) dosyasının kodlanması.
  - C Runner'dan gelen Wire v3 çerçevelerinin Control Plane Ingester tarafından alınıp MinIO WORM kasasına sıfır-kopyalama ile akıtılması; PostgreSQL 5099'da `raw_output` sütununun bulunmadığının ve metadata kaydının başarıyla oluştuğunun doğrulanması.
- [ ] **Commit 16 (Mehmet8-Dev):** `test(smoke): implement and verify scripts/phase9_worm_smoke_test.sh`
  - [`scripts/phase9_worm_smoke_test.sh`](file:///home/mehmet/Rric00/scripts/phase9_worm_smoke_test.sh) kabul betiğinin yazılması.
  - Canlı PostgreSQL 5099 + MinIO 9000 ortamını ayağa kaldırma, migrasyon 006'yı yürütme, streaming kanıt yükleme, WORM silme korumasını (403 Forbidden) denetleme, PostgreSQL WAL/BLOB yükünün 0 bayt olduğunu doğrulama ve temiz çıkış yapma.

---

## 5. Faz 9 Kabul Kriterleri ve Başarı Metrikleri

[`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) dürüstlük prensiplerine uygun olarak Faz 9 başarı metrikleri ampirik ve matematiksel olarak ölçülür:

| Metrik | Hedef Değer | Doğrulama Yöntemi | İlgili Commit / Blok |
| :--- | :--- | :--- | :--- |
| **PostgreSQL 5099 BLOB Yükü** | **0 bayt `raw_output`** | Migrasyon 006 sonrası tablonun taranması; veritabanında metin BLOB bulunmaması | Commit 5, 6, 7 (Blok 3, 4) |
| **WORM Değiştirilemezlik (Immutability)** | **%100 Kilitli (403 Forbidden)** | S3 Object Lock COMPLIANCE modundaki kanıtı silme (`DeleteObject`) denemesinde HTTP 403 alınması | Commit 1, 12, 16 (Blok 1, 6, 8) |
| **Streaming RAM Tüketimi (Zero-Copy)** | **Sabit $O(1)$ (< 16 MB)** | 50 MB'lık kanıt aktarımı sırasında Go bellek profilinde RAM sıçraması olmaması (`io.Pipe`) | Commit 3, 4 (Blok 2) |
| **In-Flight SHA-256 Bütünlüğü** | **%100 Eşleşme** | Akış sırasında hesaplanan hash ile Runner Ed25519 tasdik özetinin tam uyuşması | Commit 3, 4, 11 (Blok 2, 6) |
| **Audit Ledger Senkronizasyonu** | **0 Bütünlük Hatası** | Her WORM nesnesinin SHA-256 ve S3 anahtarının defter mikrosaniye zincirine eksiksiz bağlanması | Commit 9, 10 (Blok 5) |
| **Veritabanı Port Uyumu** | **Kesinlikle 5099** | Veritabanı bağlantı havuzu ve ortam değişkenlerinde 5099 dışı port bulunmaması | [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) & Commit 2 |
| **Go & C Test Bütünlüğü** | **0 Hata** | `go test -v -race ./...` ve `make -C runner test` sıfır hata ile geçmesi | Tüm Bloklar |
