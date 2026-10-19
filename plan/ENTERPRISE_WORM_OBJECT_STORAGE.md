# 🗄️ Rric00 (Rico) — Kurumsal WORM Nesne Depolama ve PostgreSQL BLOB Ayrıştırma Şartnamesi (Enterprise WORM Object Storage & BLOB Decoupling)

> **Platform:** Evidence-Driven Security Validation Platform  
> **Depolama Katmanı:** Hibrit Model (PostgreSQL 16+ Port: 5099 [İlişkisel Durum & Denetim Defteri] + MinIO / S3 WORM Object Storage [Uyumluluk Kilitli Kanıt Kasası])  
> **Yasal & Adli Uyumluluk:** SEC Rule 17a-4, FINRA Rule 4511, NIST SP 800-86, ISO/IEC 27037  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (PostgreSQL Port 5099, Sıfır Kalıntı / Zero-Residue, Kanıt Bütünlüğü)

---

## 1. Yönetici Özeti ve Mimari Gerekçe (Motivation & Paradigm Shift)

Rric00 platformunun önceki fazlarında (Faz 2 & Faz 3), doğrulama ajanı (Runner) tarafından toplanan tüm adli kanıtlar (`stdout`, `stderr`, `pcap`, `auditd` JSON ve bellek özetleri), doğrudan PostgreSQL veritabanındaki `evidence_artifacts.raw_output TEXT` sütununa yazılmaktaydı.

Küçük laboratuvar testlerinde çalışan bu yaklaşım, kurumsal seviyede yüksek hacimli doğrulama kampanyalarında (kampanya başına onlarca gigabayt pcap, telemetri akışı ve işlem dökümü) veritabanı motoru üzerinde ciddi operasyonel ve mimari darboğazlar yaratmaktadır:

### PostgreSQL Üzerindeki BLOB Yükünün Yarattığı 4 Temel Kriz

1. **WAL (Write-Ahead Logging) Şişmesi ve Çarpan Etkisi:**
   PostgreSQL, satır içi veya TOAST (The Oversized-Attribute Storage Technique) ile saklanan metin/ikili BLOB'ları her güncellediğinde veya eklediğinde tam sayfa yazma (Full Page Writes) mekanizması nedeniyle WAL loglarında 2x-3x oranında yazma amplifikasyonuna yol açar. 100 GB'lık kanıt verisi, diske 250+ GB WAL olarak yansır; bu durum replikasyon gecikmesini (replication lag) fırlatır.
2. **VACUUM ve Tablo Şişmesi (Table Bloat):**
   Büyük BLOB'ların bulunduğu tablolarda `autovacuum` süreçleri disk I/O sınırlarına takılır, sayfa temizliği gecikir ve veritabanı dosya boyutu efektif verinin 3-5 katına çıkarak disk tükenmesine davetiye çıkarır.
3. **Paylaşılan Bellek (Buffer Cache) Kirlenmesi:**
   Birkaç yüz megabaytlık pcap dosyasını çeken tek bir analist sorgusu, PostgreSQL'in `shared_buffers` alanındaki indeks ve durum tablolarını bellekten tahliye ederek diğer tüm FSM orkestrasyon sorgularının diskten yavaş okunmasına sebep olur.
4. **Adli/Yasal Değiştirilemezlik (WORM) Eksikliği:**
   PostgreSQL `SUPERUSER` veya `rric00_admin` yetkisine sahip bir veritabanı yöneticisi, SQL sorgusuyla `UPDATE evidence_artifacts SET raw_output = ...` çalıştırabilir. Defter zinciri hash uyuşmazlığı tespit etse dahi, kanıtın orijinal hali kaybedilmiş olur. Gerçek kurumsal ve adli kanıt sistemleri, donanımsal/protokol seviyesinde silme ve değiştirmeye karşı kilitli **WORM (Write-Once-Read-Many)** nesne depolama talep eder.

---

## 2. İki Katmanlı Hibrit Depolama Mimarisi (Decoupled Hybrid Architecture)

Yeni mimaride, veritabanı ile ham dosya depolama katmanı kesin sınırlarla birbirinden ayrılmıştır:

```mermaid
flowchart TB
    subgraph ExecutionLayer ["Hedef Yürütme Katmanı (Target Host)"]
        Runner["C Ephemeral Runner<br/>(Saf C11, musl-static)"]
    end

    subgraph ControlPlaneLayer ["Go Control Plane (Orkestratör)"]
        TCPReceiver["Wire Protocol v3 Alıcı<br/>(ChaCha20-Poly1305 / AAD Doğrulaması)"]
        ZeroCopyStreamer["Streaming Ingest Engine<br/>(io.Pipe & In-Flight SHA-256)"]
        LedgerEngine["Audit Ledger Engine<br/>(WORM Hash Chaining)"]
    end

    subgraph StorageTier ["Ayrıştırılmış Veri ve Kanıt Katmanı"]
        subgraph PostgresTier ["PostgreSQL 16+ (Port: 5099)"]
            StateDB[("🗄️ Metadata & Durum DB<br/>• workspaces / targets<br/>• validation_runs (FSM)<br/>• evidence_artifacts (Refs & Digests)<br/>• audit_ledger (Hash Chain)")]
        end

        subgraph ObjectStorageTier ["WORM Object Storage (MinIO / S3)"]
            WORMStore[("🔒 S3 Object Lock (Compliance Mode)<br/>• s3://rric00-evidence-vault/<br/>• Değiştirilemez, Silinemez<br/>• Yasal Saklama Süresi (Örn: 365 Gün)<br/>• Root/Admin Dahil Bypassed Edilemez")]
        end
    end

    Runner ==>|"1. FRAME_EVIDENCE_STREAM<br/>(Parçalı İkili Akış)"| TCPReceiver
    TCPReceiver -->|"2. Zero-Copy Pipeline"| ZeroCopyStreamer
    ZeroCopyStreamer -->|"3. Streaming Multipart Upload<br/>(Object Lock Retention Header)"| WORMStore
    ZeroCopyStreamer -->|"4. Metadata, SHA-256 & S3 ETag / Key"| LedgerEngine
    LedgerEngine -->|"5. ACID Metadata Commit"| StateDB
```

### Katman Sorumluluk Matrisi

| Depolama Katmanı | Teknoloji | Port / Protokol | Saklanan Veri Tipleri | Güvenlik & Değiştirilemezlik Garantisi |
| :--- | :--- | :--- | :--- | :--- |
| **İlişkisel Durum & Denetim** | PostgreSQL 16+ | **TCP: 5099** (Zorunlu [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)) | Kampanyalar, Kapsam Yetkileri, FSM Durumları, Kanıt Referansları, SHA-256 Digest'ler, `audit_ledger` | ACID, pg_advisory_xact_lock, SHA-256 mikrosaniye zinciri |
| **WORM Kanıt Kasası** | MinIO Enterprise / AWS S3 | TCP: 9000 (S3 API / TLS 1.3) | Ham kanıtlar (Stdout, Stderr, Pcap, eBPF / auditd dökümleri, bellek haritaları) | S3 Object Lock `COMPLIANCE` modu, WORM yasal tutma (Legal Hold) |

---

## 3. S3 / MinIO Object Lock Uyumluluk Modu (Compliance Mode)

WORM nesne depolama, nesnelerin belirlenen saklama süresi (Retention Period) dolana kadar **hiçbir kullanıcı (AWS Root hesabı veya MinIO admin dahil)** tarafından silinmesini veya üzerine yazılmasını engeller:

1. **Mod Türü:** `COMPLIANCE` (Governance modundan farklı olarak, hiçbir IAM izni veya `BypassGovernanceRetention` başlığı kilidi aşamaz).
2. **Kova (Bucket) Yapılandırması:**
   - Kova oluşturulurken Object Lock zorunlu olarak aktif edilir (`--object-lock-enabled-for-bucket`).
   - Varsayılan saklama kuralı (Default Retention): 90 Gün / 365 Gün (müşteri sözleşmesine ve doğrulama profiline göre dinamik atanabilir).
3. **Yasal Saklama (Legal Hold):**
   - İnceleme altındaki kritik bulgular için nesneye bağımsız `Legal Hold: ON` bayrağı asılır; süre dolsa dahi hold kaldırılana kadar silinemez.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EnforceWORMObjectLockCompliance",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:PutObjectRetention",
        "s3:PutObjectLegalHold"
      ],
      "Resource": "arn:aws:s3:::rric00-evidence-vault/*",
      "Condition": {
        "StringNotEquals": {
          "s3:object-lock-mode": "COMPLIANCE"
        }
      }
    }
  ]
}
```

---

## 4. Sıfır Kopyalama ile Akış Aktarımı (Zero-Copy Streaming Ingest Pipeline)

C Ephemeral Runner'dan gelen kanıt akışı, Control Plane üzerinde asla devasa bellek tamponlarına (`[]byte` array) biriktirilmez. Go `io.Pipe`, `io.TeeReader` ve MinIO/S3 Multipart Streaming istemcisi ile sıfır kopyalama (zero-copy) veri hattı işletilir:

```mermaid
sequenceDiagram
    autonumber
    participant Runner as C Ephemeral Runner
    participant CP as Go CP Ingest Receiver
    participant S3 as MinIO / S3 WORM Vault
    participant DB as PostgreSQL (Port: 5099)

    Runner->>CP: FRAME_EVIDENCE_STREAM (Chunk #1, StreamID, Seq)
    CP->>CP: Poly1305 AEAD + AAD Doğrula
    CP->>S3: PutObjectStreaming (Part 1, PipeReader)
    Runner->>CP: FRAME_EVIDENCE_STREAM (Chunk #N, FLAG_LAST_CHUNK)
    CP->>CP: Poly1305 AEAD + AAD Doğrula
    CP->>S3: CompleteMultipartUpload(ETag)
    S3-->>CP: 200 OK (VersionID, ObjectKey, CommittedETag)
    CP->>CP: Verify In-Flight SHA256 == Runner_Claimed_SHA256
    CP->>DB: INSERT INTO evidence_artifacts (storage_backend, object_key, sha256_digest, ...)
    CP->>DB: AppendBlock(audit_ledger, run_id, sha256_digest)
    CP->>Runner: FRAME_EVIDENCE_ACK (sha256_digest, Status: SECURED)
```

### Go Akış ve Eşzamanlı SHA-256 Doğrulama Motoru (`internal/evidence/worm_streamer.go`)

```go
package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/minio/minio-go/v7"
)

var (
	ErrChecksumMismatch = errors.New("calculated in-flight sha256 does not match client attestation")
	ErrStorageDown      = errors.New("worm object storage unavailable, backpressure triggered")
)

type WORMStorageConfig struct {
	BucketName      string
	Endpoint        string
	UseSSL          bool
	RetentionDays   int
	RetentionMode   minio.RetentionMode // COMPLIANCE
}

type WORMUploadResult struct {
	ObjectKey       string
	BucketName      string
	Size            int64
	SHA256Digest    string
	ETag            string
	VersionID       string
	RetentionUntil  time.Time
}

type StreamingIngester struct {
	client *minio.Client
	cfg    WORMStorageConfig
}

func NewStreamingIngester(client *minio.Client, cfg WORMStorageConfig) *StreamingIngester {
	return &StreamingIngester{
		client: client,
		cfg:    cfg,
	}
}

// IngestEvidenceStream, TCP soketinden gelen akışı RAM'de tutmadan eşzamanlı olarak S3'e yazar ve SHA-256 doğrular.
func (s *StreamingIngester) IngestEvidenceStream(
	ctx context.Context,
	runID string,
	artifactType string,
	sourceStream io.Reader,
	expectedSHA256 string,
) (*WORMUploadResult, error) {
	pipeReader, pipeWriter := io.Pipe()
	hasher := sha256.New()

	// io.TeeReader ile okunan her bayt aynı anda hash motoruna ve pipe'a kopyalanır
	teeReader := io.TeeReader(sourceStream, hasher)

	now := time.Now().UTC()
	objectKey := fmt.Sprintf("runs/%s/%s_%s_%d.bin", runID, artifactType, now.Format("20060102_150405"), now.UnixMicro())
	retentionUntil := now.AddDate(0, 0, s.cfg.RetentionDays)

	errChan := make(chan error, 1)

	// Goroutine: TCP akışını Pipe'a basar (Fail-Closed: Akış kesilirse CloseWithError ile S3 yüklemesini iptal ettirir)
	go func() {
		_, copyErr := io.Copy(pipeWriter, teeReader)
		if copyErr != nil {
			pipeWriter.CloseWithError(copyErr)
		} else {
			pipeWriter.Close()
		}
		errChan <- copyErr
	}()

	// MinIO PutObject: PipeReader üzerinden streaming yükleme (RAM tüketimi sabit ~5MB buffer)
	uploadInfo, err := s.client.PutObject(ctx, s.cfg.BucketName, objectKey, pipeReader, -1, minio.PutObjectOptions{
		ContentType: "application/octet-stream",
		Mode:        s.cfg.RetentionMode,
		RetainUntilDate: retentionUntil,
		UserMetadata: map[string]string{
			"x-rric00-run-id":        runID,
			"x-rric00-artifact-type": artifactType,
		},
	})

	if err != nil {
		return nil, fmt.Errorf("%w: minio put failed: %v", ErrStorageDown, err)
	}

	// Akış hatasını kontrol et
	if streamErr := <-errChan; streamErr != nil {
		return nil, fmt.Errorf("evidence stream transmission failed: %w", streamErr)
	}

	calculatedSHA256 := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA256 != "" && calculatedSHA256 != expectedSHA256 {
		return nil, fmt.Errorf("%w: expected=%s, got=%s", ErrChecksumMismatch, expectedSHA256, calculatedSHA256)
	}

	return &WORMUploadResult{
		ObjectKey:      objectKey,
		BucketName:     s.cfg.BucketName,
		Size:           uploadInfo.Size,
		SHA256Digest:   calculatedSHA256,
		ETag:           uploadInfo.ETag,
		VersionID:      uploadInfo.VersionID,
		RetentionUntil: retentionUntil,
	}, nil
}
```

---

## 5. PostgreSQL (Port 5099) Şema Evrimi ve Geçiş DDL'i

Veritabanında `raw_output TEXT` sütunu kaldırılmakta, yerine değiştirilemez nesne referansları ve WORM kilit durumları eklenmektedir:

```sql
-- migrations/005_worm_object_storage.sql
-- Target Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Compliance)

BEGIN;

-- 1. evidence_artifacts Tablosunu WORM Referans Modeline Dönüştür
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

-- 2. Benzersizlik ve Arama Kısıtları
ALTER TABLE evidence_artifacts
    ADD CONSTRAINT uq_evidence_object_key UNIQUE (bucket_name, object_key);

CREATE INDEX idx_evidence_retention ON evidence_artifacts(worm_retention_until);
CREATE INDEX idx_evidence_storage_backend ON evidence_artifacts(storage_backend);

-- 3. audit_ledger ile Senkronizasyon Kısıtı
-- audit_ledger yalnızca SHA-256 özetini ve WORM referansını zincirler, asla BLOB tutmaz
COMMENT ON COLUMN evidence_artifacts.object_key IS 'S3 WORM nesne anahtarı (örn: runs/{run_id}/{type}_{ts}.bin)';
COMMENT ON COLUMN evidence_artifacts.sha256_digest IS 'Nesnenin mutlak SHA-256 kriptografik özeti; audit_ledger ile birebir eşleşir';

COMMIT;
```

---

## 6. Arıza Durumları, Geriye Basınç (Backpressure) ve Felaket Kurtarma

### 1. WORM Nesne Depolama Erişilemezliği
- MinIO / S3 servisi çökerse veya ağ koparsa, Control Plane asla sahte başarı raporlayamaz.
- **Fail-Closed Davranış:** Ingester, Runner'a `FRAME_HEARTBEAT` üzerinden TCP backpressure uygular veya `STATUS_STORAGE_UNAVAILABLE` döner.
- Bellekte sonsuz tamponlama yapılmaz (OOM riski önlenir). RAM tamponu maksimum 16 MB ile sınırlıdır; tampon dolduğunda Runner duraklatılır (`window_size = 0`).

### 2. Hash Uyuşmazlığı ve Kanıt Reddi
- Runner'ın imzaladığı SHA-256 ile Go Ingester'ın canlı akışta hesapladığı SHA-256 eşleşmezse:
  1. Nesne S3 üzerinde işaretlenir (`x-rric00-corrupted: true`).
  2. `evidence_artifacts` tablosuna kayıt **atılmaz**.
  3. `audit_ledger`'a `CORRUPTED_EVIDENCE_REJECTED` olayı düşülür.
  4. Kampanya derhal `STATE_FAILED_EVIDENCE_TAMPER` durumuna çekilir.

### 3. Coğrafi Yedeklilik (Cross-Region Replication)
- Kurumsal dağıtımlarda MinIO / AWS S3 kovaları `Active-Passive` veya `Active-Active` kova replikasyonu ile farklı veri merkezlerine senkronize edilir. Replikasyon sırasında S3 Object Lock etiketleri (`RetentionDate`, `Mode: COMPLIANCE`) kriptografik olarak korunur.

---

## 7. Matematiksel Doğrulama ve Performans Hesaplaması

### WAL Amplifikasyonu ve Veritabanı Yük Analizi

$$\text{Before (BLOB in Postgres)}: \quad \text{WAL Size} \approx \text{Artifact Size} \times 2.4 + \text{TOAST Overhead}$$
$$\text{After (WORM Decoupled)}: \quad \text{WAL Size} \approx \text{Fixed Row Metadata} \approx 420 \text{ bytes per artifact}$$

500 adet güvenlik kontrolü ve ortalama 10 MB'lık kanıt çıktısı üreten kurumsal bir doğrulama koşumunda:
- **Eski Yöntem (PostgreSQL 5099):** $500 \times 10\text{ MB} = 5\text{ GB}$ ham veri $\implies 12\text{ GB}$ WAL yazımı, yoğun disk I/O, autovacuum darboğazı.
- **Yeni Yöntem (WORM Decoupling):** PostgreSQL 5099 üzerine binen toplam veri: $500 \times 420\text{ bytes} \approx 210\text{ KB}$. Kanıt akışı doğrudan WORM nesne deposuna asenkron/streaming yazılır; veritabanı CPU kullanımı <%2, WAL boyutu ise ihmal edilebilir düzeyde kalır.
