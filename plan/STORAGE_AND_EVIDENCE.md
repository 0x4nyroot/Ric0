# 🗄️ Rric00 (Rico) — Veri Mimarisi ve Kanıt Defteri (Storage & Evidence Ledger)

> **Veritabanı:** PostgreSQL 16+  
> **Zorunlu Port:** `5099` (İstisnasız, [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) Kuralı)  
> **Konsept:** ACID Uyumlu İlişkisel Model + Kriptografik SHA-256 Değiştirilemez Kanıt Defteri (Tamper-Evident Ledger)  

---

## 1. Veritabanı Port Kuralı ve Bağlantı Havuzu

Platformun veritabanı portu **istisnasız `5099`** olarak yapılandırılmıştır. Docker servisleri, ortam değişkenleri ve Go `pgxpool` yapılandırmaları bu portu zorunlu tutar:

```
# .env ve Docker Konfigürasyonu
RICO_DB_HOST=127.0.0.1
RICO_DB_PORT=5099
RICO_DB_NAME=rric00_evidence_db
RICO_DB_USER=rric00_admin
RICO_DB_SSLMODE=verify-full
```

---

## 2. Varlık-İlişki Modeli (Entity-Relationship Diagram)

```mermaid
erDiagram
    WORKSPACES ||--o{ SCOPES : contains
    WORKSPACES ||--o{ CAMPAIGNS : runs
    SCOPES ||--o{ TARGETS : covers
    CAMPAIGNS ||--o{ VALIDATION_RUNS : executes
    TARGETS ||--o{ VALIDATION_RUNS : targets
    VALIDATION_RUNS ||--o{ EVIDENCE_ARTIFACTS : produces
    VALIDATION_RUNS ||--o{ AUDIT_LEDGER : audits

    WORKSPACES {
        uuid id PK
        string name
        string client_organization
        timestamp created_at
    }

    SCOPES {
        uuid id PK
        uuid workspace_id FK
        string name
        jsonb allowed_cidrs
        jsonb blacklisted_ips
        timestamp window_start
        timestamp window_end
        text signing_pubkey
    }

    TARGETS {
        uuid id PK
        uuid scope_id FK
        inet ip_address
        string hostname
        string os_type
        string arch
        timestamp last_verified_at
    }

    CAMPAIGNS {
        uuid id PK
        uuid workspace_id FK
        string name
        string mitre_profile
        string status
        timestamp started_at
        timestamp finished_at
    }

    VALIDATION_RUNS {
        uuid id PK
        uuid campaign_id FK
        uuid target_id FK
        string plugin_id
        string current_state
        int duration_ms
        boolean cleanup_verified
        timestamp created_at
        timestamp finished_at
    }

    EVIDENCE_ARTIFACTS {
        uuid id PK
        uuid run_id FK
        string artifact_type
        text raw_output
        string sha256_digest
        jsonb metadata
        timestamp captured_at
    }

    AUDIT_LEDGER {
        bigserial sequence_id PK
        uuid run_id FK
        string event_type
        string prev_block_hash
        string current_block_hash
        timestamp block_timestamp
    }
```

---

## 3. PostgreSQL DDL Şema Tanımı (`migrations/001_initial_schema.sql`)

```sql
-- PostgreSQL 16+ Schema for Rric00 (Port 5099)
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Çalışma Alanları (Multi-Tenant Workspaces)
CREATE TABLE workspaces (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(128) NOT NULL,
    client_organization VARCHAR(128) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Doğrulama Kapsamları (Authorized Scopes)
CREATE TABLE scopes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name VARCHAR(128) NOT NULL,
    allowed_cidrs JSONB NOT NULL,
    blacklisted_ips JSONB NOT NULL,
    window_start TIMESTAMPTZ NOT NULL,
    window_end TIMESTAMPTZ NOT NULL,
    signing_pubkey TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Hedef Sistemler (Targets)
CREATE TABLE targets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scope_id UUID NOT NULL REFERENCES scopes(id) ON DELETE RESTRICT,
    ip_address INET NOT NULL,
    hostname VARCHAR(256),
    os_type VARCHAR(64) NOT NULL DEFAULT 'linux',
    arch VARCHAR(32) NOT NULL DEFAULT 'x86_64',
    last_verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. Doğrulama Kampanyaları (Validation Campaigns)
CREATE TABLE campaigns (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    workspace_id UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name VARCHAR(128) NOT NULL,
    mitre_profile VARCHAR(128),
    status VARCHAR(32) NOT NULL DEFAULT 'CREATED',
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Doğrulama Koşumları (Validation Runs - FSM State)
CREATE TABLE validation_runs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    campaign_id UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE RESTRICT,
    plugin_id VARCHAR(128) NOT NULL,
    current_state VARCHAR(64) NOT NULL DEFAULT 'STATE_PENDING',
    duration_ms INT DEFAULT 0,
    cleanup_verified BOOLEAN NOT NULL DEFAULT FALSE,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);

-- 6. Adli Kanıt Kayıtları (Evidence Artifacts)
CREATE TABLE evidence_artifacts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    run_id UUID NOT NULL REFERENCES validation_runs(id) ON DELETE CASCADE,
    artifact_type VARCHAR(64) NOT NULL, -- 'stdout', 'pcap', 'auditd_event'
    raw_output TEXT,
    sha256_digest CHAR(64) NOT NULL,
    metadata JSONB,
    captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Kriptografik Değiştirilemez Denetim Defteri (Tamper-Evident Audit Ledger)
CREATE TABLE audit_ledger (
    sequence_id BIGSERIAL PRIMARY KEY,
    run_id UUID REFERENCES validation_runs(id) ON DELETE RESTRICT, -- Nullable for genesis & system events; RESTRICT to prevent tampering
    event_type VARCHAR(64) NOT NULL,
    prev_block_hash CHAR(64) NOT NULL,
    current_block_hash CHAR(64) NOT NULL,
    block_timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Performans İndeksleri
CREATE INDEX idx_validation_runs_state ON validation_runs(current_state);
CREATE INDEX idx_validation_runs_target ON validation_runs(target_id);
CREATE INDEX idx_evidence_sha256 ON evidence_artifacts(sha256_digest);
CREATE INDEX idx_audit_ledger_seq ON audit_ledger(sequence_id);
```

---

## 4. Kriptografik Kanıt Zinciri Algoritması (WORM Ledger)

Kanıtların sonradan değiştirilmesini veya denetimden kaçırılmasını önlemek için her yeni kanıt kaydı, önceki kaydın hash'i ile zincirlenir:

```mermaid
flowchart LR
    Block0["Genesis Block\nHash: SHA256('GENESIS')"] --> Block1
    subgraph Block1 ["Denetim Bloku #1"]
        H1["Current Hash:\nSHA256(Block0.Hash + RunID + Event + ArtifactSHA)"]
    end
    Block1 --> Block2
    subgraph Block2 ["Denetim Bloku #2"]
        H2["Current Hash:\nSHA256(Block1.Hash + RunID + Event + ArtifactSHA)"]
    end
    Block2 --> BlockN["Blok #N ..."]
```

### Go Uygulama Mantığı (`internal/evidence/ledger.go`)

> ⚠️ **Mühendislik Kuralı (PostgreSQL TIMESTAMPTZ Uyumu):** PostgreSQL `TIMESTAMPTZ` veri tipi mikrosaniye (6 hane) çözünürlüğündedir. Hash hesaplamasında Go `time.Time` nesnesinin nanosaniye haneleri kullanılırsa, veritabanından geri okunan verilerle zincir doğrulanamaz (`LEDGER_INTEGRITY_BREACH` sahte alarmı). Bu nedenle `UnixMicro()` zaman damgası esas alınır:

```go
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// ComputeNextLedgerHash mikrosaniye hassasiyetinde deterministik ve PostgreSQL TIMESTAMPTZ ile %100 uyumlu hash üretir.
func ComputeNextLedgerHash(prevHash string, runID string, eventType string, artifactSHA string, t time.Time) string {
	payload := fmt.Sprintf("%s|%s|%s|%s|%d", prevHash, runID, eventType, artifactSHA, t.UnixMicro())
	digest := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(digest[:])
}
```
Bu sayede veritabanındaki tek bir satır dahi tahrif edilse, tüm zincir kırılır ve adli doğrulama hatası (`LEDGER_INTEGRITY_BREACH`) oluşur.
