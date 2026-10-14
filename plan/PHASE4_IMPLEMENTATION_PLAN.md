# ⚙️ Rric00 (Rico) — Faz 4: Orkestrasyon, Kapsam Denetimi ve Sonlu Durum Makinesi

## Detaylı Mühendislik Uygulama ve Eşit Görev Paylaşım Planı (50% / 50%)

> **Tarih:** 2026-10-14  
> **Branch:** `refactor/production-readiness`  
> **Aşama:** Faz 4 — Orkestrasyon Çekirdeği, Fail-Closed Scope Gatekeeper Token İmzalama, Öncelikli İş Kuyruğu & Worker Havuzu, Sonlu Durum Makinesi (FSM) Entegrasyonu, Kanıt Alma ve C Runner Kapsam Doğrulaması  
> **Geliştirici Ekip:**  
> - **Geliştirici 1 (Mehmet):** Control Plane Orkestrasyon, Öncelikli İş Kuyruğu, Worker Havuzu, FSM Koordinasyonu & REST API  
> - **Geliştirici 2 (0x4nyroot):** Kriptografik Kapsam Token İmzalayıcı, C Runner Kapsam Doğrulayıcı, Kanıt Ayrıştırıcı (Ingester) & Sıfır Kalıntı Denetimi  
> **Bağlayıcı Kurallar:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md) (PostgreSQL Port 5099, Sıfır Kalıntı, Fail-Closed Scope, Mühendislik Dürüstlüğü)  
> **Referans Şartnameler:**  
> - [`plan/CONTROL_PLANE.md`](file:///home/mehmet/Rric00/plan/CONTROL_PLANE.md)  
> - [`plan/ARCHITECTURE.md`](file:///home/mehmet/Rric00/plan/ARCHITECTURE.md)  
> - [`plan/SCOPE.md`](file:///home/mehmet/Rric00/plan/SCOPE.md)  
> - [`plan/EPHEMERAL_RUNNER.md`](file:///home/mehmet/Rric00/plan/EPHEMERAL_RUNNER.md)  
> - [`plan/WIRE_PROTOCOL.md`](file:///home/mehmet/Rric00/plan/WIRE_PROTOCOL.md)  
> - [`plan/STORAGE_AND_EVIDENCE.md`](file:///home/mehmet/Rric00/plan/STORAGE_AND_EVIDENCE.md)  
> - [`plan/THREAT_MODEL.md`](file:///home/mehmet/Rric00/plan/THREAT_MODEL.md)  
> - [`plan/TESTING_AND_VERIFICATION.md`](file:///home/mehmet/Rric00/plan/TESTING_AND_VERIFICATION.md)

---

## 1. Hedef ve Kapsam Açıklaması (Executive Summary)

Faz 1'de C Ephemeral Runner çekirdeği (arena, executor, memfd, watchdog), Faz 2'de PostgreSQL 5099 tabanlı ACID 7 tablolu depolama katmanı ve WORM kanıt defteri, Faz 3'te ise Wire Protocol v3 (X25519 + Ed25519 el sıkışması, ChaCha20-Poly1305 AEAD ve TCP Dispatcher) tamamlanmıştır.

Şu an sistemdeki durum:
- TCP soketi üzerinde el sıkışıp şifreli paket alıp verebilen bir `WireDispatcher` ve `WireSession` mevcuttur.
- Bağımsız çalışan bir `ValidationFSM` ve `PersistentFSM` vardır.
- Temel CIDR ve zaman kontrolü yapan bir `Gatekeeper` ve `ScopeService` mevcuttur.
- Alt ağ başına hız sınırlayıcı `TargetLimiter` (Token Bucket) mevcuttur.
- WORM denetim defterini yöneten `LedgerService` hazırdır.

**Eksik Olan ve Faz 4'ün İnşa Edeceği Omurga:**
Tüm bu bağımsız parçaları uçtan uca bağlayan, görevleri kabul eden, önceliklendiren, hız sınırına tabi tutan, kriptografik yetki tokenı üreten, C Runner tarafında bu tokenı doğrulatan, görev icrasını FSM ile adım adım izleyen, kanıtı WORM defterine yazan ve temizlik onayını alıp süreci kapatan **Merkezi Orkestratör (Validation Orchestrator)** bulunmamaktadır.

Faz 4'ün hedefleri:
1. **Öncelikli İş Kuyruğu & Bounded Worker Havuzu:** Görevleri aciliyetine (`Emergency`, `High`, `Normal`, `Low`) göre sıralayan, eşzamanlılığı ve backpressure mekanizmasını yöneten, hedef IP/CIDR başına Token Bucket sınırını denetleyen kuyruk motoru.
2. **Kriptografik Görev & Kapsam Tokenı (Signed Scope Token):** Control Plane'in Ed25519 anahtarıyla imzalanan, hedef IP, görev ID, izinli plugin ve geçerlilik süresini içeren değiştirilemez yetki bileti.
3. **C Ephemeral Runner Kapsam Doğrulaması:** Runner'ın Control Plane anahtarıyla imzalanmamış veya süresi geçmiş tek bir görevi dahi çalıştırmadan `SCOPE_VIOLATION` ile fail-closed durması.
4. **Bütünleşik Orkestratör Motoru:** Bir doğrulama talebini alıp FSM durumlarını (`PENDING` -> `SCOPE_VALIDATING` -> `QUEUED` -> `DISPATCHED` -> `RUNNING` -> `EVIDENCE_COLLECTED` -> `CLEANED_UP` -> `COMPLETED`) PostgreSQL 5099 üzerinde satır düzeyinde kilitle (`SELECT FOR UPDATE`) yürüten merkezi koordinatör.
5. **Kanıt Ayrıştırma & Defter Kaydı:** Gelen kanıt parçalarını doğrulayıp `evidence_artifacts` tablosuna ve WORM `audit_ledger` defterine zincirleyen `EvidenceIngester`.
6. **C Runner Sıfır Kalıntı Denetimi (Zero-Residual Audit):** Runner'ın alt süreç, `/tmp`, `/dev/shm` artıklarını kontrol edip kalıntı durumunu `FRAME_CLEANUP_ACK` içinde raporlaması.
7. **REST / HTTP Yönetim API Uç Noktaları:** Doğrulama başlatma, durum sorgulama ve acil abort tetikleme uç noktaları.

---

## 2. Kullanıcı Onayı Gerektiren Tasarım Kararları (Design Invariants)

> [!IMPORTANT]
> **1. Fail-Closed Kapsam İhlali Protokolü:**  
> Kapsam denetimi iki aşamalıdır:  
> - **Aşama A (Control Plane Gatekeeper):** İstek API'ye geldiğinde hedefin izinli CIDR içinde olup olmadığı, karalistede yer alıp almadığı ve zaman penceresi kontrol edilir. İhlal varsa görev **asla kuyruğa alınmaz**, FSM `STATE_ABORTED` durumuna geçer ve 403 Forbidden döner.  
> - **Aşama B (Runner In-Situ Verification):** Runner, `FRAME_TASK_ASSIGN` aldığında payload içindeki Ed25519 imzalı tokenı doğrular. İmza geçersizse veya token süresi dolmuşsa Runner **hiçbir komut çalıştırmaz**, bellek alanını `explicit_bzero` ile sıfırlar ve `FRAME_TASK_ACK` içine `SCOPE_VIOLATION` hatası basarak durur.
>
> **2. PostgreSQL Port 5099 ve ACID Kilitleme Kuralı:**  
> FSM geçişleri sırasında eşzamanlı yarış koşullarını (race conditions) önlemek için `validation_runs` satırı `SELECT FOR UPDATE` ile kilitlenir. Tüm veritabanı işlemleri istisnasız **5099** portu üzerinden yürütülür.
>
> **3. Zorunlu Temizlik (Mandatory Cleanup Invariant):**  
> Test başarılı da olsa, zaman aşımına da uğrasa, hata da alsa sistem `STATE_RUNNING` veya `STATE_EVIDENCE_COLLECTED` durumundan doğrudan `STATE_COMPLETED` durumuna geçemez. Mutlaka `STATE_CLEANUP_ORDERED` adımından geçip Runner'dan kalıntısızlık teyidi almalıdır.

---

## 3. Uçtan Uca Faz 4 Mimari Akış Şeması

```mermaid
sequenceDiagram
    autonumber
    actor Analist as 🧑‍💻 Güvenlik Analisti / REST API
    participant Orch as ⚙️ Orchestrator (Mehmet)
    participant Scope as 🛡️ Scope & Token Signer (0x4nyroot)
    participant Queue as 📋 Job Queue & Worker Pool (Mehmet)
    participant FSM as 🔄 Persistent FSM (Postgres :5099)
    participant Disp as 📡 Wire Dispatcher (Mehmet)
    participant C as ⚡ C Ephemeral Runner (0x4nyroot)
    participant Ingest as 📦 Evidence Ingester & Ledger (0x4nyroot)

    Analist->>Orch: POST /api/v1/validations (Campaign, Target, Plugin)
    Orch->>FSM: Create Run (STATE_PENDING)
    Orch->>FSM: TransitionTo(STATE_SCOPE_VALIDATING)
    
    Orch->>Scope: EvaluateTarget(ScopeID, TargetIP)
    alt Kapsam Dışı / İhlal (Fail-Closed)
        Scope-->>Orch: SCOPE_VIOLATION Error
        Orch->>FSM: TransitionTo(STATE_ABORTED)
        Orch->>Ingest: RecordAuditLedger(EVENT_SCOPE_REJECTED)
        Orch-->>Analist: 403 Forbidden (SCOPE_VIOLATION)
    else Kapsam Geçerli
        Scope->>Scope: Ed25519 İmzalı Scope Token Üret
        Orch->>FSM: TransitionTo(STATE_QUEUED)
        Orch->>Queue: EnqueueJob(ValidationJob + SignedToken)
        Orch-->>Analist: 202 Accepted (RunID, Status=QUEUED)
    end

    Note over Queue, Orch: Worker Havuzu Görevi Çeker & Hız Denetimi Yapar
    Queue->>Queue: TargetLimiter.Allow(TargetSubnet)?
    Queue->>Orch: DispatchWorkerJob(Job)
    
    Orch->>Disp: GetActiveSession(TargetIP)
    Orch->>FSM: TransitionTo(STATE_DISPATCHED)
    Disp->>C: FRAME_TASK_ASSIGN (SignedScopeToken + Payload)

    Note over C: Runner Görevi ve İmzalı Tokenı Doğrular
    C->>C: Ed25519_Verify(ScopeToken, CP_Master_Pubkey)
    alt Token Geçersiz / Süresi Bitmiş
        C->>Disp: FRAME_TASK_ACK (Status=ERR_SCOPE_VIOLATION)
        Disp->>Orch: Scope Rejected Event
        Orch->>FSM: TransitionTo(STATE_ABORTED)
    else Token Doğrulandı
        C->>Disp: FRAME_TASK_ACK (Status=ACK_OK)
        Disp->>Orch: Task Started Event
        Orch->>FSM: TransitionTo(STATE_RUNNING)
        
        C->>C: memfd_create üzerinden izole yürütme & çıktı toplama
        C->>Disp: FRAME_EVIDENCE_STREAM (JSON Chunk + SHA256)
        
        Disp->>Ingest: IngestEvidence(Chunk)
        Ingest->>Ingest: Checksum Doğrula & DB'ye Kaydet
        Ingest->>Ingest: WORM Ledger Zincirine Blok Ekle (5099)
        Orch->>FSM: TransitionTo(STATE_EVIDENCE_COLLECTED)
        Disp->>C: FRAME_EVIDENCE_ACK

        Orch->>FSM: TransitionTo(STATE_CLEANUP_ORDERED)
        Disp->>C: FRAME_CLEANUP_ORDER
        
        C->>C: Alt süreçleri reap et, /tmp artıklarını temizle
        C->>C: explicit_bzero ile belleği sıfırla
        C->>Disp: FRAME_CLEANUP_ACK (Residue=0, Clean=True)
        
        Orch->>FSM: TransitionTo(STATE_COMPLETED)
        Disp->>C: FRAME_TERMINATE
        C->>C: exit(0)
    end
```

---

## 4. Mühendisler Arası Eşit Görev Dağılım Matrisi (%50 / %50)

Faz 4, toplam **6 mantıksal aşamaya** ayrılmıştır. Her aşamada iki mühendis birbirini tamamlayan, bağımlılıkları net tanımlanmış modülleri geliştirir:

| Aşama | Mehmet (Geliştirici 1)<br>Control Plane & Concurrency | 0x4nyroot (Geliştirici 2)<br>Scope Crypto, Ingest & C Probe | İş Yükü & Eşitlik Dengesi |
| :--- | :--- | :--- | :--- |
| **Aşama 4.1**<br>Kuyruk ve İmzalı Yetki Çekirdeği | `internal/jobqueue/queue.go` & `queue_test.go`:<br>Öncelikli iş kuyruğu (Heap/Channel Priority Queue), iptal context'i, thread-safe deduplication ve kapasite sınırları. | `internal/scope/token_signer.go` & `token_signer_test.go`:<br>Ed25519 kriptografik görev ve kapsam tokenı imzalayıcı, JSON/Binary token şeması ve süre aşım denetimi. | Kuyruk mimarisi vs Kriptografik token motoru |
| **Aşama 4.2**<br>Worker Havuzu ve C Kapsam Doğrulama | `internal/jobqueue/worker_pool.go` & `worker_pool_test.go`:<br>Bounded goroutine worker havuzu, backpressure, TargetLimiter hız kısıtı entegrasyonu, worker retry/backoff. | `runner/include/scope.h`, `runner/src/scope.c` & `test_scope.c`:<br>C Runner Ed25519 scope token doğrulayıcı, geçerlilik süresi kontrolü, fail-closed iptal mekanizması. | Go Worker Concurrency vs C Runner İmza Doğrulama |
| **Aşama 4.3**<br>Merkezi Orkestratör ve Kanıt Alımı | `internal/orchestrator/orchestrator.go`:<br>Orchestrator koordinatör motoru, `StartValidation`, `ExecuteJob`, FSM durum geçişleri ve Dispatcher oturum eşleştirmesi. | `internal/evidence/ingester.go`, `validator.go` & `ingester_test.go`:<br>Kanıt ayrıştırıcı, şema doğrulayıcı, chunk birleştirici, `evidence_artifacts` ve WORM ledger kaydı. | Orkestrasyon akışı vs Kanıt akışı ve adli kayıt |
| **Aşama 4.4**<br>Kalıntı Denetimi ve FSM Güvenliği | `internal/statemachine/guards.go` & `persistent_fsm.go` iyileştirmesi:<br>FSM durum geçiş güvenlik koşulları, zaman aşımı bekçisi (watchdog timer goroutine), fail-closed kilit yönetimi. | `runner/src/cleanup.c`, `runner/include/cleanup.h` genişletmesi & `session.c` entegrasyonu:<br>Kalıntısızlık denetimi (`/tmp`, `/dev/shm`, zombi süreç taraması), `FRAME_CLEANUP_ACK` telemetrisi. | Durum makinesi kilitleri vs C süreç kalıntı denetimi |
| **Aşama 4.5**<br>REST API ve Runner Yaşam Döngüsü | `cmd/rico-server/api.go` & `api_test.go`:<br>`POST /api/v1/validations`, `GET /api/v1/validations/{id}`, `POST /abort` HTTP handler'ları, JSON DTO'lar, graceful shutdown. | `runner/src/session.c` & `main.c` Faz 4 entegrasyonu:<br>İmzalı token doğrulama adımı, görev ve temizlik durum kodları yayılımı, canlı ağ hata yönetimi. | REST HTTP arayüzü vs C istemci tam entegrasyonu |
| **Aşama 4.6**<br>Uçtan Uca Entegrasyon & Stres | `internal/orchestrator/e2e_test.go`:<br>Orchestrator + WorkerPool + Scope + FSM + PostgreSQL 5099 uçtan uca entegrasyon testi, `go test -race` (0 data race). | `runner/tests/test_e2e_lifecycle.c` & Valgrind/ASan doğrulama:<br>C Runner'ın canlı TCP üzerinden imzalı görevi alıp, doğrulayıp, temizlenip sıfır sızıntıyla çıktığının Valgrind ile ispatı. | Go E2E testi vs C Valgrind/ASan bellek testi |

---

## 5. Ayrıntılı Dosya ve Kod Spesifikasyonları

### A. Mehmet (Geliştirici 1) — Control Plane Orkestrasyon, Kuyruk ve API

#### 1. `control-plane/internal/jobqueue/queue.go`
Öncelikli iş kuyruğu tasarımı:
```go
package jobqueue

import (
	"container/heap"
	"context"
	"errors"
	"sync"
	"time"
)

type Priority int

const (
	PriorityEmergency Priority = 0 // En yüksek öncelik (Acil kontroller / killswitch)
	PriorityHigh      Priority = 1
	PriorityNormal    Priority = 2
	PriorityLow       Priority = 3
)

type ValidationJob struct {
	RunID            string
	CampaignID       string
	TargetID         string
	ScopeID          string
	TargetIP         string
	PluginID         string
	Priority         Priority
	SignedScopeToken []byte
	Payload          []byte
	Timeout          time.Duration
	CreatedAt        time.Time
	index            int // heap.Interface için dahili indeks
}

type PriorityJobQueue struct {
	mu         sync.Mutex
	items      priorityHeap
	jobMap     map[string]*ValidationJob // RunID ile tekilleştirme
	notifyChan chan struct{}
	closed     bool
	capacity   int
}

func NewPriorityJobQueue(capacity int) *PriorityJobQueue
func (q *PriorityJobQueue) Push(job *ValidationJob) error
func (q *PriorityJobQueue) Pop(ctx context.Context) (*ValidationJob, error)
func (q *PriorityJobQueue) Remove(runID string) bool
func (q *PriorityJobQueue) Len() int
func (q *PriorityJobQueue) Close()
```

#### 2. `control-plane/internal/jobqueue/worker_pool.go`
Eşzamanlı worker havuzu ve Token Bucket entegrasyonu:
```go
package jobqueue

import (
	"context"
	"net"
	"sync"
	"time"
)

type JobHandler interface {
	ExecuteJob(ctx context.Context, job *ValidationJob) error
}

type WorkerPool struct {
	workers    int
	queue      *PriorityJobQueue
	limiter    *TargetLimiter
	handler    JobHandler
	wg         sync.WaitGroup
	ctx        context.Context
	cancel     context.CancelFunc
}

func NewWorkerPool(workers int, queue *PriorityJobQueue, limiter *TargetLimiter, handler JobHandler) *WorkerPool
func (wp *WorkerPool) Start()
func (wp *WorkerPool) Stop()
```
*Mühendislik Garantisi:* Hedef IP için Token Bucket (`limiter.Allow(net.ParseIP(job.TargetIP))`) izin vermezse iş üstel geri çekilme (`exponential backoff`) ile kuyruk başına geri bırakılır; hedef ağın saturasyona uğratılması engellenir.

#### 3. `control-plane/internal/orchestrator/orchestrator.go`
Merkezi orkestratör bileşeni:
```go
package orchestrator

import (
	"context"
	"time"
	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/jobqueue"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

type ValidationRequest struct {
	CampaignID string
	TargetID   string
	PluginID   string
	Priority   jobqueue.Priority
	Parameters map[string]string
	Timeout    time.Duration
}

type Orchestrator struct {
	repos       *repository.Repositories
	scopeSvc    *scope.ScopeService
	tokenSigner *scope.TokenSigner
	limiter     *jobqueue.TargetLimiter
	queue       *jobqueue.PriorityJobQueue
	workerPool  *jobqueue.WorkerPool
	dispatcher  *WireDispatcher
	ledgerSvc   *evidence.LedgerService
	ingester    *evidence.EvidenceIngester
}

func NewOrchestrator(cfg OrchestratorConfig) (*Orchestrator, error)
func (o *Orchestrator) Start(ctx context.Context) error
func (o *Orchestrator) Stop() error
func (o *Orchestrator) StartValidation(ctx context.Context, req ValidationRequest) (string, error)
func (o *Orchestrator) AbortValidation(ctx context.Context, runID string, reason string) error
func (o *Orchestrator) ExecuteJob(ctx context.Context, job *jobqueue.ValidationJob) error
```

#### 4. `control-plane/cmd/rico-server/api.go`
REST API Uç Noktaları:
- `POST /api/v1/validations`: JSON formatında kampanya, hedef ve eklenti parametrelerini alır, `StartValidation` çağırır ve HTTP 202 Accepted döner.
- `GET /api/v1/validations/{id}`: Durum makinesi durumunu (`current_state`), geçen süreyi ve hata mesajını döner.
- `POST /api/v1/validations/{id}/abort`: `AbortValidation` tetikleyerek ilgili runner oturumuna acil killswitch sinyali gönderir.
- `GET /api/v1/evidence/{run_id}`: Doğrulama çıktısını ve defter SHA-256 özetini döner.

---

### B. 0x4nyroot (Geliştirici 2) — Kapsam Token Kriptografisi, C Runner ve Kanıt Alımı

#### 1. `control-plane/internal/scope/token_signer.go`
Ed25519 Kriptografik Kapsam Yetki Belgesi Üreticisi:
```go
package scope

import (
	"crypto/ed25519"
	"time"
)

type ScopeTokenPayload struct {
	TaskID      string `json:"task_id"`
	ScopeID     string `json:"scope_id"`
	TargetIP    string `json:"target_ip"`
	PluginID    string `json:"plugin_id"`
	ValidUntil  int64  `json:"valid_until"` // Unix timestamp (saniye)
	Nonce       string `json:"nonce"`
}

type SignedScopeToken struct {
	Payload   ScopeTokenPayload `json:"payload"`
	RawJSON   []byte            `json:"raw_json"`
	Signature []byte            `json:"signature"` // 64-bayt Ed25519 imza
}

type TokenSigner struct {
	masterPrivKey ed25519.PrivateKey
	masterPubKey  ed25519.PublicKey
}

func NewTokenSigner(privKey ed25519.PrivateKey) (*TokenSigner, error)
func (s *TokenSigner) IssueToken(taskID, scopeID, targetIP, pluginID string, validity time.Duration) (*SignedScopeToken, []byte, error)
func (s *TokenSigner) VerifyToken(rawJSON []byte, signature []byte) (*ScopeTokenPayload, error)
```

#### 2. `runner/include/scope.h` & `runner/src/scope.c`
C Ephemeral Runner İmzalı Kapsam Doğrulayıcı:
```c
#ifndef RICO_RUNNER_SCOPE_H
#define RICO_RUNNER_SCOPE_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include "crypto.h"

#define RICO_SCOPE_OK              0
#define RICO_SCOPE_ERR_INVALID_SIG -1
#define RICO_SCOPE_ERR_EXPIRED     -2
#define RICO_SCOPE_ERR_IP_MISMATCH -3
#define RICO_SCOPE_ERR_MALFORMED   -4

typedef struct {
    char task_id[64];
    char scope_id[64];
    char target_ip[48];
    char plugin_id[64];
    int64_t valid_until;
} runner_scope_token_t;

int runner_scope_verify_and_parse(
    const uint8_t *token_json,
    size_t token_json_len,
    const uint8_t signature[RICO_ED25519_SIG_SIZE],
    const uint8_t master_pubkey[RICO_ED25519_PUBKEY_SIZE],
    time_t current_time,
    runner_scope_token_t *out_token
);

#endif
```
*Mühendislik Kuralı:* İmza denetimi başarısız olursa fonksiyon `-1` döner; `session.c` görevi kesinlikle çalıştırmaz ve arenayı sıfırlar (`Fail-Closed`).

#### 3. `control-plane/internal/evidence/ingester.go` & `validator.go`
Kanıt Ayrıştırıcı ve Doğrulama Motoru:
```go
package evidence

import (
	"context"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

type EvidenceIngester struct {
	evidenceRepo store.EvidenceRepository
	ledgerSvc    *LedgerService
}

func NewEvidenceIngester(evRepo store.EvidenceRepository, ledger *LedgerService) *EvidenceIngester
func (ei *EvidenceIngester) IngestChunk(ctx context.Context, runID string, chunk *protocol.EvidenceChunkPayload) (*store.EvidenceArtifact, error)
```
- Chunk verisini Base64'ten çözer.
- SHA-256 özetini sabit zamanlı (`subtle.ConstantTimeCompare`) doğrular.
- `evidence_artifacts` tablosuna INSERT eder.
- `ledgerSvc.RecordEvent` çağırarak adli deftere hash zinciri ekler.

#### 4. `runner/src/cleanup.c` (Kalıntısızlık Denetimi Genişletmesi)
Hedef makinede iz kalmadığını denetleyen fonksiyonlar:
```c
int runner_cleanup_verify_residual(void) {
    // 1. Zombi veya yetim alt süreç kontrolü
    if (g_child_pid > 0) {
        kill(g_child_pid, SIGKILL);
        waitpid(g_child_pid, NULL, WNOHANG);
        g_child_pid = 0;
    }
    // 2. /dev/shm ve /tmp geçici dosya denetimi
    // 3. Bellek alanını explicit_bzero ile sıfırla
    return 0; // 0 = Temiz, kalıntı yok
}
```

---

## 6. Doğrulama ve Test Matrisi (Test Matrix)

Uygulama sonrasında her iki mühendisin birlikte koşacağı kalite ve güvenlik testleri:

| Test Alanı | Komut | Hedef Kriter | Sorumlu |
| :--- | :--- | :--- | :---: |
| **Kapsam İhlali (Fail-Closed)** | `go test -v ./internal/scope -run TestGatekeeper_Violation` | Geçersiz IP/CIDR anında `SCOPE_VIOLATION` ile durdurulmalı. | 0x4nyroot |
| **İmzalı Token Sahteciliği** | `make -C runner test_scope` | Sahte imza veya tahrif edilmiş JSON kesinlikle reddedilmeli. | 0x4nyroot |
| **Kuyruk Öncelik Sıralaması** | `go test -v ./internal/jobqueue -run TestPriorityQueue` | `PriorityEmergency` işleri `Normal` işlerin önüne geçmeli. | Mehmet |
| **Token Bucket Hız Denetimi** | `go test -v ./internal/jobqueue -run TestWorkerPool_RateLimit` | Subnet limiti aşıldığında worker'lar backoff yapmalı. | Mehmet |
| **E2E Orkestrasyon Döngüsü** | `go test -v ./internal/orchestrator -run TestE2E_Validation` | `PENDING`'den `COMPLETED`'e 8 durum eksiksiz tamamlanmalı. | Ortak |
| **WORM Defter Bütünlüğü** | `go test -v ./internal/evidence -run TestLedgerChain` | Tüm blokların SHA-256 zinciri %100 doğrulanmalı. | 0x4nyroot |
| **Bellek Kaçak Denetimi** | `valgrind --leak-check=full ./runner/bin/test_e2e_lifecycle` | Kesinlikle 0 bayt sızıntı (`definitely lost: 0`). | 0x4nyroot |
| **Go Race Detector** | `cd control-plane && go test -race ./...` | 0 Data Race. | Mehmet |

---

## 7. Commit ve İş Akış Stratejisi

Tüm geliştirmeler atomik parçalar halinde commit edilecek ve her commit'e zorunlu künye eklenecektir:
```text
Co-authored-by: 0x4nyroot <0x4nyroot@users.noreply.github.com>
```

### Önerilen 12 Atomik Commit Planı (Eşit Dağılım):

1. `feat(jobqueue): implement thread-safe priority job queue with deduplication` (Mehmet)
2. `feat(scope): implement Ed25519 cryptographic scope token signer and verifier` (0x4nyroot)
3. `feat(jobqueue): implement bounded worker pool with subnet token bucket rate limiting` (Mehmet)
4. `feat(runner/scope): implement in-situ Ed25519 scope token verification harness` (0x4nyroot)
5. `feat(evidence): implement evidence ingester, schema validator, and artifact ledger bridge` (0x4nyroot)
6. `feat(orchestrator): implement validation orchestrator core with persistent FSM binding` (Mehmet)
7. `feat(runner/cleanup): implement zero-residual verification and cleanup report framing` (0x4nyroot)
8. `feat(orchestrator): implement full execution loop and dispatcher wire session coordination` (Mehmet)
9. `feat(server/api): implement validation management REST endpoints and DTO handlers` (Mehmet)
10. `feat(runner): wire signed scope token and cleanup telemetry into session event loop` (0x4nyroot)
11. `test(e2e): implement cross-language end-to-end validation orchestration test suite` (Ortak)
12. `docs(phase4): update architecture blueprint and record Phase 4 milestones` (Ortak)
