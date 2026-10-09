# ⚙️ Rric00 (Rico) — Go Control Plane Mimarisi (Control Plane Deep Dive)

> **Dil:** Go 1.23+  
> **Rol:** Orchestrator, State Machine, REST/gRPC API, Scope Gatekeeper, Job Queue  
> **Veritabanı:** PostgreSQL (Port: 5099)  
> **Dürüstlük ve Mühendislik Kuralları:** [`GEMINI.md`](file:///home/mehmet/Rric00/GEMINI.md)

---

## 1. Modüler Paket Mimarisi

Go Control Plane, kurumsal "Standard Go Project Layout" prensiplerine uygun olarak, monolitik anti-pattern'lardan arındırılmış ve sorumlulukların katı bir biçimde ayrıldığı modüler bir yapıda tasarlanmıştır:

```
control-plane/
├── cmd/
│   └── rico-server/
│       └── main.go                 # Giriş noktası: Bayraklar, DI, graceful shutdown
├── internal/
│   ├── api/
│   │   ├── grpc/                   # gRPC sunucu implementasyonu (Stream & RPC)
│   │   ├── rest/                   # REST HTTP handler'ları (Chi / Gin)
│   │   └── middleware/             # mTLS, JWT, Audit loglama, Rate limit
│   ├── orchestrator/
│   │   ├── orchestrator.go         # Görev dağıtım ve yaşam döngüsü koordinatörü
│   │   └── dispatcher.go           # Wire Protocol v3 üzerinden runner iletişimi
│   ├── statemachine/
│   │   ├── fsm.go                  # Sonlu Durum Makinesi çekirdeği
│   │   ├── states.go               # Durum enumları ve geçiş kuralları
│   │   └── guards.go               # Geçiş güvenlik koşulları (invariants)
│   ├── scope/
│   │   ├── gatekeeper.go           # Fail-closed kapsam kontrol motoru
│   │   ├── cidr_evaluator.go       # IP/CIDR/Domain sınır doğrulayıcı
│   │   └── token_signer.go         # Ed25519 kriptografik görev imzalama
│   ├── jobqueue/
│   │   ├── queue.go                # Öncelikli iş kuyruğu (Priority queue)
│   │   ├── worker_pool.go          # Bounded goroutine havuzu & backpressure
│   │   └── rate_limiter.go         # Token bucket CIDR hız denetimi
│   ├── evidence/
│   │   ├── ingester.go             # Gelen kanıt akışı ayrıştırıcı
│   │   ├── validator.go            # Kanıt şeması ve imza doğrulayıcı
│   │   └── ledger.go               # SHA-256 hash zinciri oluşturucu
│   └── store/
│       ├── postgres.go             # pgxpool bağlantı havuzu (Port 5099)
│       ├── migrations/             # SQL migration dosyaları (001_init.sql vb.)
│       └── repository/             # Tablo repository'leri (Runs, Scopes, Targets)
└── pkg/
    ├── proto/                      # Protobuf v3 üretilmiş Go kodları
    └── protocol/                   # Wire Protocol v3 ikili kodlayıcı / çözücü
```

---

## 2. Finite State Machine (Sonlu Durum Makinesi - FSM)

Güvenlik doğrulama testlerinin her biri, belirsizliğe yer bırakmayacak biçimde kesin ve geri döndürülemez durumlardan oluşan bir durum makinesi tarafından yönetilir:

```mermaid
stateDiagram-v2
    [*] --> STATE_PENDING: Analist Görevi Başlattı

    STATE_PENDING --> STATE_SCOPE_VALIDATING: Kapsam İncelemesine Alındı
    
    STATE_SCOPE_VALIDATING --> STATE_ABORTED: Kapsam Dışı / Yetkisiz (Fail-Closed)
    STATE_SCOPE_VALIDATING --> STATE_QUEUED: Kapsam Doğrulandı & İmzalandı

    STATE_QUEUED --> STATE_DISPATCHED: Worker Görevi Aldı & Paketi Gönderdi
    STATE_DISPATCHED --> STATE_RUNNING: Ephemeral Runner ACK Döndü

    STATE_RUNNING --> STATE_EVIDENCE_COLLECTED: Eklenti Kanıt Üretti
    STATE_RUNNING --> STATE_TIMEOUT: Zaman Aşımı (Max Timeout Aşıldı)
    STATE_RUNNING --> STATE_ERROR: Yürütme Hatası / Runner Kilitlendi

    STATE_TIMEOUT --> STATE_CLEANUP_ORDERED: Acil Temizlik Emri
    STATE_ERROR --> STATE_CLEANUP_ORDERED: Hata Sonrası Temizlik Emri
    STATE_EVIDENCE_COLLECTED --> STATE_CLEANUP_ORDERED: Başarılı Kanıt Sonrası Temizlik Emri

    STATE_CLEANUP_ORDERED --> STATE_COMPLETED: Temizlik Doğrulandı & İzler Silindi
    STATE_CLEANUP_ORDERED --> STATE_FAILED: Temizlik Başarısız (Manuel Müdahale Uyarısı)

    STATE_COMPLETED --> [*]
    STATE_FAILED --> [*]
    STATE_ABORTED --> [*]
```

### Durum Açıklamaları ve Güvenlik Koşulları (Invariants)
1. **`STATE_SCOPE_VALIDATING`**: Kapsam motoru hedef IP'yi, çalıştırma saat aralığını ve analist izinlerini doğrular. Geçersizse hiçbir ağ bağlantısı denenmeden görev anında `STATE_ABORTED` durumuna düşer.
2. **`STATE_DISPATCHED`**: Görev sadece kriptografik Ed25519 imzası eklendikten sonra ağa verilir.
3. **`STATE_CLEANUP_ORDERED`**: Bir test ister başarılı ister başarısız olsun, sistem **asla doğrudan sonlanamaz**. Önce temizlik (cleanup) adımı yürütülmeli ve runner'dan kalıntı temizliği onayı alınmalıdır.

---

## 3. Eşzamanlılık (Concurrency), İş Kuyruğu ve Hız Sınırlama

Hedef kurumsal ağların güvenlik testleri sırasında aşırı yüklenmesini (Denial of Service) engellemek için iki katmanlı eşzamanlılık kontrolü uygulanır:

```mermaid
flowchart TD
    subgraph JobIngestion ["İş Kabul Katmanı"]
        Req["Gelen İstekler"] --> BufferChan["Korumalı Kanal\n(Kapasite: 1024)"]
    end

    subgraph RateLimiting ["Token Bucket CIDR Hız Sınırlayıcı"]
        BufferChan --> CIDR_Bucket{"Hedef Alt Ağ\nToken Var mı?"}
        CIDR_Bucket -- "Evet" --> WorkerSelect
        CIDR_Bucket -- "Hayır (Taşma)" --> DelayQueue["Geciktir & Sıraya Al\n(Exponential Backoff)"]
        DelayQueue --> CIDR_Bucket
    end

    subgraph WorkerPool ["Go Worker Havuzu (Sabit Sayı: N=32)"]
        WorkerSelect --> W1["Worker Goroutine #1"]
        WorkerSelect --> W2["Worker Goroutine #2"]
        WorkerSelect --> Wn["Worker Goroutine #N"]
    end

    subgraph Execution ["Runner İletişimi & Context"]
        W1 --> CtxTimeout["context.WithTimeout\n(Max: 60s)"]
        CtxTimeout --> WireExec["Wire Protocol v3 İletimi"]
    end
```

### Kod Düzeyinde İş Havuzu ve Hız Sınırlama Sözleşmesi
```go
package jobqueue

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
	"golang.org/x/time/rate"
)

type TargetLimiter struct {
	mu       sync.RWMutex
	limiters map[string]*rate.Limiter // CIDR/Subnet başına limiter
}

func NewTargetLimiter() *TargetLimiter {
	return &TargetLimiter{
		limiters: make(map[string]*rate.Limiter),
	}
}

// SubnetKey IPv4 için /24, IPv6 için /64 anahtarı güvenli biçimde türetir.
func SubnetKey(ip net.IP) string {
	if ip == nil {
		return "unknown"
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

func (tl *TargetLimiter) Allow(ip net.IP) bool {
	key := SubnetKey(ip)

	tl.mu.RLock()
	limiter, exists := tl.limiters[key]
	tl.mu.RUnlock()

	if !exists {
		tl.mu.Lock()
		// Double-checked locking: Kilit alındıktan sonra tekrar denetle
		limiter, exists = tl.limiters[key]
		if !exists {
			limiter = rate.NewLimiter(rate.Every(time.Second/5), 2) // Max 5 op/sn per subnet
			tl.limiters[key] = limiter
		}
		tl.mu.Unlock()
	}
	return limiter.Allow()
}
```

---

## 4. API Arayüzleri: REST ve gRPC

### REST API Uç Noktaları (`/api/v1`)
- `POST /api/v1/scopes`: Yeni doğrulama kapsamı tanımla (CIDR, domain listesi, zaman penceresi).
- `GET /api/v1/scopes/{id}`: Tanımlı kapsam detaylarını ve imza anahtarını getir.
- `POST /api/v1/validations`: Yeni bir güvenlik doğrulama koşumu başlat.
- `GET /api/v1/validations/{id}`: Durum makinesi durumunu, telemetriyi ve anlık adımları izle.
- `POST /api/v1/validations/{id}/abort`: Çalışan bir doğrulamaya acil iptal ve temizlik sinyali gönder.
- `GET /api/v1/evidence/{run_id}`: Doğrulama sonucunda toplanan adli kanıtları ve SHA-256 zincir özetini indir.

### gRPC Doğrulama Servisi Sözleşmesi (`proto/rico.proto`)
```protobuf
syntax = "proto3";

package rico.v3;

option go_package = "github.com/rric00/control-plane/pkg/proto/v3;ricov3";

service ValidationOrchestrator {
    rpc RegisterRunner (RunnerHello) returns (RunnerConfig);
    rpc DispatchTask (TaskAssignment) returns (TaskAck);
    rpc StreamEvidence (stream EvidenceChunk) returns (EvidenceReceipt);
    rpc ConfirmCleanup (CleanupReport) returns (TerminationSignal);
}

message TaskAssignment {
    string task_id = 1;
    string scope_id = 2;
    string plugin_id = 3;
    bytes signed_scope_token = 4;
    int64 timeout_seconds = 5;
    map<string, string> parameters = 6;
}

message EvidenceChunk {
    string task_id = 1;
    uint32 chunk_index = 2;
    bytes chunk_data = 3;
    string sha256_checksum = 4;
}

message EvidenceReceipt {
    string task_id = 1;
    bool verified = 2;
    string ledger_entry_id = 3;
}
```

---

## 5. PostgreSQL (Port 5099) Entegrasyonu

Veritabanı bağlantısı `jackc/pgx/v5/pgxpool` kullanılarak optimize edilir. Bağlantı dizesinde port `5099` zorunlu tutulmuştur:

```go
package store

import (
	"context"
	"fmt"
	"net/url"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Config struct {
	Host     string
	Port     int // Kural: Kesinlikle 5099
	User     string
	Password string
	Database string
}

func NewPostgresPool(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	if cfg.Port != 5099 {
		return nil, fmt.Errorf("kural ihlali: PostgreSQL portu kesinlikle 5099 olmalıdır, verilen: %d", cfg.Port)
	}

	u := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(cfg.User, cfg.Password),
		Host:   fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Path:   cfg.Database,
	}
	q := u.Query()
	q.Set("sslmode", "verify-full")
	q.Set("pool_max_conns", "25")
	u.RawQuery = q.Encode()

	return pgxpool.New(ctx, u.String())
}
```
