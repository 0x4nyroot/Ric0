# Rric00 — Agentic Master/Slave Control Plane + MCP HTTP/SSE + gRPC mTLS + Wire v3 Planı

> **Durum:** Aktif Uygulama Planı (`Architecture Transformation & Production-Readiness`)  
> **Kurallar:** [GEMINI.md](../GEMINI.md) (Port `5099`, Fail-Closed Scope, Zero-Residue Pure C Runner, sıfır sahte/abartılı iddia)

## Hedef Topoloji

```text
  [LLM / Agentic Swarm]  (Planner, Recon, Verifier Ajanları)
            │
            │  MCP (JSON-RPC 2.0: stdio + Streamable HTTP/SSE + Session ID)
            ▼
  [Master Control Plane] (Go: Global Scope Authority, Campaign Planner, DB:5099, WORM Ledger)
            │
            │  gRPC (HTTP/2 + TLS 1.3 mTLS + Protobuf Streams: Master <-> Slave CP)
            ├──────────────────────────────┐
            ▼                              ▼
  [Slave CP - DMZ/Bölge A] (Go)   [Slave CP - Bölge B / Cloud] (Go)
            │                              │
            │ Wire Protocol v3 (:8443 TCP / WebSocket Reverse Tunnel)
            ▼                              ▼
  [Ephemeral Runners] (Saf C)     [Ephemeral Runners] (Saf C)
```

## Modüler Parçalar ve Dosya Sınırları

1. **Protobuf v3 Küme Sözleşmesi (`api/proto/v3/cluster.proto` → `control-plane/pkg/proto/v3/`)**
   - `MasterClusterService`:
     - `ConnectSlave(stream SlaveEnvelope) returns (stream MasterEnvelope)`: NAT/DMZ arkasındaki Slave düğümlerinin dışa doğru kalıcı mTLS gRPC akışı açmasını sağlar (Register/Hello, Heartbeat + Runner Envanteri, TaskDispatch/TaskStatus, Attested Evidence + CleanupAck, Real-time ScopeRevoke).
     - `ExecuteRemoteTask`, `RunRemoteCampaign`, `RevokeRemoteScope`, `GetClusterStatus`: `rico-mcp` / Agentic Swarm ve Master API için fail-closed görev dağıtımı, kampanya bölümleme (sharding) ve canlı filo durumu.

2. **Küme Güvenliği ve Orkestrasyon (`control-plane/internal/cluster/`)**
   - `tls.go`: TLS 1.3 + X.509 mTLS (`RequireAndVerifyClientCert`) yükleyici ve geliştirme/lab için ECDSA P-256 PKI üreteci.
   - `master.go`: Global Scope Authority (`ScopeService` + `TokenSigner`), `Zone`/`SlaveID`/`RunnerIP` yönlendirme, kampanya sharding, Ed25519 kanıt tasdik doğrulama (`protocol.VerifyEvidenceAttestation`), PostgreSQL Port `5099` + WORM Ledger kaydı ve gerçek zamanlı `ScopeRevoke` yayını.
   - `slave.go`: Master’a mTLS gRPC `ConnectSlave` akışı kuran, yerel `WireDispatcher` (`:8443`) + opsiyonel `ReverseConnectionGateway` (WebSocket) yöneten, görevleri kilitli/seri `WireSession` üzerinden C Runner’a iletip kanıt + zero-residue temizlik onayını Master’a stream eden bölgesel düğüm.

3. **Güvenlik ve Protokol Sertleştirmeleri (`runner/` & `control-plane/internal/`)**
   - `runner/src/main.c`, `runner/include/session.h`, `runner/src/session.c`: Master Scope Authority ayrımı için opsiyonel `--scope-key <64-hex>` bayrağı (verilmezse geriye dönük uyumlu olarak `--cp-key` kullanılır), böylece ele geçirilmiş bir Slave dahi Scope Token sahteciliği yapamaz.
   - `control-plane/internal/jobqueue/queue.go`, `control-plane/internal/orchestrator/orchestrator.go`, `control-plane/internal/orchestrator/dispatcher.go`: `TaskAssignPayload.Parameters` iletimi ve `WireSession` eşzamanlı kullanım kilidi (`busy` / `Acquire`).

4. **MCP Çoklu-Ajan Taşıması ve Master gRPC Köprüsü (`control-plane/internal/mcp/`, `cmd/rico-mcp/`, `cmd/rico/`)**
   - `http_transport.go`: Mevcut `stdio` yanına `Streamable HTTP / SSE` (`POST /mcp`, `GET /mcp` / `GET /mcp/sse`, `DELETE /mcp`, `Mcp-Session-Id`, opsiyonel Bearer auth).
   - `cluster_client.go` & `tools.go`: `rico_cluster_status` aracı, `rico_execute_probe` / `rico_campaign_run` üzerinde `zone` / `slave_id` / `execution_mode` parametreleri, Master gRPC bağlıyken uzaktan çalıştırma ve fail-closed scope token kontrolü.

5. **Sunucu ve CLI Giriş Noktaları (`cmd/rico-server/`, `cmd/rico/`)**
   - `rico-server` ve `rico server start`: `--role master|slave|standalone`, `--grpc-addr`, `--master-addr`, `--zone`, `--slave-id`, `--mtls-*` bayrakları.
   - `rico slave start` alt komutu ve `rico mcp --transport stdio|http|both --master-grpc ...`.

6. **Doğrulama Kapıları**
   - Birim + Yarış Durumu Testleri: `go test -race -v ./internal/cluster/... ./internal/mcp/... ./internal/orchestrator/...`
   - C Runner Testleri: `make -C runner test` (ASan/UBSan ve tüm C Wire v3 testleri)
   - Uçtan Uca Çok Katmanlı Test (`control-plane/tests/e2e/master_slave_e2e_test.go`): Eşzamanlı HTTP/SSE MCP Swarm istemcileri → Master gRPC (mTLS) → 2 Bölgesel Slave CP (`DMZ-A`, `Cloud-B`) → Derlenmiş gerçek `rico-runner` C ikilileri (hem başarılı attested kanıt + cleanup hem geçersiz mTLS sertifika reddi + canlı `ScopeRevoke` killswitch).
