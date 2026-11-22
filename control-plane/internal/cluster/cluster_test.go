package cluster

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"google.golang.org/grpc"
)

type simRunnerBehavior struct {
	blockUntilRevoke bool
	rejectBadScope   bool
	localIPs         []string
	expectedBindIP   string
	taskDelay        time.Duration
}

func seedScopeRepo(t *testing.T, repos *store.Repositories, signer *scope.TokenSigner, allowedCIDRs []string) string {
	t.Helper()
	ctx := context.Background()
	ws, err := repos.Workspaces.Create(ctx, "ws-cluster-test-"+fmt.Sprintf("%d", time.Now().UnixNano()), "Rric00 Security Lab")
	if err != nil {
		t.Fatalf("failed creating workspace: %v", err)
	}
	sc, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           "cluster-lab-scope",
		AllowedCIDRs:   allowedCIDRs,
		BlacklistedIPs: []string{"169.254.169.254"},
		WindowStart:    time.Now().Add(-1 * time.Hour),
		WindowEnd:      time.Now().Add(2 * time.Hour),
		SigningPubkey:  hex.EncodeToString(signer.PublicKey()),
	})
	if err != nil {
		t.Fatalf("failed creating scope: %v", err)
	}
	return sc.ID
}

// startSimulatedRunner dials a Slave's Wire v3 listener, performs mutual X25519+Ed25519 handshake,
// validates incoming task SignedScopeToken against masterScopePubKey, and streams attested evidence.
func startSimulatedRunner(
	t *testing.T,
	wireAddr string,
	wirePubHex string,
	masterScopePubKey ed25519.PublicKey,
	behavior simRunnerBehavior,
) (stop func()) {
	t.Helper()

	wirePubBytes, err := hex.DecodeString(wirePubHex)
	if err != nil {
		t.Fatalf("decode wire pubkey failed: %v", err)
	}

	conn, err := net.DialTimeout("tcp", wireAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("runner dial to slave %s failed: %v", wireAddr, err)
	}

	codec := protocol.NewStreamCodec(conn)
	hs, err := protocol.NewClientHandshakeSession(ed25519.PublicKey(wirePubBytes))
	if err != nil {
		t.Fatalf("NewClientHandshakeSession failed: %v", err)
	}
	const streamID uint16 = 1
	initFrame, err := hs.BuildInitFrame(streamID)
	if err != nil {
		t.Fatalf("BuildInitFrame failed: %v", err)
	}
	if err := codec.WriteFrame(initFrame); err != nil {
		t.Fatalf("WriteFrame INIT failed: %v", err)
	}
	respFrame, err := codec.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame RESP failed: %v", err)
	}
	if err := hs.HandleResp(respFrame); err != nil {
		t.Fatalf("HandleResp failed: %v", err)
	}
	estFrame, err := hs.BuildEstablishedFrameWithLocalIPs(streamID, behavior.localIPs)
	if err != nil {
		t.Fatalf("BuildEstablishedFrame failed: %v", err)
	}
	if err := codec.WriteFrame(estFrame); err != nil {
		t.Fatalf("WriteFrame ESTABLISHED failed: %v", err)
	}

	// Generate ephemeral attestation Ed25519 keypair (never shared outside runner process)
	attPub, attPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ephemeral ed25519 gen failed: %v", err)
	}
	verifier, err := scope.NewTokenVerifier(masterScopePubKey)
	if err != nil {
		t.Fatalf("NewTokenVerifier failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)

	sendEncrypted := func(seq uint32, fType protocol.FrameType, flags uint8, payload any) error {
		data, err := protocol.EncodeJSON(payload)
		if err != nil {
			return err
		}
		nonce := protocol.ConstructRFC8439Nonce(uint32(streamID), true, uint64(seq))
		fr := protocol.NewEncryptedFrame(fType, streamID, seq, nonce, nil, nil, flags)
		if err := protocol.EncryptFrame(fr, data, hs.SessionKey()); err != nil {
			return err
		}
		return codec.WriteFrame(fr)
	}

	go func() {
		defer wg.Done()
		defer func() { _ = conn.Close() }()

		var seq uint32
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			fr, err := codec.ReadFrame()
			if err != nil {
				return
			}
			pt, err := protocol.DecryptFrame(fr, hs.SessionKey())
			if err != nil {
				return
			}

			switch fr.Header.FrameType {
			case protocol.FrameHeartbeat:
				seq++
				nonce := protocol.ConstructRFC8439Nonce(uint32(streamID), true, uint64(seq))
				hb := protocol.NewEncryptedFrame(protocol.FrameHeartbeatAck, streamID, seq, nonce, nil, nil, protocol.FlagEncrypted)
				_ = protocol.EncryptFrame(hb, pt, hs.SessionKey())
				_ = codec.WriteFrame(hb)

			case protocol.FrameTerminate:
				return

			case protocol.FrameScopeRevoke:
				rev, _ := protocol.DecodeJSON[protocol.ScopeRevokePayload](pt)
				taskID := ""
				if rev != nil {
					taskID = rev.TaskID
				}
				seq++
				_ = sendEncrypted(seq, protocol.FrameScopeRevokeAck, protocol.FlagEncrypted, protocol.ScopeRevokeAckPayload{
					TaskID:       taskID,
					Status:       "REVOKED",
					ResidualZero: true,
					Timestamp:    time.Now().Unix(),
				})
				return

			case protocol.FrameTaskAssign:
				assign, decErr := protocol.DecodeJSON[protocol.TaskAssignPayload](pt)
				if decErr != nil {
					return
				}

				// Verify SignedScopeToken strictly against Master's Scope Authority key (not Slave Wire key)
				var signedTok scope.SignedScopeToken
				if err := json.Unmarshal(assign.SignedScopeToken, &signedTok); err != nil {
					seq++
					_ = sendEncrypted(seq, protocol.FrameTaskAck, protocol.FlagEncrypted, protocol.TaskAckPayload{
						TaskID:       assign.TaskID,
						Status:       "REJECTED",
						ErrorMessage: "malformed signed_scope_token",
					})
					continue
				}
				payload, err := verifier.VerifyToken(signedTok.RawJSON, signedTok.Signature)
				if err != nil {
					seq++
					_ = sendEncrypted(seq, protocol.FrameTaskAck, protocol.FlagEncrypted, protocol.TaskAckPayload{
						TaskID:       assign.TaskID,
						Status:       "REJECTED",
						ErrorMessage: "SCOPE_VIOLATION: master token signature invalid",
					})
					continue
				}
				if behavior.expectedBindIP != "" && payload.TargetIP != behavior.expectedBindIP {
					seq++
					_ = sendEncrypted(seq, protocol.FrameTaskAck, protocol.FlagEncrypted, protocol.TaskAckPayload{
						TaskID:       assign.TaskID,
						Status:       "REJECTED",
						ErrorMessage: fmt.Sprintf("RICO_SCOPE_ERR_HOST_MISMATCH: bound target_ip=%s want=%s", payload.TargetIP, behavior.expectedBindIP),
					})
					continue
				}

				seq++
				_ = sendEncrypted(seq, protocol.FrameTaskAck, protocol.FlagEncrypted, protocol.TaskAckPayload{
					TaskID:    assign.TaskID,
					Status:    "ACCEPTED",
					Timestamp: time.Now().Unix(),
				})

				if behavior.blockUntilRevoke {
					// Wait for incoming FRAME_SCOPE_REVOKE or termination
					for {
						nextFr, err := codec.ReadFrame()
						if err != nil {
							return
						}
						if _, err = protocol.DecryptFrame(nextFr, hs.SessionKey()); err != nil {
							return
						}
						if nextFr.Header.FrameType == protocol.FrameScopeRevoke {
							seq++
							_ = sendEncrypted(seq, protocol.FrameScopeRevokeAck, protocol.FlagEncrypted, protocol.ScopeRevokeAckPayload{
								TaskID:       assign.TaskID,
								Status:       "REVOKED",
								ResidualZero: true,
								Timestamp:    time.Now().Unix(),
							})
							return
						}
						if nextFr.Header.FrameType == protocol.FrameTerminate {
							return
						}
					}
				}

				if behavior.taskDelay > 0 {
					time.Sleep(behavior.taskDelay)
				}

				evBody, _ := json.Marshal(map[string]any{
					"plugin_id":   assign.PluginID,
					"task_id":     assign.TaskID,
					"parameters":  assign.Parameters,
					"verified_by": "simulated-c-runner",
				})
				sum := sha256.Sum256(evBody)
				shaHex := hex.EncodeToString(sum[:])
				sig, err := protocol.SignEvidenceAttestation(attPriv, assign.TaskID, 0, shaHex)
				if err != nil {
					return
				}

				seq++
				_ = sendEncrypted(seq, protocol.FrameEvidenceStream, protocol.FlagEncrypted|protocol.FlagLastChunk, protocol.EvidenceChunkPayload{
					TaskID:               assign.TaskID,
					ChunkIndex:           0,
					TotalChunks:          1,
					IsLastChunk:          true,
					SHA256Checksum:       shaHex,
					Data:                 evBody,
					AttestationPublicKey: attPub,
					AttestationSignature: sig,
				})

			case protocol.FrameCleanupOrder:
				cleanOrd, _ := protocol.DecodeJSON[protocol.CleanupOrderPayload](pt)
				tid := ""
				if cleanOrd != nil {
					tid = cleanOrd.TaskID
				}
				seq++
				_ = sendEncrypted(seq, protocol.FrameCleanupAck, protocol.FlagEncrypted, protocol.CleanupAckPayload{
					TaskID:       tid,
					Success:      true,
					ResidualZero: true,
				})
			}
		}
	}()

	return func() {
		cancel()
		_ = conn.Close()
		wg.Wait()
	}
}

func TestCluster_Port5099AndMTLSFailClosed(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	// Non-5099 DB port must fail-closed per GEMINI.md
	_, err = NewMasterServer(MasterConfig{
		ListenAddr: "127.0.0.1:0",
		TLS:        pki.MasterTLSConfig(),
		Repos:      repos,
		DBPort:     5432,
	})
	if err == nil {
		t.Fatal("expected non-5099 DBPort to fail-closed")
	}

	// Missing mTLS credentials must fail-closed
	badMaster, err := NewMasterServer(MasterConfig{
		ListenAddr: "127.0.0.1:0",
		Repos:      repos,
	})
	if err != nil {
		t.Fatalf("NewMasterServer unexpected err: %v", err)
	}
	if err := badMaster.Start(); !errors.Is(err, ErrMTLSConfigMissing) {
		t.Fatalf("expected ErrMTLSConfigMissing on Start, got: %v", err)
	}

	// Start valid mTLS Master
	master, err := NewMasterServer(MasterConfig{
		ListenAddr: "127.0.0.1:0",
		TLS:        pki.MasterTLSConfig(),
		Repos:      repos,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("Master Start failed: %v", err)
	}
	defer master.Stop()

	// Alien PKI client must fail TLS handshake
	alienPKI, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("alien GenerateClusterPKI failed: %v", err)
	}
	alienCreds, err := LoadClientTLSCredentials(alienPKI.SlaveTLSConfig())
	if err != nil {
		t.Fatalf("LoadClientTLSCredentials failed: %v", err)
	}
	conn, err := grpc.NewClient(master.Addr(), grpc.WithTransportCredentials(alienCreds))
	if err != nil {
		t.Fatalf("grpc.NewClient failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := ricov3.NewMasterClusterServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, rpcErr := client.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{}); rpcErr == nil {
		t.Fatal("expected mTLS Master to reject alien CA client certificate")
	}
}

func TestCluster_SlaveConnectHeartbeatAndReconnect(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	master, err := NewMasterServer(MasterConfig{
		MasterID:          "master-reconn-test",
		ListenAddr:        "127.0.0.1:0",
		TLS:               pki.MasterTLSConfig(),
		Repos:             repos,
		HeartbeatInterval: 1 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("Master Start failed: %v", err)
	}
	masterAddr := master.Addr()

	slaveA, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-dmz-a",
		Zone:              "dmz-a",
		Region:            "eu-west-1",
		MasterAddr:        masterAddr,
		TLS:               pki.SlaveTLSConfig(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
		ReconnectBackoff:  50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode A failed: %v", err)
	}
	slaveB, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-cloud-b",
		Zone:              "cloud-b",
		Region:            "us-east-1",
		MasterAddr:        masterAddr,
		TLS:               pki.SlaveTLSConfig(),
		WireListenAddr:    "127.0.0.1:0",
		HeartbeatInterval: 200 * time.Millisecond,
		ReconnectBackoff:  50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode B failed: %v", err)
	}
	if err := slaveA.Start(); err != nil {
		t.Fatalf("Slave A Start failed: %v", err)
	}
	defer func() { _ = slaveA.Stop() }()
	if err := slaveB.Start(); err != nil {
		t.Fatalf("Slave B Start failed: %v", err)
	}
	defer func() { _ = slaveB.Stop() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := slaveA.WaitConnected(ctx); err != nil {
		t.Fatalf("slaveA WaitConnected failed: %v", err)
	}
	if err := slaveB.WaitConnected(ctx); err != nil {
		t.Fatalf("slaveB WaitConnected failed: %v", err)
	}

	st, err := master.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{})
	if err != nil {
		t.Fatalf("GetClusterStatus failed: %v", err)
	}
	if st.GetTotalSlaves() != 2 || st.GetHealthySlaves() != 2 || st.GetMandatoryDbPort() != 5099 {
		t.Fatalf("unexpected cluster status: %+v", st)
	}

	stFiltered, err := master.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{Zone: "dmz-a"})
	if err != nil || stFiltered.GetTotalSlaves() != 1 || stFiltered.GetSlaves()[0].GetSlaveId() != "slave-dmz-a" {
		t.Fatalf("expected zone filter dmz-a to return 1 slave, got %+v (err=%v)", stFiltered, err)
	}

	// Simulate Master restart on same port and verify Slaves automatically reconnect
	master.Stop()
	master2, err := NewMasterServer(MasterConfig{
		MasterID:   "master-reconn-test-2",
		ListenAddr: masterAddr,
		TLS:        pki.MasterTLSConfig(),
		Repos:      repos,
	})
	if err != nil {
		t.Fatalf("master2 creation failed: %v", err)
	}
	if err := master2.Start(); err != nil {
		t.Fatalf("master2 Start failed: %v", err)
	}
	defer master2.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st2, _ := master2.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{})
		if st2 != nil && st2.GetHealthySlaves() == 2 {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	st2, _ := master2.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{})
	t.Fatalf("expected 2 slaves to reconnect after master restart, got %+v", st2)
}

func TestCluster_TaskRoutingAttestedEvidenceAndScopeFailClosed(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}
	master, err := NewMasterServer(MasterConfig{
		ListenAddr: "127.0.0.1:0",
		TLS:        pki.MasterTLSConfig(),
		Repos:      repos,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("Master Start failed: %v", err)
	}
	defer master.Stop()

	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"127.0.0.0/8"})

	slaveA, err := NewSlaveNode(SlaveConfig{
		SlaveID:        "slave-dmz-a",
		Zone:           "dmz-a",
		MasterAddr:     master.Addr(),
		TLS:            pki.SlaveTLSConfig(),
		WireListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewSlaveNode A failed: %v", err)
	}
	slaveB, err := NewSlaveNode(SlaveConfig{
		SlaveID:        "slave-cloud-b",
		Zone:           "cloud-b",
		MasterAddr:     master.Addr(),
		TLS:            pki.SlaveTLSConfig(),
		WireListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewSlaveNode B failed: %v", err)
	}
	if err := slaveA.Start(); err != nil {
		t.Fatalf("slaveA Start failed: %v", err)
	}
	defer func() { _ = slaveA.Stop() }()
	if err := slaveB.Start(); err != nil {
		t.Fatalf("slaveB Start failed: %v", err)
	}
	defer func() { _ = slaveB.Stop() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = slaveA.WaitConnected(ctx)
	_ = slaveB.WaitConnected(ctx)

	stopRunnerA := startSimulatedRunner(t, slaveA.WireListenAddr(), slaveA.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{})
	defer stopRunnerA()
	stopRunnerB := startSimulatedRunner(t, slaveB.WireListenAddr(), slaveB.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{})
	defer stopRunnerB()

	// Wait until Master sees 2 runners across 2 slaves
	for {
		st, _ := master.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{})
		if st.GetTotalRunners() == 2 {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("timeout waiting for runners in cluster status: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Execute targeted task to zone cloud-b with AppSec parameters
	resp, err := master.ExecuteRemoteTask(ctx, &ricov3.RemoteTaskRequest{
		ScopeId:    scopeID,
		PluginId:   "appsec_026",
		TargetHost: "http://127.0.0.1:8080",
		Zone:       "cloud-b",
		Parameters: map[string]string{
			"target_port": "8080",
			"api_prefix":  "/api",
		},
		TerminateAfterRun: false,
	})
	if err != nil {
		t.Fatalf("ExecuteRemoteTask failed: %v", err)
	}
	if !resp.GetSuccess() || resp.GetSlaveId() != "slave-cloud-b" || !resp.GetAttestationVerified() || !resp.GetCleanupSuccessful() || !resp.GetResidualZero() || !resp.GetDbPersisted() {
		t.Fatalf("unexpected task response: %+v", resp)
	}
	if resp.GetLedgerBlockHash() == "" {
		t.Fatal("expected WORM LedgerBlockHash to be populated")
	}

	// Verify WORM chain integrity in store
	chain, err := repos.AuditLedger.ReadChain(ctx, 0, 100)
	if err != nil || len(chain) < 2 {
		t.Fatalf("ReadChain failed or missing evidence block: err=%v len=%d", err, len(chain))
	}
	if err := master.ledgerSvc.VerifyFullChain(ctx, 100); err != nil {
		t.Fatalf("WORM ledger chain integrity verification failed: %v", err)
	}

	// Fail-closed scope test: out-of-scope IP 8.8.8.8 must be rejected BEFORE dispatch
	_, scopeErr := master.ExecuteRemoteTask(ctx, &ricov3.RemoteTaskRequest{
		ScopeId:    scopeID,
		PluginId:   "appsec_026",
		TargetHost: "8.8.8.8",
		Zone:       "dmz-a",
	})
	if scopeErr == nil || errors.Is(scopeErr, context.DeadlineExceeded) {
		t.Fatalf("expected immediate SCOPE_VIOLATION for out-of-scope IP, got: %v", scopeErr)
	}
}

func TestCluster_RunRemoteCampaignSharding(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, _ := GenerateClusterPKI(nil)
	master, err := NewMasterServer(MasterConfig{
		ListenAddr: "127.0.0.1:0",
		TLS:        pki.MasterTLSConfig(),
		Repos:      repos,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("Master Start failed: %v", err)
	}
	defer master.Stop()

	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"127.0.0.0/8"})

	slaveA, _ := NewSlaveNode(SlaveConfig{
		SlaveID:        "slave-dmz-a",
		Zone:           "dmz-a",
		MasterAddr:     master.Addr(),
		TLS:            pki.SlaveTLSConfig(),
		WireListenAddr: "127.0.0.1:0",
	})
	slaveB, _ := NewSlaveNode(SlaveConfig{
		SlaveID:        "slave-cloud-b",
		Zone:           "cloud-b",
		MasterAddr:     master.Addr(),
		TLS:            pki.SlaveTLSConfig(),
		WireListenAddr: "127.0.0.1:0",
	})
	_ = slaveA.Start()
	defer func() { _ = slaveA.Stop() }()
	_ = slaveB.Start()
	defer func() { _ = slaveB.Stop() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = slaveA.WaitConnected(ctx)
	_ = slaveB.WaitConnected(ctx)

	stopA := startSimulatedRunner(t, slaveA.WireListenAddr(), slaveA.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{})
	defer stopA()
	stopB := startSimulatedRunner(t, slaveB.WireListenAddr(), slaveB.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{})
	defer stopB()

	for {
		st, _ := master.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{})
		if st.GetTotalRunners() == 2 {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("timeout waiting for 2 runners")
		}
		time.Sleep(20 * time.Millisecond)
	}

	campResp, err := master.RunRemoteCampaign(ctx, &ricov3.RemoteCampaignRequest{
		Name:           "multi-zone-validation",
		ScopeId:        scopeID,
		Tactic:         "discovery",
		PluginIds:      []string{"T1082_sysinfo", "appsec_026"},
		MaxConcurrency: 2,
		Targets: []*ricov3.CampaignTargetSpec{
			{TargetId: "t1", TargetHost: "127.0.0.1", Zone: "dmz-a"},
			{TargetId: "t2", TargetHost: "127.0.0.2", Zone: "cloud-b"},
			{TargetId: "t3", TargetHost: "1.1.1.1", Zone: "dmz-a"}, // out of scope
		},
	})
	if err != nil {
		t.Fatalf("RunRemoteCampaign failed: %v", err)
	}
	if campResp.GetTotalRuns() != 6 || campResp.GetCompletedRuns() != 4 || campResp.GetScopeViolations() != 2 {
		t.Fatalf("unexpected campaign counts: total=%d completed=%d failed=%d scopeViol=%d",
			campResp.GetTotalRuns(), campResp.GetCompletedRuns(), campResp.GetFailedRuns(), campResp.GetScopeViolations())
	}
	if campResp.GetSlaveDistribution()["slave-dmz-a"] != 2 || campResp.GetSlaveDistribution()["slave-cloud-b"] != 2 {
		t.Fatalf("expected balanced slave distribution 2/2, got %+v", campResp.GetSlaveDistribution())
	}
}

func TestCluster_RevokeRemoteScopeInBandKillswitch(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, _ := GenerateClusterPKI(nil)
	master, _ := NewMasterServer(MasterConfig{
		ListenAddr: "127.0.0.1:0",
		TLS:        pki.MasterTLSConfig(),
		Repos:      repos,
	})
	if err := master.Start(); err != nil {
		t.Fatalf("Master Start failed: %v", err)
	}
	defer master.Stop()

	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"127.0.0.0/8"})
	slave, _ := NewSlaveNode(SlaveConfig{
		SlaveID:        "slave-killswitch",
		Zone:           "dmz-a",
		MasterAddr:     master.Addr(),
		TLS:            pki.SlaveTLSConfig(),
		WireListenAddr: "127.0.0.1:0",
	})
	_ = slave.Start()
	defer func() { _ = slave.Stop() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = slave.WaitConnected(ctx)

	stopRunner := startSimulatedRunner(t, slave.WireListenAddr(), slave.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{
		blockUntilRevoke: true,
	})
	defer stopRunner()

	for {
		st, _ := master.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{})
		if st.GetTotalRunners() == 1 {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("timeout waiting for runner")
		}
		time.Sleep(15 * time.Millisecond)
	}

	taskDone := make(chan *ricov3.RemoteTaskResponse, 1)
	go func() {
		resp, _ := master.ExecuteRemoteTask(ctx, &ricov3.RemoteTaskRequest{
			ScopeId:        scopeID,
			PluginId:       "T1082_sysinfo",
			TargetHost:     "127.0.0.1",
			Zone:           "dmz-a",
			TimeoutSeconds: 15,
		})
		taskDone <- resp
	}()

	// Wait until slave reports active task
	var activeRunID string
	for {
		st, _ := master.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{})
		if len(st.GetSlaves()) == 1 && st.GetSlaves()[0].GetActiveTasks() == 1 {
			runs, _ := repos.ValidationRuns.GetByCampaignID(ctx, func() string {
				list, _ := repos.Campaigns.GetByWorkspaceID(ctx, func() string {
					ws, _ := repos.Workspaces.List(ctx)
					return ws[0].ID
				}())
				return list[0].ID
			}())
			if len(runs) > 0 {
				activeRunID = runs[0].ID
				break
			}
		}
		if ctx.Err() != nil {
			t.Fatal("timeout waiting for active task")
		}
		time.Sleep(20 * time.Millisecond)
	}

	revResp, err := master.RevokeRemoteScope(ctx, &ricov3.RemoteRevokeRequest{
		TaskId:    activeRunID,
		ScopeId:   scopeID,
		Reason:    "emergency test revoke",
		RevokedBy: "unit-test",
	})
	if err != nil {
		t.Fatalf("RevokeRemoteScope failed: %v", err)
	}
	if !revResp.GetPersisted() || revResp.GetSlavesNotified() != 1 || revResp.GetSessionsRevoked() != 1 || revResp.GetSignatureHex() == "" {
		t.Fatalf("unexpected revoke response: %+v", revResp)
	}

	select {
	case resp := <-taskDone:
		if resp == nil || resp.GetSuccess() {
			t.Fatalf("expected revoked task to abort without success, got %+v", resp)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out awaiting revoked task termination")
	}
}

func TestCluster_NATRunnerScopeBindingAndSpoofRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	master, err := NewMasterServer(MasterConfig{
		MasterID:          "master-nat-test",
		ListenAddr:        "127.0.0.1:0",
		TLS:               pki.MasterTLSConfig(),
		Repos:             repos,
		HeartbeatInterval: 80 * time.Millisecond,
		StaleSlaveTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("master Start failed: %v", err)
	}
	defer master.Stop()

	// Note: 127.0.0.1 (the Slave TCP peer IP) is intentionally NOT in AllowedCIDRs!
	// Only the Runner's advertised internal NIC (10.77.0.88) and target host are allowed.
	authorizedScopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"10.77.0.0/24"})
	outOfScopeNICScopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"127.0.0.0/8"})

	slave, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-nat-a",
		Zone:              "dmz-nat",
		MasterAddr:        master.Addr(),
		WireListenAddr:    "127.0.0.1:0",
		TLS:               pki.SlaveTLSConfig(),
		HeartbeatInterval: 60 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode failed: %v", err)
	}
	if err := slave.Start(); err != nil {
		t.Fatalf("slave Start failed: %v", err)
	}
	defer func() { _ = slave.Stop() }()

	if err := slave.WaitConnected(ctx); err != nil {
		t.Fatalf("slave WaitConnected failed: %v", err)
	}

	stopRunner := startSimulatedRunner(t, slave.WireListenAddr(), slave.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{
		localIPs:       []string{"10.77.0.88"},
		expectedBindIP: "10.77.0.88",
	})
	defer stopRunner()

	for {
		st, err := master.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{Zone: "dmz-nat"})
		if err == nil && st.GetTotalRunners() == 1 && st.GetSlaves()[0].GetRunners()[0].GetNatDetected() {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("timeout waiting for NAT-detected runner registration: %+v", st)
		}
		time.Sleep(15 * time.Millisecond)
	}

	// 1. Authorized task executes with token TargetIP bound to Runner's real NIC IP 10.77.0.88
	resp, err := master.ExecuteRemoteTask(ctx, &ricov3.RemoteTaskRequest{
		ScopeId:    authorizedScopeID,
		PluginId:   "T1082_sysinfo",
		TargetHost: "10.77.0.50",
		Zone:       "dmz-nat",
	})
	if err != nil {
		t.Fatalf("NAT ExecuteRemoteTask failed: %v", err)
	}
	if !resp.GetSuccess() || !resp.GetAttestationVerified() || resp.GetRunnerIp() != "10.77.0.88" {
		t.Fatalf("unexpected NAT task response: %+v", resp)
	}

	// 2. Fail-closed check: even though TCP peer IP 127.0.0.1 is in 127.0.0.0/8,
	// the Runner's NAT NIC IP (10.77.0.88) is NOT in 127.0.0.0/8, so Master must reject!
	_, err = master.ExecuteRemoteTask(ctx, &ricov3.RemoteTaskRequest{
		ScopeId:    outOfScopeNICScopeID,
		PluginId:   "T1082_sysinfo",
		TargetHost: "127.0.0.1",
		Zone:       "dmz-nat",
	})
	if err == nil || !strings.Contains(err.Error(), "SCOPE_VIOLATION") {
		t.Fatalf("expected SCOPE_VIOLATION when NAT runner NIC IP is out of scope, got: %v", err)
	}
}

func TestCluster_ProductionCAAndTenantSANs(t *testing.T) {
	caDir := t.TempDir()
	ca, err := InitClusterCA(caDir, "Acme SecOps CA", 730)
	if err != nil {
		t.Fatalf("InitClusterCA failed: %v", err)
	}
	reloaded, err := LoadClusterCA(caDir)
	if err != nil {
		t.Fatalf("LoadClusterCA failed: %v", err)
	}

	certPEM, keyPEM, err := reloaded.IssueNodeCertificate(NodeCertOptions{
		Role:       "slave",
		CommonName: "slave-acme-eu",
		TenantID:   "ws-tenant-acme",
		Zone:       "eu-west-dmz",
		Hosts:      []string{"slave.acme-corp.internal", "203.0.113.45", "master.rico.internal:9443"},
		ValidDays:  180,
	})
	if err != nil {
		t.Fatalf("IssueNodeCertificate failed: %v", err)
	}
	if len(keyPEM) == 0 {
		t.Fatal("expected non-empty private key PEM")
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("failed decoding issued certificate PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("leaf certificate failed CA chain verification: %v", err)
	}

	role, tenantID, zone := ParseNodeCertificateMetadata(leaf)
	if role != "slave" || tenantID != "ws-tenant-acme" || zone != "eu-west-dmz" {
		t.Fatalf("unexpected OU metadata: role=%q tenant=%q zone=%q", role, tenantID, zone)
	}
	if len(leaf.DNSNames) != 2 || leaf.DNSNames[0] != "slave.acme-corp.internal" || leaf.DNSNames[1] != "master.rico.internal" {
		t.Fatalf("unexpected DNS SANs: %v", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "203.0.113.45" {
		t.Fatalf("unexpected IP SANs: %v", leaf.IPAddresses)
	}
}

func TestCluster_OverlappingRFC1918SubnetsAcrossNATBranches(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	master, err := NewMasterServer(MasterConfig{
		MasterID:          "master-overlap-nat",
		ListenAddr:        "127.0.0.1:0",
		TLS:               pki.MasterTLSConfig(),
		Repos:             repos,
		HeartbeatInterval: 60 * time.Millisecond,
		StaleSlaveTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("master Start failed: %v", err)
	}
	defer master.Stop()

	// Both branch-a and branch-b use overlapping RFC 1918 IP 10.0.0.10 behind NAT
	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"10.0.0.0/24"})

	slaveA, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-branch-alpha",
		Zone:              "branch-a",
		MasterAddr:        master.Addr(),
		WireListenAddr:    "127.0.0.1:0",
		TLS:               pki.SlaveTLSConfig(),
		HeartbeatInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode branch-a: %v", err)
	}
	slaveB, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-branch-beta",
		Zone:              "branch-b",
		MasterAddr:        master.Addr(),
		WireListenAddr:    "127.0.0.1:0",
		TLS:               pki.SlaveTLSConfig(),
		HeartbeatInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode branch-b: %v", err)
	}
	if err := slaveA.Start(); err != nil {
		t.Fatalf("slaveA.Start: %v", err)
	}
	defer func() { _ = slaveA.Stop() }()
	if err := slaveB.Start(); err != nil {
		t.Fatalf("slaveB.Start: %v", err)
	}
	defer func() { _ = slaveB.Stop() }()

	if err := slaveA.WaitConnected(ctx); err != nil {
		t.Fatalf("slaveA WaitConnected: %v", err)
	}
	if err := slaveB.WaitConnected(ctx); err != nil {
		t.Fatalf("slaveB WaitConnected: %v", err)
	}

	stopA := startSimulatedRunner(t, slaveA.WireListenAddr(), slaveA.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{
		localIPs:       []string{"10.0.0.10"},
		expectedBindIP: "10.0.0.10",
	})
	defer stopA()
	stopB := startSimulatedRunner(t, slaveB.WireListenAddr(), slaveB.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{
		localIPs:       []string{"10.0.0.10"},
		expectedBindIP: "10.0.0.10",
	})
	defer stopB()

	for {
		st, err := master.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{})
		if err == nil && st.GetTotalRunners() == 2 {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("timeout waiting for 2 overlapping NAT branch runners: %+v", st)
		}
		time.Sleep(15 * time.Millisecond)
	}

	respA, err := master.ExecuteRemoteTask(ctx, &ricov3.RemoteTaskRequest{
		ScopeId:        scopeID,
		PluginId:       "T1082_sysinfo",
		TargetHost:     "10.0.0.10",
		RunnerTargetIp: "10.0.0.10",
		Zone:           "branch-a",
	})
	if err != nil || !respA.GetSuccess() || respA.GetSlaveId() != "slave-branch-alpha" {
		t.Fatalf("expected task routed strictly to slave-branch-alpha, got resp=%+v err=%v", respA, err)
	}

	respB, err := master.ExecuteRemoteTask(ctx, &ricov3.RemoteTaskRequest{
		ScopeId:        scopeID,
		PluginId:       "T1082_sysinfo",
		TargetHost:     "10.0.0.10",
		RunnerTargetIp: "10.0.0.10",
		Zone:           "branch-b",
	})
	if err != nil || !respB.GetSuccess() || respB.GetSlaveId() != "slave-branch-beta" {
		t.Fatalf("expected task routed strictly to slave-branch-beta, got resp=%+v err=%v", respB, err)
	}

	if respA.GetRunnerSessionId() == respB.GetRunnerSessionId() {
		t.Fatalf("expected distinct RunnerSessionId per branch, got identical %q", respA.GetRunnerSessionId())
	}
}

func TestCluster_DuplicateContainerIPWorkersBehindSingleNATSlave(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	master, err := NewMasterServer(MasterConfig{
		MasterID:          "master-dup-nat",
		ListenAddr:        "127.0.0.1:0",
		TLS:               pki.MasterTLSConfig(),
		Repos:             repos,
		HeartbeatInterval: 60 * time.Millisecond,
		StaleSlaveTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("master Start failed: %v", err)
	}
	defer master.Stop()

	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"172.17.0.0/16"})
	slave, err := NewSlaveNode(SlaveConfig{
		SlaveID:           "slave-k8s-pod-nat",
		Zone:              "k8s-cluster",
		MasterAddr:        master.Addr(),
		WireListenAddr:    "127.0.0.1:0",
		TLS:               pki.SlaveTLSConfig(),
		HeartbeatInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSlaveNode: %v", err)
	}
	if err := slave.Start(); err != nil {
		t.Fatalf("slave.Start: %v", err)
	}
	defer func() { _ = slave.Stop() }()
	if err := slave.WaitConnected(ctx); err != nil {
		t.Fatalf("slave WaitConnected: %v", err)
	}

	// Connect TWO distinct runners behind the same Slave sharing the identical container IP 172.17.0.2
	stop1 := startSimulatedRunner(t, slave.WireListenAddr(), slave.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{
		localIPs:       []string{"172.17.0.2"},
		expectedBindIP: "172.17.0.2",
		taskDelay:      60 * time.Millisecond,
	})
	defer stop1()
	stop2 := startSimulatedRunner(t, slave.WireListenAddr(), slave.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{
		localIPs:       []string{"172.17.0.2"},
		expectedBindIP: "172.17.0.2",
		taskDelay:      60 * time.Millisecond,
	})
	defer stop2()

	for {
		st, err := master.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{Zone: "k8s-cluster"})
		if err == nil && st.GetTotalRunners() == 2 {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("timeout waiting for 2 duplicate-IP runners: %+v", st)
		}
		time.Sleep(15 * time.Millisecond)
	}

	campResp, err := master.RunRemoteCampaign(ctx, &ricov3.RemoteCampaignRequest{
		Name:           "duplicate-container-ip-concurrent-campaign",
		ScopeId:        scopeID,
		Tactic:         "discovery",
		PluginIds:      []string{"T1082_sysinfo", "T1057_process", "T1016_netcfg", "T1083_files"},
		MaxConcurrency: 2,
		Targets: []*ricov3.CampaignTargetSpec{
			{TargetId: "dup-pod-target", TargetHost: "172.17.0.2", RunnerTargetIp: "172.17.0.2", Zone: "k8s-cluster"},
		},
	})
	if err != nil {
		t.Fatalf("RunRemoteCampaign failed: %v", err)
	}
	if campResp.GetTotalRuns() != 4 || campResp.GetCompletedRuns() != 4 || campResp.GetFailedRuns() != 0 {
		t.Fatalf("unexpected duplicate-IP campaign counts: %+v", campResp)
	}
	seenSessions := make(map[string]int)
	for _, r := range campResp.GetResults() {
		if strings.Contains(string(r.GetEvidenceJson()), "__rico_runner_session_id") {
			t.Fatalf("internal routing parameter leaked to runner evidence: %s", string(r.GetEvidenceJson()))
		}
		if r.GetRunnerSessionId() != "" {
			seenSessions[r.GetRunnerSessionId()]++
		}
	}
	if len(seenSessions) != 2 {
		t.Fatalf("expected concurrent dispatch across BOTH duplicate-IP runner sessions (len=2), got %+v", seenSessions)
	}
}

type ctxStrictValidationRunRepo struct {
	store.ValidationRunRepository
}

func (r *ctxStrictValidationRunRepo) UpdateState(ctx context.Context, id string, expectedState, newState statemachine.State) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.ValidationRunRepository.UpdateState(ctx, id, expectedState, newState)
}

func (r *ctxStrictValidationRunRepo) SetCleanupVerified(ctx context.Context, id string, verified bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.ValidationRunRepository.SetCleanupVerified(ctx, id, verified)
}

func (r *ctxStrictValidationRunRepo) SetError(ctx context.Context, id string, errMsg string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.ValidationRunRepository.SetError(ctx, id, errMsg)
}

func (r *ctxStrictValidationRunRepo) SetFinished(ctx context.Context, id string, finishedAt time.Time, durationMs int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.ValidationRunRepository.SetFinished(ctx, id, finishedAt, durationMs)
}

func TestCluster_ExecuteRemoteTask_CancelPersistsTerminalState(t *testing.T) {
	repos := store.NewMemoryRepositories()
	repos.ValidationRuns = &ctxStrictValidationRunRepo{ValidationRunRepository: repos.ValidationRuns}

	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}
	master, err := NewMasterServer(MasterConfig{
		MasterID:   "master-cancel-persist",
		ListenAddr: "127.0.0.1:0",
		TLS:        pki.MasterTLSConfig(),
		Repos:      repos,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("Master Start failed: %v", err)
	}
	defer master.Stop()

	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"127.0.0.0/8"})
	slave, err := NewSlaveNode(SlaveConfig{
		SlaveID:        "slave-cancel-persist",
		Zone:           "dmz-a",
		MasterAddr:     master.Addr(),
		TLS:            pki.SlaveTLSConfig(),
		WireListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewSlaveNode failed: %v", err)
	}
	if err := slave.Start(); err != nil {
		t.Fatalf("Slave Start failed: %v", err)
	}
	defer func() { _ = slave.Stop() }()

	bg := context.Background()
	waitCtx, waitCancel := context.WithTimeout(bg, 10*time.Second)
	defer waitCancel()
	if err := slave.WaitConnected(waitCtx); err != nil {
		t.Fatalf("WaitConnected failed: %v", err)
	}

	stopRunner := startSimulatedRunner(t, slave.WireListenAddr(), slave.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{
		blockUntilRevoke: true,
	})
	defer stopRunner()

	for {
		st, _ := master.GetClusterStatus(waitCtx, &ricov3.ClusterStatusRequest{})
		if st.GetTotalRunners() == 1 {
			break
		}
		if waitCtx.Err() != nil {
			t.Fatal("timeout waiting for runner registration")
		}
		time.Sleep(15 * time.Millisecond)
	}

	taskCtx, taskCancel := context.WithCancel(bg)
	defer taskCancel()
	taskErrCh := make(chan error, 1)
	go func() {
		_, execErr := master.ExecuteRemoteTask(taskCtx, &ricov3.RemoteTaskRequest{
			ScopeId:        scopeID,
			PluginId:       "T1082_sysinfo",
			TargetHost:     "127.0.0.1",
			Zone:           "dmz-a",
			TimeoutSeconds: 20,
		})
		taskErrCh <- execErr
	}()

	var runID string
	for {
		st, _ := master.GetClusterStatus(waitCtx, &ricov3.ClusterStatusRequest{})
		if len(st.GetSlaves()) == 1 && st.GetSlaves()[0].GetActiveTasks() == 1 {
			ws, _ := repos.Workspaces.List(bg)
			camps, _ := repos.Campaigns.GetByWorkspaceID(bg, ws[0].ID)
			if len(camps) > 0 {
				runs, _ := repos.ValidationRuns.GetByCampaignID(bg, camps[0].ID)
				if len(runs) > 0 {
					runID = runs[0].ID
					break
				}
			}
		}
		if waitCtx.Err() != nil {
			t.Fatal("timeout waiting for active dispatched run")
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Cancel caller context abruptly while task is active on Slave.
	taskCancel()

	select {
	case execErr := <-taskErrCh:
		if execErr == nil {
			t.Fatal("expected canceled ExecuteRemoteTask to return context error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ExecuteRemoteTask did not unblock after caller context cancellation")
	}

	persistedRun, err := repos.ValidationRuns.GetByID(bg, runID)
	if err != nil {
		t.Fatalf("GetByID failed: %v", err)
	}
	if persistedRun.CurrentState != statemachine.StateFailed {
		t.Fatalf("expected persisted run to reach terminal STATE_FAILED on cancel, got %s", persistedRun.CurrentState)
	}
	if persistedRun.ErrorMessage == nil || *persistedRun.ErrorMessage == "" {
		t.Fatalf("expected non-empty persisted ErrorMessage after cancel, got %+v", persistedRun.ErrorMessage)
	}
	if persistedRun.FinishedAt == nil {
		t.Fatalf("expected persisted FinishedAt timestamp after cancel, got nil")
	}
}

type ctxStrictCampaignRepo struct {
	store.CampaignRepository
}

func (r *ctxStrictCampaignRepo) UpdateStatus(ctx context.Context, id string, st store.CampaignStatus) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.CampaignRepository.UpdateStatus(ctx, id, st)
}

func (r *ctxStrictCampaignRepo) SetFinished(ctx context.Context, id string, finishedAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.CampaignRepository.SetFinished(ctx, id, finishedAt)
}

func TestCluster_RunRemoteCampaign_CancelPersistsAbortedAndZeroScopeViolations(t *testing.T) {
	repos := store.NewMemoryRepositories()
	repos.ValidationRuns = &ctxStrictValidationRunRepo{ValidationRunRepository: repos.ValidationRuns}
	repos.Campaigns = &ctxStrictCampaignRepo{CampaignRepository: repos.Campaigns}

	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}
	master, err := NewMasterServer(MasterConfig{
		MasterID:   "master-camp-cancel",
		ListenAddr: "127.0.0.1:0",
		TLS:        pki.MasterTLSConfig(),
		Repos:      repos,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("Master Start failed: %v", err)
	}
	defer master.Stop()

	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"127.0.0.0/8"})
	slave, err := NewSlaveNode(SlaveConfig{
		SlaveID:        "slave-camp-cancel",
		Zone:           "dmz-a",
		MasterAddr:     master.Addr(),
		TLS:            pki.SlaveTLSConfig(),
		WireListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("NewSlaveNode failed: %v", err)
	}
	if err := slave.Start(); err != nil {
		t.Fatalf("Slave Start failed: %v", err)
	}
	defer func() { _ = slave.Stop() }()

	bg := context.Background()
	waitCtx, waitCancel := context.WithTimeout(bg, 10*time.Second)
	defer waitCancel()
	if err := slave.WaitConnected(waitCtx); err != nil {
		t.Fatalf("WaitConnected failed: %v", err)
	}

	stopRunner := startSimulatedRunner(t, slave.WireListenAddr(), slave.WirePubKeyHex(), master.TokenSigner().PublicKey(), simRunnerBehavior{
		blockUntilRevoke: true,
	})
	defer stopRunner()

	for {
		st, _ := master.GetClusterStatus(waitCtx, &ricov3.ClusterStatusRequest{})
		if st.GetTotalRunners() == 1 {
			break
		}
		if waitCtx.Err() != nil {
			t.Fatal("timeout waiting for runner registration")
		}
		time.Sleep(15 * time.Millisecond)
	}

	campCtx, campCancel := context.WithCancel(bg)
	defer campCancel()
	type campOut struct {
		resp *ricov3.RemoteCampaignResponse
		err  error
	}
	outCh := make(chan campOut, 1)
	go func() {
		resp, execErr := master.RunRemoteCampaign(campCtx, &ricov3.RemoteCampaignRequest{
			Name:           "cancel-mid-flight",
			ScopeId:        scopeID,
			Tactic:         "discovery",
			PluginIds:      []string{"T1082_sysinfo", "appsec_026", "appsec_027"},
			MaxConcurrency: 1,
			TimeoutSeconds: 20,
			Targets: []*ricov3.CampaignTargetSpec{
				{TargetId: "t1", TargetHost: "127.0.0.1", Zone: "dmz-a"},
			},
		})
		outCh <- campOut{resp: resp, err: execErr}
	}()

	// Wait until the first task is actively dispatched while the remaining 2 wait on the semaphore.
	for {
		st, _ := master.GetClusterStatus(waitCtx, &ricov3.ClusterStatusRequest{})
		if len(st.GetSlaves()) == 1 && st.GetSlaves()[0].GetActiveTasks() == 1 {
			break
		}
		if waitCtx.Err() != nil {
			t.Fatal("timeout waiting for active campaign task")
		}
		time.Sleep(15 * time.Millisecond)
	}

	campCancel()

	var out campOut
	select {
	case out = <-outCh:
	case <-time.After(5 * time.Second):
		t.Fatal("RunRemoteCampaign did not unblock after cancellation")
	}
	if out.err != nil {
		t.Fatalf("RunRemoteCampaign returned unexpected error: %v", out.err)
	}
	if out.resp.GetStatus() != string(store.CampaignStatusAborted) {
		t.Fatalf("expected canceled campaign status ABORTED, got %s", out.resp.GetStatus())
	}
	if out.resp.GetScopeViolations() != 0 {
		t.Fatalf("expected 0 scope violations for canceled in-scope campaign, got %d", out.resp.GetScopeViolations())
	}

	persistedCamp, err := repos.Campaigns.GetByID(bg, out.resp.GetCampaignId())
	if err != nil {
		t.Fatalf("GetByID campaign failed: %v", err)
	}
	if persistedCamp.Status != store.CampaignStatusAborted {
		t.Fatalf("expected persisted campaign status ABORTED, got %s", persistedCamp.Status)
	}
	if persistedCamp.FinishedAt == nil {
		t.Fatal("expected persisted campaign FinishedAt timestamp after cancel")
	}
}
