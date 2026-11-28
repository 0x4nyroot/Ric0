package cluster

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/orchestrator"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
)

func buildSelfSignedWSSGatewayTLS(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "slave-wss-gateway.rico.internal"},
		NotBefore:    time.Now().Add(-10 * time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "slave-wss-gateway.rico.internal"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
}

type soakNATWorker struct {
	privateIP         string
	zone              string
	stop              func()
	tasksExecuted     atomic.Int64
	heartbeatsReplied atomic.Int64
}

func startEnterpriseSSLInspectedNATWorker(
	t *testing.T,
	firewallAddr string,
	gatewayAddr string,
	proxyUser string,
	proxyPass string,
	inspectionCAPool *x509.CertPool,
	slaveWirePubHex string,
	masterScopePubKey ed25519.PublicKey,
	privateIP string,
	zone string,
) (*soakNATWorker, error) {
	t.Helper()

	wirePubBytes, err := hex.DecodeString(slaveWirePubHex)
	if err != nil {
		return nil, fmt.Errorf("decode slave wire pubkey: %w", err)
	}

	wsConn, err := protocol.DialEnterpriseEgressTunnel(protocol.EnterpriseEgressDialConfig{
		EntryAddr:  firewallAddr,
		TargetAddr: gatewayAddr,
		ProxyUser:  proxyUser,
		ProxyPass:  proxyPass,
		UseTLS:     true,
		TLSConfig: &tls.Config{
			RootCAs:    inspectionCAPool,
			MinVersion: tls.VersionTLS13,
		},
		UseWS:       true,
		WSPath:      "/wire/v3",
		DialTimeout: 5 * time.Second,
	})
	if err != nil {
		return nil, fmt.Errorf("DialEnterpriseEgressTunnel for %s: %w", privateIP, err)
	}

	codec := protocol.NewStreamCodec(wsConn)
	hs, err := protocol.NewClientHandshakeSession(ed25519.PublicKey(wirePubBytes))
	if err != nil {
		_ = wsConn.Close()
		return nil, err
	}
	const streamID uint16 = 1
	initFr, err := hs.BuildInitFrame(streamID)
	if err != nil {
		_ = wsConn.Close()
		return nil, err
	}
	if err := codec.WriteFrame(initFr); err != nil {
		_ = wsConn.Close()
		return nil, err
	}
	respFr, err := codec.ReadFrame()
	if err != nil {
		_ = wsConn.Close()
		return nil, err
	}
	if err := hs.HandleResp(respFr); err != nil {
		_ = wsConn.Close()
		return nil, err
	}
	estFr, err := hs.BuildEstablishedFrameWithLocalIPs(streamID, []string{privateIP})
	if err != nil {
		_ = wsConn.Close()
		return nil, err
	}
	if err := codec.WriteFrame(estFr); err != nil {
		_ = wsConn.Close()
		return nil, err
	}

	attPub, attPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		_ = wsConn.Close()
		return nil, err
	}
	verifier, err := scope.NewTokenVerifier(masterScopePubKey)
	if err != nil {
		_ = wsConn.Close()
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)

	worker := &soakNATWorker{
		privateIP: privateIP,
		zone:      zone,
	}

	var writeMu sync.Mutex
	var seq uint32
	sendEncrypted := func(fType protocol.FrameType, flags uint8, payload any) error {
		data, encErr := protocol.EncodeJSON(payload)
		if encErr != nil {
			return encErr
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		seq++
		nonce := protocol.ConstructRFC8439Nonce(uint32(streamID), true, uint64(seq))
		fr := protocol.NewEncryptedFrame(fType, streamID, seq, nonce, nil, nil, flags|protocol.FlagEncrypted)
		if err := protocol.EncryptFrame(fr, data, hs.SessionKey()); err != nil {
			return err
		}
		return codec.WriteFrame(fr)
	}

	go func() {
		defer wg.Done()
		defer func() { _ = wsConn.Close() }()

		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			fr, rErr := codec.ReadFrame()
			if rErr != nil {
				return
			}
			pt, dErr := protocol.DecryptFrame(fr, hs.SessionKey())
			if dErr != nil {
				return
			}

			switch fr.Header.FrameType {
			case protocol.FrameHeartbeat:
				writeMu.Lock()
				seq++
				nonce := protocol.ConstructRFC8439Nonce(uint32(streamID), true, uint64(seq))
				hb := protocol.NewEncryptedFrame(protocol.FrameHeartbeatAck, streamID, seq, nonce, nil, nil, protocol.FlagEncrypted)
				_ = protocol.EncryptFrame(hb, pt, hs.SessionKey())
				_ = codec.WriteFrame(hb)
				writeMu.Unlock()
				worker.heartbeatsReplied.Add(1)

			case protocol.FrameTerminate:
				return

			case protocol.FrameScopeRevoke:
				rev, _ := protocol.DecodeJSON[protocol.ScopeRevokePayload](pt)
				tid := ""
				if rev != nil {
					tid = rev.TaskID
				}
				_ = sendEncrypted(protocol.FrameScopeRevokeAck, 0, protocol.ScopeRevokeAckPayload{
					TaskID:       tid,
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
				var signedTok scope.SignedScopeToken
				if err := json.Unmarshal(assign.SignedScopeToken, &signedTok); err != nil {
					_ = sendEncrypted(protocol.FrameTaskAck, 0, protocol.TaskAckPayload{
						TaskID:       assign.TaskID,
						Status:       "REJECTED",
						ErrorMessage: "malformed signed_scope_token",
					})
					continue
				}
				tokPayload, vErr := verifier.VerifyToken(signedTok.RawJSON, signedTok.Signature)
				if vErr != nil {
					_ = sendEncrypted(protocol.FrameTaskAck, 0, protocol.TaskAckPayload{
						TaskID:       assign.TaskID,
						Status:       "REJECTED",
						ErrorMessage: "SCOPE_VIOLATION: invalid master token signature",
					})
					continue
				}
				if tokPayload.TargetIP != privateIP {
					_ = sendEncrypted(protocol.FrameTaskAck, 0, protocol.TaskAckPayload{
						TaskID:       assign.TaskID,
						Status:       "REJECTED",
						ErrorMessage: fmt.Sprintf("RICO_SCOPE_ERR_HOST_MISMATCH: token bound to %s, worker NIC is %s", tokPayload.TargetIP, privateIP),
					})
					continue
				}

				if err := sendEncrypted(protocol.FrameTaskAck, 0, protocol.TaskAckPayload{
					TaskID:    assign.TaskID,
					Status:    "ACCEPTED",
					Timestamp: time.Now().Unix(),
				}); err != nil {
					return
				}

				evBody, _ := json.Marshal(map[string]any{
					"plugin_id":         assign.PluginID,
					"task_id":           assign.TaskID,
					"worker_private_ip": privateIP,
					"zone":              zone,
					"transport":         "wss-ssl-bumped-wire-v3",
					"status":            "SUCCESS",
				})
				sum := sha256.Sum256(evBody)
				shaHex := hex.EncodeToString(sum[:])
				sig, sErr := protocol.SignEvidenceAttestation(attPriv, assign.TaskID, 0, shaHex)
				if sErr != nil {
					return
				}

				if err := sendEncrypted(protocol.FrameEvidenceStream, protocol.FlagLastChunk, protocol.EvidenceChunkPayload{
					TaskID:               assign.TaskID,
					ChunkIndex:           0,
					TotalChunks:          1,
					IsLastChunk:          true,
					SHA256Checksum:       shaHex,
					Data:                 evBody,
					AttestationPublicKey: attPub,
					AttestationSignature: sig,
				}); err != nil {
					return
				}
				worker.tasksExecuted.Add(1)

			case protocol.FrameCleanupOrder:
				cleanOrd, _ := protocol.DecodeJSON[protocol.CleanupOrderPayload](pt)
				tid := ""
				if cleanOrd != nil {
					tid = cleanOrd.TaskID
				}
				_ = sendEncrypted(protocol.FrameCleanupAck, 0, protocol.CleanupAckPayload{
					TaskID:       tid,
					Success:      true,
					ResidualZero: true,
				})
			}
		}
	}()

	worker.stop = func() {
		cancel()
		_ = wsConn.Close()
		wg.Wait()
	}
	return worker, nil
}

func TestCluster_EnterpriseSSLInspectionProxy_EgressFirewall_NAT_MultiMasterSoak(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	// 1. Shared store (Port 5099 policy enforced) & shared Global Scope Authority Ed25519 key across Multi-Master nodes
	repos := store.NewMemoryRepositories()
	globalSigner, err := scope.GenerateTokenSigner()
	if err != nil {
		t.Fatalf("GenerateTokenSigner: %v", err)
	}
	pki, err := GenerateClusterPKI([]string{"master-primary.rico.internal", "master-secondary.rico.internal"})
	if err != nil {
		t.Fatalf("GenerateClusterPKI: %v", err)
	}

	masterPrimary, err := NewMasterServer(MasterConfig{
		MasterID:          "master-primary",
		ListenAddr:        "127.0.0.1:0",
		TLS:               pki.MasterTLSConfig(),
		Repos:             repos,
		TokenSigner:       globalSigner,
		DBPort:            5099,
		HeartbeatInterval: 100 * time.Millisecond,
		StaleSlaveTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewMasterServer primary: %v", err)
	}
	if err := masterPrimary.Start(); err != nil {
		t.Fatalf("masterPrimary.Start: %v", err)
	}
	defer masterPrimary.Stop()

	masterSecondary, err := NewMasterServer(MasterConfig{
		MasterID:          "master-secondary",
		ListenAddr:        "127.0.0.1:0",
		TLS:               pki.MasterTLSConfig(),
		Repos:             repos,
		TokenSigner:       globalSigner,
		DBPort:            5099,
		HeartbeatInterval: 100 * time.Millisecond,
		StaleSlaveTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewMasterServer secondary: %v", err)
	}
	if err := masterSecondary.Start(); err != nil {
		t.Fatalf("masterSecondary.Start: %v", err)
	}
	defer masterSecondary.Stop()

	// Seed authorized CIDR scope covering the 3 internal NAT subnets (10.10.1.0/24, 10.20.2.0/24, 172.16.3.0/24)
	// Note: 127.0.0.1 (the observed proxy/NAT TCP peer IP) is intentionally excluded from AllowedCIDRs!
	scopeID := seedScopeRepo(t, repos, globalSigner, []string{
		"10.10.1.0/24",
		"10.20.2.0/24",
		"172.16.3.0/24",
	})

	// 2. Start Enterprise Control-Plane Egress HTTP CONNECT Proxy for Slave -> Master mTLS gRPC links
	cpEgressProxy, err := protocol.NewHTTPConnectProxySimulator("127.0.0.1:0", "slave_mesh_svc", "mesh_secret_2026")
	if err != nil {
		t.Fatalf("NewHTTPConnectProxySimulator: %v", err)
	}
	defer func() { _ = cpEgressProxy.Close() }()

	slaveProxyDialer := func(dialCtx context.Context, targetAddr string) (net.Conn, error) {
		return protocol.DialEnterpriseEgressTunnel(protocol.EnterpriseEgressDialConfig{
			EntryAddr:   cpEgressProxy.Addr().String(),
			TargetAddr:  targetAddr,
			ProxyUser:   "slave_mesh_svc",
			ProxyPass:   "mesh_secret_2026",
			UseTLS:      false, // gRPC credentials handle TLS 1.3 mTLS end-to-end inside CONNECT tunnel
			UseWS:       false,
			DialTimeout: 3 * time.Second,
		})
	}

	// 3. Start Enterprise SSL-Inspection Proxy (TLS-Bump + L7 WebSocket DPI) & Strict Egress Firewall for Worker -> Slave links
	sslProxy, err := protocol.NewSSLInspectingProxySimulator(protocol.SSLProxyConfig{
		ListenAddr:               "127.0.0.1:0",
		ExpectedUser:             "nat_worker_agent",
		ExpectedPass:             "corp_ssl_bump_pass",
		EnforceHTTPOrWebSocketL7: true,
		UpstreamTLS:              true,
	})
	if err != nil {
		t.Fatalf("NewSSLInspectingProxySimulator: %v", err)
	}
	defer func() { _ = sslProxy.Close() }()

	_, sslProxyPortStr, _ := net.SplitHostPort(sslProxy.Addr().String())
	sslProxyPort, _ := strconv.Atoi(sslProxyPortStr)

	egressFirewall, err := protocol.NewStrictEgressFirewallSimulator(protocol.StrictEgressFirewallConfig{
		ListenAddr:             "127.0.0.1:0",
		ForwardTargetAddr:      sslProxy.Addr().String(),
		AllowedDestPorts:       []int{sslProxyPort},
		RequireTLSOrHTTPHeader: true,
		IdleTimeout:            450 * time.Millisecond, // Aggressive idle timeout to test Wire v3 heartbeat survival
	})
	if err != nil {
		t.Fatalf("NewStrictEgressFirewallSimulator: %v", err)
	}
	defer func() { _ = egressFirewall.Close() }()

	// 4. Start 3 Regional/Zone Slaves with WSS Reverse Gateways and 80ms Wire v3 Heartbeat Watchdogs
	zoneSpecs := []struct {
		slaveID    string
		zone       string
		region     string
		subnetPref string
	}{
		{"slave-dmz-eu", "eu-dmz", "eu-central-1", "10.10.1"},
		{"slave-corp-us", "us-corp", "us-east-1", "10.20.2"},
		{"slave-restricted-ap", "ap-restricted", "ap-northeast-1", "172.16.3"},
	}

	wssTLS := buildSelfSignedWSSGatewayTLS(t)
	slaves := make([]*SlaveNode, len(zoneSpecs))

	for i, zs := range zoneSpecs {
		slaveCert, cErr := pki.SignAdditionalSlaveCert(zs.slaveID)
		if cErr != nil {
			t.Fatalf("SignAdditionalSlaveCert(%s): %v", zs.slaveID, cErr)
		}
		sn, nErr := NewSlaveNode(SlaveConfig{
			SlaveID:     zs.slaveID,
			Zone:        zs.zone,
			Region:      zs.region,
			MasterAddrs: []string{masterPrimary.Addr(), masterSecondary.Addr()},
			TLS:         slaveCert,
			WireDispatcherConfig: &orchestrator.DispatcherConfig{
				ListenAddr:       "127.0.0.1:0",
				HandshakeTimeout: 5 * time.Second,
				WriteTimeout:     5 * time.Second,
				Heartbeat: orchestrator.HeartbeatConfig{
					Enabled:   true,
					Interval:  80 * time.Millisecond,
					Timeout:   1 * time.Second,
					MaxMissed: 4,
				},
			},
			EnableWebSocketGateway: true,
			WebSocketListenAddr:    "127.0.0.1:0",
			WebSocketPath:          "/wire/v3",
			GatewayTLSConfig:       wssTLS,
			ContextDialer:          slaveProxyDialer,
			HeartbeatInterval:      100 * time.Millisecond,
			ReconnectBackoff:       50 * time.Millisecond,
		})
		if nErr != nil {
			t.Fatalf("NewSlaveNode(%s): %v", zs.slaveID, nErr)
		}
		if err := sn.Start(); err != nil {
			t.Fatalf("SlaveNode(%s).Start: %v", zs.slaveID, err)
		}
		defer func(node *SlaveNode) { _ = node.Stop() }(sn)
		slaves[i] = sn
	}

	for _, sn := range slaves {
		if err := sn.WaitConnected(ctx); err != nil {
			t.Fatalf("Slave %s WaitConnected to master-primary failed: %v", sn.cfg.SlaveID, err)
		}
		if sn.ActiveMasterID() != "master-primary" {
			t.Fatalf("expected slave %s to connect to master-primary first, got %q", sn.cfg.SlaveID, sn.ActiveMasterID())
		}
	}

	// 5. Connect 24 NAT Workers (8 per zone) through StrictEgressFirewall -> SSLInspectingProxy -> Slave WSS Gateway
	const workersPerZone = 8
	totalWorkers := len(zoneSpecs) * workersPerZone
	var workers []*soakNATWorker
	var targetSpecs []*ricov3.CampaignTargetSpec

	connectAllNATWorkers := func() []*soakNATWorker {
		var list []*soakNATWorker
		var wg sync.WaitGroup
		var mu sync.Mutex
		errCh := make(chan error, totalWorkers)

		for zIdx, zs := range zoneSpecs {
			sn := slaves[zIdx]
			for w := 0; w < workersPerZone; w++ {
				privateIP := fmt.Sprintf("%s.%d", zs.subnetPref, 11+w)
				wg.Add(1)
				go func(slave *SlaveNode, ip, zoneName string) {
					defer wg.Done()
					handle, dErr := startEnterpriseSSLInspectedNATWorker(
						t,
						egressFirewall.Addr().String(),
						slave.GatewayAddr(),
						"nat_worker_agent",
						"corp_ssl_bump_pass",
						sslProxy.InspectionCertPool(),
						slave.WirePubKeyHex(),
						globalSigner.PublicKey(),
						ip,
						zoneName,
					)
					if dErr != nil {
						errCh <- dErr
						return
					}
					mu.Lock()
					list = append(list, handle)
					mu.Unlock()
				}(sn, privateIP, zs.zone)
			}
		}
		wg.Wait()
		close(errCh)
		for e := range errCh {
			if e != nil {
				t.Fatalf("failed connecting NAT worker through SSL-inspection proxy: %v", e)
			}
		}
		return list
	}

	workers = connectAllNATWorkers()
	defer func() {
		for _, w := range workers {
			w.stop()
		}
	}()

	for zIdx, zs := range zoneSpecs {
		for w := 0; w < workersPerZone; w++ {
			privateIP := fmt.Sprintf("%s.%d", zs.subnetPref, 11+w)
			targetSpecs = append(targetSpecs, &ricov3.CampaignTargetSpec{
				TargetId:       fmt.Sprintf("nat-tgt-%d-%d", zIdx, w),
				TargetHost:     privateIP,
				RunnerTargetIp: privateIP,
				Zone:           zs.zone,
			})
		}
	}

	waitForClusterRunners := func(m *MasterServer, wantRunners int32) {
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			st, err := m.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{})
			if err == nil && st.GetHealthySlaves() == int32(len(zoneSpecs)) && st.GetTotalRunners() == wantRunners {
				for _, sl := range st.GetSlaves() {
					for _, r := range sl.GetRunners() {
						if !r.GetNatDetected() {
							t.Fatalf("expected NatDetected=true on proxied runner %s (local_ips=%v)", r.GetSessionId(), r.GetLocalIps())
						}
					}
				}
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		st, _ := m.GetClusterStatus(ctx, &ricov3.ClusterStatusRequest{})
		t.Fatalf("timeout waiting for %d NAT runners on master %s: got status=%+v", wantRunners, m.cfg.MasterID, st)
	}

	waitForClusterRunners(masterPrimary, int32(totalWorkers))

	var runLatencies []time.Duration
	soakStart := time.Now()

	// 6. WAVE 1: Execute 48-run multi-zone campaign (24 NAT workers × 2 plugins) on Primary Master
	w1Start := time.Now()
	camp1, err := masterPrimary.RunRemoteCampaign(ctx, &ricov3.RemoteCampaignRequest{
		Name:           "soak-wave1-primary-master",
		ScopeId:        scopeID,
		Tactic:         "discovery",
		PluginIds:      []string{"T1082_sysinfo", "T1482_domain_trust"},
		MaxConcurrency: 12,
		Targets:        targetSpecs,
	})
	if err != nil {
		t.Fatalf("Wave 1 RunRemoteCampaign failed: %v", err)
	}
	if camp1.GetTotalRuns() != 48 || camp1.GetCompletedRuns() != 48 || camp1.GetFailedRuns() != 0 {
		t.Fatalf("Wave 1 unexpected counts: total=%d completed=%d failed=%d", camp1.GetTotalRuns(), camp1.GetCompletedRuns(), camp1.GetFailedRuns())
	}
	for _, r := range camp1.GetResults() {
		runLatencies = append(runLatencies, time.Duration(r.GetDurationMs())*time.Millisecond)
	}
	t.Logf("[SOAK WAVE 1] 48 runs across 24 NAT workers on master-primary completed in %v (distribution=%v)",
		time.Since(w1Start), camp1.GetSlaveDistribution())

	// 7. IDLE FIREWALL SURVIVAL WINDOW: Wait 550ms (> 450ms firewall IdleTimeout)
	// Encrypted Wire v3 heartbeats (every 80ms) must keep all 24 NAT conntrack entries alive!
	time.Sleep(550 * time.Millisecond)
	fwMetricsMid := egressFirewall.Metrics()
	if fwMetricsMid.IdleTimeoutDrops != 0 {
		t.Fatalf("expected 0 firewall idle-timeout drops due to Wire v3 heartbeats, got %d", fwMetricsMid.IdleTimeoutDrops)
	}
	var totalHeartbeats int64
	for _, w := range workers {
		totalHeartbeats += w.heartbeatsReplied.Load()
	}
	if totalHeartbeats < int64(totalWorkers*3) {
		t.Fatalf("expected >= %d encrypted heartbeats across 24 NAT workers, got %d", totalWorkers*3, totalHeartbeats)
	}

	// 8. WAVE 2: Primary Master Outage -> Automatic Slave Failover to Secondary Master
	failoverStart := time.Now()
	masterPrimary.Stop()

	waitForClusterRunners(masterSecondary, int32(totalWorkers))
	failoverDuration := time.Since(failoverStart)
	for _, sn := range slaves {
		if sn.ActiveMasterID() != "master-secondary" {
			t.Fatalf("expected slave %s to fail over to master-secondary, got %q", sn.cfg.SlaveID, sn.ActiveMasterID())
		}
	}
	t.Logf("[SOAK WAVE 2] Primary Master stopped; 3 Slaves + 24 NAT workers failed over to master-secondary in %v", failoverDuration)

	// Include 1 out-of-scope target (198.51.100.99) to verify fail-closed scope enforcement on Secondary Master
	wave2Targets := append([]*ricov3.CampaignTargetSpec(nil), targetSpecs...)
	wave2Targets = append(wave2Targets, &ricov3.CampaignTargetSpec{
		TargetId:   "out-of-scope-target",
		TargetHost: "198.51.100.99",
		Zone:       "eu-dmz",
	})
	camp2, err := masterSecondary.RunRemoteCampaign(ctx, &ricov3.RemoteCampaignRequest{
		Name:           "soak-wave2-secondary-failover",
		ScopeId:        scopeID,
		Tactic:         "credential_access",
		PluginIds:      []string{"T1558.001_golden_ticket"},
		MaxConcurrency: 12,
		Targets:        wave2Targets,
	})
	if err != nil {
		t.Fatalf("Wave 2 RunRemoteCampaign on master-secondary failed: %v", err)
	}
	if camp2.GetTotalRuns() != 25 || camp2.GetCompletedRuns() != 24 || camp2.GetScopeViolations() != 1 {
		t.Fatalf("Wave 2 unexpected counts: total=%d completed=%d scopeViolations=%d",
			camp2.GetTotalRuns(), camp2.GetCompletedRuns(), camp2.GetScopeViolations())
	}
	for _, r := range camp2.GetResults() {
		if r.GetSuccess() {
			runLatencies = append(runLatencies, time.Duration(r.GetDurationMs())*time.Millisecond)
		}
	}

	// 9. WAVE 3: Firewall Conntrack State-Table Flush & Automatic Worker Recovery
	droppedConns := egressFirewall.DropAllActiveConnections()
	if droppedConns < totalWorkers {
		t.Fatalf("expected firewall conntrack reset to drop >= %d active worker tunnels, dropped %d", totalWorkers, droppedConns)
	}
	for _, w := range workers {
		w.stop()
	}

	// Wait for Slaves to prune closed sessions, then reconnect all 24 NAT workers
	workers = connectAllNATWorkers()
	waitForClusterRunners(masterSecondary, int32(totalWorkers))

	camp3, err := masterSecondary.RunRemoteCampaign(ctx, &ricov3.RemoteCampaignRequest{
		Name:           "soak-wave3-post-conntrack-recovery",
		ScopeId:        scopeID,
		Tactic:         "discovery",
		PluginIds:      []string{"T1087.002_domain_accounts"},
		MaxConcurrency: 12,
		Targets:        targetSpecs,
	})
	if err != nil {
		t.Fatalf("Wave 3 RunRemoteCampaign failed: %v", err)
	}
	if camp3.GetTotalRuns() != 24 || camp3.GetCompletedRuns() != 24 || camp3.GetFailedRuns() != 0 {
		t.Fatalf("Wave 3 unexpected counts: total=%d completed=%d failed=%d", camp3.GetTotalRuns(), camp3.GetCompletedRuns(), camp3.GetFailedRuns())
	}
	for _, r := range camp3.GetResults() {
		runLatencies = append(runLatencies, time.Duration(r.GetDurationMs())*time.Millisecond)
	}

	totalSoakElapsed := time.Since(soakStart)

	// 10. Verify WORM Audit Ledger Chain Integrity across all 96 completed runs + genesis block (97 blocks)
	if err := masterSecondary.ledgerSvc.VerifyFullChain(ctx, 200); err != nil {
		t.Fatalf("WORM Audit Ledger chain verification failed after Multi-Master soak: %v", err)
	}
	totalBlocks, err := repos.AuditLedger.CountBlocks(ctx)
	if err != nil || totalBlocks != 97 {
		t.Fatalf("expected 97 WORM Audit Ledger blocks (1 genesis + 96 runs), got %d (err=%v)", totalBlocks, err)
	}

	sort.Slice(runLatencies, func(i, j int) bool { return runLatencies[i] < runLatencies[j] })
	nRuns := len(runLatencies)
	pm := sslProxy.Metrics()
	fm := egressFirewall.Metrics()

	t.Logf("=== ENTERPRISE SSL-INSPECTION PROXY + EGRESS FIREWALL + MULTI-MASTER NAT SOAK SUMMARY ===")
	t.Logf("  Completed Runs / Total Soak Time : %d runs / %v (%.2f runs/sec, ScopeViolations=1/1 rejected)",
		nRuns, totalSoakElapsed, float64(nRuns)/totalSoakElapsed.Seconds())
	t.Logf("  Task Latency (WSS + SSL-Bump)    : P50=%v P95=%v P99=%v Max=%v",
		runLatencies[nRuns*50/100], runLatencies[nRuns*95/100], runLatencies[nRuns*99/100], runLatencies[nRuns-1])
	t.Logf("  Multi-Master Failover Time       : %v (Primary -> Secondary Master via HTTP CONNECT Proxy)", failoverDuration)
	t.Logf("  SSL-Inspection Proxy Telemetry   : ConnectReqs=%d TLSBumped=%d WSUpgrades=%d C2S=%dB S2C=%dB",
		pm.ConnectRequests, pm.TLSBumpedSessions, pm.WebSocketUpgradesInspected, pm.BytesForwardedC2S, pm.BytesForwardedS2C)
	t.Logf("  Strict Egress Firewall Telemetry : Allowed=%d IdleDrops=%d ChaosResetDrops=%d",
		fm.AllowedConnections, fm.IdleTimeoutDrops, fm.ChaosResetDrops)
	t.Logf("  WORM Audit Ledger (Port 5099)    : %d blocks verified (100%% cryptographic SHA-256 chain)", totalBlocks)
}
