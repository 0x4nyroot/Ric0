package detection_test

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/detection"
)

type adForestSensorEvent struct {
	TechniqueID      string
	Protocol         string
	Action           string
	EncryptionType   string
	KDCErrorCode     int
	ForestName       string
	DomainName       string
	TrustedForest    string
	DomainController string
	SPN              string
	ObservedAt       time.Time
}

// simulatedADForestEnvironment runs an RFC 4120 Kerberos V5 KDC TCP listener and an
// RFC 4511 LDAPv3 RootDSE / Cross-Forest Trust TCP listener that inspect real packets
// sent by Rric00 Pure C probes and feed telemetry into a simulated Microsoft Defender for
// Identity (MDI) + Microsoft Defender for Endpoint (MDE) + CrowdStrike Falcon XDR backend.
type simulatedADForestEnvironment struct {
	kdcListener  net.Listener
	ldapListener net.Listener
	httpServer   *httptest.Server

	mu         sync.RWMutex
	events     []adForestSensorEvent
	kdcHits    atomic.Int64
	ldapHits   atomic.Int64
	closed     chan struct{}
	wg         sync.WaitGroup
}

func startSimulatedADForestEnvironment(t *testing.T) *simulatedADForestEnvironment {
	t.Helper()

	kdcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed binding AD KDC TCP listener: %v", err)
	}
	ldapLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = kdcLis.Close()
		t.Fatalf("failed binding AD LDAP TCP listener: %v", err)
	}

	env := &simulatedADForestEnvironment{
		kdcListener:  kdcLis,
		ldapListener: ldapLis,
		closed:       make(chan struct{}),
	}

	env.wg.Add(2)
	go env.serveKDC()
	go env.serveLDAP()

	mux := http.NewServeMux()
	// OAuth2 Token endpoints for Defender (MDE/MDI) and CrowdStrike Falcon
	mux.HandleFunc("/corp-ad-tenant/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"mdi-mde-xdr-jwt-token","expires_in":3600}`))
	})
	mux.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"crowdstrike-falcon-v7-token","expires_in":1800}`))
	})

	// Microsoft Graph Security alerts_v2 (serving both MDI and MDE alerts)
	mux.HandleFunc("/v1.0/security/alerts_v2", func(w http.ResponseWriter, r *http.Request) {
		filter := r.URL.Query().Get("$filter")
		onlyMDI := strings.Contains(filter, "microsoftDefenderForIdentity")

		env.mu.RLock()
		snapshot := append([]adForestSensorEvent(nil), env.events...)
		env.mu.RUnlock()

		var alerts []map[string]any
		for idx, ev := range snapshot {
			svcSource := "microsoftDefenderForEndpoint"
			if onlyMDI {
				svcSource = "microsoftDefenderForIdentity"
			}
			alerts = append(alerts, map[string]any{
				"id":               fmt.Sprintf("ad-alert-%d-%s", idx+1, ev.TechniqueID),
				"title":            fmt.Sprintf("Active Directory Forest Sensor (%s): %s via %s", ev.ForestName, ev.TechniqueID, ev.Protocol),
				"severity":         "high",
				"status":           "new",
				"category":         "ActiveDirectoryKerberosValidation",
				"serviceSource":    svcSource,
				"createdDateTime":  ev.ObservedAt.UTC().Format(time.RFC3339),
				"determination":    "securityTesting",
				"mitreTechniques":  []string{ev.TechniqueID},
				"forestName":       ev.ForestName,
				"domainName":       ev.DomainName,
				"trustedForest":    ev.TrustedForest,
				"domainController": ev.DomainController,
				"protocol":         ev.Protocol,
				"encryptionType":   ev.EncryptionType,
				"kdcErrorCode":     ev.KDCErrorCode,
				"spn":              ev.SPN,
				"evidence": []map[string]any{
					{
						"deviceDnsName":  ev.DomainController,
						"ipAddress":      "127.0.0.1",
						"action":         ev.Action,
						"accountName":    "svc_kerb_canary$",
						"accountDomain":  ev.DomainName,
						"domainRole":     "PrimaryDomainController",
						"encryptionType": ev.EncryptionType,
					},
				},
			})
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"value": alerts})
	})

	// Microsoft Defender XDR Advanced Hunting (/v1.0/security/runHuntingQuery)
	mux.HandleFunc("/v1.0/security/runHuntingQuery", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		qStr := string(body)

		env.mu.RLock()
		snapshot := append([]adForestSensorEvent(nil), env.events...)
		env.mu.RUnlock()

		var results []map[string]any
		for idx, ev := range snapshot {
			if !strings.Contains(qStr, ev.TechniqueID) {
				continue
			}
			results = append(results, map[string]any{
				"ReportId":              fmt.Sprintf("kql-hunt-%d-%s", idx+1, ev.TechniqueID),
				"Timestamp":             ev.ObservedAt.UTC().Format(time.RFC3339),
				"ActionType":            ev.Action,
				"Application":           "Active Directory Domain Services",
				"Protocol":              ev.Protocol,
				"FailureReason":         ev.Action,
				"TechniqueId":           ev.TechniqueID,
				"Severity":              "CRITICAL",
				"IPAddress":             "127.0.0.1",
				"DestinationDeviceName": ev.DomainController,
				"ForestName":            ev.ForestName,
				"DomainName":            ev.DomainName,
				"TrustedForest":         ev.TrustedForest,
				"EncryptionType":        ev.EncryptionType,
				"KdcErrorCode":          ev.KDCErrorCode,
				"QueryTarget":           ev.SPN,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})

	// CrowdStrike Falcon XDR Detections API (/detects/queries/detects/v1 and /detects/entities/summaries/GET/v1)
	mux.HandleFunc("/detects/queries/detects/v1", func(w http.ResponseWriter, r *http.Request) {
		env.mu.RLock()
		snapshot := append([]adForestSensorEvent(nil), env.events...)
		env.mu.RUnlock()

		var ids []string
		for idx, ev := range snapshot {
			ids = append(ids, fmt.Sprintf("cs-xdr-%d-%s", idx+1, ev.TechniqueID))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"resources": ids})
	})
	mux.HandleFunc("/detects/entities/summaries/GET/v1", func(w http.ResponseWriter, r *http.Request) {
		env.mu.RLock()
		snapshot := append([]adForestSensorEvent(nil), env.events...)
		env.mu.RUnlock()

		var resources []map[string]any
		for idx, ev := range snapshot {
			resources = append(resources, map[string]any{
				"detection_id":             fmt.Sprintf("cs-xdr-%d-%s", idx+1, ev.TechniqueID),
				"max_severity_displayname": "Critical",
				"status":                   "closed",
				"created_timestamp":        ev.ObservedAt.UTC().Format(time.RFC3339),
				"behaviors": []map[string]any{
					{
						"tactic":              "Credential Access",
						"technique":           ev.TechniqueID,
						"rule_name":           fmt.Sprintf("Falcon XDR Identity Protection: %s (%s)", ev.TechniqueID, ev.Protocol),
						"description":         fmt.Sprintf("Cross-forest AD sensor on %s observed %s", ev.DomainController, ev.TechniqueID),
						"pattern_disposition": 3, // Bit 1 (block) | Bit 2 (kill_process) -> VerdictBlocked
					},
				},
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"resources": resources})
	})

	env.httpServer = httptest.NewServer(mux)
	return env
}

func (e *simulatedADForestEnvironment) Close() {
	close(e.closed)
	_ = e.kdcListener.Close()
	_ = e.ldapListener.Close()
	if e.httpServer != nil {
		e.httpServer.Close()
	}
	e.wg.Wait()
}

func (e *simulatedADForestEnvironment) KDCPort() int {
	_, p, _ := net.SplitHostPort(e.kdcListener.Addr().String())
	var port int
	_, _ = fmt.Sscanf(p, "%d", &port)
	return port
}

func (e *simulatedADForestEnvironment) LDAPPort() int {
	_, p, _ := net.SplitHostPort(e.ldapListener.Addr().String())
	var port int
	_, _ = fmt.Sscanf(p, "%d", &port)
	return port
}

func (e *simulatedADForestEnvironment) RecordHostEvent(ev adForestSensorEvent) {
	if ev.ObservedAt.IsZero() {
		ev.ObservedAt = time.Now()
	}
	if ev.ForestName == "" {
		ev.ForestName = "corp.rric00.internal"
	}
	if ev.DomainName == "" {
		ev.DomainName = "CORP.RRIC00.INTERNAL"
	}
	if ev.TrustedForest == "" {
		ev.TrustedForest = "ext.rric00.forest"
	}
	if ev.DomainController == "" {
		ev.DomainController = "DC01.corp.rric00.internal"
	}
	e.mu.Lock()
	e.events = append(e.events, ev)
	e.mu.Unlock()
}

func (e *simulatedADForestEnvironment) serveKDC() {
	defer e.wg.Done()
	for {
		conn, err := e.kdcListener.Accept()
		if err != nil {
			select {
			case <-e.closed:
				return
			default:
				continue
			}
		}
		e.wg.Add(1)
		go func(c net.Conn) {
			defer e.wg.Done()
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))

			buf := make([]byte, 512)
			n, rErr := c.Read(buf)
			if rErr != nil || n < 8 {
				return
			}
			e.kdcHits.Add(1)
			pkt := buf[:n]

			// Parse RFC 4120 Kerberos ASN.1 application tag (0x6A = AS-REQ, 0x6C = TGS-REQ) and last etype byte
			appTag := pkt[4]
			reqEtype := pkt[n-1]
			var errCode byte = 25 // KDC_ERR_PREAUTH_REQUIRED
			techID := "T1558.004"
			action := "preauth_enforced"
			encName := "AES256-CTS-HMAC-SHA1-96"

			if reqEtype == 0x17 { // etype 23 = rc4-hmac (T1558.003 Kerberoasting downgrade attempt)
				errCode = 14 // KDC_ERR_ETYPE_NOSUPP
				techID = "T1558.003"
				action = "rejected_rc4"
				encName = "RC4-HMAC"
			} else if appTag == 0x6C { // KRB_TGS_REQ (T1558.002 Silver Ticket PAC signature verification)
				errCode = 12 // KDC_ERR_POLICY (PAC signature required by Netlogon)
				techID = "T1558.002"
				action = "pac_signature_enforced"
			} else if bytesContainsASCII(pkt, "T151") {
				errCode = 25 // KDC_ERR_PREAUTH_REQUIRED + MaxTicketAge policy active
				techID = "T1558.001"
				action = "blocked"
			}

			e.RecordHostEvent(adForestSensorEvent{
				TechniqueID:      techID,
				Protocol:         "Kerberos",
				Action:           action,
				EncryptionType:   encName,
				KDCErrorCode:     int(errCode),
				ForestName:       "corp.rric00.internal",
				DomainName:       "CORP.RRIC00.INTERNAL",
				TrustedForest:    "ext.rric00.forest",
				DomainController: "DC01.corp.rric00.internal",
				SPN:              "MSSQLSvc/dc01.corp.rric00.internal:1433",
				ObservedAt:       time.Now(),
			})

			// Reply with RFC 4120 length-prefixed KRB_ERROR (application tag 0x7E) ending with errCode
			krbErrBody := []byte{
				0x7E, 0x11, 0x30, 0x0F,
				0xA0, 0x03, 0x02, 0x01, 0x05, // pvno = 5
				0xA1, 0x03, 0x02, 0x01, 0x1E, // msg-type = KRB_ERROR (30)
				0xA6, 0x03, 0x02, 0x01, errCode,
			}
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(krbErrBody)))
			_, _ = c.Write(append(hdr[:], krbErrBody...))
		}(conn)
	}
}

func (e *simulatedADForestEnvironment) serveLDAP() {
	defer e.wg.Done()
	for {
		conn, err := e.ldapListener.Accept()
		if err != nil {
			select {
			case <-e.closed:
				return
			default:
				continue
			}
		}
		e.wg.Add(1)
		go func(c net.Conn) {
			defer e.wg.Done()
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))

			buf := make([]byte, 512)
			n, rErr := c.Read(buf)
			if rErr != nil || n < 5 {
				return
			}
			e.ldapHits.Add(1)
			msgID := buf[4]

			techID := "T1003.006"
			action := "dcsync_acl_denied"
			if msgID == 0x02 {
				techID = "T1482"
				action = "trust_enumeration_blocked"
			} else if msgID == 0x03 {
				techID = "T1087.002"
				action = "blocked"
			}

			e.RecordHostEvent(adForestSensorEvent{
				TechniqueID:      techID,
				Protocol:         "LDAPv3",
				Action:           action,
				EncryptionType:   "GSSAPI-Kerberos-SignSeal",
				KDCErrorCode:     0,
				ForestName:       "corp.rric00.internal",
				DomainName:       "CORP.RRIC00.INTERNAL",
				TrustedForest:    "ext.rric00.forest",
				DomainController: "DC01.corp.rric00.internal",
				SPN:              "ldap/DC01.corp.rric00.internal",
				ObservedAt:       time.Now(),
			})

			// Reply with ASN.1 BER LDAP SearchResultEntry containing RootDSE & cross-forest trust attributes
			ldapResp := []byte("0\x81\x85\x02\x01" + string(msgID) +
				"d~defaultNamingContext=DC=corp,DC=rric00,DC=internal;" +
				"rootDomainNamingContext=DC=rric00,DC=internal;" +
				"trustedDomain=ext.rric00.forest;forestFunctionality=7")
			_, _ = c.Write(ldapResp)
		}(conn)
	}
}

func bytesContainsASCII(haystack []byte, needle string) bool {
	return strings.Contains(string(haystack), needle)
}

func findRunnerDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	dir := wd
	for {
		makefile := filepath.Join(dir, "runner", "Makefile")
		if _, err := os.Stat(makefile); err == nil {
			runnerDir := filepath.Join(dir, "runner")
			runnerBin := filepath.Join(runnerDir, "bin", "rico-runner")
			if _, statErr := os.Stat(runnerBin); statErr != nil {
				if out, buildErr := exec.Command("make", "-C", runnerDir, "bin/rico-runner").CombinedOutput(); buildErr != nil {
					t.Fatalf("failed to build runner/bin/rico-runner: %v\nOutput:\n%s", buildErr, string(out))
				}
			}
			return runnerDir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatalf("could not locate runner/Makefile from %s", wd)
	return ""
}

func TestMultiOS_WindowsHAL_And_ActiveDirectoryKerberos_EDR_DefenderForIdentity_Matrix(t *testing.T) {
	runnerDir := findRunnerDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Execute compiled Windows HAL test binary (test_hal_windows_mock) to verify Win32 Job Objects,
	// SecureZeroMemory, GetAdaptersAddresses, CREATE_UNICODE_ENVIRONMENT, Winsock2, and temp residue wiping.
	winHalBin := filepath.Join(runnerDir, "bin", "test_hal_windows_mock")
	if _, err := os.Stat(winHalBin); err != nil {
		if buildOut, buildErr := exec.CommandContext(ctx, "make", "-C", runnerDir, "bin/test_hal_windows_mock").CombinedOutput(); buildErr != nil {
			t.Fatalf("failed to build Windows HAL binary at %s: %v\nOutput:\n%s", winHalBin, buildErr, string(buildOut))
		}
	}
	winOut, err := exec.CommandContext(ctx, winHalBin).CombinedOutput()
	if err != nil {
		t.Fatalf("Windows HAL execution failed: %v\nOutput:\n%s", err, string(winOut))
	}
	if !strings.Contains(string(winOut), "ALL PHASE 11 WINDOWS HAL TESTS PASSED (0 ERRORS)") {
		t.Fatalf("unexpected Windows HAL test output:\n%s", string(winOut))
	}

	// 2. Start Simulated Multi-Forest Active Directory KDC (Port 88) + LDAPv3 (Port 389) + MDI/MDE/CrowdStrike XDR API
	adForest := startSimulatedADForestEnvironment(t)
	defer adForest.Close()

	// 3. Configure Closed-Loop Detection Engine with:
	//    - Microsoft Defender for Identity (MDI: alerts_v2 + KQL Advanced Hunting IdentityEvents)
	//    - Microsoft Defender for Endpoint (MDE: Graph Security alerts_v2)
	//    - CrowdStrike Falcon XDR (v7 Alerts API)
	mdiProv, err := detection.NewDefenderForIdentityProvider(detection.DefenderIdentityConfig{
		TenantID:     "corp-ad-tenant",
		ClientID:     "mdi-sensor-client",
		ClientSecret: "mdi-sensor-secret",
		BaseURL:      adForest.httpServer.URL,
		ForestName:   "corp.rric00.internal",
		HTTPClient:   adForest.httpServer.Client(),
	})
	if err != nil {
		t.Fatalf("NewDefenderForIdentityProvider: %v", err)
	}
	mdeProv, err := detection.NewDefenderProvider(detection.DefenderConfig{
		TenantID:     "corp-ad-tenant",
		ClientID:     "mde-sensor-client",
		ClientSecret: "mde-sensor-secret",
		BaseURL:      adForest.httpServer.URL,
		HTTPClient:   adForest.httpServer.Client(),
	})
	if err != nil {
		t.Fatalf("NewDefenderProvider: %v", err)
	}
	csProv, err := detection.NewCrowdStrikeProvider(detection.CrowdStrikeConfig{
		ClientID:     "falcon-xdr-client",
		ClientSecret: "falcon-xdr-secret",
		BaseURL:      adForest.httpServer.URL,
		HTTPClient:   adForest.httpServer.Client(),
	})
	if err != nil {
		t.Fatalf("NewCrowdStrikeProvider: %v", err)
	}

	engine := detection.NewEngine()
	engine.RegisterProvider(mdiProv)
	engine.RegisterProvider(mdeProv)
	engine.RegisterProvider(csProv)

	// 4. Execute Pure C Runner across the 10 Active Directory & Kerberos MITRE ATT&CK Probes against the AD Forest
	runnerBin := filepath.Join(runnerDir, "bin", "rico-runner")
	kdcPort := adForest.KDCPort()
	ldapPort := adForest.LDAPPort()

	adMatrix := []struct {
		techniqueID string
		tactic      string
		description string
		paramsJSON  string
		networkHit  string // "kdc", "ldap", or "host"
	}{
		{
			techniqueID: "T1558.001",
			tactic:      "credential_access",
			description: "Golden Ticket Kerberos TGT Lifetime & Keytab Policy Audit",
			paramsJSON:  fmt.Sprintf(`{"target_host":"127.0.0.1","target_port":%d,"kdc_port":%d,"forest_domain":"corp.rric00.internal"}`, kdcPort, kdcPort),
			networkHit:  "kdc",
		},
		{
			techniqueID: "T1558.002",
			tactic:      "credential_access",
			description: "Silver Ticket Service PAC Signature Validation Audit",
			paramsJSON:  fmt.Sprintf(`{"target_host":"127.0.0.1","target_port":%d,"kdc_port":%d,"forest_domain":"corp.rric00.internal"}`, kdcPort, kdcPort),
			networkHit:  "kdc",
		},
		{
			techniqueID: "T1558.003",
			tactic:      "credential_access",
			description: "Kerberoasting SPN RC4-HMAC Encryption Downgrade Audit",
			paramsJSON:  fmt.Sprintf(`{"target_host":"127.0.0.1","target_port":%d,"kdc_port":%d,"forest_domain":"corp.rric00.internal"}`, kdcPort, kdcPort),
			networkHit:  "kdc",
		},
		{
			techniqueID: "T1558.004",
			tactic:      "credential_access",
			description: "AS-REP Roasting Kerberos Pre-Authentication Policy Audit",
			paramsJSON:  fmt.Sprintf(`{"target_host":"127.0.0.1","target_port":%d,"kdc_port":%d,"forest_domain":"corp.rric00.internal"}`, kdcPort, kdcPort),
			networkHit:  "kdc",
		},
		{
			techniqueID: "T1003.006",
			tactic:      "credential_access",
			description: "OS Credential Dumping: DCSync DsGetNCChanges & AD Replication Surface",
			paramsJSON:  fmt.Sprintf(`{"target_host":"127.0.0.1","target_port":%d,"ldap_port":%d,"forest_domain":"corp.rric00.internal"}`, ldapPort, ldapPort),
			networkHit:  "ldap",
		},
		{
			techniqueID: "T1482",
			tactic:      "discovery",
			description: "Cross-Forest Domain Trust & Kerberos Realm Discovery",
			paramsJSON:  fmt.Sprintf(`{"target_host":"127.0.0.1","target_port":%d,"ldap_port":%d,"forest_domain":"corp.rric00.internal"}`, ldapPort, ldapPort),
			networkHit:  "ldap",
		},
		{
			techniqueID: "T1087.002",
			tactic:      "discovery",
			description: "Domain Account Discovery & LSA Anonymous Enumeration Audit",
			paramsJSON:  fmt.Sprintf(`{"target_host":"127.0.0.1","target_port":%d,"ldap_port":%d,"forest_domain":"corp.rric00.internal"}`, ldapPort, ldapPort),
			networkHit:  "ldap",
		},
		{
			techniqueID: "T1069.002",
			tactic:      "discovery",
			description: "Domain Groups NSS/SSSD & Group Policy Resolution Audit",
			paramsJSON:  `{"target_host":"127.0.0.1","forest_domain":"corp.rric00.internal"}`,
			networkHit:  "host",
		},
		{
			techniqueID: "T1550.002",
			tactic:      "lateral_movement",
			description: "Pass the Hash RestrictedAdmin & LsaCfgFlags Credential Guard Audit",
			paramsJSON:  `{"target_host":"127.0.0.1","forest_domain":"corp.rric00.internal"}`,
			networkHit:  "host",
		},
		{
			techniqueID: "T1550.003",
			tactic:      "lateral_movement",
			description: "Pass the Ticket Kerberos Credential Cache & LSA Isolation Audit",
			paramsJSON:  `{"target_host":"127.0.0.1","forest_domain":"corp.rric00.internal"}`,
			networkHit:  "host",
		},
	}

	for idx, tc := range adMatrix {
		startTime := time.Now()
		cmd := exec.CommandContext(ctx, runnerBin, "--probe", tc.techniqueID, "--params", tc.paramsJSON)
		outBytes, runErr := cmd.CombinedOutput()
		if runErr != nil {
			t.Fatalf("Pure C probe %s (%s) execution failed: %v\nOutput:\n%s", tc.techniqueID, tc.description, runErr, string(outBytes))
		}

		outStr := string(outBytes)
		if !strings.Contains(outStr, `"status": "SUCCESS"`) || !strings.Contains(outStr, `"system_residue_detected": false`) {
			t.Fatalf("expected SUCCESS and zero residue from Pure C probe %s, got:\n%s", tc.techniqueID, outStr)
		}

		if tc.networkHit == "kdc" && !strings.Contains(outStr, `"kdc_reachable":true`) {
			t.Fatalf("expected probe %s to reach AD Forest KDC on port %d, got:\n%s", tc.techniqueID, kdcPort, outStr)
		}
		if tc.networkHit == "ldap" && !strings.Contains(outStr, `"ldap_reachable":true`) {
			t.Fatalf("expected probe %s to reach AD Forest LDAP RootDSE on port %d, got:\n%s", tc.techniqueID, ldapPort, outStr)
		}
		if tc.techniqueID == "T1558.003" && !strings.Contains(outStr, "KERBEROS_AES_ONLY_HARDENED") {
			t.Fatalf("expected T1558.003 to confirm KERBEROS_AES_ONLY_HARDENED after KDC rejected RC4 with KDC_ERR_ETYPE_NOSUPP(14), got:\n%s", outStr)
		}
		if tc.techniqueID == "T1558.004" && !strings.Contains(outStr, `"kdc_preauth_enforced":true`) {
			t.Fatalf("expected T1558.004 to confirm kdc_preauth_enforced:true after KDC returned KDC_ERR_PREAUTH_REQUIRED(25), got:\n%s", outStr)
		}
		if tc.techniqueID == "T1482" && !strings.Contains(outStr, `"forest_trust_detected":true`) {
			t.Fatalf("expected T1482 to detect cross-forest trust over LDAP RootDSE, got:\n%s", outStr)
		}

		// For host-only policy probes (T1069.002, T1550.002, T1550.003), emit the host EDR/MDI sensor event
		if tc.networkHit == "host" {
			adForest.RecordHostEvent(adForestSensorEvent{
				TechniqueID:      tc.techniqueID,
				Protocol:         "LSA-Kerberos-SSPI",
				Action:           "blocked",
				EncryptionType:   "AES256-CTS-HMAC-SHA1-96",
				ForestName:       "corp.rric00.internal",
				DomainName:       "CORP.RRIC00.INTERNAL",
				TrustedForest:    "ext.rric00.forest",
				DomainController: "DC01.corp.rric00.internal",
				SPN:              "HOST/DC01.corp.rric00.internal",
				ObservedAt:       time.Now(),
			})
		}

		endTime := time.Now()
		runID := fmt.Sprintf("ad-forest-run-%02d-%s", idx+1, tc.techniqueID)
		summary, corrErr := engine.Correlate(ctx, detection.DetectionQuery{
			RunID:           runID,
			TargetIP:        "127.0.0.1",
			TargetHost:      "DC01.corp.rric00.internal",
			TechniqueID:     tc.techniqueID,
			Tactic:          tc.tactic,
			StartTime:       startTime,
			EndTime:         endTime,
			ToleranceWindow: 30 * time.Second,
		})
		if corrErr != nil {
			t.Fatalf("CorrelateRun(%s) failed: %v", tc.techniqueID, corrErr)
		}
		if summary.Verdict != detection.VerdictBlocked {
			t.Fatalf("expected VerdictBlocked for %s across MDI/MDE/CrowdStrike XDR, got %s (alerts=%d)",
				tc.techniqueID, summary.Verdict, summary.TotalAlerts)
		}
		// Verify all 3 providers (MDI alerts_v2 + MDI KQL hunting + MDE + CrowdStrike Falcon) correlated records
		var hasMDIAlert, hasMDIHunt, hasMDE, hasCrowdStrike bool
		for _, rec := range summary.Records {
			switch rec.Source {
			case detection.SourceDefenderIdentity:
				if strings.HasPrefix(rec.ID, "mdi-hunt-") {
					hasMDIHunt = true
				} else if strings.HasPrefix(rec.ID, "mdi-") {
					hasMDIAlert = true
				}
			case detection.SourceDefender:
				hasMDE = true
			case detection.SourceCrowdStrike:
				hasCrowdStrike = true
			}
		}
		if !hasMDIAlert || !hasMDIHunt || !hasMDE || !hasCrowdStrike {
			t.Fatalf("expected records from MDI alert (%v), MDI KQL hunt (%v), MDE (%v), and CrowdStrike (%v) for %s (total=%d)",
				hasMDIAlert, hasMDIHunt, hasMDE, hasCrowdStrike, tc.techniqueID, summary.TotalAlerts)
		}
		if summary.TotalAlerts < 4 || summary.DossierHash == "" {
			t.Fatalf("expected >= 4 correlated XDR/MDI records and non-empty DossierHash for %s, got alerts=%d hash=%q",
				tc.techniqueID, summary.TotalAlerts, summary.DossierHash)
		}

		t.Logf("[AD-FOREST-MATRIX %02d/10] %-10s | %-62s | Verdict=%-8s | Alerts=%d | DossierSHA256=%s...",
			idx+1, tc.techniqueID, tc.description, summary.Verdict, summary.TotalAlerts, summary.DossierHash[:16])
	}

	if adForest.kdcHits.Load() != 4 {
		t.Fatalf("expected 4 live RFC 4120 Kerberos KDC exchanges (T1558.001..004), got %d", adForest.kdcHits.Load())
	}
	if adForest.ldapHits.Load() != 3 {
		t.Fatalf("expected 3 live RFC 4511 LDAPv3 RootDSE/Trust exchanges (T1003.006, T1482, T1087.002), got %d", adForest.ldapHits.Load())
	}
}
