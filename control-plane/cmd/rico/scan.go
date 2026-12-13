package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/oast"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/statemachine"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/rric00/control-plane/internal/webprobe"
	"github.com/spf13/cobra"
)

var (
	scanHost            string
	scanPort            int
	scanUseTLS          bool
	scanStrictTLS       bool
	scanCACertFile      string
	scanProfile         string
	scanOpenAPI         string
	scanHARFile         string
	scanSidecarURL      string
	scanDOMEntry        string
	scanSeeds           []string
	scanTags            []string
	scanTemplateDirs    []string
	scanWAFTamper       bool
	scanDOMExploit      bool
	scanFormat          string
	scanOutPath         string
	scanTimeoutSec      int
	scanScopeToken      string
	scanScopeKeyFile    string
	scanPersistDB       bool
	scanCampaignID      string
	scanAuthToken       string
	scanCookies         []string
	scanHeaders         []string
	scanAuthProfileFile string
	scanProfileName     string
	scanOASTDomain      string
	scanLocalOAST       bool
	scanConcurrency     int
	scanRPS             float64
	scanMaxParams       int
	scanID              string
	scanResume          bool
	scanCheckpointFile  string
	scanShardIndex      int
	scanShardTotal      int
	scanHTMLOut         string
	scanSDLCProvider    string
	scanSDLCEndpoint    string
	scanSDLCToken       string
	scanSDLCProject     string
	scanSDLCMinSeverity string
	scanSDLCDryRun      bool
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Run unified autonomous pentest & exploitation pipeline against an authorized web target",
	Long: `Orchestrate end-to-end web/API pentesting in a single command with fail-closed Scope governance:
  1. Ed25519 Scope enforcement (RFC 1918/loopback allowed locally; external hosts require --scope-token)
  2. Surface inventory (HAR import + OpenAPI + rate-limited Active Discovery)
  3. Active WAF fingerprinting & adaptive payload tamper selection
  4. YAML template scanning (exposures, CVEs, misconfigs, panels)
  5. Multi-position fuzzing + SQLi/LFI/SSRF/SSTI/XXE data-read proof verification
  6. Active Headless Chrome CDP DOM XSS / Prototype Pollution / postMessage checks
  7. Optional PostgreSQL :5099 WORM evidence & attested Audit Ledger persistence`,
	Example: `  rico scan --host 127.0.0.1 --port 3000 --seed /rest/user/login --seed /search?q=test
  rico scan --host staging.internal --port 443 --tls --strict-tls --ca-cert ca.pem --scope-token <tok> --persist-db --format sarif --out scan.sarif`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleScanCommand(cmd.Context())
	},
}

func init() {
	scanCmd.Flags().StringVar(&scanHost, "host", "", "Target host or IP (required)")
	scanCmd.Flags().IntVar(&scanPort, "port", 0, "Target HTTP/HTTPS port (5432 prohibited)")
	scanCmd.Flags().BoolVar(&scanUseTLS, "tls", false, "Use HTTPS/TLS")
	scanCmd.Flags().BoolVar(&scanStrictTLS, "strict-tls", false, "Enforce strict X.509 certificate verification")
	scanCmd.Flags().StringVar(&scanCACertFile, "ca-cert", "", "Path to custom PEM CA certificate")
	scanCmd.Flags().StringVar(&scanProfile, "profile", "full_exploit", "Scan profile: quick, standard, or full_exploit")
	scanCmd.Flags().StringVar(&scanOpenAPI, "openapi", "", "Optional OpenAPI/Swagger path (e.g. /openapi.json)")
	scanCmd.Flags().StringVar(&scanHARFile, "har", "", "Optional HAR 1.2 file for route/parameter seeding")
	scanCmd.Flags().StringVar(&scanSidecarURL, "sidecar-url", "", "Optional DOM Sidecar URL (e.g. http://127.0.0.1:8099)")
	scanCmd.Flags().StringVar(&scanDOMEntry, "dom-entry", "/", "DOM exploit entry path")
	scanCmd.Flags().StringSliceVar(&scanSeeds, "seed", nil, "Seed paths or parameterized endpoints (repeatable)")
	scanCmd.Flags().StringSliceVar(&scanTags, "tag", nil, "Filter YAML templates by tag (repeatable)")
	scanCmd.Flags().StringSliceVar(&scanTemplateDirs, "template-dir", nil, "Custom YAML template directory (repeatable)")
	scanCmd.Flags().BoolVar(&scanWAFTamper, "waf-tamper", true, "Enable active WAF fingerprinting and adaptive tamper retries")
	scanCmd.Flags().BoolVar(&scanDOMExploit, "dom-exploit", false, "Run active DOM Sidecar CDP exploitation when --sidecar-url is provided")
	scanCmd.Flags().StringVar(&scanFormat, "format", "json", "Output format: json, sarif, or html")
	scanCmd.Flags().StringVar(&scanOutPath, "out", "", "Optional output file path")
	scanCmd.Flags().StringVar(&scanHTMLOut, "html-out", "", "Optional companion HTML report output file path")
	scanCmd.Flags().StringVar(&scanSDLCProvider, "export-sdlc", "", "Optional SDLC export provider: jira, github, or linear")
	scanCmd.Flags().StringVar(&scanSDLCEndpoint, "sdlc-url", "", "SDLC API base URL (Jira base, GitHub API base, or Linear GraphQL URL)")
	scanCmd.Flags().StringVar(&scanSDLCToken, "sdlc-token", "", "SDLC API bearer/pat token")
	scanCmd.Flags().StringVar(&scanSDLCProject, "sdlc-project", "", "Jira project key, owner/repo for GitHub, or team ID for Linear")
	scanCmd.Flags().StringVar(&scanSDLCMinSeverity, "sdlc-min-severity", "medium", "Minimum severity to export to SDLC")
	scanCmd.Flags().BoolVar(&scanSDLCDryRun, "sdlc-dry-run", false, "Prepare SDLC ticket payloads without sending network requests")
	scanCmd.Flags().IntVar(&scanTimeoutSec, "timeout", 10, "Per-request timeout in seconds")

	scanCmd.Flags().StringVar(&scanScopeToken, "scope-token", "", "Signed Ed25519 scope token (required for non-RFC1918/external targets)")
	scanCmd.Flags().StringVar(&scanScopeKeyFile, "scope-key-file", scope.DefaultScopeKeyFile, "Ed25519 master scope key file for token verification and ledger attestation")
	scanCmd.Flags().BoolVar(&scanPersistDB, "persist-db", false, "Persist scan run, evidence artifact, and WORM audit ledger entry to PostgreSQL (:5099)")
	scanCmd.Flags().StringVar(&scanCampaignID, "campaign-id", "", "Optional campaign UUID when --persist-db is enabled")

	scanCmd.Flags().StringVar(&scanAuthToken, "auth-token", "", "Bearer authentication token for authenticated scanning")
	scanCmd.Flags().StringSliceVar(&scanCookies, "cookie", nil, "Session cookies (name=value or 'k1=v1; k2=v2', repeatable)")
	scanCmd.Flags().StringSliceVar(&scanHeaders, "header", nil, "Extra HTTP headers ('Name: Value', repeatable)")
	scanCmd.Flags().StringVar(&scanAuthProfileFile, "auth-profile-file", "", "Path to JSON file defining AuthProfile or []AuthProfile")
	scanCmd.Flags().StringVar(&scanProfileName, "profile-name", "", "Active auth profile name from --auth-profile-file")

	scanCmd.Flags().StringVar(&scanOASTDomain, "oast-domain", "", "OAST callback base domain")
	scanCmd.Flags().BoolVar(&scanLocalOAST, "local-oast", false, "Start an ephemeral local OAST HTTP listener for live callback correlation")
	scanCmd.Flags().IntVar(&scanConcurrency, "concurrency", 8, "Maximum concurrent workers (1..32)")
	scanCmd.Flags().Float64Var(&scanRPS, "rps", 0, "Global requests-per-second rate limit (0 = unlimited)")
	scanCmd.Flags().IntVar(&scanMaxParams, "max-params", 15, "Maximum parameterized surfaces to fuzz/exploit")
	scanCmd.Flags().StringVar(&scanID, "scan-id", "", "Optional explicit scan identifier for checkpointing and resume")
	scanCmd.Flags().BoolVar(&scanResume, "resume", false, "Resume interrupted scan from --checkpoint-file if available")
	scanCmd.Flags().StringVar(&scanCheckpointFile, "checkpoint-file", "", "JSON checkpoint file or directory path for resumable scans")
	scanCmd.Flags().IntVar(&scanShardIndex, "shard-index", 0, "Zero-based worker shard index for distributed scans")
	scanCmd.Flags().IntVar(&scanShardTotal, "shard-total", 1, "Total shard count for distributed scans")

	rootCmd.AddCommand(scanCmd)
}

func handleScanCommand(ctx context.Context) error {
	host := strings.TrimSpace(scanHost)
	if host == "" {
		return fmt.Errorf("--host is required")
	}

	tokenStr := strings.TrimSpace(scanScopeToken)
	if tokenStr == "" {
		tokenStr = strings.TrimSpace(os.Getenv("RICO_SCOPE_TOKEN"))
	}
	if err := verifyCLIScopeAuthorization(host, tokenStr, scanScopeKeyFile); err != nil {
		return err
	}

	var caPEM string
	if strings.TrimSpace(scanCACertFile) != "" {
		b, err := os.ReadFile(strings.TrimSpace(scanCACertFile))
		if err != nil {
			return fmt.Errorf("failed reading --ca-cert %q: %w", scanCACertFile, err)
		}
		caPEM = string(b)
	}
	var harRaw string
	if strings.TrimSpace(scanHARFile) != "" {
		b, err := os.ReadFile(strings.TrimSpace(scanHARFile))
		if err != nil {
			return fmt.Errorf("failed reading --har %q: %w", scanHARFile, err)
		}
		harRaw = string(b)
	}

	profiles, profName, err := buildCLIAuthProfiles(scanAuthProfileFile, scanProfileName, scanAuthToken, scanCookies, scanHeaders)
	if err != nil {
		return err
	}

	var oastBroker webprobe.OASTBroker
	oastDomain := strings.TrimSpace(scanOASTDomain)
	if scanLocalOAST {
		oastSvc, oErr := oast.NewService(oastDomain, nil)
		if oErr != nil {
			return fmt.Errorf("failed initializing local OAST service: %w", oErr)
		}
		addr, lErr := oastSvc.StartHTTPListener("127.0.0.1:0")
		if lErr != nil {
			return fmt.Errorf("failed starting local OAST listener: %w", lErr)
		}
		defer func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = oastSvc.Stop(stopCtx)
		}()
		if oastDomain == "" {
			oastDomain = addr
		}
		oastBroker = oastSvc.NewBroker("cli-scan")
	}

	var cpStore webprobe.CheckpointStore
	if strings.TrimSpace(scanCheckpointFile) != "" {
		cpStore = webprobe.NewFileCheckpointStore(scanCheckpointFile)
	}
	if scanPersistDB {
		if pgStore, closeFn, pgErr := openPGCheckpointStore(ctx); pgErr == nil && pgStore != nil {
			defer closeFn()
			cpStore = pgStore
		}
	}

	enableWAF := scanWAFTamper
	enableDOM := scanDOMExploit
	rep, err := webprobe.ExecuteAutonomousScan(ctx, webprobe.AutonomousScanOptions{
		TargetHost:       host,
		TargetPort:       scanPort,
		UseTLS:           scanUseTLS,
		StrictTLS:        scanStrictTLS || caPEM != "",
		CACertPEM:        caPEM,
		Profile:          scanProfile,
		OpenAPIPath:      scanOpenAPI,
		HARContent:       harRaw,
		SeedPaths:        scanSeeds,
		TemplateTags:     scanTags,
		TemplateDirs:     scanTemplateDirs,
		Profiles:         profiles,
		ProfileName:      profName,
		SidecarURL:       scanSidecarURL,
		DOMEntryPath:     scanDOMEntry,
		EnableWAFTamper:  &enableWAF,
		EnableDOMExploit: &enableDOM,
		OASTBaseDomain:   oastDomain,
		OASTBroker:       oastBroker,
		Concurrency:      scanConcurrency,
		RPS:              scanRPS,
		MaxParams:        scanMaxParams,
		ScanID:           scanID,
		Resume:           scanResume,
		CheckpointStore:  cpStore,
		ShardIndex:       scanShardIndex,
		ShardTotal:       scanShardTotal,
		TimeoutSec:       scanTimeoutSec,
	})
	if err != nil {
		return err
	}

	var outBytes []byte
	formatLower := strings.ToLower(strings.TrimSpace(scanFormat))
	var merkleRoot string
	if scanPersistDB {
		runID, dbErr := persistCLIScanToDB(ctx, host, rep, scanScopeKeyFile, scanCampaignID)
		if dbErr != nil {
			return fmt.Errorf("persist-db failed: %w", dbErr)
		}
		merkleRoot = runID
		if !jsonOut && formatLower == "json" {
			fmt.Printf("Persisted WORM Ledger & Validation Run: %s (Port %d)\n", runID, store.DefaultDBPort)
		}
	}

	switch formatLower {
	case "sarif":
		outBytes, err = webprobe.RenderAutonomousScanSARIF(rep)
	case "html":
		outBytes, err = webprobe.RenderAutonomousScanHTML(rep, merkleRoot)
	default:
		outBytes, err = json.MarshalIndent(rep, "", "  ")
	}
	if err != nil {
		return err
	}

	if strings.TrimSpace(scanHTMLOut) != "" {
		htmlBytes, hErr := webprobe.RenderAutonomousScanHTML(rep, merkleRoot)
		if hErr != nil {
			return fmt.Errorf("failed rendering HTML report: %w", hErr)
		}
		if wErr := os.WriteFile(strings.TrimSpace(scanHTMLOut), htmlBytes, 0o600); wErr != nil {
			return fmt.Errorf("failed writing HTML report %q: %w", scanHTMLOut, wErr)
		}
	}

	if strings.TrimSpace(scanSDLCProvider) != "" {
		owner, repo := "", ""
		if parts := strings.SplitN(strings.TrimSpace(scanSDLCProject), "/", 2); len(parts) == 2 {
			owner, repo = parts[0], parts[1]
		}
		sdlcRep, sErr := webprobe.ExportFindingsToSDLC(ctx, rep, webprobe.SDLCExportOptions{
			Provider:    webprobe.SDLCProvider(scanSDLCProvider),
			EndpointURL: scanSDLCEndpoint,
			Token:       scanSDLCToken,
			ProjectKey:  scanSDLCProject,
			RepoOwner:   owner,
			RepoName:    repo,
			TeamID:      scanSDLCProject,
			MinSeverity: scanSDLCMinSeverity,
			DryRun:      scanSDLCDryRun,
		})
		if sErr != nil {
			return fmt.Errorf("SDLC export failed: %w", sErr)
		}
		if !jsonOut {
			fmt.Printf("SDLC Export (%s): exported=%d failed=%d\n", sdlcRep.Provider, sdlcRep.ExportedCount, sdlcRep.FailedCount)
		}
	}

	if strings.TrimSpace(scanOutPath) != "" {
		if err := os.WriteFile(strings.TrimSpace(scanOutPath), outBytes, 0600); err != nil {
			return fmt.Errorf("failed writing %q: %w", scanOutPath, err)
		}
	}

	if jsonOut || formatLower == "sarif" || formatLower == "html" {
		fmt.Println(string(outBytes))
		return nil
	}

	fmt.Printf("Autonomous Scan Complete: %s (Findings: %d, Endpoints: %d, Duration: %dms)\n",
		rep.OverallVerdict, rep.FindingsCount, rep.DiscoveredEndpoints, rep.DurationMs)
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "SEVERITY\tSOURCE\tCWE\tMETHOD\tURL\tTITLE")
	for _, f := range rep.Findings {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", f.Severity, f.Source, f.CWE, f.Method, f.URL, f.Title)
	}
	_ = w.Flush()
	return nil
}

func verifyCLIScopeAuthorization(targetHost, tokenStr, keyFile string) error {
	cleanHost := strings.TrimSpace(targetHost)
	isLoopback := cleanHost == "127.0.0.1" || cleanHost == "localhost" || cleanHost == "::1"
	isPrivate := false
	if ip := net.ParseIP(cleanHost); ip != nil {
		isPrivate = ip.IsPrivate() || ip.IsLoopback()
	}

	if (isLoopback || isPrivate) && strings.TrimSpace(tokenStr) == "" {
		return nil
	}
	if strings.TrimSpace(tokenStr) == "" {
		return fmt.Errorf("SCOPE_VIOLATION: target %q is outside private RFC 1918 boundary and requires --scope-token", cleanHost)
	}

	signer, _, err := scope.ResolveTokenSigner(strings.TrimSpace(keyFile), false)
	if err != nil {
		return fmt.Errorf("SCOPE_VIOLATION: unable to load Ed25519 scope key: %w", err)
	}

	var rawBytes, sigBytes []byte
	tok := strings.TrimSpace(tokenStr)
	if strings.Contains(tok, ".") {
		parts := strings.Split(tok, ".")
		if len(parts) == 2 {
			rawBytes, _ = hex.DecodeString(parts[0])
			sigBytes, _ = hex.DecodeString(parts[1])
		}
	} else if strings.HasPrefix(tok, "{") {
		var tokMap map[string]any
		if uErr := json.Unmarshal([]byte(tok), &tokMap); uErr == nil {
			if cj, ok := tokMap["claims_json"].(string); ok {
				rawBytes = []byte(cj)
			}
			if sh, ok := tokMap["signature_hex"].(string); ok {
				sigBytes, _ = hex.DecodeString(sh)
			}
		}
	}
	if len(rawBytes) == 0 || len(sigBytes) == 0 {
		return errors.New("SCOPE_VIOLATION: malformed --scope-token (expected raw_hex.sig_hex or JSON claims)")
	}
	payload, err := signer.VerifyToken(rawBytes, sigBytes)
	if err != nil {
		return fmt.Errorf("SCOPE_VIOLATION: %w", err)
	}
	normTarget := cleanHost
	if normTarget == "localhost" {
		normTarget = "127.0.0.1"
	}
	if payload.TargetIP != normTarget && payload.TargetIP != "0.0.0.0" {
		return fmt.Errorf("SCOPE_VIOLATION: token target %q does not match --host %q", payload.TargetIP, cleanHost)
	}
	return nil
}

func buildCLIAuthProfiles(profileFile, profileName, bearerToken string, cookies, headers []string) ([]webprobe.AuthProfile, string, error) {
	var profiles []webprobe.AuthProfile
	if strings.TrimSpace(profileFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(profileFile))
		if err != nil {
			return nil, "", fmt.Errorf("failed reading --auth-profile-file %q: %w", profileFile, err)
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && trimmed[0] == '[' {
			if err := json.Unmarshal(trimmed, &profiles); err != nil {
				return nil, "", fmt.Errorf("invalid auth profiles array in %q: %w", profileFile, err)
			}
		} else {
			var single webprobe.AuthProfile
			if err := json.Unmarshal(trimmed, &single); err != nil {
				return nil, "", fmt.Errorf("invalid auth profile object in %q: %w", profileFile, err)
			}
			profiles = append(profiles, single)
		}
	}

	parsedCookies := make(map[string]string)
	for _, entry := range cookies {
		for _, part := range strings.Split(entry, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			eq := strings.IndexByte(part, '=')
			if eq <= 0 {
				return nil, "", fmt.Errorf("invalid --cookie %q: expected name=value", part)
			}
			parsedCookies[strings.TrimSpace(part[:eq])] = strings.TrimSpace(part[eq+1:])
		}
	}

	parsedHeaders := make(map[string]string)
	for _, h := range headers {
		col := strings.IndexByte(h, ':')
		if col <= 0 {
			return nil, "", fmt.Errorf("invalid --header %q: expected 'Name: Value'", h)
		}
		parsedHeaders[strings.TrimSpace(h[:col])] = strings.TrimSpace(h[col+1:])
	}

	activeName := strings.TrimSpace(profileName)
	hasDirectAuth := strings.TrimSpace(bearerToken) != "" || len(parsedCookies) > 0 || len(parsedHeaders) > 0
	if hasDirectAuth {
		if len(profiles) == 0 {
			if activeName == "" {
				activeName = "cli_operator"
			}
			profiles = append(profiles, webprobe.AuthProfile{
				Name:         activeName,
				Role:         "operator",
				AuthBearer:   strings.TrimSpace(bearerToken),
				Cookies:      parsedCookies,
				ExtraHeaders: parsedHeaders,
			})
		} else {
			idx := 0
			if activeName != "" {
				for i, p := range profiles {
					if strings.EqualFold(p.Name, activeName) {
						idx = i
						break
					}
				}
			} else {
				activeName = profiles[0].Name
			}
			if strings.TrimSpace(bearerToken) != "" {
				profiles[idx].AuthBearer = strings.TrimSpace(bearerToken)
			}
			if len(parsedCookies) > 0 {
				if profiles[idx].Cookies == nil {
					profiles[idx].Cookies = make(map[string]string)
				}
				for k, v := range parsedCookies {
					profiles[idx].Cookies[k] = v
				}
			}
			if len(parsedHeaders) > 0 {
				if profiles[idx].ExtraHeaders == nil {
					profiles[idx].ExtraHeaders = make(map[string]string)
				}
				for k, v := range parsedHeaders {
					profiles[idx].ExtraHeaders[k] = v
				}
			}
		}
	} else if activeName == "" && len(profiles) > 0 {
		activeName = profiles[0].Name
	}

	return profiles, activeName, nil
}

func persistCLIScanToDB(ctx context.Context, targetHost string, rep *webprobe.AutonomousScanReport, keyFile, campaignID string) (string, error) {
	cfg, err := store.LoadConfigFromEnv()
	if err != nil {
		cfg = store.DefaultConfig()
	}
	if cfg.Port != store.DefaultDBPort {
		return "", fmt.Errorf("policy violation: PostgreSQL port must be %d, got %d", store.DefaultDBPort, cfg.Port)
	}
	if err := store.ValidateConfig(cfg); err != nil {
		return "", err
	}
	signer, _, err := scope.ResolveTokenSigner(strings.TrimSpace(keyFile), false)
	if err != nil {
		return "", fmt.Errorf("Ed25519 scope key required for audit ledger attestation: %w", err)
	}

	dbCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	pool, err := store.NewPostgresPool(dbCtx, cfg)
	if err != nil {
		return "", err
	}
	defer pool.Close()

	tx, err := pool.Begin(dbCtx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(dbCtx) }()

	campID := strings.TrimSpace(campaignID)
	if campID == "" {
		_ = tx.QueryRow(dbCtx, "SELECT id FROM campaigns WHERE status = 'ACTIVE' ORDER BY created_at DESC LIMIT 1").Scan(&campID)
	}
	if campID == "" {
		const defaultWorkspaceID = "00000000-0000-0000-0000-000000000001"
		now := time.Now().UTC()
		created, cErr := repository.NewCampaignRepository(tx).Create(dbCtx, &store.Campaign{
			WorkspaceID:  defaultWorkspaceID,
			Name:         "CLI Autonomous Scan Campaign",
			MitreProfile: "WebProbe Autonomous Pentest",
			Status:       store.CampaignStatusActive,
			StartedAt:    &now,
		})
		if cErr == nil && created != nil {
			campID = created.ID
		}
	}
	if campID == "" {
		return "", errors.New("no active campaign or workspace found in database")
	}

	normIP := strings.TrimSpace(targetHost)
	if normIP == "" || normIP == "localhost" {
		normIP = "127.0.0.1"
	}
	var targetID string
	_ = tx.QueryRow(dbCtx, "SELECT id FROM targets WHERE ip_address = $1::inet OR hostname = $2 LIMIT 1", normIP, targetHost).Scan(&targetID)
	if targetID == "" {
		if parsedIP := net.ParseIP(normIP); parsedIP != nil {
			var scopeUUID string
			_ = tx.QueryRow(dbCtx, "SELECT id FROM scopes ORDER BY created_at ASC LIMIT 1").Scan(&scopeUUID)
			if scopeUUID != "" {
				createdTarget, tErr := repository.NewTargetRepository(tx).Create(dbCtx, &store.Target{
					ScopeID:   scopeUUID,
					IPAddress: parsedIP,
					Hostname:  targetHost,
					OSType:    "linux",
					Arch:      "amd64",
				})
				if tErr == nil && createdTarget != nil {
					targetID = createdTarget.ID
				}
			}
		}
	}
	if targetID == "" {
		return "", fmt.Errorf("no target/scope record found in database for %q", targetHost)
	}

	finishedAt := time.Now().UTC()
	createdRun, err := repository.NewValidationRunRepository(tx).Create(dbCtx, &store.ValidationRun{
		CampaignID:      campID,
		TargetID:        targetID,
		PluginID:        "cli-autonomous-scan",
		CurrentState:    statemachine.StateCompleted,
		DurationMs:      int(rep.DurationMs),
		CleanupVerified: true,
		FinishedAt:      &finishedAt,
	})
	if err != nil {
		return "", err
	}

	repBytes, err := json.Marshal(rep)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(repBytes)
	digest := hex.EncodeToString(sum[:])

	artifact := &store.EvidenceArtifact{
		RunID:          createdRun.ID,
		ArtifactType:   "autonomous_scan_report",
		StorageBackend: "postgres_cli",
		BucketName:     store.DefaultS3Bucket,
		ObjectKey:      fmt.Sprintf("evidence/%s/%s/00_autonomous_scan.json", campID, createdRun.ID),
		ContentType:    "application/json",
		SizeBytes:      int64(len(repBytes)),
		S3ETag:         digest,
		WORMLockMode:   "COMPLIANCE",
		SHA256Digest:   digest,
		Metadata:       json.RawMessage(repBytes),
	}
	if _, err := repository.NewEvidenceArtifactRepository(tx).Create(dbCtx, artifact); err != nil {
		return "", err
	}

	pubKeyHex, sigHex, err := signer.AttestDigest(digest)
	if err != nil {
		return "", err
	}
	payloadStr := string(repBytes)
	ledgerSvc := evidence.NewLedgerService(repository.NewAuditLedgerRepository(tx))
	if _, err := ledgerSvc.RecordAttestedEvent(dbCtx, createdRun.ID, "CLI:autonomous_scan", digest, &payloadStr, pubKeyHex, sigHex); err != nil {
		return "", err
	}

	if err := tx.Commit(dbCtx); err != nil {
		return "", err
	}
	return createdRun.ID, nil
}

type pgCheckpointStore struct {
	repo store.ScanCheckpointRepository
}

func openPGCheckpointStore(ctx context.Context) (webprobe.CheckpointStore, func(), error) {
	cfg, err := store.LoadConfigFromEnv()
	if err != nil {
		cfg = store.DefaultConfig()
	}
	if err := store.ValidateConfig(cfg); err != nil {
		return nil, func() {}, err
	}
	dbCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pool, err := store.NewPostgresPool(dbCtx, cfg)
	if err != nil {
		return nil, func() {}, err
	}
	return &pgCheckpointStore{repo: repository.NewScanCheckpointRepository(pool)}, func() { pool.Close() }, nil
}

func (p *pgCheckpointStore) Load(ctx context.Context, scanID string) (*webprobe.ScanCheckpoint, error) {
	rec, err := p.repo.GetByScanID(ctx, scanID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	cp := &webprobe.ScanCheckpoint{
		ScanID:          rec.ScanID,
		TargetHost:      rec.TargetHost,
		TargetPort:      rec.TargetPort,
		UseTLS:          rec.UseTLS,
		Profile:         rec.ScanProfile,
		ShardIndex:      rec.ShardIndex,
		ShardTotal:      rec.ShardTotal,
		CompletedPhases: make(map[string]bool),
		UpdatedAt:       rec.UpdatedAt.UTC().Format(time.RFC3339),
	}
	_ = json.Unmarshal(rec.CompletedPhases, &cp.CompletedPhases)
	if len(rec.SurfaceJSON) > 0 && string(rec.SurfaceJSON) != "{}" {
		var surf webprobe.TargetSurfaceModel
		if json.Unmarshal(rec.SurfaceJSON, &surf) == nil {
			cp.Surface = &surf
		}
	}
	if len(rec.WAFReportJSON) > 0 {
		var wr webprobe.WAFFingerprintReport
		if json.Unmarshal(rec.WAFReportJSON, &wr) == nil {
			cp.WAFReport = &wr
		}
	}
	if len(rec.FindingsJSON) > 0 {
		_ = json.Unmarshal(rec.FindingsJSON, &cp.Findings)
	}
	return cp, nil
}

func (p *pgCheckpointStore) Save(ctx context.Context, cp *webprobe.ScanCheckpoint) error {
	if cp == nil {
		return nil
	}
	phasesJSON, _ := json.Marshal(cp.CompletedPhases)
	surfJSON := []byte("{}")
	if cp.Surface != nil {
		if b, err := json.Marshal(cp.Surface); err == nil {
			surfJSON = b
		}
	}
	var wafJSON []byte
	if cp.WAFReport != nil {
		wafJSON, _ = json.Marshal(cp.WAFReport)
	}
	findingsJSON, _ := json.Marshal(cp.Findings)
	return p.repo.Upsert(ctx, &store.ScanCheckpointRecord{
		ScanID:          cp.ScanID,
		TargetHost:      cp.TargetHost,
		TargetPort:      cp.TargetPort,
		UseTLS:          cp.UseTLS,
		ScanProfile:     cp.Profile,
		ShardIndex:      cp.ShardIndex,
		ShardTotal:      cp.ShardTotal,
		CompletedPhases: phasesJSON,
		SurfaceJSON:     surfJSON,
		WAFReportJSON:   wafJSON,
		FindingsJSON:    findingsJSON,
	})
}
