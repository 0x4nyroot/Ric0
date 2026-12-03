package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/cluster"
	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/spf13/cobra"
)

var (
	clusterPKIInitOut  string
	clusterPKIInitOrg  string
	clusterPKIInitDays int

	clusterPKIIssueCADir  string
	clusterPKIIssueRole   string
	clusterPKIIssueName   string
	clusterPKIIssueTenant string
	clusterPKIIssueZone   string
	clusterPKIIssueHosts  []string
	clusterPKIIssueOut    string
	clusterPKIIssueDays   int

	clusterOnboardOrg         string
	clusterOnboardWorkspace   string
	clusterOnboardScopeName   string
	clusterOnboardCIDRs       []string
	clusterOnboardBlacklist   []string
	clusterOnboardZone        string
	clusterOnboardWindowHours int
	clusterOnboardMasterAddr  string
	clusterOnboardMasterHosts []string
	clusterOnboardCADir       string
	clusterOnboardScopeKey    string
	clusterOnboardOutDir      string
	clusterOnboardDevMem      bool
)

var clusterCmd = &cobra.Command{
	Use:   "cluster",
	Short: "Manage Master/Slave mTLS PKI and multi-tenant cluster onboarding",
	Long: `Provision mTLS PKI certificates and tenant workspaces for Master/Slave deployments.

Typical Master/Slave setup workflow:
  1. Provision PKI + Scope  Run 'rico cluster onboard' (automated) OR 'rico cluster pki init/issue' (manual)
  2. Start Master Node      Run 'rico server start --role master --grpc-addr :9443 ...'
  3. Start Regional Slaves  Run 'rico slave start --master-addr <MASTER>:9443 --zone <ZONE> ...'
  4. Attach C11 Runners     Run 'rico-runner --server <SLAVE_HOST> --port 8443 ...'`,
	Example: `  # Option A: One-command tenant workspace, scope (PG 5099), and mTLS cert bundle
  rico cluster onboard \
    --org "Acme Security" \
    --zone "dmz-a" \
    --cidr "10.10.0.0/24" \
    --master-addr "master.rico.internal:9443"

  # Option B: Manual PKI initialization and per-node certificate issuance
  rico cluster pki init --out .rric00/pki
  rico cluster pki issue --ca-dir .rric00/pki --role master --hosts "localhost,127.0.0.1,master.rico.internal"
  rico cluster pki issue --ca-dir .rric00/pki --role slave --name slave-dmz-a --zone dmz-a
  rico cluster pki issue --ca-dir .rric00/pki --role mcp --name mcp-client`,
}

var clusterPKICmd = &cobra.Command{
	Use:   "pki",
	Short: "Initialize Cluster CA and issue domain/IP SAN mTLS certificates",
	Long:  `Manage the ECDSA P-256 Cluster Certificate Authority and issue role-scoped leaf certificates (master, slave, mcp) with DNS and IP SANs.`,
	Example: `  # 1. Initialize the Cluster CA (writes ca.crt and ca.key)
  rico cluster pki init --out .rric00/pki

  # 2. Issue certificates for Master, Slave, and MCP nodes
  rico cluster pki issue --ca-dir .rric00/pki --role master --hosts "localhost,127.0.0.1,master.rico.internal"
  rico cluster pki issue --ca-dir .rric00/pki --role slave --name slave-dmz-a --zone dmz-a
  rico cluster pki issue --ca-dir .rric00/pki --role mcp --name mcp-client`,
}

var clusterPKIInitCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize a persistent ECDSA P-256 Cluster Certificate Authority",
	Example: `  rico cluster pki init --out .rric00/pki --org "Ric0 Cluster Authority" --days 1095`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runClusterPKIInit()
	},
}

var clusterPKIIssueCmd = &cobra.Command{
	Use:   "issue",
	Short: "Issue a Master, Slave, or MCP mTLS leaf certificate with real domain/IP SANs",
	Example: `  # Master node certificate
  rico cluster pki issue --ca-dir .rric00/pki --role master --hosts "127.0.0.1,master.rico.internal"

  # Regional Slave certificate
  rico cluster pki issue --ca-dir .rric00/pki --role slave --name slave-dmz-a --zone dmz-a

  # MCP client certificate for AI agent swarms
  rico cluster pki issue --ca-dir .rric00/pki --role mcp --name mcp-client`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runClusterPKIIssue()
	},
}

var clusterOnboardCmd = &cobra.Command{
	Use:   "onboard",
	Short: "Automate tenant workspace/scope registration (PG 5099), persistent key, and mTLS cert bundle",
	Long: `Provision a complete Master/Slave deployment bundle in one step:
  - Initializes or reuses the Cluster CA
  - Generates or loads the persistent Ed25519 Master scope signing key
  - Registers the tenant workspace and authorized CIDR scope in PostgreSQL (Port 5099)
  - Issues Master, Slave, and MCP mTLS certificates plus slave.env and onboarding-manifest.json`,
	Example: `  # Provision a production tenant zone backed by PostgreSQL Port 5099
  rico cluster onboard \
    --org "Finance Inventory" \
    --zone "dmz-banking" \
    --cidr "10.20.0.0/24" \
    --master-addr "198.51.100.10:9443"

  # Dry-run onboarding in ephemeral in-memory mode (no PostgreSQL required)
  rico cluster onboard \
    --org "Lab Tenant" \
    --zone "lab-a" \
    --cidr "127.0.0.1/32" \
    --dev-memory`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runClusterOnboard(cmd.Context())
	},
}

func init() {
	clusterPKIInitCmd.Flags().StringVar(&clusterPKIInitOut, "out", ".rric00/pki", "Output CA directory (writes ca.crt and ca.key)")
	clusterPKIInitCmd.Flags().StringVar(&clusterPKIInitOrg, "org", "Rric00 Cluster Authority", "CA Subject Organization name")
	clusterPKIInitCmd.Flags().IntVar(&clusterPKIInitDays, "days", 1095, "CA validity period in days")

	clusterPKIIssueCmd.Flags().StringVar(&clusterPKIIssueCADir, "ca-dir", ".rric00/pki", "Directory containing ca.crt and ca.key")
	clusterPKIIssueCmd.Flags().StringVar(&clusterPKIIssueRole, "role", "", "Node role: master, slave, or mcp (required)")
	_ = clusterPKIIssueCmd.MarkFlagRequired("role")
	clusterPKIIssueCmd.Flags().StringVar(&clusterPKIIssueName, "name", "", "Certificate CommonName / node identifier")
	clusterPKIIssueCmd.Flags().StringVar(&clusterPKIIssueTenant, "tenant", "", "Tenant / workspace identifier embedded into OU metadata")
	clusterPKIIssueCmd.Flags().StringVar(&clusterPKIIssueZone, "zone", "", "Cluster zone identifier embedded into OU metadata")
	clusterPKIIssueCmd.Flags().StringSliceVar(&clusterPKIIssueHosts, "hosts", nil, "DNS domain names or IP SANs (repeatable or comma-separated)")
	clusterPKIIssueCmd.Flags().StringVar(&clusterPKIIssueOut, "out", "", "Output directory for <name|role>.crt and .key (defaults to --ca-dir)")
	clusterPKIIssueCmd.Flags().IntVar(&clusterPKIIssueDays, "days", 365, "Leaf certificate validity in days")

	clusterOnboardCmd.Flags().StringVar(&clusterOnboardOrg, "org", "", "Client organization name (required)")
	_ = clusterOnboardCmd.MarkFlagRequired("org")
	clusterOnboardCmd.Flags().StringVar(&clusterOnboardWorkspace, "workspace", "", "Tenant workspace name or UUID (defaults to sanitized --org)")
	clusterOnboardCmd.Flags().StringVar(&clusterOnboardScopeName, "scope-name", "authorized-engagement-scope", "Initial authorized scope name")
	clusterOnboardCmd.Flags().StringSliceVar(&clusterOnboardCIDRs, "cidr", nil, "Authorized target/runner CIDRs (repeatable or comma-separated, required)")
	_ = clusterOnboardCmd.MarkFlagRequired("cidr")
	clusterOnboardCmd.Flags().StringSliceVar(&clusterOnboardBlacklist, "blacklist", nil, "Critical infrastructure IPs explicitly blacklisted")
	clusterOnboardCmd.Flags().StringVar(&clusterOnboardZone, "zone", "corp-dmz-a", "Regional Slave zone identifier for this deployment")
	clusterOnboardCmd.Flags().IntVar(&clusterOnboardWindowHours, "window-hours", 720, "Authorized assessment window in hours")
	clusterOnboardCmd.Flags().StringVar(&clusterOnboardMasterAddr, "master-addr", "master.rico.internal:9443", "External Master gRPC mTLS host:port advertised to Slaves")
	clusterOnboardCmd.Flags().StringSliceVar(&clusterOnboardMasterHosts, "master-hosts", nil, "Additional DNS/IP SANs for Master server mTLS cert")
	clusterOnboardCmd.Flags().StringVar(&clusterOnboardCADir, "ca-dir", ".rric00/pki", "Cluster CA directory (reuses existing CA or creates new CA)")
	clusterOnboardCmd.Flags().StringVar(&clusterOnboardScopeKey, "scope-key-file", scope.DefaultScopeKeyFile, "Persistent Master Ed25519 scope signing key path")
	clusterOnboardCmd.Flags().StringVar(&clusterOnboardOutDir, "out", "", "Output onboarding bundle directory (defaults to .rric00/tenants/<zone>)")
	clusterOnboardCmd.Flags().BoolVar(&clusterOnboardDevMem, "dev-memory", false, "Use ephemeral in-memory store instead of PostgreSQL 5099 (for dry-run/testing)")

	clusterPKICmd.AddCommand(clusterPKIInitCmd)
	clusterPKICmd.AddCommand(clusterPKIIssueCmd)
	clusterCmd.AddCommand(clusterPKICmd)
	clusterCmd.AddCommand(clusterOnboardCmd)
	rootCmd.AddCommand(clusterCmd)
}

func runClusterPKIInit() error {
	ca, err := cluster.InitClusterCA(clusterPKIInitOut, clusterPKIInitOrg, clusterPKIInitDays)
	if err != nil {
		return err
	}
	res := map[string]any{
		"ca_dir":     clusterPKIInitOut,
		"ca_cert":    filepath.Join(clusterPKIInitOut, "ca.crt"),
		"ca_key":     filepath.Join(clusterPKIInitOut, "ca.key"),
		"not_after":  ca.Cert.NotAfter.Format(time.RFC3339),
		"subject_cn": ca.Cert.Subject.CommonName,
	}
	if jsonOut {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("[PKI INIT] Initialized Cluster CA in %s\n", clusterPKIInitOut)
	fmt.Printf("  CA Cert: %s\n", res["ca_cert"])
	fmt.Printf("  CA Key:  %s (0600)\n", res["ca_key"])
	return nil
}

func runClusterPKIIssue() error {
	ca, err := cluster.LoadClusterCA(clusterPKIIssueCADir)
	if err != nil {
		return fmt.Errorf("load cluster CA from %s: %w", clusterPKIIssueCADir, err)
	}

	role := strings.ToLower(strings.TrimSpace(clusterPKIIssueRole))
	cn := strings.TrimSpace(clusterPKIIssueName)
	if cn == "" {
		cn = role + ".rico.internal"
	}
	outDir := strings.TrimSpace(clusterPKIIssueOut)
	if outDir == "" {
		outDir = clusterPKIIssueCADir
	}

	certPEM, keyPEM, err := ca.IssueNodeCertificate(cluster.NodeCertOptions{
		Role:       role,
		CommonName: cn,
		TenantID:   clusterPKIIssueTenant,
		Zone:       clusterPKIIssueZone,
		Hosts:      clusterPKIIssueHosts,
		ValidDays:  clusterPKIIssueDays,
	})
	if err != nil {
		return err
	}

	baseName := role
	if strings.TrimSpace(clusterPKIIssueName) != "" {
		baseName = sanitizeArtifactSlug(clusterPKIIssueName)
	}
	certPath, keyPath, err := writeNodeCertFiles(outDir, baseName, certPEM, keyPEM)
	if err != nil {
		return err
	}

	block, _ := pem.Decode(certPEM)
	var dnsSANs, ipSANs []string
	if block != nil {
		if parsed, parseErr := x509.ParseCertificate(block.Bytes); parseErr == nil {
			dnsSANs = parsed.DNSNames
			for _, ip := range parsed.IPAddresses {
				ipSANs = append(ipSANs, ip.String())
			}
		}
	}

	res := map[string]any{
		"role":      role,
		"cn":        cn,
		"tenant":    clusterPKIIssueTenant,
		"zone":      clusterPKIIssueZone,
		"cert_file": certPath,
		"key_file":  keyPath,
		"ca_file":   filepath.Join(clusterPKIIssueCADir, "ca.crt"),
		"dns_sans":  dnsSANs,
		"ip_sans":   ipSANs,
	}
	if jsonOut {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("[PKI ISSUE] Issued %s certificate (%s)\n", role, cn)
	fmt.Printf("  Cert:     %s\n", certPath)
	fmt.Printf("  Key:      %s (0600)\n", keyPath)
	fmt.Printf("  DNS SANs: %v\n", dnsSANs)
	fmt.Printf("  IP SANs:  %v\n", ipSANs)
	return nil
}

func runClusterOnboard(ctx context.Context) error {
	zoneSlug := sanitizeArtifactSlug(clusterOnboardZone)
	if zoneSlug == "" {
		zoneSlug = "corp-dmz-a"
	}
	wsName := strings.TrimSpace(clusterOnboardWorkspace)
	if wsName == "" {
		wsName = sanitizeArtifactSlug(clusterOnboardOrg)
	}
	outDir := strings.TrimSpace(clusterOnboardOutDir)
	if outDir == "" {
		outDir = filepath.Join(".rric00", "tenants", zoneSlug)
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return fmt.Errorf("create onboarding directory %s: %w", outDir, err)
	}

	// 1. Reuse existing Cluster CA or initialize a new one cleanly
	ca, err := ensureOrInitCA(clusterOnboardCADir, clusterOnboardOrg)
	if err != nil {
		return err
	}

	// 2. Load or generate persistent Master Ed25519 Scope Signing Key
	signer, keyCreated, err := scope.LoadOrCreateTokenSigner(clusterOnboardScopeKey)
	if err != nil {
		return fmt.Errorf("resolve persistent scope key: %w", err)
	}

	// 3. Connect DB (strictly Port 5099 in PG mode) and register Tenant Workspace + Authorized Scope
	var repos *store.Repositories
	dbPort := store.DefaultDBPort
	if clusterOnboardDevMem {
		repos = store.NewMemoryRepositories()
	} else {
		cfg := getDBConfig()
		if cfg.Port != store.DefaultDBPort {
			return fmt.Errorf("GEMINI.md policy violation: PostgreSQL port must be %d, got %d", store.DefaultDBPort, cfg.Port)
		}
		dbPort = cfg.Port
		pool, err := store.NewPostgresPool(ctx, cfg)
		if err != nil {
			return fmt.Errorf("failed connecting to PostgreSQL %d: %w", cfg.Port, err)
		}
		defer pool.Close()
		repos = repository.NewRepositories(pool)
	}

	ws, err := resolveOrCreateWorkspace(ctx, repos.Workspaces, wsName, clusterOnboardOrg)
	if err != nil {
		return fmt.Errorf("resolve/create tenant workspace: %w", err)
	}

	hours := clusterOnboardWindowHours
	if hours <= 0 {
		hours = 720
	}
	now := time.Now().UTC().Add(-5 * time.Minute)
	createdScope, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           clusterOnboardScopeName,
		AllowedCIDRs:   clusterOnboardCIDRs,
		BlacklistedIPs: clusterOnboardBlacklist,
		WindowStart:    now,
		WindowEnd:      now.Add(time.Duration(hours) * time.Hour),
		SigningPubkey:  signer.PublicKeyHex(),
	})
	if err != nil {
		return fmt.Errorf("create authorized scope: %w", err)
	}

	// 4. Issue role-scoped mTLS certificates with Master SANs + Tenant/Zone OUs
	pkiBundleDir := filepath.Join(outDir, "pki")
	if err := os.MkdirAll(pkiBundleDir, 0o700); err != nil {
		return fmt.Errorf("create onboarding pki directory: %w", err)
	}
	caBundlePath := filepath.Join(pkiBundleDir, "ca.crt")
	if err := os.WriteFile(caBundlePath, ca.CertPEM, 0o600); err != nil {
		return fmt.Errorf("write bundle ca.crt: %w", err)
	}

	masterHost, _, splitErr := net.SplitHostPort(clusterOnboardMasterAddr)
	if splitErr != nil {
		masterHost = clusterOnboardMasterAddr
	}
	masterHosts := append([]string{"localhost", "127.0.0.1", "master.rico.internal", masterHost}, clusterOnboardMasterHosts...)
	masterCert, masterKey, err := ca.IssueNodeCertificate(cluster.NodeCertOptions{
		Role:       "master",
		CommonName: firstNonEmptyStr(masterHost, "master.rico.internal"),
		TenantID:   ws.ID,
		Hosts:      masterHosts,
		ValidDays:  365,
	})
	if err != nil {
		return fmt.Errorf("issue master cert: %w", err)
	}
	masterCertPath, masterKeyPath, err := writeNodeCertFiles(pkiBundleDir, "master", masterCert, masterKey)
	if err != nil {
		return err
	}

	slaveName := "slave-" + zoneSlug
	slaveCert, slaveKey, err := ca.IssueNodeCertificate(cluster.NodeCertOptions{
		Role:       "slave",
		CommonName: slaveName,
		TenantID:   ws.ID,
		Zone:       clusterOnboardZone,
		Hosts:      []string{"localhost", "127.0.0.1", slaveName},
		ValidDays:  365,
	})
	if err != nil {
		return fmt.Errorf("issue slave cert: %w", err)
	}
	slaveCertPath, slaveKeyPath, err := writeNodeCertFiles(pkiBundleDir, slaveName, slaveCert, slaveKey)
	if err != nil {
		return err
	}

	mcpCert, mcpKey, err := ca.IssueNodeCertificate(cluster.NodeCertOptions{
		Role:       "mcp",
		CommonName: "mcp-" + ws.ID,
		TenantID:   ws.ID,
		Zone:       clusterOnboardZone,
		Hosts:      []string{"localhost", "127.0.0.1"},
		ValidDays:  365,
	})
	if err != nil {
		return fmt.Errorf("issue mcp client cert: %w", err)
	}
	mcpCertPath, mcpKeyPath, err := writeNodeCertFiles(pkiBundleDir, "mcp-client", mcpCert, mcpKey)
	if err != nil {
		return err
	}

	slaveEnv := fmt.Sprintf(
		"RICO_MTLS_CA=%s\nRICO_MTLS_CERT=%s\nRICO_MTLS_KEY=%s\nRICO_MTLS_SERVER_NAME=%s\nRICO_MASTER_ADDR=%s\nRICO_SLAVE_ZONE=%s\nRICO_SLAVE_ID=%s\n",
		caBundlePath, slaveCertPath, slaveKeyPath, firstNonEmptyStr(masterHost, "master.rico.internal"),
		clusterOnboardMasterAddr, clusterOnboardZone, slaveName,
	)
	if err := os.WriteFile(filepath.Join(outDir, "slave.env"), []byte(slaveEnv), 0o600); err != nil {
		return fmt.Errorf("write slave.env: %w", err)
	}

	manifest := map[string]any{
		"organization":     clusterOnboardOrg,
		"workspace_id":     ws.ID,
		"workspace_name":   ws.Name,
		"scope_id":         createdScope.ID,
		"scope_name":       createdScope.Name,
		"allowed_cidrs":    createdScope.AllowedCIDRs,
		"blacklisted_ips":  createdScope.BlacklistedIPs,
		"window_start":     createdScope.WindowStart.Format(time.RFC3339),
		"window_end":       createdScope.WindowEnd.Format(time.RFC3339),
		"zone":             clusterOnboardZone,
		"master_addr":      clusterOnboardMasterAddr,
		"db_port":          dbPort,
		"scope_key_file":   clusterOnboardScopeKey,
		"scope_key_new":    keyCreated,
		"scope_pubkey_hex": signer.PublicKeyHex(),
		"pki": map[string]string{
			"ca_dir":      clusterOnboardCADir,
			"ca_cert":     caBundlePath,
			"master_cert": masterCertPath,
			"master_key":  masterKeyPath,
			"slave_cert":  slaveCertPath,
			"slave_key":   slaveKeyPath,
			"mcp_cert":    mcpCertPath,
			"mcp_key":     mcpKeyPath,
		},
		"slave_command": fmt.Sprintf(
			"rico-server --role slave --master-addr %s --zone %s --slave-id %s --mtls-ca %s --mtls-cert %s --mtls-key %s --mtls-server-name %s",
			clusterOnboardMasterAddr, clusterOnboardZone, slaveName, caBundlePath, slaveCertPath, slaveKeyPath, firstNonEmptyStr(masterHost, "master.rico.internal"),
		),
		"runner_command": fmt.Sprintf(
			"rico-runner --server <SLAVE_HOST> --port 8443 --cp-key <SLAVE_WIRE_PUBKEY> --scope-key %s --persistent",
			signer.PublicKeyHex(),
		),
	}
	manifestBytes, _ := json.MarshalIndent(manifest, "", "  ")
	manifestPath := filepath.Join(outDir, "onboarding-manifest.json")
	if err := os.WriteFile(manifestPath, append(manifestBytes, '\n'), 0o600); err != nil {
		return fmt.Errorf("write onboarding manifest: %w", err)
	}

	if jsonOut {
		fmt.Println(string(manifestBytes))
		return nil
	}
	fmt.Printf("[ONBOARDED] Tenant Workspace & Authorized Scope provisioned cleanly\n")
	fmt.Printf("  Workspace ID: %s (%s)\n", ws.ID, ws.Name)
	fmt.Printf("  Scope ID:     %s (CIDRs: %v)\n", createdScope.ID, createdScope.AllowedCIDRs)
	fmt.Printf("  Scope Pubkey: %s\n", signer.PublicKeyHex())
	fmt.Printf("  PKI Bundle:   %s\n", pkiBundleDir)
	fmt.Printf("  Manifest:     %s\n", manifestPath)
	return nil
}

func ensureOrInitCA(caDir, org string) (*cluster.ClusterCA, error) {
	ca, err := cluster.LoadClusterCA(caDir)
	if err == nil {
		return ca, nil
	}
	return cluster.InitClusterCA(caDir, org+" Cluster CA", 1095)
}

func writeNodeCertFiles(dir, base string, certPEM, keyPEM []byte) (certPath, keyPath string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create cert directory %s: %w", dir, err)
	}
	certPath = filepath.Join(dir, base+".crt")
	keyPath = filepath.Join(dir, base+".key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write %s: %w", certPath, err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write %s: %w", keyPath, err)
	}
	return certPath, keyPath, nil
}

func sanitizeArtifactSlug(in string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(in)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
