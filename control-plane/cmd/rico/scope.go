package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/rric00/control-plane/internal/scope"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/spf13/cobra"
)

var (
	scopeRevokeTaskID    string
	scopeRevokeScopeID   string
	scopeRevokeReason    string
	scopeRevokeRevokedBy string
	scopeListLimit       int

	scopeCreateWorkspace   string
	scopeCreateOrg         string
	scopeCreateName        string
	scopeCreateCIDRs       []string
	scopeCreateBlacklist   []string
	scopeCreateWindowHours int
	scopeCreateKeyFile     string
	scopeCreatePubkey      string

	scopeListWorkspace string

	scopeSyncKeyFile string
	scopeSyncPubkey  string
)

var scopeCmd = &cobra.Command{
	Use:   "scope",
	Short: "Manage scope enforcement, validation tokens, and in-band task revocations",
	Long:  "Commands for operators to create/list scopes, synchronize signing keys, issue emergency revocations, and inspect CRL records.",
}

var scopeCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create or register an authorized validation scope in PostgreSQL 5099",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleScopeCreate(cmd.Context())
	},
}

var scopeListCmd = &cobra.Command{
	Use:   "list",
	Short: "List authorized validation scopes from PostgreSQL 5099",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleScopeList(cmd.Context())
	},
}

var scopeSyncKeyCmd = &cobra.Command{
	Use:   "sync-key",
	Short: "Synchronize scopes.signing_pubkey in PostgreSQL 5099 with Master Ed25519 key",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleScopeSyncKey(cmd.Context())
	},
}

var scopeRevokeCmd = &cobra.Command{
	Use:   "revoke",
	Short: "Revoke an authorized task scope token immediately with in-band runner dispatch",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleScopeRevoke(cmd.Context())
	},
}

var scopeListRevocationsCmd = &cobra.Command{
	Use:   "list-revocations",
	Short: "List recently revoked scope tokens",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleScopeListRevocations(cmd.Context())
	},
}

func init() {
	scopeCreateCmd.Flags().StringVar(&scopeCreateWorkspace, "workspace", "", "Target workspace UUID or name (created if missing when non-UUID)")
	scopeCreateCmd.Flags().StringVar(&scopeCreateOrg, "org", "Default Organization", "Organization name when auto-creating workspace")
	scopeCreateCmd.Flags().StringVar(&scopeCreateName, "name", "", "Authorized scope name (required)")
	_ = scopeCreateCmd.MarkFlagRequired("name")
	scopeCreateCmd.Flags().StringSliceVar(&scopeCreateCIDRs, "cidr", nil, "Authorized target/runner CIDR (repeatable or comma-separated, required)")
	_ = scopeCreateCmd.MarkFlagRequired("cidr")
	scopeCreateCmd.Flags().StringSliceVar(&scopeCreateBlacklist, "blacklist", nil, "Explicitly blacklisted IP addresses")
	scopeCreateCmd.Flags().IntVar(&scopeCreateWindowHours, "window-hours", 720, "Authorized execution window duration in hours")
	scopeCreateCmd.Flags().StringVar(&scopeCreateKeyFile, "scope-key-file", scope.DefaultScopeKeyFile, "Persistent Master Ed25519 key file (loads or generates if --signing-pubkey unset)")
	scopeCreateCmd.Flags().StringVar(&scopeCreatePubkey, "signing-pubkey", "", "Explicit 64-hex Ed25519 verification public key (overrides --scope-key-file)")

	scopeListCmd.Flags().StringVar(&scopeListWorkspace, "workspace", "", "Optional workspace UUID filter")

	scopeSyncKeyCmd.Flags().StringVar(&scopeSyncKeyFile, "scope-key-file", scope.DefaultScopeKeyFile, "Persistent Master Ed25519 private key file")
	scopeSyncKeyCmd.Flags().StringVar(&scopeSyncPubkey, "pubkey", "", "Explicit 64-hex Ed25519 public key to apply across scopes")

	scopeRevokeCmd.Flags().StringVar(&scopeRevokeTaskID, "task-id", "", "UUID or identifier of the task to revoke (required)")
	_ = scopeRevokeCmd.MarkFlagRequired("task-id")
	scopeRevokeCmd.Flags().StringVar(&scopeRevokeScopeID, "scope-id", "scope-default", "Scope identifier associated with the task")
	scopeRevokeCmd.Flags().StringVar(&scopeRevokeReason, "reason", "Operator manual emergency revocation", "Forensic reason for scope revocation")
	scopeRevokeCmd.Flags().StringVar(&scopeRevokeRevokedBy, "revoked-by", "operator", "Identity of the operator issuing revocation")

	scopeListRevocationsCmd.Flags().IntVar(&scopeListLimit, "limit", 50, "Maximum number of recent revocations to display")

	scopeCmd.AddCommand(scopeCreateCmd)
	scopeCmd.AddCommand(scopeListCmd)
	scopeCmd.AddCommand(scopeSyncKeyCmd)
	scopeCmd.AddCommand(scopeRevokeCmd)
	scopeCmd.AddCommand(scopeListRevocationsCmd)
	rootCmd.AddCommand(scopeCmd)
}

func resolveOrCreateWorkspace(ctx context.Context, wsRepo store.WorkspaceRepository, wsRef, orgName string) (*store.Workspace, error) {
	ref := strings.TrimSpace(wsRef)
	if ref == "" {
		ref = "default-tenant"
	}
	if store.IsValidUUID(ref) {
		ws, err := wsRepo.GetByID(ctx, ref)
		if err != nil {
			return nil, fmt.Errorf("workspace UUID %s not found: %w", ref, err)
		}
		return ws, nil
	}
	ws, err := wsRepo.GetByName(ctx, ref)
	if err == nil {
		return ws, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if strings.TrimSpace(orgName) == "" {
		orgName = ref
	}
	return wsRepo.Create(ctx, ref, orgName)
}

func handleScopeCreate(ctx context.Context) error {
	pubHex := strings.TrimSpace(scopeCreatePubkey)
	if pubHex == "" {
		signer, _, err := scope.LoadOrCreateTokenSigner(scopeCreateKeyFile)
		if err != nil {
			return fmt.Errorf("resolve scope signing key: %w", err)
		}
		pubHex = signer.PublicKeyHex()
	}

	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL %d: %w", cfg.Port, err)
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)
	ws, err := resolveOrCreateWorkspace(ctx, repos.Workspaces, scopeCreateWorkspace, scopeCreateOrg)
	if err != nil {
		return err
	}

	hours := scopeCreateWindowHours
	if hours <= 0 {
		hours = 24
	}
	now := time.Now().UTC().Add(-5 * time.Minute)
	created, err := repos.Scopes.Create(ctx, &store.Scope{
		WorkspaceID:    ws.ID,
		Name:           scopeCreateName,
		AllowedCIDRs:   scopeCreateCIDRs,
		BlacklistedIPs: scopeCreateBlacklist,
		WindowStart:    now,
		WindowEnd:      now.Add(time.Duration(hours) * time.Hour),
		SigningPubkey:  pubHex,
	})
	if err != nil {
		return fmt.Errorf("create scope failed: %w", err)
	}

	if jsonOut {
		data, _ := json.MarshalIndent(created, "", "  ")
		fmt.Println(string(data))
		return nil
	}
	fmt.Printf("[CREATED] Authorized Scope registered on DB port %d\n", cfg.Port)
	fmt.Printf("  Scope ID:      %s\n", created.ID)
	fmt.Printf("  Workspace ID:  %s (%s)\n", created.WorkspaceID, ws.Name)
	fmt.Printf("  Allowed CIDRs: %v\n", created.AllowedCIDRs)
	fmt.Printf("  Signing Key:   %s\n", created.SigningPubkey)
	return nil
}

func handleScopeList(ctx context.Context) error {
	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL %d: %w", cfg.Port, err)
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)
	var scopes []store.Scope
	if strings.TrimSpace(scopeListWorkspace) != "" {
		scopes, err = repos.Scopes.GetByWorkspaceID(ctx, strings.TrimSpace(scopeListWorkspace))
	} else {
		scopes, err = repos.Scopes.List(ctx)
	}
	if err != nil {
		return fmt.Errorf("query scopes failed: %w", err)
	}

	if jsonOut {
		data, _ := json.MarshalIndent(scopes, "", "  ")
		fmt.Println(string(data))
		return nil
	}
	if len(scopes) == 0 {
		fmt.Println("[INFO] No scopes found.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SCOPE ID\tWORKSPACE ID\tNAME\tALLOWED CIDRS\tWINDOW END\tPUBKEY")
	for _, sc := range scopes {
		shortPub := sc.SigningPubkey
		if len(shortPub) > 16 {
			shortPub = shortPub[:16] + "..."
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			sc.ID, sc.WorkspaceID, sc.Name, strings.Join(sc.AllowedCIDRs, ","), sc.WindowEnd.Format(time.RFC3339), shortPub)
	}
	_ = w.Flush()
	return nil
}

func handleScopeSyncKey(ctx context.Context) error {
	pubHex := strings.TrimSpace(scopeSyncPubkey)
	if pubHex == "" {
		signer, err := scope.LoadTokenSignerFromFile(scopeSyncKeyFile)
		if err != nil {
			return fmt.Errorf("load scope key file %s: %w", scopeSyncKeyFile, err)
		}
		pubHex = signer.PublicKeyHex()
	}

	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL %d: %w", cfg.Port, err)
	}
	defer pool.Close()

	svc := scope.NewScopeService(repository.NewScopeRepository(pool), nil)
	updated, err := svc.SyncSigningPubkeys(ctx, pubHex)
	if err != nil {
		return err
	}
	if jsonOut {
		data, _ := json.MarshalIndent(map[string]any{
			"updated_scopes": updated,
			"signing_pubkey": pubHex,
		}, "", "  ")
		fmt.Println(string(data))
		return nil
	}
	fmt.Printf("[SYNCED] Updated %d scope(s) to signing_pubkey=%s\n", updated, pubHex)
	return nil
}

func handleScopeRevoke(ctx context.Context) error {
	if scopeRevokeTaskID == "" {
		return fmt.Errorf("task-id is required: specify with --task-id")
	}

	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL 5099: %w", err)
	}
	defer pool.Close()

	repo := repository.NewScopeRevocationRepository(pool)

	var privKey ed25519.PrivateKey
	if keyHex := os.Getenv("RICO_MASTER_PRIVATE_KEY"); len(keyHex) == 128 {
		if seed, err := hex.DecodeString(keyHex); err == nil && len(seed) == 64 {
			privKey = ed25519.PrivateKey(seed)
		}
	}

	svc, err := scope.NewRevocationService(repo, privKey, nil)
	if err != nil {
		return fmt.Errorf("failed to initialize revocation service: %w", err)
	}

	rev, err := svc.RevokeTask(ctx, scopeRevokeTaskID, scopeRevokeScopeID, scopeRevokeReason, scopeRevokeRevokedBy)
	if err != nil {
		return fmt.Errorf("revocation failed: %w", err)
	}

	if jsonOut {
		data, _ := json.MarshalIndent(rev, "", "  ")
		fmt.Println(string(data))
		return nil
	}

	fmt.Printf("[REVOKED] Scope for task '%s' has been permanently revoked.\n", rev.TaskID)
	fmt.Printf("  Revocation ID: %s\n", rev.ID)
	fmt.Printf("  Scope ID:      %s\n", rev.ScopeID)
	fmt.Printf("  Reason:        %s\n", rev.Reason)
	fmt.Printf("  Revoked By:    %s\n", rev.RevokedBy)
	fmt.Printf("  Revoked At:    %s\n", rev.RevokedAt.Format(time.RFC3339))
	if len(rev.Signature) > 0 {
		fmt.Printf("  Signature:     %x\n", rev.Signature)
	}
	return nil
}

func handleScopeListRevocations(ctx context.Context) error {
	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL 5099: %w", err)
	}
	defer pool.Close()

	repo := repository.NewScopeRevocationRepository(pool)
	svc, err := scope.NewRevocationService(repo, nil, nil)
	if err != nil {
		return fmt.Errorf("failed to initialize revocation service: %w", err)
	}

	revocations, err := svc.ListRevocations(ctx, scopeListLimit)
	if err != nil {
		return fmt.Errorf("failed querying scope revocations: %w", err)
	}

	if jsonOut {
		data, _ := json.MarshalIndent(revocations, "", "  ")
		fmt.Println(string(data))
		return nil
	}

	if len(revocations) == 0 {
		fmt.Println("[INFO] No scope revocations found in repository.")
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "TASK ID\tSCOPE ID\tREVOKED BY\tREVOKED AT\tREASON")
	fmt.Fprintln(w, "-------\t--------\t----------\t----------\t------")
	for _, r := range revocations {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			r.TaskID,
			r.ScopeID,
			r.RevokedBy,
			r.RevokedAt.Format(time.RFC3339),
			r.Reason,
		)
	}
	_ = w.Flush()
	return nil
}
