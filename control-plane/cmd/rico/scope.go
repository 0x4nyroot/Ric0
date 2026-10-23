package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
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
)

var scopeCmd = &cobra.Command{
	Use:   "scope",
	Short: "Manage scope enforcement, validation tokens, and in-band task revocations",
	Long:  "Commands for operators to inspect scope status, issue emergency revocations, and list CRL records.",
}

var scopeRevokeCmd = &cobra.Command{
	Use:   "revoke",
	Short: "Revoke an authorized task scope token immediately with in-band runner dispatch",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleScopeRevoke(cmd.Context())
	},
}

var scopeListRevocationsCmd = &cobra.Command{
	Use:     "list-revocations",
	Aliases: []string{"list"},
	Short:   "List recently revoked scope tokens",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleScopeListRevocations(cmd.Context())
	},
}

func init() {
	scopeRevokeCmd.Flags().StringVar(&scopeRevokeTaskID, "task-id", "", "UUID or identifier of the task to revoke (required)")
	_ = scopeRevokeCmd.MarkFlagRequired("task-id")
	scopeRevokeCmd.Flags().StringVar(&scopeRevokeScopeID, "scope-id", "scope-default", "Scope identifier associated with the task")
	scopeRevokeCmd.Flags().StringVar(&scopeRevokeReason, "reason", "Operator manual emergency revocation", "Forensic reason for scope revocation")
	scopeRevokeCmd.Flags().StringVar(&scopeRevokeRevokedBy, "revoked-by", "operator", "Identity of the operator issuing revocation")

	scopeListRevocationsCmd.Flags().IntVar(&scopeListLimit, "limit", 50, "Maximum number of recent revocations to display")

	scopeCmd.AddCommand(scopeRevokeCmd)
	scopeCmd.AddCommand(scopeListRevocationsCmd)
	rootCmd.AddCommand(scopeCmd)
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
