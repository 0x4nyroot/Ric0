package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/rric00/control-plane/internal/evidence"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
	"github.com/rric00/control-plane/internal/store/worm"
	"github.com/spf13/cobra"
)

var evidenceCmd = &cobra.Command{
	Use:                "evidence [subcommand]",
	Short:              "Inspect, fetch, and verify WORM-locked forensic evidence artifacts",
	DisableFlagParsing: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEvidenceCommand(args)
	},
}

func init() {
	rootCmd.AddCommand(evidenceCmd)
}

func runEvidenceCommand(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printEvidenceHelp()
		return nil
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "list":
		return handleEvidenceList(subArgs)
	case "get":
		return handleEvidenceGet(subArgs)
	case "verify":
		return handleEvidenceVerify(subArgs)
	default:
		return fmt.Errorf("unknown evidence subcommand '%s'. Run 'rico evidence help' for usage", subcmd)
	}
}

func printEvidenceHelp() {
	fmt.Println(`Usage:
  rico evidence <subcommand> [flags]

Subcommands:
  list                      List forensic evidence artifacts stored in PostgreSQL 5099
  get <artifact-id>         Fetch raw forensic evidence from S3 WORM vault
  verify <artifact-id>      Verify S3 WORM payload hash against PostgreSQL metadata and Audit Ledger

Flags for 'get':
  --out <filepath>          Save output to specified file instead of stdout`)
}

func getDBConfig() store.Config {
	cfg := store.Config{
		Host:     "127.0.0.1",
		Port:     5099,
		Database: "rric00_evidence_db",
		User:     "rric00_admin",
		Password: "rric00_secure_pass",
		SSLMode:  "disable",
	}
	if host := os.Getenv("RICO_DB_HOST"); host != "" {
		cfg.Host = host
	}
	if portStr := os.Getenv("RICO_DB_PORT"); portStr != "" {
		if p, err := strconv.Atoi(portStr); err == nil {
			cfg.Port = p
		}
	}
	if dbName := os.Getenv("RICO_DB_NAME"); dbName != "" {
		cfg.Database = dbName
	}
	if user := os.Getenv("RICO_DB_USER"); user != "" {
		cfg.User = user
	}
	if pass := os.Getenv("RICO_DB_PASSWORD"); pass != "" {
		cfg.Password = pass
	}
	return cfg
}

func handleEvidenceList(args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL 5099: %w", err)
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)

	limit := 50
	if len(args) > 0 {
		if l, err := strconv.Atoi(args[0]); err == nil && l > 0 {
			limit = l
		}
	}

	artifacts, err := repos.Evidence.ListRecent(ctx, limit)
	if err != nil {
		return fmt.Errorf("failed querying evidence artifacts: %w", err)
	}

	if len(artifacts) == 0 {
		fmt.Println("[INFO] No evidence artifacts found in repository.")
		return nil
	}

	fmt.Printf("[INFO] Listing %d most recent forensic evidence artifacts (PostgreSQL Port: 5099):\n\n", len(artifacts))
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ARTIFACT ID\tTYPE\tBACKEND\tOBJECT KEY\tSIZE\tLOCK MODE\tSHA256 (PREFIX)")
	fmt.Fprintln(w, "-----------\t----\t-------\t----------\t----\t---------\t---------------")

	for _, a := range artifacts {
		shaPrefix := a.SHA256Digest
		if len(shaPrefix) > 16 {
			shaPrefix = shaPrefix[:16] + "..."
		}
		objKey := a.ObjectKey
		if len(objKey) > 32 {
			objKey = "..." + objKey[len(objKey)-29:]
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d B\t%s\t%s\n",
			a.ID, a.ArtifactType, a.StorageBackend, objKey, a.SizeBytes, a.WORMLockMode, shaPrefix)
	}
	return w.Flush()
}

func handleEvidenceGet(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: rico evidence get <artifact-id> [--out <file>]")
	}

	artifactID := args[0]
	var outPath string
	for i := 1; i < len(args); i++ {
		if args[i] == "--out" && i+1 < len(args) {
			outPath = args[i+1]
			i++
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL 5099: %w", err)
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)
	art, err := repos.Evidence.GetByID(ctx, artifactID)
	if err != nil {
		return fmt.Errorf("evidence artifact '%s' not found: %w", artifactID, err)
	}

	wormCfg, err := store.LoadWORMConfigFromEnv()
	if err != nil {
		return fmt.Errorf("failed loading WORM configuration: %w", err)
	}

	client, err := worm.NewWORMClient(wormCfg.ToWORMClientConfig())
	if err != nil {
		return fmt.Errorf("failed initializing WORM S3 client: %w", err)
	}

	stream, _, err := client.GetObjectStream(ctx, art.ObjectKey)
	if err != nil {
		return fmt.Errorf("failed streaming artifact from WORM vault (key: %s): %w", art.ObjectKey, err)
	}
	defer stream.Close()

	if outPath != "" {
		f, err := os.Create(outPath)
		if err != nil {
			return fmt.Errorf("failed creating output file '%s': %w", outPath, err)
		}
		defer f.Close()

		n, err := io.Copy(f, stream)
		if err != nil {
			return fmt.Errorf("failed writing artifact to file: %w", err)
		}
		fmt.Printf("[SUCCESS] Downloaded %d bytes from WORM vault to '%s'\n", n, outPath)
		return nil
	}

	// Output to stdout
	_, err = io.Copy(os.Stdout, stream)
	return err
}

func handleEvidenceVerify(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: rico evidence verify <artifact-id>")
	}

	artifactID := args[0]
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := getDBConfig()
	pool, err := store.NewPostgresPool(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed connecting to PostgreSQL 5099: %w", err)
	}
	defer pool.Close()

	repos := repository.NewRepositories(pool)
	art, err := repos.Evidence.GetByID(ctx, artifactID)
	if err != nil {
		return fmt.Errorf("evidence artifact '%s' not found in PostgreSQL: %w", artifactID, err)
	}

	fmt.Printf("[INFO] Verifying Evidence Artifact: %s\n", art.ID)
	fmt.Printf("       Storage Backend:  %s\n", art.StorageBackend)
	fmt.Printf("       WORM Object Key:  %s\n", art.ObjectKey)
	fmt.Printf("       Lock Mode:        %s\n", art.WORMLockMode)
	fmt.Printf("       Registered SHA:   %s\n", art.SHA256Digest)

	// 1. Fetch from WORM vault and stream calculate in-flight SHA-256
	wormCfg, err := store.LoadWORMConfigFromEnv()
	if err != nil {
		return fmt.Errorf("failed loading WORM configuration: %w", err)
	}

	client, err := worm.NewWORMClient(wormCfg.ToWORMClientConfig())
	if err != nil {
		return fmt.Errorf("failed initializing WORM S3 client: %w", err)
	}

	stream, info, err := client.GetObjectStream(ctx, art.ObjectKey)
	if err != nil {
		return fmt.Errorf("WORM vault retrieval failed: %w", err)
	}
	defer stream.Close()

	hasher := sha256.New()
	size, err := io.Copy(hasher, stream)
	if err != nil {
		return fmt.Errorf("failed reading stream for hashing: %w", err)
	}

	computedSHA := hex.EncodeToString(hasher.Sum(nil))
	fmt.Printf("       WORM Stream SHA:  %s (%d bytes)\n", computedSHA, size)

	// Constant-time compare
	if subtle.ConstantTimeCompare([]byte(computedSHA), []byte(art.SHA256Digest)) != 1 {
		return fmt.Errorf("TAMPER DETECTED! S3 WORM content hash (%s) does not match database digest (%s)",
			computedSHA, art.SHA256Digest)
	}
	fmt.Println("       [✓] S3 WORM payload matches PostgreSQL 5099 registered digest.")

	// 2. Verify Audit Ledger cryptographic link
	ledgerSvc := evidence.NewLedgerService(repos.AuditLedger)
	if err := ledgerSvc.VerifyFullChain(ctx, 100); err != nil {
		return fmt.Errorf("audit ledger broken chain integrity: %w", err)
	}
	fmt.Println("       [✓] Cryptographic Audit Ledger chain continuity mathematically verified.")

	_ = info
	fmt.Println("\n[PASS] Evidence integrity fully authenticated and non-repudiated across WORM S3, PostgreSQL 5099, and Audit Ledger!")
	return nil
}
