package main

import (
	"context"
	"strings"
	"testing"

	"github.com/rric00/control-plane/internal/evidence"
)

func TestRunStartupSelfTest_NilDependencies(t *testing.T) {
	ctx := context.Background()

	t.Run("nil pool returns validation error", func(t *testing.T) {
		ledgerSvc := evidence.NewLedgerService(nil)
		err := RunStartupSelfTest(ctx, nil, "deployments/migrations", ledgerSvc)
		if err == nil {
			t.Fatal("expected error when pool is nil, got nil")
		}
		if !strings.Contains(err.Error(), "connection pool cannot be nil") {
			t.Errorf("expected 'connection pool cannot be nil', got: %v", err)
		}
	})

	t.Run("nil ledger service returns validation error", func(t *testing.T) {
		err := RunStartupSelfTest(ctx, nil, "deployments/migrations", nil)
		if err == nil {
			t.Fatal("expected error when ledger service is nil, got nil")
		}
	})
}
