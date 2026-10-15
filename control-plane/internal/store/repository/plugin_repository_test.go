package repository_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/store/repository"
)

func validTestPlugin() *store.Plugin {
	return &store.Plugin{
		ID:                 "plugin-t1082-sysinfo",
		Name:               "System Information Discovery",
		Version:            "1.0.0",
		Category:           "discovery",
		MitreTactic:        "TA0007",
		MitreTechniqueID:   "T1082",
		PrivilegesRequired: "unprivileged",
		Reversibility:      "read_only",
		ImpactLevel:        "none",
		ManifestYAML:       "id: plugin-t1082-sysinfo\nname: System Information Discovery",
		SHA256Checksum:     strings.Repeat("a", 64),
		IsActive:           true,
	}
}

func TestPluginRepository_UpsertPlugin_Success(t *testing.T) {
	ctx := context.Background()
	now := time.Now()

	db := &mockDB{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return &mockRow{
				scanFn: func(dest ...any) error {
					if len(dest) == 2 {
						*(dest[0].(*time.Time)) = now
						*(dest[1].(*time.Time)) = now
						return nil
					}
					return errors.New("invalid dest count")
				},
			}
		},
	}

	repo := repository.NewPluginRepository(db)
	p := validTestPlugin()

	err := repo.UpsertPlugin(ctx, p)
	if err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}

	if p.CreatedAt != now || p.UpdatedAt != now {
		t.Fatalf("expected timestamps to be set to %v, got created=%v updated=%v", now, p.CreatedAt, p.UpdatedAt)
	}
}

func TestPluginRepository_UpsertPlugin_ValidationErrors(t *testing.T) {
	ctx := context.Background()
	repo := repository.NewPluginRepository(&mockDB{})

	// Nil plugin
	if err := repo.UpsertPlugin(ctx, nil); !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for nil plugin, got: %v", err)
	}

	// Empty ID
	p := validTestPlugin()
	p.ID = ""
	if err := repo.UpsertPlugin(ctx, p); !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for empty ID, got: %v", err)
	}

	// Invalid checksum
	p2 := validTestPlugin()
	p2.SHA256Checksum = "short"
	if err := repo.UpsertPlugin(ctx, p2); !errors.Is(err, store.ErrValidation) {
		t.Errorf("expected ErrValidation for invalid checksum, got: %v", err)
	}
}

func TestPluginRepository_GetPluginByID_Success(t *testing.T) {
	ctx := context.Background()
	pExpected := validTestPlugin()
	now := time.Now()
	pExpected.CreatedAt = now
	pExpected.UpdatedAt = now

	db := &mockDB{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			if len(args) > 0 && args[0] == pExpected.ID {
				return &mockRow{
					scanFn: func(dest ...any) error {
						*(dest[0].(*string)) = pExpected.ID
						*(dest[1].(*string)) = pExpected.Name
						*(dest[2].(*string)) = pExpected.Version
						*(dest[3].(*string)) = pExpected.Category
						*(dest[4].(*string)) = pExpected.MitreTactic
						*(dest[5].(*string)) = pExpected.MitreTechniqueID
						*(dest[6].(*string)) = pExpected.PrivilegesRequired
						*(dest[7].(*string)) = pExpected.Reversibility
						*(dest[8].(*string)) = pExpected.ImpactLevel
						*(dest[9].(*string)) = pExpected.ManifestYAML
						*(dest[10].(*string)) = pExpected.SHA256Checksum
						*(dest[11].(*bool)) = pExpected.IsActive
						*(dest[12].(*time.Time)) = pExpected.CreatedAt
						*(dest[13].(*time.Time)) = pExpected.UpdatedAt
						return nil
					},
				}
			}
			return &mockRow{scanFn: func(dest ...any) error { return pgx.ErrNoRows }}
		},
	}

	repo := repository.NewPluginRepository(db)
	found, err := repo.GetPluginByID(ctx, pExpected.ID)
	if err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}

	if found.ID != pExpected.ID || found.Name != pExpected.Name || found.SHA256Checksum != pExpected.SHA256Checksum {
		t.Fatalf("unexpected plugin returned: %+v", found)
	}
}

func TestPluginRepository_GetPluginByID_NotFound(t *testing.T) {
	ctx := context.Background()
	db := &mockDB{
		queryRowFn: func(ctx context.Context, sql string, args ...any) pgx.Row {
			return &mockRow{scanFn: func(dest ...any) error { return pgx.ErrNoRows }}
		},
	}

	repo := repository.NewPluginRepository(db)
	_, err := repo.GetPluginByID(ctx, "non-existent")
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got: %v", err)
	}
}

func TestPluginRepository_ListPlugins_Success(t *testing.T) {
	ctx := context.Background()
	now := time.Now()

	rowsData := [][]any{
		{
			"plugin-t1082", "SysInfo", "1.0.0", "discovery", "TA0007", "T1082",
			"unprivileged", "read_only", "none", "yaml", strings.Repeat("a", 64),
			true, now, now,
		},
		{
			"plugin-t1057", "ProcDiscovery", "1.0.0", "discovery", "TA0007", "T1057",
			"unprivileged", "read_only", "none", "yaml", strings.Repeat("b", 64),
			true, now, now,
		},
	}

	db := &mockDB{
		queryFn: func(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
			return newMockRows(rowsData), nil
		},
	}

	repo := repository.NewPluginRepository(db)
	list, err := repo.ListPlugins(ctx, false)
	if err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}

	if len(list) != 2 {
		t.Fatalf("expected 2 plugins, got %d", len(list))
	}
	if list[0].ID != "plugin-t1082" || list[1].ID != "plugin-t1057" {
		t.Fatalf("unexpected plugins in list: %+v", list)
	}
}

func TestPluginRepository_DeactivatePlugin_Success(t *testing.T) {
	ctx := context.Background()
	db := &mockDB{
		execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
			return pgconn.NewCommandTag("UPDATE 1"), nil
		},
	}

	repo := repository.NewPluginRepository(db)
	if err := repo.DeactivatePlugin(ctx, "plugin-t1082"); err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
}

func TestPluginRepository_DeactivatePlugin_NotFound(t *testing.T) {
	ctx := context.Background()
	db := &mockDB{
		execFn: func(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
			return pgconn.NewCommandTag("UPDATE 0"), nil
		},
	}

	repo := repository.NewPluginRepository(db)
	if err := repo.DeactivatePlugin(ctx, "non-existent"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got: %v", err)
	}
}
