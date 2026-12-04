package mcp

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/store/repository"
)

// DriftBaselineRecord aliases the canonical repository drift baseline record.
type DriftBaselineRecord = repository.DriftBaselineRecord

// governanceState provides thread-safe storage for Phase 5 governance entities,
// synchronizing reads, writes, toggles, and deletes with PostgreSQL (Port 5099)
// when available and falling back gracefully to in-memory storage otherwise.
type governanceState struct {
	mu             sync.RWMutex
	scopePolicies  map[string]*repository.ScopePolicyRecord
	authProfiles   map[string]*repository.AuthProfileRecord // key: workspaceID + "::" + name
	saasSessions   map[string]*repository.SaaSAuditSessionRecord
	schedules      map[string]*repository.ValidationScheduleRecord
	webhooks       map[string]*repository.AlertWebhookRecord
	driftBaselines map[string]*DriftBaselineRecord
}

func newGovernanceState() *governanceState {
	return &governanceState{
		scopePolicies:  make(map[string]*repository.ScopePolicyRecord),
		authProfiles:   make(map[string]*repository.AuthProfileRecord),
		saasSessions:   make(map[string]*repository.SaaSAuditSessionRecord),
		schedules:      make(map[string]*repository.ValidationScheduleRecord),
		webhooks:       make(map[string]*repository.AlertWebhookRecord),
		driftBaselines: make(map[string]*DriftBaselineRecord),
	}
}

func authProfileKey(workspaceID, name string) string {
	return workspaceID + "::" + name
}

func (s *Server) govRepo(ctx context.Context) (*repository.GovernanceRepository, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	pool, _, err := s.getDBPool(poolCtx)
	if err != nil || pool == nil {
		cancel()
		return nil, func() {}
	}
	return repository.NewGovernanceRepository(pool), cancel
}

func (s *Server) persistScopePolicy(ctx context.Context, rec *repository.ScopePolicyRecord) string {
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now

	backend := "ephemeral_memory"
	if repo, cancel := s.govRepo(ctx); repo != nil {
		defer cancel()
		if saved, dbErr := repo.UpsertScopePolicy(ctx, rec); dbErr == nil && saved != nil {
			rec = saved
			backend = "postgres_5099"
		}
	}

	s.govState.mu.Lock()
	cp := *rec
	s.govState.scopePolicies[rec.ID] = &cp
	s.govState.mu.Unlock()
	return backend
}

func (s *Server) persistAuthProfile(ctx context.Context, rec *repository.AuthProfileRecord) string {
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	rec.SecretSet = rec.CiphertextB64 != ""

	backend := "ephemeral_memory"
	if repo, cancel := s.govRepo(ctx); repo != nil {
		defer cancel()
		if saved, dbErr := repo.UpsertAuthProfile(ctx, rec); dbErr == nil && saved != nil {
			rec = saved
			backend = "postgres_5099"
		}
	}

	s.govState.mu.Lock()
	cp := *rec
	s.govState.authProfiles[authProfileKey(rec.WorkspaceID, rec.Name)] = &cp
	s.govState.mu.Unlock()
	return backend
}

func (s *Server) getAuthProfile(workspaceID, name string) (*repository.AuthProfileRecord, bool) {
	if repo, cancel := s.govRepo(context.Background()); repo != nil {
		defer cancel()
		if rec, err := repo.GetAuthProfile(context.Background(), workspaceID, name); err == nil && rec != nil {
			s.govState.mu.Lock()
			cp := *rec
			s.govState.authProfiles[authProfileKey(rec.WorkspaceID, rec.Name)] = &cp
			s.govState.mu.Unlock()
			return rec, true
		}
	}

	s.govState.mu.RLock()
	defer s.govState.mu.RUnlock()
	if rec, ok := s.govState.authProfiles[authProfileKey(workspaceID, name)]; ok {
		cp := *rec
		return &cp, true
	}
	// Fallback lookup by name across default workspace
	if workspaceID != "" {
		if rec, ok := s.govState.authProfiles[authProfileKey("", name)]; ok {
			cp := *rec
			return &cp, true
		}
	}
	return nil, false
}

func (s *Server) listAuthProfiles(workspaceID string) []*repository.AuthProfileRecord {
	if repo, cancel := s.govRepo(context.Background()); repo != nil {
		defer cancel()
		if dbList, err := repo.ListAuthProfiles(context.Background(), workspaceID); err == nil {
			return dbList
		}
	}

	s.govState.mu.RLock()
	defer s.govState.mu.RUnlock()
	out := make([]*repository.AuthProfileRecord, 0, len(s.govState.authProfiles))
	for _, rec := range s.govState.authProfiles {
		if workspaceID != "" && rec.WorkspaceID != workspaceID {
			continue
		}
		cp := *rec
		cp.CiphertextB64 = ""
		cp.NonceB64 = ""
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) deleteAuthProfile(workspaceID, name string) bool {
	dbDeleted := false
	if repo, cancel := s.govRepo(context.Background()); repo != nil {
		defer cancel()
		if deleted, err := repo.DeleteAuthProfile(context.Background(), workspaceID, name); err == nil && deleted {
			dbDeleted = true
		}
	}

	s.govState.mu.Lock()
	defer s.govState.mu.Unlock()
	key := authProfileKey(workspaceID, name)
	_, memExisted := s.govState.authProfiles[key]
	if memExisted {
		delete(s.govState.authProfiles, key)
	}
	return dbDeleted || memExisted
}

func (s *Server) saveSaaSAuditSession(ctx context.Context, rec *repository.SaaSAuditSessionRecord) string {
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}

	backend := "ephemeral_memory"
	if repo, cancel := s.govRepo(ctx); repo != nil {
		defer cancel()
		if saved, dbErr := repo.SaveSaaSAuditSession(ctx, rec); dbErr == nil && saved != nil {
			rec = saved
			backend = "postgres_5099"
		}
	}

	s.govState.mu.Lock()
	cp := *rec
	s.govState.saasSessions[rec.ID] = &cp
	s.govState.mu.Unlock()
	return backend
}

func (s *Server) getSaaSAuditSession(id string) (*repository.SaaSAuditSessionRecord, bool) {
	if repo, cancel := s.govRepo(context.Background()); repo != nil {
		defer cancel()
		if rec, err := repo.GetSaaSAuditSession(context.Background(), id); err == nil && rec != nil {
			s.govState.mu.Lock()
			cp := *rec
			s.govState.saasSessions[rec.ID] = &cp
			s.govState.mu.Unlock()
			return rec, true
		}
	}

	s.govState.mu.RLock()
	defer s.govState.mu.RUnlock()
	rec, ok := s.govState.saasSessions[id]
	if !ok {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

func (s *Server) listSchedules(workspaceID string) []*repository.ValidationScheduleRecord {
	if repo, cancel := s.govRepo(context.Background()); repo != nil {
		defer cancel()
		if dbList, err := repo.ListValidationSchedules(context.Background(), workspaceID); err == nil {
			return dbList
		}
	}

	s.govState.mu.RLock()
	defer s.govState.mu.RUnlock()
	out := make([]*repository.ValidationScheduleRecord, 0, len(s.govState.schedules))
	for _, rec := range s.govState.schedules {
		if workspaceID != "" && rec.WorkspaceID != workspaceID {
			continue
		}
		cp := *rec
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) toggleSchedule(ctx context.Context, id, action string) (*repository.ValidationScheduleRecord, string, bool) {
	backend := "ephemeral_memory"
	switch action {
	case "enable", "disable":
		enabled := action == "enable"
		if repo, cancel := s.govRepo(ctx); repo != nil {
			defer cancel()
			if updated, err := repo.SetValidationScheduleEnabled(ctx, id, enabled); err == nil && updated != nil {
				backend = "postgres_5099"
				s.govState.mu.Lock()
				cp := *updated
				s.govState.schedules[id] = &cp
				s.govState.mu.Unlock()
				return updated, backend, true
			}
		}
		s.govState.mu.Lock()
		defer s.govState.mu.Unlock()
		rec, ok := s.govState.schedules[id]
		if !ok {
			return nil, backend, false
		}
		rec.Enabled = enabled
		rec.UpdatedAt = time.Now().UTC()
		cp := *rec
		return &cp, backend, true

	case "delete":
		dbDeleted := false
		if repo, cancel := s.govRepo(ctx); repo != nil {
			defer cancel()
			if deleted, err := repo.DeleteValidationSchedule(ctx, id); err == nil && deleted {
				dbDeleted = true
				backend = "postgres_5099"
			}
		}
		s.govState.mu.Lock()
		_, memExisted := s.govState.schedules[id]
		delete(s.govState.schedules, id)
		s.govState.mu.Unlock()
		return nil, backend, dbDeleted || memExisted
	default:
		return nil, backend, false
	}
}

func (s *Server) listWebhooks(workspaceID string) []*repository.AlertWebhookRecord {
	if repo, cancel := s.govRepo(context.Background()); repo != nil {
		defer cancel()
		if dbList, err := repo.ListAlertWebhooks(context.Background(), workspaceID); err == nil {
			return dbList
		}
	}

	s.govState.mu.RLock()
	defer s.govState.mu.RUnlock()
	out := make([]*repository.AlertWebhookRecord, 0, len(s.govState.webhooks))
	for _, rec := range s.govState.webhooks {
		if workspaceID != "" && rec.WorkspaceID != workspaceID {
			continue
		}
		cp := *rec
		cp.SecretCiphertext = ""
		cp.SecretNonce = ""
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) getWebhook(ctx context.Context, id string) (*repository.AlertWebhookRecord, bool) {
	if repo, cancel := s.govRepo(ctx); repo != nil {
		defer cancel()
		if rec, err := repo.GetAlertWebhook(ctx, id); err == nil && rec != nil {
			return rec, true
		}
	}
	s.govState.mu.RLock()
	defer s.govState.mu.RUnlock()
	rec, ok := s.govState.webhooks[id]
	if !ok {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

func (s *Server) deleteWebhook(ctx context.Context, id string) (string, bool) {
	backend := "ephemeral_memory"
	dbDeleted := false
	if repo, cancel := s.govRepo(ctx); repo != nil {
		defer cancel()
		if deleted, err := repo.DeleteAlertWebhook(ctx, id); err == nil && deleted {
			dbDeleted = true
			backend = "postgres_5099"
		}
	}
	s.govState.mu.Lock()
	_, memExisted := s.govState.webhooks[id]
	delete(s.govState.webhooks, id)
	s.govState.mu.Unlock()
	return backend, dbDeleted || memExisted
}

func (s *Server) saveDriftBaseline(ctx context.Context, rec *DriftBaselineRecord) string {
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	backend := "ephemeral_memory"
	if repo, cancel := s.govRepo(ctx); repo != nil {
		defer cancel()
		if saved, err := repo.UpsertDriftBaseline(ctx, rec); err == nil && saved != nil {
			rec = saved
			backend = "postgres_5099"
		}
	}
	s.govState.mu.Lock()
	cp := *rec
	s.govState.driftBaselines[authProfileKey(rec.WorkspaceID, rec.Name)] = &cp
	s.govState.mu.Unlock()
	return backend
}

func (s *Server) getDriftBaseline(ctx context.Context, workspaceID, name string) (*DriftBaselineRecord, bool) {
	if repo, cancel := s.govRepo(ctx); repo != nil {
		defer cancel()
		if rec, err := repo.GetDriftBaseline(ctx, workspaceID, name); err == nil && rec != nil {
			return rec, true
		}
	}
	s.govState.mu.RLock()
	defer s.govState.mu.RUnlock()
	rec, ok := s.govState.driftBaselines[authProfileKey(workspaceID, name)]
	if !ok {
		return nil, false
	}
	cp := *rec
	return &cp, true
}
