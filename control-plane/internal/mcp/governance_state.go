package mcp

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rric00/control-plane/internal/store/repository"
)

// DriftBaselineRecord stores a posture or API route baseline snapshot.
type DriftBaselineRecord struct {
	ID           string         `json:"id"`
	WorkspaceID  string         `json:"workspace_id,omitempty"`
	Name         string         `json:"name"`
	BaselineType string         `json:"baseline_type"`
	SourceID     string         `json:"source_id"`
	Snapshot     map[string]any `json:"snapshot"`
	CreatedAt    time.Time      `json:"created_at"`
}

// governanceState provides thread-safe storage for Phase 5 governance entities,
// mirroring writes to PostgreSQL (Port 5099) when a DB pool is available.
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
	poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if pool, _, err := s.getDBPool(poolCtx); err == nil && pool != nil {
		repo := repository.NewGovernanceRepository(pool)
		if saved, dbErr := repo.UpsertScopePolicy(poolCtx, rec); dbErr == nil && saved != nil {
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
	poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if pool, _, err := s.getDBPool(poolCtx); err == nil && pool != nil {
		repo := repository.NewGovernanceRepository(pool)
		if saved, dbErr := repo.UpsertAuthProfile(poolCtx, rec); dbErr == nil && saved != nil {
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
	s.govState.mu.Lock()
	defer s.govState.mu.Unlock()
	key := authProfileKey(workspaceID, name)
	if _, ok := s.govState.authProfiles[key]; ok {
		delete(s.govState.authProfiles, key)
		return true
	}
	return false
}

func (s *Server) saveSaaSAuditSession(ctx context.Context, rec *repository.SaaSAuditSessionRecord) string {
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}

	backend := "ephemeral_memory"
	poolCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if pool, _, err := s.getDBPool(poolCtx); err == nil && pool != nil {
		repo := repository.NewGovernanceRepository(pool)
		if saved, dbErr := repo.SaveSaaSAuditSession(poolCtx, rec); dbErr == nil && saved != nil {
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

func (s *Server) listWebhooks(workspaceID string) []*repository.AlertWebhookRecord {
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
