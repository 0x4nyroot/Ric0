package store

import (
	"context"
	"crypto/rand"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/rric00/control-plane/internal/statemachine"
)

// generateMemoryUUID produces a standard RFC 4122 v4 UUID without external dependencies.
func generateMemoryUUID() string {
	var u [16]byte
	_, _ = rand.Read(u[:])
	u[6] = (u[6] & 0x0f) | 0x40 // Version 4
	u[8] = (u[8] & 0x3f) | 0x80 // Variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:])
}

// ============================================================================
// 1. Memory Workspace Repository
// ============================================================================

type memoryWorkspaceRepo struct {
	mu   sync.RWMutex
	data map[string]*Workspace
}

func newMemoryWorkspaceRepo() *memoryWorkspaceRepo {
	return &memoryWorkspaceRepo{data: make(map[string]*Workspace)}
}

func (m *memoryWorkspaceRepo) Create(ctx context.Context, name, clientOrg string) (*Workspace, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for _, w := range m.data {
		if w.Name == name {
			return nil, ErrDuplicateKey
		}
	}

	ws := &Workspace{
		ID:                 generateMemoryUUID(),
		Name:               name,
		ClientOrganization: clientOrg,
		CreatedAt:          time.Now().UTC(),
	}
	if err := ws.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	m.data[ws.ID] = ws
	copyWs := *ws
	return &copyWs, nil
}

func (m *memoryWorkspaceRepo) GetByID(ctx context.Context, id string) (*Workspace, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	ws, ok := m.data[id]
	if !ok {
		return nil, ErrNotFound
	}
	copyWs := *ws
	return &copyWs, nil
}

func (m *memoryWorkspaceRepo) GetByName(ctx context.Context, name string) (*Workspace, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, ws := range m.data {
		if ws.Name == name {
			copyWs := *ws
			return &copyWs, nil
		}
	}
	return nil, ErrNotFound
}

func (m *memoryWorkspaceRepo) List(ctx context.Context) ([]Workspace, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]Workspace, 0, len(m.data))
	for _, ws := range m.data {
		result = append(result, *ws)
	}
	return result, nil
}

func (m *memoryWorkspaceRepo) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.data[id]; !ok {
		return ErrNotFound
	}
	delete(m.data, id)
	return nil
}

// ============================================================================
// 2. Memory Scope Repository
// ============================================================================

type memoryScopeRepo struct {
	mu   sync.RWMutex
	data map[string]*Scope
}

func newMemoryScopeRepo() *memoryScopeRepo {
	return &memoryScopeRepo{data: make(map[string]*Scope)}
}

func (m *memoryScopeRepo) Create(ctx context.Context, scope *Scope) (*Scope, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if scope == nil {
		return nil, fmt.Errorf("%w: scope cannot be nil", ErrValidation)
	}

	sc := *scope
	if sc.ID == "" {
		sc.ID = generateMemoryUUID()
	}
	if sc.CreatedAt.IsZero() {
		sc.CreatedAt = time.Now().UTC()
	}
	if err := sc.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	m.data[sc.ID] = &sc
	copySc := sc
	return &copySc, nil
}

func (m *memoryScopeRepo) GetByID(ctx context.Context, id string) (*Scope, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	sc, ok := m.data[id]
	if !ok {
		return nil, ErrNotFound
	}
	copySc := *sc
	return &copySc, nil
}

func (m *memoryScopeRepo) GetByWorkspaceID(ctx context.Context, workspaceID string) ([]Scope, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []Scope
	for _, sc := range m.data {
		if sc.WorkspaceID == workspaceID {
			result = append(result, *sc)
		}
	}
	return result, nil
}

func (m *memoryScopeRepo) List(ctx context.Context) ([]Scope, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]Scope, 0, len(m.data))
	for _, sc := range m.data {
		result = append(result, *sc)
	}
	return result, nil
}

func (m *memoryScopeRepo) UpdateSigningPubkey(ctx context.Context, id string, signingPubkey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if signingPubkey == "" {
		return fmt.Errorf("%w: signing_pubkey cannot be empty", ErrValidation)
	}
	sc, ok := m.data[id]
	if !ok {
		return ErrNotFound
	}
	sc.SigningPubkey = signingPubkey
	return nil
}

func (m *memoryScopeRepo) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.data[id]; !ok {
		return ErrNotFound
	}
	delete(m.data, id)
	return nil
}

// ============================================================================
// 3. Memory Target Repository
// ============================================================================

type memoryTargetRepo struct {
	mu   sync.RWMutex
	data map[string]*Target
}

func newMemoryTargetRepo() *memoryTargetRepo {
	return &memoryTargetRepo{data: make(map[string]*Target)}
}

func (m *memoryTargetRepo) Create(ctx context.Context, target *Target) (*Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if target == nil {
		return nil, fmt.Errorf("%w: target cannot be nil", ErrValidation)
	}

	t := *target
	if t.ID == "" {
		t.ID = generateMemoryUUID()
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	if err := t.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	m.data[t.ID] = &t
	copyT := t
	return &copyT, nil
}

func (m *memoryTargetRepo) GetByID(ctx context.Context, id string) (*Target, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	t, ok := m.data[id]
	if !ok {
		return nil, ErrNotFound
	}
	copyT := *t
	return &copyT, nil
}

func (m *memoryTargetRepo) GetByScopeID(ctx context.Context, scopeID string) ([]Target, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []Target
	for _, t := range m.data {
		if t.ScopeID == scopeID {
			result = append(result, *t)
		}
	}
	return result, nil
}

func (m *memoryTargetRepo) UpdateLastVerified(ctx context.Context, id string, verifiedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	t, ok := m.data[id]
	if !ok {
		return ErrNotFound
	}
	t.LastVerifiedAt = &verifiedAt
	return nil
}

func (m *memoryTargetRepo) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.data[id]; !ok {
		return ErrNotFound
	}
	delete(m.data, id)
	return nil
}

// ============================================================================
// 4. Memory Campaign Repository
// ============================================================================

type memoryCampaignRepo struct {
	mu   sync.RWMutex
	data map[string]*Campaign
}

func newMemoryCampaignRepo() *memoryCampaignRepo {
	return &memoryCampaignRepo{data: make(map[string]*Campaign)}
}

func (m *memoryCampaignRepo) Create(ctx context.Context, campaign *Campaign) (*Campaign, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if campaign == nil {
		return nil, fmt.Errorf("%w: campaign cannot be nil", ErrValidation)
	}

	c := *campaign
	if c.ID == "" {
		c.ID = generateMemoryUUID()
	}
	if c.Status == "" {
		c.Status = CampaignStatusCreated
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	m.data[c.ID] = &c
	copyC := c
	return &copyC, nil
}

func (m *memoryCampaignRepo) GetByID(ctx context.Context, id string) (*Campaign, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	c, ok := m.data[id]
	if !ok {
		return nil, ErrNotFound
	}
	copyC := *c
	return &copyC, nil
}

func (m *memoryCampaignRepo) GetByWorkspaceID(ctx context.Context, workspaceID string) ([]Campaign, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []Campaign
	for _, c := range m.data {
		if c.WorkspaceID == workspaceID {
			result = append(result, *c)
		}
	}
	return result, nil
}

func (m *memoryCampaignRepo) UpdateStatus(ctx context.Context, id string, status CampaignStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.data[id]
	if !ok {
		return ErrNotFound
	}
	c.Status = status
	return nil
}

func (m *memoryCampaignRepo) SetStarted(ctx context.Context, id string, startedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.data[id]
	if !ok {
		return ErrNotFound
	}
	c.StartedAt = &startedAt
	c.Status = CampaignStatusActive
	return nil
}

func (m *memoryCampaignRepo) SetFinished(ctx context.Context, id string, finishedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.data[id]
	if !ok {
		return ErrNotFound
	}
	c.FinishedAt = &finishedAt
	c.Status = CampaignStatusCompleted
	return nil
}

func (m *memoryCampaignRepo) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.data[id]; !ok {
		return ErrNotFound
	}
	delete(m.data, id)
	return nil
}

// ============================================================================
// 5. Memory Validation Run Repository
// ============================================================================

type memoryValidationRunRepo struct {
	mu   sync.RWMutex
	data map[string]*ValidationRun
}

func newMemoryValidationRunRepo() *memoryValidationRunRepo {
	return &memoryValidationRunRepo{data: make(map[string]*ValidationRun)}
}

func (m *memoryValidationRunRepo) Create(ctx context.Context, run *ValidationRun) (*ValidationRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if run == nil {
		return nil, fmt.Errorf("%w: validation run cannot be nil", ErrValidation)
	}

	r := *run
	if r.ID == "" {
		r.ID = generateMemoryUUID()
	}
	if r.CurrentState == "" {
		r.CurrentState = statemachine.StatePending
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	m.data[r.ID] = &r
	copyR := r
	return &copyR, nil
}

func (m *memoryValidationRunRepo) GetByID(ctx context.Context, id string) (*ValidationRun, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	r, ok := m.data[id]
	if !ok {
		return nil, ErrNotFound
	}
	copyR := *r
	return &copyR, nil
}

func (m *memoryValidationRunRepo) GetState(ctx context.Context, id string) (statemachine.State, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	r, ok := m.data[id]
	if !ok {
		return "", ErrNotFound
	}
	return r.CurrentState, nil
}

func (m *memoryValidationRunRepo) GetByCampaignID(ctx context.Context, campaignID string) ([]ValidationRun, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []ValidationRun
	for _, r := range m.data {
		if r.CampaignID == campaignID {
			result = append(result, *r)
		}
	}
	return result, nil
}

func (m *memoryValidationRunRepo) UpdateState(ctx context.Context, id string, expectedState, newState statemachine.State) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	r, ok := m.data[id]
	if !ok {
		return ErrNotFound
	}
	if r.CurrentState != expectedState {
		return fmt.Errorf("%w: current state '%s' does not match expected state '%s'",
			ErrStateConflict, r.CurrentState, expectedState)
	}
	r.CurrentState = newState
	return nil
}

func (m *memoryValidationRunRepo) SetCleanupVerified(ctx context.Context, id string, verified bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	r, ok := m.data[id]
	if !ok {
		return ErrNotFound
	}
	r.CleanupVerified = verified
	return nil
}

func (m *memoryValidationRunRepo) SetError(ctx context.Context, id string, errMsg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	r, ok := m.data[id]
	if !ok {
		return ErrNotFound
	}
	r.ErrorMessage = &errMsg
	return nil
}

func (m *memoryValidationRunRepo) SetFinished(ctx context.Context, id string, finishedAt time.Time, durationMs int) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	r, ok := m.data[id]
	if !ok {
		return ErrNotFound
	}
	r.FinishedAt = &finishedAt
	r.DurationMs = durationMs
	return nil
}

func (m *memoryValidationRunRepo) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.data[id]; !ok {
		return ErrNotFound
	}
	delete(m.data, id)
	return nil
}

// ============================================================================
// 6. Memory Evidence Artifact Repository
// ============================================================================

type memoryEvidenceArtifactRepo struct {
	mu   sync.RWMutex
	data map[string]*EvidenceArtifact
}

func newMemoryEvidenceArtifactRepo() *memoryEvidenceArtifactRepo {
	return &memoryEvidenceArtifactRepo{data: make(map[string]*EvidenceArtifact)}
}

func (m *memoryEvidenceArtifactRepo) Create(ctx context.Context, artifact *EvidenceArtifact) (*EvidenceArtifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if artifact == nil {
		return nil, fmt.Errorf("%w: evidence artifact cannot be nil", ErrValidation)
	}

	a := *artifact
	if a.ID == "" {
		a.ID = generateMemoryUUID()
	}
	if a.CapturedAt.IsZero() {
		a.CapturedAt = time.Now().UTC()
	}

	// Dev Mode WORM Emulation: auto-populate compliant WORM metadata if not explicitly provided
	if a.StorageBackend == "" {
		a.StorageBackend = "memory_dev"
	}
	if a.BucketName == "" {
		a.BucketName = "dev-memory-vault"
	}
	if a.ObjectKey == "" {
		a.ObjectKey = fmt.Sprintf("runs/%s/%s_%d.bin", a.RunID, a.ArtifactType, a.CapturedAt.UnixMicro())
	}
	if a.ContentType == "" {
		a.ContentType = "application/octet-stream"
	}
	if a.WORMLockMode == "" {
		a.WORMLockMode = "COMPLIANCE"
	}
	if a.WORMRetentionUntil.IsZero() {
		a.WORMRetentionUntil = a.CapturedAt.AddDate(0, 0, 365)
	}
	if a.S3ETag == "" && len(a.SHA256Digest) >= 16 {
		a.S3ETag = fmt.Sprintf("dev-etag-%s", a.SHA256Digest[:16])
	}

	// Enforce uniqueness of (bucket_name, object_key) emulating PostgreSQL uq_evidence_object_key constraint
	for _, existing := range m.data {
		if existing.BucketName == a.BucketName && existing.ObjectKey == a.ObjectKey {
			return nil, fmt.Errorf("%w: duplicate object key '%s' in bucket '%s'", ErrDuplicateKey, a.ObjectKey, a.BucketName)
		}
	}

	if err := a.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	m.data[a.ID] = &a
	copyA := a
	return &copyA, nil
}

func (m *memoryEvidenceArtifactRepo) GetByID(ctx context.Context, id string) (*EvidenceArtifact, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	a, ok := m.data[id]
	if !ok {
		return nil, ErrNotFound
	}
	copyA := *a
	return &copyA, nil
}

func (m *memoryEvidenceArtifactRepo) GetByRunID(ctx context.Context, runID string) ([]EvidenceArtifact, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []EvidenceArtifact
	for _, a := range m.data {
		if a.RunID == runID {
			result = append(result, *a)
		}
	}
	return result, nil
}

func (m *memoryEvidenceArtifactRepo) GetBySHA256(ctx context.Context, digest string) ([]EvidenceArtifact, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []EvidenceArtifact
	for _, a := range m.data {
		if a.SHA256Digest == digest {
			result = append(result, *a)
		}
	}
	return result, nil
}

func (m *memoryEvidenceArtifactRepo) ListRecent(ctx context.Context, limit int) ([]EvidenceArtifact, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if limit <= 0 {
		limit = 50
	}

	result := make([]EvidenceArtifact, 0, len(m.data))
	for _, a := range m.data {
		result = append(result, *a)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].CapturedAt.After(result[j].CapturedAt)
	})

	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

func (m *memoryEvidenceArtifactRepo) CountByRunID(ctx context.Context, runID string) (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var count int64
	for _, a := range m.data {
		if a.RunID == runID {
			count++
		}
	}
	return count, nil
}

func (m *memoryEvidenceArtifactRepo) Delete(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.data[id]; !ok {
		return ErrNotFound
	}
	delete(m.data, id)
	return nil
}

// ============================================================================
// 7. Memory Audit Ledger Repository (Append-Only WORM)
// ============================================================================

type memoryAuditLedgerRepo struct {
	mu     sync.RWMutex
	blocks []AuditLedgerEntry
}

func newMemoryAuditLedgerRepo() *memoryAuditLedgerRepo {
	return &memoryAuditLedgerRepo{blocks: make([]AuditLedgerEntry, 0)}
}

func (m *memoryAuditLedgerRepo) AppendBlock(ctx context.Context, entry *AuditLedgerEntry) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if entry == nil {
		return 0, fmt.Errorf("%w: audit ledger entry cannot be nil", ErrValidation)
	}

	seqID := uint64(len(m.blocks) + 1)
	entry.SequenceID = seqID
	if entry.BlockTimestamp.IsZero() {
		entry.BlockTimestamp = time.Now().Truncate(time.Microsecond)
	} else {
		entry.BlockTimestamp = entry.BlockTimestamp.Truncate(time.Microsecond)
	}

	m.blocks = append(m.blocks, *entry)
	return seqID, nil
}

func (m *memoryAuditLedgerRepo) ReadChain(ctx context.Context, fromSeq uint64, limit int) ([]AuditLedgerEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]AuditLedgerEntry, 0)
	for _, b := range m.blocks {
		if b.SequenceID >= fromSeq {
			result = append(result, b)
			if limit > 0 && len(result) >= limit {
				break
			}
		}
	}
	return result, nil
}

func (m *memoryAuditLedgerRepo) GetLatestBlock(ctx context.Context) (*AuditLedgerEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if len(m.blocks) == 0 {
		return nil, ErrNotFound
	}
	latest := m.blocks[len(m.blocks)-1]
	return &latest, nil
}

func (m *memoryAuditLedgerRepo) CountBlocks(ctx context.Context) (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return int64(len(m.blocks)), nil
}

// ============================================================================
// 8. Memory Plugin Repository
// ============================================================================

type memoryPluginRepo struct {
	mu   sync.RWMutex
	data map[string]*Plugin
}

func newMemoryPluginRepo() *memoryPluginRepo {
	return &memoryPluginRepo{data: make(map[string]*Plugin)}
}

func (m *memoryPluginRepo) UpsertPlugin(ctx context.Context, plugin *Plugin) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if plugin == nil || plugin.ID == "" {
		return fmt.Errorf("%w: invalid plugin", ErrValidation)
	}

	p := *plugin
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	p.UpdatedAt = time.Now().UTC()

	m.data[p.ID] = &p
	return nil
}

func (m *memoryPluginRepo) GetPluginByID(ctx context.Context, id string) (*Plugin, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	p, ok := m.data[id]
	if !ok {
		return nil, ErrNotFound
	}
	copyP := *p
	return &copyP, nil
}

func (m *memoryPluginRepo) ListPlugins(ctx context.Context, activeOnly bool) ([]Plugin, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []Plugin
	for _, p := range m.data {
		if !activeOnly || p.IsActive {
			result = append(result, *p)
		}
	}
	return result, nil
}

func (m *memoryPluginRepo) DeactivatePlugin(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	p, ok := m.data[id]
	if !ok {
		return ErrNotFound
	}
	p.IsActive = false
	p.UpdatedAt = time.Now().UTC()
	return nil
}

// ============================================================================
// 9. Memory Scope Revocation Repository
// ============================================================================

type memoryScopeRevocationRepo struct {
	mu   sync.RWMutex
	data map[string]*ScopeRevocation
}

func newMemoryScopeRevocationRepo() *memoryScopeRevocationRepo {
	return &memoryScopeRevocationRepo{data: make(map[string]*ScopeRevocation)}
}

func (m *memoryScopeRevocationRepo) CreateRevocation(ctx context.Context, rev *ScopeRevocation) error {
	if rev == nil {
		return fmt.Errorf("%w: revocation entity cannot be nil", ErrValidation)
	}
	if err := rev.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrValidation, err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.data[rev.TaskID]; exists {
		return fmt.Errorf("%w: task_id %s is already revoked", ErrDuplicateKey, rev.TaskID)
	}

	if rev.ID == "" {
		rev.ID = generateMemoryUUID()
	}
	if rev.RevokedBy == "" {
		rev.RevokedBy = "operator"
	}
	if rev.RevokedAt.IsZero() {
		rev.RevokedAt = time.Now().UTC()
	}
	if rev.CreatedAt.IsZero() {
		rev.CreatedAt = time.Now().UTC()
	}

	copied := *rev
	m.data[rev.TaskID] = &copied
	return nil
}

func (m *memoryScopeRevocationRepo) IsTaskRevoked(ctx context.Context, taskID string) (bool, error) {
	if taskID == "" {
		return false, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	_, exists := m.data[taskID]
	return exists, nil
}

func (m *memoryScopeRevocationRepo) GetRevocationByTaskID(ctx context.Context, taskID string) (*ScopeRevocation, error) {
	if taskID == "" {
		return nil, ErrNotFound
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	rev, ok := m.data[taskID]
	if !ok {
		return nil, ErrNotFound
	}
	copied := *rev
	return &copied, nil
}

func (m *memoryScopeRevocationRepo) ListRecentRevocations(ctx context.Context, limit int) ([]ScopeRevocation, error) {
	if limit <= 0 {
		limit = 50
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	var result []ScopeRevocation
	for _, rev := range m.data {
		result = append(result, *rev)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].RevokedAt.After(result[j].RevokedAt)
	})

	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}

// ============================================================================
// Repositories Aggregation Factory
// ============================================================================

type memoryDetectionRepo struct {
	mu   sync.RWMutex
	data []DetectionRecord
}

func newMemoryDetectionRepo() *memoryDetectionRepo {
	return &memoryDetectionRepo{data: make([]DetectionRecord, 0)}
}

func (m *memoryDetectionRepo) Create(ctx context.Context, record *DetectionRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if record == nil {
		return ErrValidation
	}
	if err := record.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if record.ID == "" {
		record.ID = fmt.Sprintf("mem-det-%d", len(m.data)+1)
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = time.Now()
	}
	m.data = append(m.data, *record)
	return nil
}

func (m *memoryDetectionRepo) CreateBatch(ctx context.Context, records []DetectionRecord) error {
	for i := range records {
		if err := m.Create(ctx, &records[i]); err != nil {
			return err
		}
	}
	return nil
}

func (m *memoryDetectionRepo) GetByRunID(ctx context.Context, runID string) ([]DetectionRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var res []DetectionRecord
	for _, rec := range m.data {
		if rec.RunID == runID {
			res = append(res, rec)
		}
	}
	return res, nil
}

func (m *memoryDetectionRepo) UpdateRunDetectionVerdict(ctx context.Context, runID string, verdict, dossierHash string, correlatedAt time.Time) error {
	return nil
}

type memoryScanCheckpointRepo struct {
	mu   sync.RWMutex
	data map[string]ScanCheckpointRecord
}

func newMemoryScanCheckpointRepo() *memoryScanCheckpointRepo {
	return &memoryScanCheckpointRepo{data: make(map[string]ScanCheckpointRecord)}
}

func (m *memoryScanCheckpointRepo) Upsert(_ context.Context, cp *ScanCheckpointRecord) error {
	if cp == nil || cp.ScanID == "" {
		return fmt.Errorf("%w: scan_id is required", ErrValidation)
	}
	if cp.TargetPort == ProhibitedDBPort || cp.TargetPort < 1 || cp.TargetPort > 65535 {
		return fmt.Errorf("%w: invalid target_port %d", ErrValidation, cp.TargetPort)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	rec := *cp
	if rec.CreatedAt.IsZero() {
		if existing, ok := m.data[cp.ScanID]; ok {
			rec.CreatedAt = existing.CreatedAt
		} else {
			rec.CreatedAt = now
		}
	}
	rec.UpdatedAt = now
	m.data[cp.ScanID] = rec
	return nil
}

func (m *memoryScanCheckpointRepo) GetByScanID(_ context.Context, scanID string) (*ScanCheckpointRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.data[scanID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := rec
	return &cp, nil
}

func (m *memoryScanCheckpointRepo) ListRecent(_ context.Context, limit int) ([]ScanCheckpointRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ScanCheckpointRecord, 0, len(m.data))
	for _, r := range m.data {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *memoryScanCheckpointRepo) Delete(_ context.Context, scanID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[scanID]; !ok {
		return ErrNotFound
	}
	delete(m.data, scanID)
	return nil
}

// NewMemoryRepositories instantiates in-memory thread-safe repositories for all domains.
// This enables rapid local execution, testing, and zero-db development workflows.
func NewMemoryRepositories() *Repositories {
	return &Repositories{
		Workspaces:       newMemoryWorkspaceRepo(),
		Scopes:           newMemoryScopeRepo(),
		Targets:          newMemoryTargetRepo(),
		Campaigns:        newMemoryCampaignRepo(),
		ValidationRuns:   newMemoryValidationRunRepo(),
		Evidence:         newMemoryEvidenceArtifactRepo(),
		AuditLedger:      newMemoryAuditLedgerRepo(),
		Plugins:          newMemoryPluginRepo(),
		ScopeRevocations: newMemoryScopeRevocationRepo(),
		Detections:       newMemoryDetectionRepo(),
		ScanCheckpoints:  newMemoryScanCheckpointRepo(),
	}
}
