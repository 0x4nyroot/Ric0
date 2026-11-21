package detection

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

var (
	ErrNoProvidersConfigured = errors.New("detection engine: no EDR/SIEM providers configured")
	ErrInvalidQuery          = errors.New("detection engine: query missing required fields")
)

// Engine manages detection providers and coordinates closed-loop correlation queries.
type Engine struct {
	mu        sync.RWMutex
	providers map[SourceType]Provider
}

// NewEngine creates a new Detection Engine.
func NewEngine() *Engine {
	return &Engine{
		providers: make(map[SourceType]Provider),
	}
}

// RegisterProvider registers an EDR/SIEM provider.
func (e *Engine) RegisterProvider(p Provider) {
	if p == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.providers[p.Name()] = p
}

// UnregisterProvider removes a provider.
func (e *Engine) UnregisterProvider(name SourceType) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.providers, name)
}

// Providers returns a list of registered provider names.
func (e *Engine) Providers() []SourceType {
	e.mu.RLock()
	defer e.mu.RUnlock()
	list := make([]SourceType, 0, len(e.providers))
	for name := range e.providers {
		list = append(list, name)
	}
	return list
}

// PingAll verifies connectivity across all registered providers.
func (e *Engine) PingAll(ctx context.Context) map[SourceType]error {
	e.mu.RLock()
	defer e.mu.RUnlock()

	results := make(map[SourceType]error)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for name, prov := range e.providers {
		wg.Add(1)
		go func(n SourceType, p Provider) {
			defer wg.Done()
			err := p.Ping(ctx)
			mu.Lock()
			results[n] = err
			mu.Unlock()
		}(name, prov)
	}

	wg.Wait()
	return results
}

// Correlate executes parallel queries against all configured providers and aggregates the outcome.
func (e *Engine) Correlate(ctx context.Context, query DetectionQuery) (*CorrelationSummary, error) {
	if query.RunID == "" {
		return nil, fmt.Errorf("%w: run_id is required", ErrInvalidQuery)
	}
	if query.StartTime.IsZero() {
		return nil, fmt.Errorf("%w: start_time is required", ErrInvalidQuery)
	}
	if query.EndTime.IsZero() {
		query.EndTime = time.Now()
	}

	e.mu.RLock()
	providers := make([]Provider, 0, len(e.providers))
	for _, p := range e.providers {
		providers = append(providers, p)
	}
	e.mu.RUnlock()

	if len(providers) == 0 {
		return nil, ErrNoProvidersConfigured
	}

	type providerResult struct {
		source  SourceType
		records []DetectionRecord
		err     error
	}

	resultsChan := make(chan providerResult, len(providers))
	var wg sync.WaitGroup

	for _, prov := range providers {
		wg.Add(1)
		go func(p Provider) {
			defer wg.Done()
			recs, err := p.QueryDetections(ctx, query)
			resultsChan <- providerResult{
				source:  p.Name(),
				records: recs,
				err:     err,
			}
		}(prov)
	}

	wg.Wait()
	close(resultsChan)

	var allRecords []DetectionRecord
	var queriedSources []SourceType
	var providerErrors []error
	hasBlocked := false
	hasDetected := false
	fastestLatency := int64(-1)
	highestSeverity := "UNKNOWN"

	for res := range resultsChan {
		queriedSources = append(queriedSources, res.source)
		if res.err != nil {
			providerErrors = append(providerErrors, fmt.Errorf("%s: %w", res.source, res.err))
			continue
		}

		for _, rec := range res.records {
			allRecords = append(allRecords, rec)

			if rec.Verdict == VerdictBlocked {
				hasBlocked = true
			} else if rec.Verdict == VerdictDetected {
				hasDetected = true
			}

			if fastestLatency < 0 || rec.LatencyMs < fastestLatency {
				fastestLatency = rec.LatencyMs
			}

			if CompareSeverity(rec.Severity, highestSeverity) {
				highestSeverity = rec.Severity
			}
		}
	}

	// Determine final aggregate verdict
	var finalVerdict ValidationVerdict
	if hasBlocked {
		finalVerdict = VerdictBlocked
	} else if hasDetected {
		finalVerdict = VerdictDetected
	} else if len(allRecords) == 0 && len(providerErrors) == 0 {
		finalVerdict = VerdictMissed
	} else if len(allRecords) == 0 && len(providerErrors) > 0 {
		finalVerdict = VerdictInconclusive
	} else {
		finalVerdict = VerdictDetected
	}

	if fastestLatency < 0 {
		fastestLatency = 0
	}

	sort.Slice(queriedSources, func(i, j int) bool {
		return queriedSources[i] < queriedSources[j]
	})
	sort.Slice(allRecords, func(i, j int) bool {
		if allRecords[i].Source != allRecords[j].Source {
			return allRecords[i].Source < allRecords[j].Source
		}
		if allRecords[i].AlertID != allRecords[j].AlertID {
			return allRecords[i].AlertID < allRecords[j].AlertID
		}
		if !allRecords[i].DetectedAt.Equal(allRecords[j].DetectedAt) {
			return allRecords[i].DetectedAt.Before(allRecords[j].DetectedAt)
		}
		if allRecords[i].Severity != allRecords[j].Severity {
			return allRecords[i].Severity < allRecords[j].Severity
		}
		if allRecords[i].Verdict != allRecords[j].Verdict {
			return allRecords[i].Verdict < allRecords[j].Verdict
		}
		return allRecords[i].LatencyMs < allRecords[j].LatencyMs
	})

	summary := &CorrelationSummary{
		RunID:              query.RunID,
		Verdict:            finalVerdict,
		TotalAlerts:        len(allRecords),
		HighestSeverity:    highestSeverity,
		FastestDetectionMs: fastestLatency,
		ProvidersQueried:   queriedSources,
		Records:            allRecords,
		CorrelatedAt:       time.Now().UTC(),
	}

	summary.DossierHash = summary.ComputeDossierHash()
	return summary, nil
}
