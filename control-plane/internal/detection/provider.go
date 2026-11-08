package detection

import (
	"context"
	"errors"
)

var (
	ErrProviderUnreachable = errors.New("detection: provider endpoint unreachable or authentication failed")
	ErrInvalidConfiguration = errors.New("detection: invalid provider configuration")
	ErrRateLimited         = errors.New("detection: provider API rate limit exceeded")
)

// Provider abstracts the connection and query logic for an external EDR or SIEM API.
type Provider interface {
	// Name returns the unique SourceType identifier.
	Name() SourceType

	// QueryDetections queries the remote EDR/SIEM for alerts/events matching the query parameters.
	QueryDetections(ctx context.Context, query DetectionQuery) ([]DetectionRecord, error)

	// Ping checks connectivity and credential validity against the remote provider API.
	Ping(ctx context.Context) error
}
