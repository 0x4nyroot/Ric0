package webprobe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

type mockAsyncOASTBroker struct {
	mu      sync.Mutex
	host    string
	nonces  map[string]bool
	hits    map[string]string
}

func newMockAsyncOASTBroker(host string) *mockAsyncOASTBroker {
	return &mockAsyncOASTBroker{
		host:   host,
		nonces: make(map[string]bool),
		hits:   make(map[string]string),
	}
}

func (b *mockAsyncOASTBroker) AllocateNonce(_ context.Context, tag string) (string, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	nonce := "1234567890abcdef12345678"
	b.nonces[nonce] = true
	return nonce, b.host, nil
}

func (b *mockAsyncOASTBroker) Record(nonce, summary string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.nonces[nonce] {
		return false
	}
	b.hits[nonce] = summary
	return true
}

func (b *mockAsyncOASTBroker) PollInteraction(ctx context.Context, nonce string, wait time.Duration) (bool, string) {
	deadline := time.Now().Add(wait)
	for {
		b.mu.Lock()
		summary, ok := b.hits[nonce]
		b.mu.Unlock()
		if ok {
			return true, summary
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false, ""
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestOASTBroker_AsyncTemplateAndExploitVerify(t *testing.T) {
	t.Setenv("RICO_TEMPLATE_CACHE_DIR", t.TempDir())
	broker := newMockAsyncOASTBroker("oast.test.local")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/webhook" {
			// Simulate async background callback arriving 100ms after HTTP response returns.
			go func() {
				time.Sleep(100 * time.Millisecond)
				broker.Record("1234567890abcdef12345678", "http:/oast/1234567890abcdef12345678")
			}()
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"queued":true}`))
			return
		}
		if r.URL.Path == "/fetch" {
			go func() {
				time.Sleep(80 * time.Millisecond)
				broker.Record("1234567890abcdef12345678", "http:/ssrf/1234567890abcdef12345678")
			}()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"fetched"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	tplYAML := `
id: test-async-oast-broker
info:
  name: Async OAST Broker Correlation Test
  severity: high
  cwe: CWE-918
http:
  - method: POST
    path: ["/webhook"]
    body: '{"url":"{{OASTHTTP}}"}'
    matchers:
      - type: oast_callback
`
	useEmb := false
	rep, err := ExecuteTemplateScan(context.Background(), TemplateScanOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		UseEmbedded:     &useEmb,
		UseCached:       &useEmb,
		InlineTemplates: []string{tplYAML},
		OASTBroker:      broker,
		OASTPollWindow:  600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ExecuteTemplateScan failed: %v", err)
	}
	if rep.FindingsCount != 1 {
		t.Fatalf("expected 1 async OAST finding, got %d (%+v)", rep.FindingsCount, rep.Findings)
	}

	exRep, err := ExecuteExploitVerify(context.Background(), ExploitVerifyOptions{
		TargetHost:     u.Hostname(),
		TargetPort:     port,
		Method:         http.MethodGet,
		Path:           "/fetch",
		ParamLocation:  "query",
		ParamName:      "url",
		BaselineValue:  "https://example.com",
		Vectors:        []string{"ssrf_fetch"},
		OASTBroker:     broker,
		OASTPollWindow: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ExecuteExploitVerify failed: %v", err)
	}
	if exRep.ProofsCount != 1 || exRep.Proofs[0].Verdict != "SSRF_OAST_CONFIRMED" {
		t.Fatalf("expected SSRF_OAST_CONFIRMED, got %+v", exRep.Proofs)
	}
}
