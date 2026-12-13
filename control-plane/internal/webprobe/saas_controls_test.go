package webprobe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestExecuteQuotaIdempotencyAudit_EnforcedReplayCacheAndGap(t *testing.T) {
	// 1. Secure endpoint with atomic quota lock (allows only 1 execution, returns 409 for rest) + cleanup.
	var execCount int32
	var cleanedUp int32
	secSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-quota" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete && r.URL.Path == "/api/v1/seats/canary" {
			atomic.AddInt32(&cleanedUp, 1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if atomic.AddInt32(&execCount, 1) == 1 {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"seat_id":"seat-1"}`))
			return
		}
		http.Error(w, `{"error":"seat limit reached"}`, http.StatusConflict)
	}))
	defer secSrv.Close()

	host, port := parseHostPortFromURL(t, secSrv.URL)
	secRep, err := ExecuteQuotaIdempotencyAudit(context.Background(), QuotaIdempotencyOptions{
		TargetHost:    host,
		TargetPort:    port,
		Profile:       AuthProfile{Name: "billing_a", TenantID: "t-a", Role: "billing", AuthBearer: "tok-quota"},
		Path:          "/api/v1/seats",
		Body:          `{"email":"seat@example.test"}`,
		Concurrency:   6,
		MaxAllowed2xx: 1,
		CleanupPath:   "/api/v1/seats/canary",
	})
	if err != nil {
		t.Fatalf("ExecuteQuotaIdempotencyAudit secure: %v", err)
	}
	if secRep.Verdict != "CONTROL_ENFORCED" || secRep.Count2xx != 1 || secRep.Count409Or429 != 5 {
		t.Fatalf("unexpected secure quota report: %+v", secRep)
	}
	if !secRep.CleanupVerified || atomic.LoadInt32(&cleanedUp) != 1 {
		t.Fatalf("expected cleanup verified, got verified=%v cleaned=%d", secRep.CleanupVerified, cleanedUp)
	}

	// 2. RFC idempotent replay cache (same Idempotency-Key returns identical cached body -> NOT a false positive).
	cacheSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"invoice_id":"inv-fixed-123","idempotent_replay":true}`))
	}))
	defer cacheSrv.Close()

	cHost, cPort := parseHostPortFromURL(t, cacheSrv.URL)
	cacheRep, err := ExecuteQuotaIdempotencyAudit(context.Background(), QuotaIdempotencyOptions{
		TargetHost:        cHost,
		TargetPort:        cPort,
		Profile:           AuthProfile{Name: "billing_a", AuthBearer: "tok-quota"},
		Path:              "/api/v1/invoices",
		Body:              `{"amount":100}`,
		IdempotencyHeader: "Idempotency-Key",
		IdempotencyKey:    "idem-key-001",
		Concurrency:       4,
		MaxAllowed2xx:     1,
	})
	if err != nil {
		t.Fatalf("ExecuteQuotaIdempotencyAudit cache: %v", err)
	}
	if cacheRep.Verdict != "IDEMPOTENCY_REPLAY_CACHE_VERIFIED" {
		t.Fatalf("expected IDEMPOTENCY_REPLAY_CACHE_VERIFIED, got %+v", cacheRep)
	}

	// 3. Vulnerable endpoint: creates distinct resources on every concurrent call despite shared Idempotency-Key.
	var seq int32
	vulnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&seq, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"order_id":"ord-%d"}`, n)
	}))
	defer vulnSrv.Close()

	vHost, vPort := parseHostPortFromURL(t, vulnSrv.URL)
	vulnRep, err := ExecuteQuotaIdempotencyAudit(context.Background(), QuotaIdempotencyOptions{
		TargetHost:        vHost,
		TargetPort:        vPort,
		Profile:           AuthProfile{Name: "billing_a", AuthBearer: "tok-quota"},
		Path:              "/api/v1/orders",
		Body:              `{"plan":"pro"}`,
		IdempotencyHeader: "Idempotency-Key",
		IdempotencyKey:    "idem-key-002",
		Concurrency:       4,
		MaxAllowed2xx:     1,
	})
	if err != nil {
		t.Fatalf("ExecuteQuotaIdempotencyAudit vuln: %v", err)
	}
	if vulnRep.Verdict != "QUOTA_OR_IDEMPOTENCY_GAP_CONFIRMED" || vulnRep.DistinctBodies != 4 {
		t.Fatalf("expected QUOTA_OR_IDEMPOTENCY_GAP_CONFIRMED with 4 distinct bodies, got %+v", vulnRep)
	}
}

func TestExecuteSaaSPostureAudit_SecureVsMisconfigured(t *testing.T) {
	// 1. Hardened B2B SaaS backend over TLS.
	secSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "opaque", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/graphql":
			http.Error(w, `{"errors":[{"message":"introspection disabled"}]}`, http.StatusForbidden)
		case "/webhooks/stripe":
			http.Error(w, `{"error":"invalid signature"}`, http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer secSrv.Close()

	sHost, sPort := parseHostPortFromURL(t, secSrv.URL)
	secRep, err := ExecuteSaaSPostureAudit(context.Background(), SaaSPostureOptions{
		TargetHost:         sHost,
		TargetPort:         sPort,
		UseTLS:             true,
		HealthOrAppPath:    "/",
		GraphQLPath:        "/graphql",
		WebhookReceivePath: "/webhooks/stripe",
	})
	if err != nil {
		t.Fatalf("ExecuteSaaSPostureAudit secure: %v", err)
	}
	if secRep.OverallVerdict != "CONTROL_ENFORCED" || secRep.FindingsCount != 0 || secRep.TotalChecks != 5 {
		t.Fatalf("expected 5/5 passed posture checks, got %+v", secRep)
	}

	// 2. Misconfigured SaaS: missing headers, reflected CORS + credentials, open GraphQL introspection, unverified webhook.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.WriteHeader(http.StatusOK)
		case "/graphql":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
		case "/webhooks/inbound":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"accepted":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer badSrv.Close()

	bHost, bPort := parseHostPortFromURL(t, badSrv.URL)
	badRep, err := ExecuteSaaSPostureAudit(context.Background(), SaaSPostureOptions{
		TargetHost:         bHost,
		TargetPort:         bPort,
		HealthOrAppPath:    "/",
		GraphQLPath:        "/graphql",
		WebhookReceivePath: "/webhooks/inbound",
	})
	if err != nil {
		t.Fatalf("ExecuteSaaSPostureAudit bad: %v", err)
	}
	if badRep.OverallVerdict != "CONTROL_GAP_CONFIRMED" || badRep.FindingsCount != 4 {
		t.Fatalf("expected 4 posture findings, got %+v", badRep)
	}

	// 3. Fail-closed 429/404 rate-limit guard: must NOT report CONTROL_GAP_CONFIRMED on 429 or 404.
	rlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"rate limit exceeded"}`))
	}))
	defer rlSrv.Close()
	rlHost, rlPort := parseHostPortFromURL(t, rlSrv.URL)
	rlRep, err := ExecuteSaaSPostureAudit(context.Background(), SaaSPostureOptions{
		TargetHost:      rlHost,
		TargetPort:      rlPort,
		HealthOrAppPath: "/api/adoptions",
	})
	if err != nil {
		t.Fatalf("ExecuteSaaSPostureAudit 429: %v", err)
	}
	if rlRep.FindingsCount != 0 || rlRep.Checks[0].Verdict != "INCONCLUSIVE_RATE_LIMITED_429" {
		t.Fatalf("expected fail-closed INCONCLUSIVE_RATE_LIMITED_429 with 0 findings on 429, got %+v", rlRep)
	}
}

func TestBuildSaaSComplianceReport_CIGatePassBlockAndMarkdown(t *testing.T) {
	// 1. Clean PASS scenario.
	passRep := BuildSaaSComplianceReport(SaaSComplianceInput{
		TargetHost:  "staging.saas.local",
		TargetPort:  443,
		Environment: "staging",
		AuthzDiff: &AuthzDiffReport{
			TotalChecks:                4,
			VerifiedIsolatedCount:      4,
			FalsePositiveGuardsApplied: 2,
		},
		CRUD: &CRUDIsolationReport{
			TotalCrossChecks:    3,
			AllCleanupsVerified: true,
			Resources: []CRUDResourceResult{
				{
					Outcomes: []CRUDCheckOutcome{
						{Operation: "cross_tenant_read", Verdict: "BLOCKED_BY_DEFENSE"},
						{Operation: "cross_tenant_update", Verdict: "BLOCKED_BY_DEFENSE"},
						{Operation: "cross_tenant_delete", Verdict: "BLOCKED_BY_DEFENSE"},
					},
				},
			},
		},
		Quota: &QuotaIdempotencyReport{
			Path:            "/api/v1/seats",
			Verdict:         "CONTROL_ENFORCED",
			CleanupVerified: true,
		},
	})
	if passRep.GateDecision != "PASS" || passRep.TotalChecks != 8 || passRep.PassedChecks != 8 || passRep.PassRate != 1.0 {
		t.Fatalf("expected PASS with 8/8 checks, got %+v", passRep)
	}
	if passRep.ReportSHA256 == "" {
		t.Fatalf("expected non-empty SHA-256 report digest")
	}

	// 2. FAIL_BLOCK_RELEASE on critical BOLA + unverified zero-residue cleanup.
	failRep := BuildSaaSComplianceReport(SaaSComplianceInput{
		TargetHost:  "staging.saas.local",
		TargetPort:  443,
		Environment: "ci",
		CRUD: &CRUDIsolationReport{
			TotalCrossChecks:    1,
			FindingsCount:       1,
			AllCleanupsVerified: false,
			Resources: []CRUDResourceResult{
				{
					Outcomes: []CRUDCheckOutcome{
						{
							Operation: "cross_tenant_read",
							Path:      "/api/v1/projects/proj-1",
							Verdict:   "CROSS_TENANT_BOLA_CONFIRMED",
							OWASPRef:  "OWASP-API1:2023-BOLA / ASVS-v4.0-V4.2",
							Reason:    "tenant-b read tenant-a project",
						},
					},
				},
			},
		},
	})
	if failRep.GateDecision != "FAIL_BLOCK_RELEASE" || failRep.SeverityCounts["critical"] != 1 || failRep.ZeroResidueVerified {
		t.Fatalf("expected FAIL_BLOCK_RELEASE with 1 critical and zero_residue=false, got %+v", failRep)
	}
	md := RenderASVSMarkdown(failRep)
	for _, want := range []string{"FAIL_BLOCK_RELEASE", "OWASP-API1:2023-BOLA", "CRITICAL", "zero-residue cleanup verification failed"} {
		if !strings.Contains(md, want) {
			t.Errorf("expected Markdown report to contain %q, got:\n%s", want, md)
		}
	}
}
