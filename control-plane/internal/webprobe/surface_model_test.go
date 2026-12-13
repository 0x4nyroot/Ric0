package webprobe

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTargetSurfaceModel_OpenAPIBodyAndMultiMethodAuthz(t *testing.T) {
	openAPI := `{
  "openapi": "3.0.3",
  "paths": {
    "/api/render": {
      "post": {
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "template": { "type": "string", "example": "hello" }
                }
              }
            }
          }
        },
        "responses": { "200": { "description": "ok" } }
      }
    },
    "/api/admin/action": {
      "post": {
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "properties": {
                  "action": { "type": "string", "example": "ping" }
                }
              }
            }
          }
        },
        "responses": { "200": { "description": "ok" } }
      }
    }
  }
}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(openAPI))
			return
		case "/api/render":
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			tpl, _ := body["template"].(string)
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(tpl, "1337*7") || strings.Contains(tpl, "7*7") {
				_, _ = w.Write([]byte(`{"rendered":"9359 49"}`))
				return
			}
			_, _ = w.Write([]byte(`{"rendered":"ok"}`))
			return
		case "/api/admin/action":
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			// Intentional BFLA: both admin and low-priv member get identical 200 OK JSON!
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"executed":true,"secret_admin_flag":"bfla_exposed_data"}`))
			return
		case "/graphql":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
			return
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	useFalse := false
	useTrue := true

	rep, err := ExecuteAutonomousScan(context.Background(), AutonomousScanOptions{
		TargetHost:      u.Hostname(),
		TargetPort:      port,
		Profile:         "full_exploit",
		OpenAPIPath:     "/openapi.json",
		SeedPaths:       []string{"/graphql"},
		Concurrency:     4,
		MaxParams:       20,
		MaxAuthzTargets: 20,
		EnableDiscovery: &useFalse,
		EnableWAFTamper: &useFalse,
		EnableTemplates: &useFalse,
		EnableFuzz:      &useTrue,
		EnableExploit:   &useTrue,
		Profiles: []AuthProfile{
			{Name: "admin", Role: "admin", AuthBearer: "admin-tok"},
			{Name: "member", Role: "member", AuthBearer: "member-tok"},
		},
		ProfileName: "admin",
	})
	if err != nil {
		t.Fatalf("ExecuteAutonomousScan failed: %v", err)
	}
	if rep.SurfaceModel == nil || rep.SurfaceModel.BodyFieldCount < 2 {
		t.Fatalf("expected SurfaceModel to preserve OpenAPI JSON body fields, got: %+v", rep.SurfaceModel)
	}
	if rep.SaaSPostureReport == nil {
		t.Fatalf("expected SaaSPostureReport to run automatically")
	}
	if rep.AuthzReport == nil {
		t.Fatalf("expected AuthzReport to run automatically")
	}

	var sawJSONBodySSTI, sawPostBFLA bool
	for _, f := range rep.Findings {
		if f.Method == http.MethodPost && f.URL == "/api/render" && f.Param == "template" {
			sawJSONBodySSTI = true
		}
		if f.Source == "authz_diff" && f.Method == http.MethodPost && f.URL == "/api/admin/action" {
			sawPostBFLA = true
		}
	}
	if !sawJSONBodySSTI {
		t.Fatalf("expected OpenAPI POST JSON body field 'template' to be fuzzed/exploited, findings=%+v", rep.Findings)
	}
	if !sawPostBFLA {
		t.Fatalf("expected multi-method AuthzDiff to detect POST BFLA on /api/admin/action, findings=%+v", rep.Findings)
	}
}

func TestTokenBucketLimiter_RateLimit(t *testing.T) {
	lim := NewTokenBucketLimiter(20) // burst 20? Wait: burst=20 means 20 immediate, let's test rps=2 -> burst=2
	_ = lim
	slow := NewTokenBucketLimiter(5) // maxTokens = 5
	ctx := context.Background()
	start := time.Now()
	// Consume burst (5) + 2 extra tokens (~400ms)
	for i := 0; i < 7; i++ {
		if err := slow.Wait(ctx); err != nil {
			t.Fatalf("Wait failed: %v", err)
		}
	}
	if elapsed := time.Since(start); elapsed < 250*time.Millisecond {
		t.Fatalf("expected token bucket limiter to pace beyond burst, elapsed=%v", elapsed)
	}
}

func TestExecuteSPACrawl_Contract(t *testing.T) {
	sidecar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/crawl" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status":"SUCCESS",
			"mode":"chrome-cdp-crawler",
			"pages_visited":2,
			"visited_pages":[{"path":"/","http_status":200},{"path":"/dashboard","http_status":200}],
			"discovered_api_endpoints":[
				{"path":"/api/v2/orders","methods":["POST"],"content_type":"application/json","body_sample":"{\"item\":\"book\"}","source":"cdp_network_xhr"}
			],
			"discovered_ws_endpoints":["/ws/notifications"],
			"headless_executed":true,
			"findings_count":0,
			"verdict":"CONTROL_ENFORCED"
		}`))
	}))
	defer sidecar.Close()

	res, err := ExecuteSPACrawl(context.Background(), SPACrawlOptions{
		SidecarURL: sidecar.URL,
		TargetHost: "127.0.0.1",
		TargetPort: 3000,
	})
	if err != nil {
		t.Fatalf("ExecuteSPACrawl: %v", err)
	}
	if !res.HeadlessExecuted || len(res.DiscoveredEndpoints) != 1 || res.DiscoveredEndpoints[0].BodySample == "" {
		t.Fatalf("unexpected SPACrawlResult: %+v", res)
	}

	m := NewTargetSurfaceModel()
	m.AddSPACrawl(res)
	pts := m.SynthesizeParamTargets(nil, nil, 10)
	if len(pts) != 1 || pts[0].Method != http.MethodPost || pts[0].ParamLocation != "json_body" || pts[0].ParamName != "item" {
		t.Fatalf("expected synthesized JSON body param from CDP crawl, got: %+v", pts)
	}
}
