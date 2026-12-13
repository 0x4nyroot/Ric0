package webprobe

import (
	"strings"
	"testing"
)

func TestParseHAR_ExtractsEndpointsCRUDFingerprintsAndRedactsSecrets(t *testing.T) {
	harJSON := `{
	  "log": {
	    "version": "1.2",
	    "entries": [
	      {
	        "request": {
	          "method": "POST",
	          "url": "https://api.acme.test/api/v2/orders?api_key=sk_live_secret123&region=eu",
	          "headers": [
	            {"name": "Authorization", "value": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.SUPERSECRET"},
	            {"name": "X-CSRF-Token", "value": "csrf-secret-999"},
	            {"name": "Cookie", "value": "__Secure-next-auth.session-token=rawcookieval; theme=dark"},
	            {"name": "Content-Type", "value": "application/json; charset=utf-8"}
	          ],
	          "postData": {
	            "mimeType": "application/json",
	            "text": "{\"item\":\"widget\",\"password\":\"hunter2\",\"token\":\"tok_live_abc\"}"
	          }
	        },
	        "response": {
	          "status": 201,
	          "headers": [
	            {"name": "CF-Ray", "value": "8a1b2c3d4e-FRA"},
	            {"name": "X-Powered-By", "value": "Next.js"}
	          ]
	        }
	      },
	      {
	        "request": {
	          "method": "GET",
	          "url": "https://api.acme.test/api/v2/orders/550e8400-e29b-41d4-a716-446655440000",
	          "headers": [
	            {"name": "Authorization", "value": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.SUPERSECRET"}
	          ]
	        },
	        "response": { "status": 200, "headers": [] }
	      },
	      {
	        "request": {
	          "method": "DELETE",
	          "url": "https://api.acme.test/api/v2/orders/550e8400-e29b-41d4-a716-446655440000",
	          "headers": []
	        },
	        "response": { "status": 204, "headers": [] }
	      },
	      {
	        "request": {
	          "method": "GET",
	          "url": "https://cdn.thirdparty.test/logo.png",
	          "headers": []
	        },
	        "response": { "status": 200, "headers": [] }
	      }
	    ]
	  }
	}`

	res, err := ImportTraffic([]byte(harJSON), TrafficImportOptions{
		Format:     "auto",
		HostFilter: "api.acme.test",
	})
	if err != nil {
		t.Fatalf("ImportTraffic(HAR) failed: %v", err)
	}
	if res.Format != "har-1.2" {
		t.Fatalf("expected format har-1.2, got %q", res.Format)
	}
	if len(res.Endpoints) != 2 {
		t.Fatalf("expected 2 deduplicated endpoints (/api/v2/orders and /api/v2/orders/{id}), got %d: %+v", len(res.Endpoints), res.Endpoints)
	}
	if len(res.CRUDPlans) != 1 {
		t.Fatalf("expected 1 auto-derived CRUDResourcePlan from HAR traffic, got %d", len(res.CRUDPlans))
	}
	if res.CRUDPlans[0].CollectionPath != "/api/v2/orders" || res.CRUDPlans[0].DeleteMethod != "DELETE" {
		t.Fatalf("unexpected CRUD plan: %+v", res.CRUDPlans[0])
	}
	if !res.AuthHints.HasBearerAuth || len(res.AuthHints.CSRFHeaders) != 1 || len(res.AuthHints.CookieNames) != 2 {
		t.Fatalf("unexpected auth hints: %+v", res.AuthHints)
	}

	// Verify fingerprints detected Cloudflare + Next.js.
	foundCF, foundNext := false, false
	for _, fp := range res.Fingerprints {
		if strings.Contains(fp.Name, "Cloudflare") {
			foundCF = true
		}
		if fp.Name == "Next.js" {
			foundNext = true
		}
	}
	if !foundCF || !foundNext {
		t.Fatalf("expected Cloudflare and Next.js fingerprints, got %+v", res.Fingerprints)
	}

	// CRITICAL: Ensure zero raw secrets leaked anywhere in workflow steps or endpoints.
	for _, step := range res.WorkflowSteps {
		for _, secret := range []string{"SUPERSECRET", "csrf-secret-999", "rawcookieval", "hunter2", "tok_live_abc", "sk_live_secret123"} {
			if strings.Contains(step.Path, secret) || strings.Contains(step.Body, secret) {
				t.Fatalf("SECRET LEAK detected (%q) in workflow step %+v", secret, step)
			}
			for _, hv := range step.Headers {
				if strings.Contains(hv, secret) {
					t.Fatalf("SECRET LEAK detected (%q) in workflow header %+v", secret, step.Headers)
				}
			}
		}
	}
	for _, ep := range res.Endpoints {
		if strings.Contains(ep.BodyTemplate, "hunter2") || strings.Contains(ep.BodyTemplate, "tok_live_abc") {
			t.Fatalf("SECRET LEAK detected in endpoint body template: %s", ep.BodyTemplate)
		}
	}
}

func TestParsePostmanCollection_NestedFoldersAndAuthRedaction(t *testing.T) {
	postmanJSON := `{
	  "info": {
	    "name": "Acme SaaS API",
	    "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
	  },
	  "variable": [
	    {"key": "baseUrl", "value": "https://staging.acme.internal"},
	    {"key": "api_secret", "value": "DO_NOT_EXPAND_SECRET"}
	  ],
	  "auth": {
	    "type": "bearer",
	    "bearer": [{"key": "token", "value": "raw-postman-bearer-secret"}]
	  },
	  "item": [
	    {
	      "name": "Projects",
	      "item": [
	        {
	          "name": "Create Project",
	          "request": {
	            "method": "POST",
	            "header": [{"key": "X-API-Key", "value": "live-key-999"}],
	            "url": "{{baseUrl}}/api/v1/projects",
	            "body": {
	              "mode": "raw",
	              "raw": "{\"name\":\"alpha\",\"client_secret\":\"super-secret-xyz\"}"
	            }
	          }
	        },
	        {
	          "name": "Get Project",
	          "request": {
	            "method": "GET",
	            "url": {
	              "raw": "{{baseUrl}}/api/v1/projects/42?include=members"
	            }
	          }
	        }
	      ]
	    }
	  ]
	}`

	res, err := ImportTraffic([]byte(postmanJSON), TrafficImportOptions{Format: "auto"})
	if err != nil {
		t.Fatalf("ImportTraffic(Postman) failed: %v", err)
	}
	if res.Format != "postman-v2.1" {
		t.Fatalf("expected format postman-v2.1, got %q", res.Format)
	}
	if len(res.Endpoints) != 2 {
		t.Fatalf("expected 2 endpoints, got %d: %+v", len(res.Endpoints), res.Endpoints)
	}
	if len(res.CRUDPlans) != 1 {
		t.Fatalf("expected 1 CRUD plan from Postman collection, got %d", len(res.CRUDPlans))
	}
	if !res.AuthHints.HasBearerAuth || len(res.AuthHints.APIKeyHeaders) != 1 {
		t.Fatalf("expected bearer + apikey hints, got %+v", res.AuthHints)
	}
	for _, step := range res.WorkflowSteps {
		if strings.Contains(step.Body, "super-secret-xyz") {
			t.Fatalf("client_secret leaked in Postman step body: %s", step.Body)
		}
		for _, hv := range step.Headers {
			if strings.Contains(hv, "live-key-999") || strings.Contains(hv, "raw-postman-bearer-secret") {
				t.Fatalf("header credential leaked in Postman step: %+v", step.Headers)
			}
		}
	}
}

func TestImportTraffic_RejectsInvalidAndEmptyPayloads(t *testing.T) {
	if _, err := ImportTraffic(nil, TrafficImportOptions{}); err == nil {
		t.Fatal("expected error for empty payload")
	}
	if _, err := ImportTraffic([]byte(`{"hello":"world"}`), TrafficImportOptions{}); err == nil {
		t.Fatal("expected error for unknown JSON structure")
	}
}
