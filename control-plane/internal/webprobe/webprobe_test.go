package webprobe

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestOpenAPI_NestedMultiLayerJSONAndCyclicRef(t *testing.T) {
	spec := `{
		"openapi": "3.0.3",
		"components": {
			"schemas": {
				"Address": {
					"type": "object",
					"required": ["street"],
					"properties": {
						"street": {"type": "string"},
						"zip": {"type": "string", "example": "34000"}
					}
				},
				"LineItem": {
					"type": "object",
					"required": ["sku", "qty"],
					"properties": {
						"sku": {"type": "string"},
						"qty": {"type": "integer", "minimum": 2}
					}
				},
				"CreateOrder": {
					"type": "object",
					"required": ["customer", "items"],
					"properties": {
						"customer": {
							"type": "object",
							"required": ["profile"],
							"properties": {
								"profile": {
									"type": "object",
									"required": ["email"],
									"properties": {
										"email": {"type": "string", "format": "email"},
										"address": {"$ref": "#/components/schemas/Address"}
									}
								}
							}
						},
						"items": {
							"type": "array",
							"items": {"$ref": "#/components/schemas/LineItem"}
						},
						"parent": {"$ref": "#/components/schemas/TreeNode"}
					}
				},
				"TreeNode": {
					"type": "object",
					"properties": {
						"label": {"type": "string"},
						"children": {
							"type": "array",
							"items": {"$ref": "#/components/schemas/TreeNode"}
						}
					}
				}
			}
		},
		"paths": {
			"/api/orders": {
				"post": {
					"requestBody": {
						"required": true,
						"content": {
							"application/json": {
								"schema": {"$ref": "#/components/schemas/CreateOrder"}
							}
						}
					}
				}
			}
		}
	}`

	var doc map[string]any
	if err := json.Unmarshal([]byte(spec), &doc); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}
	op := doc["paths"].(map[string]any)["/api/orders"].(map[string]any)["post"].(map[string]any)
	sc := ExtractOpenAPIOpSchema(doc, op)

	if !sc.HasNestedBody {
		t.Fatalf("expected HasNestedBody=true for multi-layer order schema")
	}
	if sc.ContentType != "application/json" {
		t.Fatalf("expected content_type application/json, got %q", sc.ContentType)
	}

	joinedFields := strings.Join(sc.BodyFields, ",")
	for _, want := range []string{"customer.profile.email", "customer.profile.address.street", "items[].sku", "items[].qty", "parent.label"} {
		if !strings.Contains(joinedFields, want) {
			t.Errorf("expected nested field %q in BodyFields (%v)", want, sc.BodyFields)
		}
	}

	joinedReq := strings.Join(sc.RequiredBodyFields, ",")
	for _, want := range []string{"customer.profile.email", "items[].sku", "items[].qty"} {
		if !strings.Contains(joinedReq, want) {
			t.Errorf("expected required nested field %q in RequiredBodyFields (%v)", want, sc.RequiredBodyFields)
		}
	}

	if sc.BodyTemplate == "" {
		t.Fatal("expected non-empty BodyTemplate")
	}
	if HasCRLFOrCtrl(sc.BodyTemplate) {
		t.Fatalf("BodyTemplate must be compact single-line JSON without CR/LF: %q", sc.BodyTemplate)
	}
	if !strings.Contains(sc.BodyTemplate, `"{{PAYLOAD}}"`) {
		t.Fatalf("expected {{PAYLOAD}} placeholder in BodyTemplate: %s", sc.BodyTemplate)
	}

	// BodyTemplate must parse as valid JSON matching the multi-layer nested structure
	var parsed map[string]any
	if err := json.Unmarshal([]byte(sc.BodyTemplate), &parsed); err != nil {
		t.Fatalf("BodyTemplate is not valid JSON (%s): %v", sc.BodyTemplate, err)
	}
	cust := parsed["customer"].(map[string]any)
	prof := cust["profile"].(map[string]any)
	if prof["email"] != "{{PAYLOAD}}" {
		t.Errorf("expected required leaf customer.profile.email to hold {{PAYLOAD}}, got %v (tmpl=%s)", prof["email"], sc.BodyTemplate)
	}
	addr := prof["address"].(map[string]any)
	if addr["zip"] != "34000" {
		t.Errorf("expected example zip 34000 preserved in nested Address, got %v", addr["zip"])
	}
	items := parsed["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["qty"].(float64) != 2 {
		t.Errorf("expected synthesized items[0].qty == 2 from minimum constraint, got %v", items)
	}
}

func TestOpenAPI_PolymorphicOneOfAnyOfWithDiscriminator(t *testing.T) {
	spec := `{
		"openapi": "3.0.3",
		"components": {
			"schemas": {
				"BaseAudit": {
					"type": "object",
					"required": ["tenant_id"],
					"properties": {
						"tenant_id": {"type": "string", "format": "uuid"}
					}
				},
				"CardPayment": {
					"type": "object",
					"required": ["kind", "card_number"],
					"properties": {
						"kind": {"type": "string"},
						"card_number": {"type": "string"},
						"cvv": {"type": "integer"}
					}
				},
				"BankTransfer": {
					"type": "object",
					"required": ["kind", "iban"],
					"properties": {
						"kind": {"type": "string"},
						"iban": {"type": "string"}
					}
				},
				"PaymentRequest": {
					"allOf": [
						{"$ref": "#/components/schemas/BaseAudit"},
						{
							"oneOf": [
								{"$ref": "#/components/schemas/CardPayment"},
								{"$ref": "#/components/schemas/BankTransfer"}
							],
							"discriminator": {
								"propertyName": "kind",
								"mapping": {
									"card": "#/components/schemas/CardPayment",
									"wire": "#/components/schemas/BankTransfer"
								}
							}
						}
					]
				},
				"NotificationRequest": {
					"type": "object",
					"required": ["channel"],
					"properties": {
						"channel": {
							"anyOf": [
								{"type": "object", "required": ["email"], "properties": {"email": {"type": "string", "format": "email"}}},
								{"type": "object", "required": ["webhook_url"], "properties": {"webhook_url": {"type": "string", "format": "uri"}}},
								{"type": "null"}
							]
						}
					}
				}
			}
		},
		"paths": {
			"/api/pay": {
				"post": {
					"requestBody": {
						"content": {
							"application/json": {
								"schema": {"$ref": "#/components/schemas/PaymentRequest"}
							}
						}
					}
				}
			},
			"/api/notify": {
				"post": {
					"requestBody": {
						"content": {
							"application/json": {
								"schema": {"$ref": "#/components/schemas/NotificationRequest"}
							}
						}
					}
				}
			}
		}
	}`

	var doc map[string]any
	if err := json.Unmarshal([]byte(spec), &doc); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}

	payOp := doc["paths"].(map[string]any)["/api/pay"].(map[string]any)["post"].(map[string]any)
	paySc := ExtractOpenAPIOpSchema(doc, payOp)

	if len(paySc.PolymorphicVariants) != 2 {
		t.Fatalf("expected 2 oneOf polymorphic variants, got %d (%+v)", len(paySc.PolymorphicVariants), paySc.PolymorphicVariants)
	}
	v0, v1 := paySc.PolymorphicVariants[0], paySc.PolymorphicVariants[1]
	if v0.Combinator != "oneOf" || v0.Discriminator != "kind=card" {
		t.Errorf("unexpected variant 0 metadata: %+v", v0)
	}
	if v1.Combinator != "oneOf" || v1.Discriminator != "kind=wire" {
		t.Errorf("unexpected variant 1 metadata: %+v", v1)
	}
	// Discriminator value "card" must be preserved in variant BodyTemplate while data field holds {{PAYLOAD}}
	if !strings.Contains(v0.BodyTemplate, `"kind":"card"`) || !strings.Contains(v0.BodyTemplate, `"card_number":"{{PAYLOAD}}"`) {
		t.Errorf("expected CardPayment BodyTemplate to preserve discriminator kind=card and inject card_number, got: %s", v0.BodyTemplate)
	}
	if !strings.Contains(v1.BodyTemplate, `"kind":"wire"`) || !strings.Contains(v1.BodyTemplate, `"iban":"{{PAYLOAD}}"`) {
		t.Errorf("expected BankTransfer BodyTemplate to preserve discriminator kind=wire and inject iban, got: %s", v1.BodyTemplate)
	}
	// Shared allOf BaseAudit field must be composed into each variant
	if !strings.Contains(v0.BodyTemplate, `"tenant_id":"00000000-0000-0000-0000-000000000001"`) {
		t.Errorf("expected allOf BaseAudit tenant_id merged into CardPayment variant, got: %s", v0.BodyTemplate)
	}

	// Nested property-level anyOf (ignoring null branch)
	notifyOp := doc["paths"].(map[string]any)["/api/notify"].(map[string]any)["post"].(map[string]any)
	notifySc := ExtractOpenAPIOpSchema(doc, notifyOp)
	if len(notifySc.PolymorphicVariants) != 2 {
		t.Fatalf("expected 2 non-null anyOf variants for channel, got %d (%+v)", len(notifySc.PolymorphicVariants), notifySc.PolymorphicVariants)
	}
	if !notifySc.HasNestedBody {
		t.Errorf("expected HasNestedBody=true for nested anyOf property")
	}
	if !strings.Contains(notifySc.BodyTemplate, `"channel":{`) || !strings.Contains(notifySc.BodyTemplate, `"{{PAYLOAD}}"`) {
		t.Errorf("expected nested channel object in BodyTemplate, got: %s", notifySc.BodyTemplate)
	}
}

func TestOpenAPI_MultipartFormDataRequiredFieldsAndSample(t *testing.T) {
	spec := `{
		"openapi": "3.0.3",
		"paths": {
			"/api/documents/upload": {
				"post": {
					"requestBody": {
						"required": true,
						"content": {
							"multipart/form-data": {
								"schema": {
									"type": "object",
									"required": ["document", "title", "metadata"],
									"properties": {
										"document": {"type": "string", "format": "binary"},
										"title": {"type": "string"},
										"notes": {"type": "string"},
										"metadata": {
											"type": "object",
											"required": ["owner"],
											"properties": {
												"owner": {"type": "string", "format": "email"}
											}
										}
									}
								},
								"encoding": {
									"document": {"contentType": "application/pdf"},
									"metadata": {"contentType": "application/json"}
								}
							}
						}
					}
				}
			}
		}
	}`

	var doc map[string]any
	if err := json.Unmarshal([]byte(spec), &doc); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}
	op := doc["paths"].(map[string]any)["/api/documents/upload"].(map[string]any)["post"].(map[string]any)
	sc := ExtractOpenAPIOpSchema(doc, op)

	if sc.ContentType != "multipart/form-data" {
		t.Fatalf("expected content_type multipart/form-data, got %q", sc.ContentType)
	}
	if len(sc.MultipartFields) != 4 {
		t.Fatalf("expected 4 multipart fields, got %d (%+v)", len(sc.MultipartFields), sc.MultipartFields)
	}
	if len(sc.RequiredBodyFields) != 3 {
		t.Fatalf("expected 3 required multipart fields, got %v", sc.RequiredBodyFields)
	}

	byName := make(map[string]MultipartFieldSpec)
	for _, f := range sc.MultipartFields {
		byName[f.Name] = f
	}
	if !byName["document"].IsFile || !byName["document"].Required || byName["document"].Filename != "document.pdf" || byName["document"].ContentType != "application/pdf" {
		t.Errorf("unexpected document multipart spec: %+v", byName["document"])
	}
	if byName["notes"].Required {
		t.Errorf("expected notes to be optional")
	}
	if !byName["metadata"].Required || byName["metadata"].ContentType != "application/json" || !strings.Contains(byName["metadata"].SampleValue, `"owner":"canary@example.test"`) {
		t.Errorf("unexpected metadata JSON part spec: %+v", byName["metadata"])
	}
	if sc.MultipartBoundary == "" {
		t.Fatal("expected non-empty MultipartBoundary")
	}
	for _, want := range []string{
		"--" + sc.MultipartBoundary + "\r\n",
		`name="document"; filename="document.pdf"`,
		"Content-Type: application/pdf",
		`name="title"`,
		`name="metadata"`,
		"--" + sc.MultipartBoundary + "--\r\n",
	} {
		if !strings.Contains(sc.MultipartSample, want) {
			t.Errorf("expected %q in MultipartSample:\n%s", want, sc.MultipartSample)
		}
	}
}

func TestOpenAPI_Swagger2MultipartAndDiscoveryEndToEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/swagger.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"swagger": "2.0",
			"basePath": "/v2",
			"consumes": ["multipart/form-data"],
			"paths": {
				"/avatar": {
					"post": {
						"parameters": [
							{"name": "avatar", "in": "formData", "type": "file", "required": true},
							{"name": "caption", "in": "formData", "type": "string", "required": true}
						]
					}
				}
			}
		}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	summary, endpoints, err := DiscoverTargetEndpoints(context.Background(), DiscoveryOptions{
		TargetHost: "127.0.0.1",
		TargetPort: port,
	})
	if err != nil {
		t.Fatalf("DiscoverTargetEndpoints failed: %v", err)
	}
	if summary["openapi_detected"] != "/swagger.json" || summary["api_prefix_detected"] != "/v2" {
		t.Fatalf("unexpected discovery summary: %+v", summary)
	}
	if len(endpoints) != 1 || endpoints[0].Path != "/v2/avatar" {
		t.Fatalf("expected /v2/avatar endpoint, got %+v", endpoints)
	}
	ep := endpoints[0]
	if ep.ContentType != "multipart/form-data" || len(ep.MultipartFields) != 2 || len(ep.RequiredBodyFields) != 2 {
		t.Fatalf("expected Swagger 2.0 multipart synthesis, got %+v", ep)
	}
}

func TestExecuteWorkflow_ExtractionBarrierAndRedaction(t *testing.T) {
	var redeemCount int
	var mu sync.Mutex

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "cookie-secret"})
		w.Header().Set("X-CSRF", "csrf-secret")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"auth":{"jwt":"jwt-secret"},"order_id":"ord-42"}`))
	})
	mux.HandleFunc("/orders/ord-42/redeem", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer jwt-secret" || r.Header.Get("X-CSRF") != "csrf-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		redeemCount++
		n := redeemCount
		mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	res, err := ExecuteWorkflow(context.Background(), WorkflowOptions{
		TargetHost: "127.0.0.1",
		TargetPort: port,
		TimeoutSec: 5,
		Steps: []WorkflowStepSpec{
			{
				Name:          "login",
				Method:        "POST",
				Path:          "/login",
				Body:          `{"u":"a"}`,
				ExtractJSON:   map[string]string{"jwt": "auth.jwt", "order_id": "order_id"},
				ExtractHeader: map[string]string{"csrf": "X-CSRF"},
				ExtractCookie: map[string]string{"sid": "sid"},
				AssertStatus:  []int{200},
			},
			{
				Name:        "redeem",
				Method:      "POST",
				Path:        "/orders/{{order_id}}/redeem",
				Headers:     map[string]string{"Authorization": "Bearer {{jwt}}", "X-CSRF": "{{csrf}}", "Cookie": "sid={{sid}}"},
				Body:        `{}`,
				Concurrency: 4,
			},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteWorkflow failed: %v", err)
	}
	if res["verdict"] != "WORKFLOW_VALIDATION_PASSED" || res["race_detected"] != false {
		t.Fatalf("unexpected workflow result: %+v", res)
	}
	varsMap := res["vars"].(map[string]any)
	for _, sensitive := range []string{"jwt", "csrf", "sid"} {
		if varsMap[sensitive] != "***REDACTED***" {
			t.Errorf("expected sensitive var %q to be redacted, got %v", sensitive, varsMap[sensitive])
		}
	}
	if varsMap["order_id"] != "ord-42" {
		t.Errorf("expected non-sensitive var order_id=ord-42, got %v", varsMap["order_id"])
	}
}

func TestOpenAPI_EdgeCases_EscapedRefNullableAndFormUrlEncoded(t *testing.T) {
	spec := `{
		"openapi": "3.1.0",
		"components": {
			"schemas": {
				"v1/Order~Item": {
					"type": "object",
					"required": ["code"],
					"properties": {
						"code": {"type": ["string", "null"]},
						"missing": {"$ref": "#/components/schemas/DoesNotExist"}
					}
				}
			}
		},
		"paths": {
			"/api/merge": {
				"patch": {
					"requestBody": {
						"content": {
							"application/merge-patch+json": {
								"schema": {"$ref": "#/components/schemas/v1~1Order~0Item"}
							}
						}
					}
				}
			},
			"/api/form": {
				"post": {
					"requestBody": {
						"content": {
							"application/x-www-form-urlencoded": {
								"schema": {
									"type": "object",
									"required": ["username"],
									"properties": {
										"note": {"type": "string", "example": "line1\nline2"},
										"username": {"type": "string"}
									}
								}
							}
						}
					}
				}
			}
		}
	}`

	var doc map[string]any
	if err := json.Unmarshal([]byte(spec), &doc); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}

	patchOp := doc["paths"].(map[string]any)["/api/merge"].(map[string]any)["patch"].(map[string]any)
	patchSc := ExtractOpenAPIOpSchema(doc, patchOp)
	if patchSc.ContentType != "application/merge-patch+json" {
		t.Fatalf("expected application/merge-patch+json, got %q", patchSc.ContentType)
	}
	if !strings.Contains(patchSc.BodyTemplate, `"code":"{{PAYLOAD}}"`) {
		t.Fatalf("expected RFC 6901 escaped $ref + OpenAPI 3.1 nullable type synthesis, got %q", patchSc.BodyTemplate)
	}

	formOp := doc["paths"].(map[string]any)["/api/form"].(map[string]any)["post"].(map[string]any)
	formSc := ExtractOpenAPIOpSchema(doc, formOp)
	if formSc.ContentType != "application/x-www-form-urlencoded" {
		t.Fatalf("expected form-urlencoded, got %q", formSc.ContentType)
	}
	if HasCRLFOrCtrl(formSc.BodyTemplate) {
		t.Fatalf("form BodyTemplate must escape newlines: %q", formSc.BodyTemplate)
	}
	if !strings.HasPrefix(formSc.BodyTemplate, "username={{PAYLOAD}}") {
		t.Fatalf("expected required field username first in form BodyTemplate, got %q", formSc.BodyTemplate)
	}

	// Numeric-only nested JSON object must still synthesize an injectable {{PAYLOAD}} leaf
	numSpec := `{
		"openapi": "3.0.3",
		"paths": {
			"/api/metrics": {
				"post": {
					"requestBody": {
						"content": {
							"application/json": {
								"schema": {
									"type": "object",
									"required": ["quota"],
									"properties": {
										"quota": {
											"type": "object",
											"required": ["limit"],
											"properties": {
												"limit": {"type": "integer"},
												"enabled": {"type": "boolean"}
											}
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}`
	var numDoc map[string]any
	_ = json.Unmarshal([]byte(numSpec), &numDoc)
	numOp := numDoc["paths"].(map[string]any)["/api/metrics"].(map[string]any)["post"].(map[string]any)
	numSc := ExtractOpenAPIOpSchema(numDoc, numOp)
	if !strings.Contains(numSc.BodyTemplate, `"limit":"{{PAYLOAD}}"`) {
		t.Fatalf("expected scalar-leaf fallback {{PAYLOAD}} on numeric-only nested JSON, got %q", numSc.BodyTemplate)
	}
}

func TestExecuteWorkflow_EdgeCasesAndRaceDetection(t *testing.T) {
	// Fail-closed validation checks
	if _, err := ExecuteWorkflow(context.Background(), WorkflowOptions{Steps: nil}); err == nil {
		t.Fatal("expected error for empty steps")
	}
	if _, err := ExecuteWorkflow(context.Background(), WorkflowOptions{
		TargetHost: "127.0.0.1",
		TargetPort: 80,
		Steps:      []WorkflowStepSpec{{Name: "bad", Method: "TRACE", Path: "/"}},
	}); err == nil {
		t.Fatal("expected error for disallowed TRACE method")
	}
	if _, err := ExecuteWorkflow(context.Background(), WorkflowOptions{
		TargetHost: "127.0.0.1",
		TargetPort: 80,
		Vars:       map[string]string{"x": "a\r\nX-Injected: 1"},
		Steps:      []WorkflowStepSpec{{Name: "crlf", Method: "GET", Path: "/{{x}}"}},
	}); err == nil {
		t.Fatal("expected fail-closed CRLF rejection in interpolated path")
	}

	// Race condition detection: endpoint returns 200 to every concurrent request
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"redeemed":true}`))
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	res, err := ExecuteWorkflow(context.Background(), WorkflowOptions{
		TargetHost: "127.0.0.1",
		TargetPort: port,
		Steps: []WorkflowStepSpec{
			{Name: "double_spend", Method: "POST", Path: "/redeem", Body: `{}`, Concurrency: 3},
		},
	})
	if err != nil {
		t.Fatalf("ExecuteWorkflow race test failed: %v", err)
	}
	if res["race_detected"] != true || res["verdict"] != "RACE_CONDITION_MULTIPLE_SUCCESS" {
		t.Fatalf("expected race_detected=true & RACE_CONDITION_MULTIPLE_SUCCESS, got %+v", res)
	}
}

func TestTargetHostValidation_SSRFIPv6Port5432AndRedirectNoFollow(t *testing.T) {
	// 1. Disallowed SSRF / host-smuggling forms must fail closed
	badHosts := []string{
		"allowed.internal@169.254.169.254",
		"http://127.0.0.1",
		"https://10.0.0.1:8443",
		"127.0.0.1:8080",
		"127.0.0.1/evil",
		"127.0.0.1?x=1",
		"127.0.0.1#frag",
		"[::1]:8080",
		"[127.0.0.1]",
		"[::1",
		"::1]",
		"host with space",
		"host\r\nX-Inject: 1",
	}
	for _, bh := range badHosts {
		if got, err := ValidateAndNormalizeTargetHost(bh); err == nil {
			t.Errorf("expected ValidateAndNormalizeTargetHost(%q) to fail, got %q", bh, got)
		}
		disc := DiscoveryOptions{TargetHost: bh, TargetPort: 80}
		if err := ValidateDiscoveryOptions(&disc); err == nil {
			t.Errorf("expected ValidateDiscoveryOptions to reject %q", bh)
		}
		wf := WorkflowOptions{TargetHost: bh, TargetPort: 80, Steps: []WorkflowStepSpec{{Name: "s1", Method: "GET", Path: "/"}}}
		if err := ValidateWorkflowOptions(&wf); err == nil {
			t.Errorf("expected ValidateWorkflowOptions to reject %q", bh)
		}
	}

	// 2. Valid bare & bracketed IPv6, IPv4, and hostnames normalize cleanly
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"", "127.0.0.1"},
		{"127.0.0.1", "127.0.0.1"},
		{"::1", "::1"},
		{"[::1]", "::1"},
		{"[2001:db8::42]", "2001:db8::42"},
		{"api.internal.corp", "api.internal.corp"},
	} {
		got, err := ValidateAndNormalizeTargetHost(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ValidateAndNormalizeTargetHost(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	// 3. Port 5432 prohibited per GEMINI.md in both DiscoveryOptions and WorkflowOptions
	disc5432 := DiscoveryOptions{TargetHost: "127.0.0.1", TargetPort: 5432}
	if err := ValidateDiscoveryOptions(&disc5432); err == nil || !strings.Contains(err.Error(), "5432") {
		t.Fatalf("expected ValidateDiscoveryOptions to reject port 5432, got %v", err)
	}
	wf5432 := WorkflowOptions{TargetHost: "127.0.0.1", TargetPort: 5432, Steps: []WorkflowStepSpec{{Name: "s1", Method: "GET", Path: "/"}}}
	if err := ValidateWorkflowOptions(&wf5432); err == nil || !strings.Contains(err.Error(), "5432") {
		t.Fatalf("expected ValidateWorkflowOptions to reject port 5432, got %v", err)
	}

	// 4. 302 redirects to an external/out-of-scope backend MUST NOT be followed
	var externalHits atomic.Int32
	externalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"secret":"out-of-scope"}`))
	}))
	defer externalSrv.Close()

	redirectingTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, externalSrv.URL+"/steal", http.StatusFound)
	}))
	defer redirectingTarget.Close()
	ru, _ := url.Parse(redirectingTarget.URL)
	rPort, _ := strconv.Atoi(ru.Port())

	if _, _, err := DiscoverTargetEndpoints(context.Background(), DiscoveryOptions{
		TargetHost: "127.0.0.1",
		TargetPort: rPort,
		TimeoutSec: 5,
	}); err != nil {
		t.Fatalf("DiscoverTargetEndpoints on 302 target returned unexpected error: %v", err)
	}
	wfRes, err := ExecuteWorkflow(context.Background(), WorkflowOptions{
		TargetHost: "127.0.0.1",
		TargetPort: rPort,
		TimeoutSec: 5,
		Steps:      []WorkflowStepSpec{{Name: "redir", Method: "GET", Path: "/", AssertStatus: []int{302}}},
	})
	if err != nil {
		t.Fatalf("ExecuteWorkflow on 302 target failed: %v", err)
	}
	if wfRes["status"] != "SUCCESS" {
		t.Fatalf("expected 302 status asserted without following redirect, got %+v", wfRes)
	}
	if externalHits.Load() != 0 {
		t.Fatalf("expected zero hits to out-of-scope redirect target, got %d", externalHits.Load())
	}
}

func TestOpenAPI_YAML_ConstEnumPriority_FastAPINullable_DeepPoly_And_MultipartSanitization(t *testing.T) {
	// 1. YAML OpenAPI 3.1 discovery over HTTP (/openapi.yaml)
	yamlSpec := `openapi: "3.1.0"
paths:
  /api/v1/users:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [action, username]
              properties:
                action:
                  type: string
                  enum: ["create", "update"]
                nickname:
                  anyOf:
                    - type: string
                    - type: "null"
                username:
                  type: string
                  examples: ["alice"]
  /api/v1/checkout:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - type: object
                  required: [order]
                  properties:
                    order:
                      type: object
                      required: [payment]
                      properties:
                        payment:
                          oneOf:
                            - type: object
                              required: [kind, card_last4]
                              properties:
                                kind:
                                  type: string
                                  const: "card"
                                card_last4:
                                  type: string
                            - type: object
                              required: [kind, iban]
                              properties:
                                kind:
                                  type: string
                                  const: "sepa"
                                iban:
                                  type: string
  /api/v1/assets:
    patch:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              required: [title]
              properties:
                title:
                  type: string
    post:
      requestBody:
        content:
          multipart/form-data:
            schema:
              oneOf:
                - type: object
                  required: [file]
                  properties:
                    file:
                      type: string
                      contentEncoding: binary
                - type: object
                  required: [source_url]
                  properties:
                    source_url:
                      type: string
                      format: uri
            encoding:
              file:
                contentType: "application/pdf\r\nX-Injected: evil"
`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.yaml":
			w.Header().Set("Content-Type", "application/yaml")
			_, _ = w.Write([]byte(yamlSpec))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	summary, endpoints, err := DiscoverTargetEndpoints(context.Background(), DiscoveryOptions{
		TargetHost: "127.0.0.1",
		TargetPort: port,
		TimeoutSec: 5,
	})
	if err != nil {
		t.Fatalf("DiscoverTargetEndpoints YAML failed: %v", err)
	}
	if summary["openapi_detected"] != "/openapi.yaml" {
		t.Fatalf("expected openapi_detected=/openapi.yaml, got %v", summary["openapi_detected"])
	}

	byPath := make(map[string]DiscoveredEndpoint, len(endpoints))
	for _, ep := range endpoints {
		byPath[ep.Path] = ep
	}

	// 2. FastAPI Optional[str] (anyOf: [string, null]) must NOT set HasNestedBody or emit bogus PolymorphicVariants;
	//    and enum field "action" must NOT be overwritten by {{PAYLOAD}} when free-form required "username" exists!
	usersEP, ok := byPath["/api/v1/users"]
	if !ok {
		t.Fatalf("missing /api/v1/users endpoint in YAML discovery: %+v", byPath)
	}
	if usersEP.HasNestedBody {
		t.Errorf("FastAPI Optional[str] anyOf:[string,null] should NOT mark HasNestedBody=true")
	}
	if len(usersEP.PolymorphicVariants) != 0 {
		t.Errorf("FastAPI Optional[str] anyOf:[string,null] should NOT emit PolymorphicVariants, got %+v", usersEP.PolymorphicVariants)
	}
	if !strings.Contains(usersEP.BodyTemplate, `"action":"create"`) || !strings.Contains(usersEP.BodyTemplate, `"username":"{{PAYLOAD}}"`) {
		t.Errorf("expected enum action='create' preserved and free-form username='{{PAYLOAD}}', got %s", usersEP.BodyTemplate)
	}

	// 3. 2-level nested allOf-wrapped order.payment oneOf with OpenAPI 3.1 const must synthesize 2 variants preserving const values
	chkEP, ok := byPath["/api/v1/checkout"]
	if !ok {
		t.Fatalf("missing /api/v1/checkout endpoint")
	}
	if len(chkEP.PolymorphicVariants) != 2 {
		t.Fatalf("expected 2 deep nested oneOf variants under order.payment, got %d (%+v)", len(chkEP.PolymorphicVariants), chkEP.PolymorphicVariants)
	}
	if !strings.Contains(chkEP.PolymorphicVariants[0].BodyTemplate, `"kind":"card"`) ||
		!strings.Contains(chkEP.PolymorphicVariants[0].BodyTemplate, `"card_last4":"{{PAYLOAD}}"`) {
		t.Errorf("expected card variant preserving const kind=card and injecting card_last4, got %s", chkEP.PolymorphicVariants[0].BodyTemplate)
	}
	if !strings.Contains(chkEP.PolymorphicVariants[1].BodyTemplate, `"kind":"sepa"`) ||
		!strings.Contains(chkEP.PolymorphicVariants[1].BodyTemplate, `"iban":"{{PAYLOAD}}"`) {
		t.Errorf("expected sepa variant preserving const kind=sepa and injecting iban, got %s", chkEP.PolymorphicVariants[1].BodyTemplate)
	}

	// 4. Multi-method PATCH(JSON) + POST(multipart/form-data with oneOf & CRLF header injection attempt)
	assetsEP, ok := byPath["/api/v1/assets"]
	if !ok {
		t.Fatalf("missing /api/v1/assets endpoint")
	}
	if assetsEP.ContentType != "application/json" || !strings.Contains(assetsEP.BodyTemplate, `"title":"{{PAYLOAD}}"`) {
		t.Errorf("expected PATCH JSON ContentType and BodyTemplate to stay mutually consistent, got ct=%q tmpl=%q", assetsEP.ContentType, assetsEP.BodyTemplate)
	}
	if len(assetsEP.MultipartFields) != 2 {
		t.Fatalf("expected 2 multipart fields merged from oneOf (file + source_url), got %+v", assetsEP.MultipartFields)
	}
	if strings.Contains(assetsEP.MultipartSample, "X-Injected") {
		t.Errorf("expected CRLF-injected multipart encoding contentType to be sanitized, got:\n%s", assetsEP.MultipartSample)
	}
	var sawFile bool
	for _, mf := range assetsEP.MultipartFields {
		if mf.Name == "file" && mf.IsFile {
			sawFile = true
		}
	}
	if !sawFile {
		t.Errorf("expected contentEncoding: binary to mark multipart field 'file' as IsFile=true, got %+v", assetsEP.MultipartFields)
	}
}

func TestDiscoverTargetEndpoints_ContextCanceledAfterOpenAPIFailsClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var landingHits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"openapi":"3.0.3","paths":{"/api/v1/items":{"get":{}}}}`))
		case "/.well-known/openid-configuration":
			cancel()
			w.WriteHeader(http.StatusNotFound)
		case "/":
			landingHits.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	_, eps, err := DiscoverTargetEndpoints(ctx, DiscoveryOptions{
		TargetHost: "127.0.0.1",
		TargetPort: port,
		TimeoutSec: 5,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled when discovery is cancelled after OpenAPI routes were already collected, got err=%v eps=%d", err, len(eps))
	}
	if landingHits.Load() != 0 {
		t.Errorf("expected discovery to short-circuit before landing page after cancellation, got %d hits", landingHits.Load())
	}
}

func TestExecuteWorkflow_ContextCanceledAbortsRemainingSteps(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var step2Hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/step1":
			cancel()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/step2":
			step2Hits.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	_, err := ExecuteWorkflow(ctx, WorkflowOptions{
		TargetHost: "127.0.0.1",
		TargetPort: port,
		TimeoutSec: 5,
		Steps: []WorkflowStepSpec{
			{Name: "s1", Method: "GET", Path: "/step1"},
			{Name: "s2", Method: "GET", Path: "/step2"},
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on revoked/cancelled workflow, got %v", err)
	}
	if step2Hits.Load() != 0 {
		t.Errorf("expected step 2 to never execute after cancellation, got %d hits", step2Hits.Load())
	}
}
