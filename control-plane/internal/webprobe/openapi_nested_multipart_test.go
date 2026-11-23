package webprobe

import (
	"encoding/json"
	"strings"
	"testing"
)

// Regression: multipart schemas whose required fields live in allOf nested inside oneOf branches,
// nullable (Optional[T]) multipart parts, and HTML-sensitive literals in synthesized JSON samples.
func TestOpenAPI_MultipartNestedAllOfInOneOf_NullablePart_NoHTMLEscape(t *testing.T) {
	spec := `{
		"openapi": "3.1.0",
		"components": {
			"schemas": {
				"Base": {
					"type": "object",
					"required": ["tenant"],
					"properties": {"tenant": {"type": "string"}}
				},
				"Upload": {
					"allOf": [
						{"$ref": "#/components/schemas/Base"},
						{
							"type": "object",
							"required": ["file"],
							"properties": {"file": {"type": "string", "format": "binary"}}
						}
					]
				}
			}
		},
		"paths": {
			"/api/import": {
				"post": {
					"requestBody": {
						"content": {
							"multipart/form-data": {
								"schema": {
									"oneOf": [{"$ref": "#/components/schemas/Upload"}],
									"properties": {
										"comment": {"anyOf": [{"type": "string"}, {"type": "null"}]},
										"meta": {
											"type": "object",
											"properties": {"q": {"type": "string", "example": "a&b<c>"}}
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

	var doc map[string]any
	if err := json.Unmarshal([]byte(spec), &doc); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}
	op := doc["paths"].(map[string]any)["/api/import"].(map[string]any)["post"].(map[string]any)
	sc := ExtractOpenAPIOpSchema(doc, op)

	byName := make(map[string]MultipartFieldSpec)
	for _, f := range sc.MultipartFields {
		byName[f.Name] = f
	}
	for _, want := range []string{"tenant", "file", "comment", "meta"} {
		if _, ok := byName[want]; !ok {
			t.Fatalf("expected multipart field %q to be merged from nested allOf/oneOf, got %+v", want, sc.MultipartFields)
		}
	}
	if !byName["tenant"].Required || !byName["file"].Required {
		t.Errorf("expected nested allOf required fields tenant+file to be required: %+v", sc.MultipartFields)
	}
	if !byName["file"].IsFile {
		t.Errorf("expected file part to be detected as binary upload: %+v", byName["file"])
	}
	if c := byName["comment"]; c.IsFile || c.Type != "string" || c.Required {
		t.Errorf("expected nullable comment to unwrap to optional string text part, got %+v", c)
	}
	meta := byName["meta"].SampleValue
	if !strings.Contains(meta, `"q":"a&b<c>"`) || strings.Contains(meta, `\u0026`) || strings.Contains(meta, `\u003c`) {
		t.Errorf("expected HTML-unescaped JSON sample for meta part, got %q", meta)
	}
}
