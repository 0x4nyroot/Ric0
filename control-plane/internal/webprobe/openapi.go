package webprobe

import (
	"fmt"
	"sort"
	"strings"
)

const (
	maxSchemaDepth              = 8
	maxPolymorphicVariants      = 16
	defaultMultipartBound       = "Rric00Boundary7MA4YWxkTrZu0gW"
	MaxSynthesizedTemplateBytes = 1800
)

// MultipartFieldSpec describes a single form-data part discovered from an OpenAPI/Swagger schema.
type MultipartFieldSpec struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Format      string `json:"format,omitempty"`
	Required    bool   `json:"required"`
	IsFile      bool   `json:"is_file"`
	Filename    string `json:"filename,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	SampleValue string `json:"sample_value"`
}

// PolymorphicVariantSpec describes a concrete branch synthesized from oneOf / anyOf schemas.
type PolymorphicVariantSpec struct {
	Name           string   `json:"name"`
	Combinator     string   `json:"combinator"`
	Discriminator  string   `json:"discriminator,omitempty"`
	RequiredFields []string `json:"required_fields,omitempty"`
	SamplePayload  any      `json:"sample_payload,omitempty"`
	BodyTemplate   string   `json:"body_template,omitempty"`
}

// OpenAPIOpSchema captures extracted parameters, nested fields, polymorphic variants,
// multipart field requirements, and synthesized payload templates for an OpenAPI operation.
type OpenAPIOpSchema struct {
	QueryParams         []string                 `json:"query_params,omitempty"`
	BodyFields          []string                 `json:"body_fields,omitempty"`
	RequiredBodyFields  []string                 `json:"required_body_fields,omitempty"`
	ContentType         string                   `json:"content_type,omitempty"`
	SamplePayload       any                      `json:"sample_payload,omitempty"`
	BodyTemplate        string                   `json:"body_template,omitempty"`
	PolymorphicVariants []PolymorphicVariantSpec `json:"polymorphic_variants,omitempty"`
	MultipartFields     []MultipartFieldSpec     `json:"multipart_fields,omitempty"`
	MultipartBoundary   string                   `json:"multipart_boundary,omitempty"`
	MultipartSample     string                   `json:"multipart_sample,omitempty"`
	HasNestedBody       bool                     `json:"has_nested_body,omitempty"`
}

func appendUniqueString(slice []string, val string) []string {
	val = strings.TrimSpace(val)
	if val == "" {
		return slice
	}
	for _, existing := range slice {
		if existing == val {
			return slice
		}
	}
	return append(slice, val)
}

func cloneVisited(src map[string]bool) map[string]bool {
	out := make(map[string]bool, len(src)+1)
	for k, v := range src {
		out[k] = v
	}
	return out
}

func unescapeJSONPointerSegment(seg string) string {
	seg = strings.ReplaceAll(seg, "~1", "/")
	seg = strings.ReplaceAll(seg, "~0", "~")
	return seg
}

func refBaseName(ref string) string {
	if ref == "" {
		return ""
	}
	parts := strings.Split(ref, "/")
	return unescapeJSONPointerSegment(parts[len(parts)-1])
}

// resolveOpenAPIRef resolves local JSON Pointer $ref targets with RFC 6901 unescaping
// and cycle detection. Returns (resolvedMap, refName, nextVisited, isCyclic).
func resolveOpenAPIRef(doc map[string]any, node map[string]any, visited map[string]bool, depth int) (map[string]any, string, map[string]bool, bool) {
	if node == nil || depth > maxSchemaDepth {
		return node, "", visited, false
	}
	ref, _ := node["$ref"].(string)
	if ref == "" || !strings.HasPrefix(ref, "#/") {
		return node, "", visited, false
	}
	if visited != nil && visited[ref] {
		return nil, refBaseName(ref), visited, true
	}

	parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
	var cur any = doc
	for _, rawSeg := range parts {
		seg := unescapeJSONPointerSegment(rawSeg)
		m, ok := cur.(map[string]any)
		if !ok {
			return node, refBaseName(ref), visited, false
		}
		cur, ok = m[seg]
		if !ok {
			return node, refBaseName(ref), visited, false
		}
	}
	resolved, ok := cur.(map[string]any)
	if !ok {
		return node, refBaseName(ref), visited, false
	}

	nextVisited := cloneVisited(visited)
	nextVisited[ref] = true

	// OpenAPI 3.1 allows sibling keywords alongside $ref; merge siblings cleanly without mutating doc.
	merged := resolved
	if len(node) > 1 {
		merged = make(map[string]any, len(resolved)+len(node)-1)
		for k, v := range resolved {
			merged[k] = v
		}
		for k, v := range node {
			if k == "$ref" {
				continue
			}
			merged[k] = v
		}
	}

	finalNode, innerName, finalVisited, cyclic := resolveOpenAPIRef(doc, merged, nextVisited, depth+1)
	name := refBaseName(ref)
	if innerName != "" {
		name = innerName
	}
	return finalNode, name, finalVisited, cyclic
}

func schemaPrimaryType(schema map[string]any) string {
	if schema == nil {
		return ""
	}
	switch t := schema["type"].(type) {
	case string:
		return strings.ToLower(strings.TrimSpace(t))
	case []any:
		// OpenAPI 3.1 / JSON Schema nullable type arrays e.g. ["string", "null"]
		for _, elem := range t {
			if s, ok := elem.(string); ok {
				low := strings.ToLower(strings.TrimSpace(s))
				if low != "" && low != "null" {
					return low
				}
			}
		}
	}
	if _, hasProps := schema["properties"].(map[string]any); hasProps {
		return "object"
	}
	if _, hasItems := schema["items"].(map[string]any); hasItems {
		return "array"
	}
	if _, hasAdd := schema["additionalProperties"].(map[string]any); hasAdd {
		return "object"
	}
	return ""
}

func isNullSchema(doc map[string]any, schema map[string]any, visited map[string]bool, depth int) bool {
	if schema == nil {
		return true
	}
	res, _, _, cyclic := resolveOpenAPIRef(doc, schema, visited, depth)
	if cyclic || res == nil {
		return false
	}
	if t, ok := res["type"].(string); ok && strings.EqualFold(strings.TrimSpace(t), "null") {
		return true
	}
	return false
}

func nonNullCombinatorBranches(doc map[string]any, branches []any, visited map[string]bool, depth int) []map[string]any {
	out := make([]map[string]any, 0, len(branches))
	for _, raw := range branches {
		subMap, ok := raw.(map[string]any)
		if !ok || isNullSchema(doc, subMap, visited, depth+1) {
			continue
		}
		out = append(out, subMap)
	}
	return out
}

// unwrapNullableSchema unwraps single-branch nullable combinators (such as FastAPI/Pydantic
// Optional[T]: anyOf: [{...}, {type: null}]) while preserving $ref cycle tracking.
func unwrapNullableSchema(doc map[string]any, schema map[string]any, visited map[string]bool, depth int) (map[string]any, map[string]bool) {
	unwrapped := schema
	curVisited := visited
	if unwrapped == nil {
		return nil, curVisited
	}
	for _, comb := range []string{"anyOf", "oneOf"} {
		if rawBranches, hasComb := unwrapped[comb].([]any); hasComb {
			if _, hasProps := unwrapped["properties"]; !hasProps {
				if _, hasAll := unwrapped["allOf"]; !hasAll {
					nn := nonNullCombinatorBranches(doc, rawBranches, curVisited, depth+1)
					if len(nn) == 1 {
						if rSub, _, rVis, rCyc := resolveOpenAPIRef(doc, nn[0], curVisited, depth+2); !rCyc && rSub != nil {
							unwrapped = rSub
							curVisited = rVis
						}
					}
				}
			}
		}
	}
	return unwrapped, curVisited
}

func isConstrainedScalarSchema(schema map[string]any) bool {
	if schema == nil {
		return false
	}
	if _, hasConst := schema["const"]; hasConst {
		return true
	}
	if enumList, ok := schema["enum"].([]any); ok && len(enumList) > 0 {
		return true
	}
	return false
}

func extractRequiredSet(schema map[string]any) map[string]bool {
	reqSet := make(map[string]bool)
	if schema == nil {
		return reqSet
	}
	if rawReq, ok := schema["required"].([]any); ok {
		for _, item := range rawReq {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				reqSet[strings.TrimSpace(s)] = true
			}
		}
	}
	return reqSet
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

type fieldAccumulator struct {
	fields      []string
	required    []string
	constrained []string
	hasNested   bool
}

func collectSchemaFields(doc map[string]any, schema map[string]any, prefix string, parentRequired bool, visited map[string]bool, depth int, acc *fieldAccumulator) {
	if schema == nil || depth > maxSchemaDepth {
		return
	}
	resolved, _, nextVisited, cyclic := resolveOpenAPIRef(doc, schema, visited, depth)
	if cyclic || resolved == nil {
		return
	}

	reqSet := extractRequiredSet(resolved)

	if allOf, ok := resolved["allOf"].([]any); ok {
		for _, sub := range allOf {
			if subMap, ok := sub.(map[string]any); ok {
				collectSchemaFields(doc, subMap, prefix, parentRequired, nextVisited, depth+1, acc)
			}
		}
	}

	for _, comb := range []string{"oneOf", "anyOf"} {
		if branches, ok := resolved[comb].([]any); ok {
			for _, subMap := range nonNullCombinatorBranches(doc, branches, nextVisited, depth) {
				collectSchemaFields(doc, subMap, prefix, parentRequired, nextVisited, depth+1, acc)
			}
		}
	}

	if props, ok := resolved["properties"].(map[string]any); ok {
		for _, propName := range sortedMapKeys(props) {
			propPath := propName
			if prefix != "" {
				propPath = prefix + "." + propName
			}
			isReq := reqSet[propName] && (prefix == "" || parentRequired)
			propSchema, isMap := props[propName].(map[string]any)
			if !isMap {
				acc.fields = appendUniqueString(acc.fields, propPath)
				if isReq {
					acc.required = appendUniqueString(acc.required, propPath)
				}
				continue
			}

			propResolved, _, propVisited, propCyclic := resolveOpenAPIRef(doc, propSchema, nextVisited, depth+1)
			if propCyclic || propResolved == nil {
				acc.fields = appendUniqueString(acc.fields, propPath)
				if isReq {
					acc.required = appendUniqueString(acc.required, propPath)
				}
				continue
			}

			// Unwrap single-branch nullable wrappers (e.g., FastAPI/Pydantic Optional[T]: anyOf: [{type: T}, {type: null}])
			// so simple optional scalar fields are not misclassified as nested/polymorphic bodies.
			unwrapped, propVisited := unwrapNullableSchema(doc, propResolved, propVisited, depth)

			pType := schemaPrimaryType(unwrapped)
			_, hasSubProps := unwrapped["properties"].(map[string]any)
			_, hasAllOf := unwrapped["allOf"].([]any)
			oneBranches, hasOneOf := unwrapped["oneOf"].([]any)
			anyBranches, hasAnyOf := unwrapped["anyOf"].([]any)
			hasPolyOneOf := hasOneOf && len(nonNullCombinatorBranches(doc, oneBranches, propVisited, depth+1)) >= 2
			hasPolyAnyOf := hasAnyOf && len(nonNullCombinatorBranches(doc, anyBranches, propVisited, depth+1)) >= 2

			switch {
			case pType == "object" || hasSubProps || hasAllOf || hasPolyOneOf || hasPolyAnyOf:
				if hasSubProps || hasAllOf || hasPolyOneOf || hasPolyAnyOf {
					acc.hasNested = true
					beforeLen := len(acc.fields)
					collectSchemaFields(doc, unwrapped, propPath, isReq, propVisited, depth+1, acc)
					if len(acc.fields) == beforeLen {
						acc.fields = appendUniqueString(acc.fields, propPath)
						if isReq {
							acc.required = appendUniqueString(acc.required, propPath)
						}
					}
				} else {
					acc.fields = appendUniqueString(acc.fields, propPath)
					if isReq {
						acc.required = appendUniqueString(acc.required, propPath)
					}
				}
			case pType == "array":
				if itemsMap, ok := unwrapped["items"].(map[string]any); ok {
					itemRes, _, itemVisited, itemCyclic := resolveOpenAPIRef(doc, itemsMap, propVisited, depth+1)
					if !itemCyclic && itemRes != nil {
						itemType := schemaPrimaryType(itemRes)
						_, iProps := itemRes["properties"].(map[string]any)
						_, iAll := itemRes["allOf"].([]any)
						iOneB, iOne := itemRes["oneOf"].([]any)
						iAnyB, iAny := itemRes["anyOf"].([]any)
						iPoly := (iOne && len(nonNullCombinatorBranches(doc, iOneB, itemVisited, depth+1)) >= 2) ||
							(iAny && len(nonNullCombinatorBranches(doc, iAnyB, itemVisited, depth+1)) >= 2)
						if itemType == "object" || iProps || iAll || iPoly {
							acc.hasNested = true
							beforeLen := len(acc.fields)
							collectSchemaFields(doc, itemRes, propPath+"[]", isReq, itemVisited, depth+1, acc)
							if len(acc.fields) == beforeLen {
								acc.fields = appendUniqueString(acc.fields, propPath)
								if isReq {
									acc.required = appendUniqueString(acc.required, propPath)
								}
							}
							continue
						}
					}
				}
				acc.fields = appendUniqueString(acc.fields, propPath)
				if isReq {
					acc.required = appendUniqueString(acc.required, propPath)
				}
			default:
				acc.fields = appendUniqueString(acc.fields, propPath)
				if isReq {
					acc.required = appendUniqueString(acc.required, propPath)
				}
				if isConstrainedScalarSchema(unwrapped) {
					acc.constrained = appendUniqueString(acc.constrained, propPath)
				}
			}
		}
	} else if schemaPrimaryType(resolved) == "array" {
		if itemsMap, ok := resolved["items"].(map[string]any); ok {
			acc.hasNested = true
			arrPrefix := "[]"
			if prefix != "" {
				arrPrefix = prefix + "[]"
			}
			collectSchemaFields(doc, itemsMap, arrPrefix, parentRequired, nextVisited, depth+1, acc)
		}
	}
}

func selectOpenAPIContentMedia(contentMap map[string]any) (string, map[string]any) {
	if len(contentMap) == 0 {
		return "", nil
	}
	// Explicit priority: JSON -> multipart/form-data -> x-www-form-urlencoded -> +json variants
	priority := []string{
		"application/json",
		"multipart/form-data",
		"application/x-www-form-urlencoded",
	}
	for _, ct := range priority {
		if mediaObj, ok := contentMap[ct].(map[string]any); ok {
			return ct, mediaObj
		}
	}
	for _, ct := range sortedMapKeys(contentMap) {
		low := strings.ToLower(ct)
		if strings.Contains(low, "json") || strings.HasPrefix(low, "multipart/") || strings.Contains(low, "form-urlencoded") {
			if mediaObj, ok := contentMap[ct].(map[string]any); ok {
				return ct, mediaObj
			}
		}
	}
	return "", nil
}

// ExtractOpenAPIOpSchema inspects an OpenAPI v3 or Swagger v2 path/operation object,
// resolving $ref chains, nested JSON objects/arrays, allOf/oneOf/anyOf polymorphic schemas,
// and multipart/form-data required fields, and synthesizes deterministic sample payloads.
func ExtractOpenAPIOpSchema(doc map[string]any, opMap map[string]any) OpenAPIOpSchema {
	var res OpenAPIOpSchema
	if opMap == nil {
		return res
	}

	// Swagger 2.0 consumes check for multipart/form-data
	swaggerMultipart := false
	for _, rawConsumes := range []any{opMap["consumes"], doc["consumes"]} {
		if clist, ok := rawConsumes.([]any); ok {
			for _, item := range clist {
				if s, ok := item.(string); ok && strings.Contains(strings.ToLower(s), "multipart/form-data") {
					swaggerMultipart = true
				}
			}
		}
	}

	var swaggerFormFields []MultipartFieldSpec
	var swaggerHasFileParam bool

	if plist, ok := opMap["parameters"].([]any); ok {
		for _, item := range plist {
			pm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			pm, _, _, _ = resolveOpenAPIRef(doc, pm, nil, 0)
			if pm == nil {
				continue
			}
			inLoc, _ := pm["in"].(string)
			name, _ := pm["name"].(string)
			name = strings.TrimSpace(name)
			isReq, _ := pm["required"].(bool)

			switch strings.ToLower(strings.TrimSpace(inLoc)) {
			case "query":
				res.QueryParams = appendUniqueString(res.QueryParams, name)
			case "formdata":
				if name == "" {
					continue
				}
				pType, _ := pm["type"].(string)
				pType = strings.ToLower(strings.TrimSpace(pType))
				if pType == "" {
					pType = "string"
				}
				pFormat, _ := pm["format"].(string)
				isFile := pType == "file" || strings.EqualFold(pFormat, "binary")
				if isFile {
					swaggerHasFileParam = true
				}
				res.BodyFields = appendUniqueString(res.BodyFields, name)
				if isReq {
					res.RequiredBodyFields = appendUniqueString(res.RequiredBodyFields, name)
				}
				spec := MultipartFieldSpec{
					Name:        name,
					Type:        pType,
					Format:      pFormat,
					Required:    isReq,
					IsFile:      isFile,
					SampleValue: fmt.Sprintf("%v", synthesizeScalarSample(pm, pType)),
				}
				if isFile {
					spec.Filename = name + ".txt"
					spec.ContentType = "application/octet-stream"
					spec.SampleValue = "rric00-canary-upload-payload"
				} else {
					spec.ContentType = "text/plain"
				}
				swaggerFormFields = append(swaggerFormFields, spec)
			case "body":
				if schema, ok := pm["schema"].(map[string]any); ok {
					if res.ContentType == "" {
						res.ContentType = "application/json"
					}
					applyOpenAPIBodySchema(doc, nil, schema, res.ContentType, &res)
				}
			}
		}
	}

	if len(swaggerFormFields) > 0 {
		if swaggerMultipart || swaggerHasFileParam {
			res.ContentType = "multipart/form-data"
			res.MultipartFields = swaggerFormFields
			res.MultipartBoundary = defaultMultipartBound
			res.MultipartSample = buildMultipartSampleBody(swaggerFormFields, res.MultipartBoundary)
			sampleMap := make(map[string]any, len(swaggerFormFields))
			for _, f := range swaggerFormFields {
				sampleMap[f.Name] = f.SampleValue
			}
			res.SamplePayload = sampleMap
		} else {
			if res.ContentType == "" {
				res.ContentType = "application/x-www-form-urlencoded"
			}
			sampleMap := make(map[string]any, len(swaggerFormFields))
			for _, f := range swaggerFormFields {
				sampleMap[f.Name] = f.SampleValue
			}
			res.SamplePayload = sampleMap
			res.BodyTemplate = synthesizeFormBodyTemplate(res.BodyFields, res.RequiredBodyFields, sampleMap)
		}
	}

	// OpenAPI 3.x requestBody
	if reqBody, ok := opMap["requestBody"].(map[string]any); ok {
		reqBody, _, _, _ = resolveOpenAPIRef(doc, reqBody, nil, 0)
		if contentMap, ok := reqBody["content"].(map[string]any); ok {
			selectedCT, mediaObj := selectOpenAPIContentMedia(contentMap)
			if selectedCT != "" && mediaObj != nil {
				res.ContentType = selectedCT
				if schema, ok := mediaObj["schema"].(map[string]any); ok {
					applyOpenAPIBodySchema(doc, mediaObj, schema, selectedCT, &res)
				}
			}
		}
	}

	sort.Strings(res.QueryParams)
	sort.Strings(res.BodyFields)
	sort.Strings(res.RequiredBodyFields)
	return res
}

func applyOpenAPIBodySchema(doc map[string]any, mediaObj map[string]any, schema map[string]any, contentType string, res *OpenAPIOpSchema) {
	lowCT := strings.ToLower(contentType)
	if strings.HasPrefix(lowCT, "multipart/") {
		mpFields, bFields, reqFields, boundary, mpSample := extractMultipartFields(doc, mediaObj, schema)
		res.MultipartFields = mpFields
		res.MultipartBoundary = boundary
		res.MultipartSample = mpSample
		for _, bf := range bFields {
			res.BodyFields = appendUniqueString(res.BodyFields, bf)
		}
		for _, rf := range reqFields {
			res.RequiredBodyFields = appendUniqueString(res.RequiredBodyFields, rf)
		}
		sampleMap := make(map[string]any, len(mpFields))
		for _, f := range mpFields {
			sampleMap[f.Name] = f.SampleValue
		}
		if len(sampleMap) > 0 {
			res.SamplePayload = sampleMap
		}
		return
	}

	var acc fieldAccumulator
	collectSchemaFields(doc, schema, "", true, nil, 0, &acc)
	for _, bf := range acc.fields {
		res.BodyFields = appendUniqueString(res.BodyFields, bf)
	}
	for _, rf := range acc.required {
		res.RequiredBodyFields = appendUniqueString(res.RequiredBodyFields, rf)
	}
	if acc.hasNested {
		res.HasNestedBody = true
	}

	variants := extractPolymorphicVariants(doc, schema, nil, 0)
	if len(variants) > 0 {
		res.PolymorphicVariants = variants
	}

	sample := synthesizeSchemaSample(doc, schema, nil, 0)
	// Prefer explicit media-level example (or first OpenAPI 3.x examples[*].value) when provided and non-nil
	if mediaObj != nil {
		if ex, ok := mediaObj["example"]; ok && ex != nil {
			sample = ex
		} else if examplesMap, ok := mediaObj["examples"].(map[string]any); ok && len(examplesMap) > 0 {
			for _, exName := range sortedMapKeys(examplesMap) {
				exObj, ok := examplesMap[exName].(map[string]any)
				if !ok {
					continue
				}
				exObj, _, _, _ = resolveOpenAPIRef(doc, exObj, nil, 0)
				if exObj != nil {
					if val, hasVal := exObj["value"]; hasVal && val != nil {
						sample = val
						break
					}
				}
			}
		}
	}
	res.SamplePayload = sample

	if strings.Contains(lowCT, "form-urlencoded") {
		res.BodyTemplate = synthesizeFormBodyTemplate(res.BodyFields, res.RequiredBodyFields, sample)
	} else {
		discLeaves := make(map[string]bool)
		for _, v := range variants {
			if v.Discriminator == "" {
				continue
			}
			if k, _, ok := strings.Cut(v.Discriminator, "="); ok {
				if pfx, _, hasWrap := strings.Cut(v.Name, ":"); hasWrap {
					discLeaves[pfx+"."+k] = true
				} else {
					discLeaves[k] = true
				}
			}
		}
		constrainedLeaves := make(map[string]bool, len(acc.constrained))
		for _, c := range acc.constrained {
			constrainedLeaves[c] = true
		}
		res.BodyTemplate = synthesizeJSONBodyTemplate(sample, res.RequiredBodyFields, discLeaves, constrainedLeaves)
	}
}
