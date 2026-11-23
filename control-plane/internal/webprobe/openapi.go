package webprobe

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

const (
	maxSchemaDepth              = 8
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
	fields    []string
	required  []string
	hasNested bool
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
			for _, sub := range branches {
				if subMap, ok := sub.(map[string]any); ok {
					if isNullSchema(doc, subMap, nextVisited, depth+1) {
						continue
					}
					// Only propagate parentRequired if all branches are optional; polymorphic branches mark their own required fields.
					collectSchemaFields(doc, subMap, prefix, parentRequired, nextVisited, depth+1, acc)
				}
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

			pType := schemaPrimaryType(propResolved)
			_, hasSubProps := propResolved["properties"].(map[string]any)
			_, hasAllOf := propResolved["allOf"].([]any)
			_, hasOneOf := propResolved["oneOf"].([]any)
			_, hasAnyOf := propResolved["anyOf"].([]any)

			switch {
			case pType == "object" || hasSubProps || hasAllOf || hasOneOf || hasAnyOf:
				if hasSubProps || hasAllOf || hasOneOf || hasAnyOf {
					acc.hasNested = true
					beforeLen := len(acc.fields)
					collectSchemaFields(doc, propResolved, propPath, isReq, propVisited, depth+1, acc)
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
				if itemsMap, ok := propResolved["items"].(map[string]any); ok {
					itemRes, _, itemVisited, itemCyclic := resolveOpenAPIRef(doc, itemsMap, propVisited, depth+1)
					if !itemCyclic && itemRes != nil {
						itemType := schemaPrimaryType(itemRes)
						_, iProps := itemRes["properties"].(map[string]any)
						_, iAll := itemRes["allOf"].([]any)
						_, iOne := itemRes["oneOf"].([]any)
						_, iAny := itemRes["anyOf"].([]any)
						if itemType == "object" || iProps || iAll || iOne || iAny {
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

func deepMergeObjectMaps(dst, src map[string]any) map[string]any {
	if dst == nil {
		dst = make(map[string]any, len(src))
	}
	for k, v := range src {
		if existingMap, ok1 := dst[k].(map[string]any); ok1 {
			if incomingMap, ok2 := v.(map[string]any); ok2 {
				dst[k] = deepMergeObjectMaps(existingMap, incomingMap)
				continue
			}
		}
		dst[k] = v
	}
	return dst
}

func discriminatorValueForBranch(parentSchema map[string]any, branchRaw map[string]any, branchName string) (string, string) {
	disc, ok := parentSchema["discriminator"].(map[string]any)
	if !ok {
		return "", ""
	}
	propName, _ := disc["propertyName"].(string)
	propName = strings.TrimSpace(propName)
	if propName == "" {
		return "", ""
	}
	ref, _ := branchRaw["$ref"].(string)
	if mapping, ok := disc["mapping"].(map[string]any); ok && ref != "" {
		// Deterministic lookup over mapping keys
		for _, key := range sortedMapKeys(mapping) {
			if target, ok := mapping[key].(string); ok {
				if target == ref || refBaseName(target) == refBaseName(ref) {
					return propName, key
				}
			}
		}
	}
	if branchName != "" {
		return propName, branchName
	}
	return propName, "variant"
}

func synthesizeScalarSample(schema map[string]any, typ string) any {
	if ex, ok := schema["example"]; ok && ex != nil {
		return ex
	}
	if def, ok := schema["default"]; ok && def != nil {
		return def
	}
	if enumList, ok := schema["enum"].([]any); ok && len(enumList) > 0 && enumList[0] != nil {
		return enumList[0]
	}

	format, _ := schema["format"].(string)
	format = strings.ToLower(strings.TrimSpace(format))

	switch typ {
	case "integer":
		if minV, ok := schema["minimum"].(float64); ok {
			return int64(minV)
		}
		return int64(1)
	case "number":
		if minV, ok := schema["minimum"].(float64); ok {
			return minV
		}
		return 1.5
	case "boolean":
		return true
	case "string", "":
		switch format {
		case "email", "idn-email":
			return "canary@example.test"
		case "uuid":
			return "00000000-0000-0000-0000-000000000001"
		case "date-time":
			return "2026-01-01T00:00:00Z"
		case "date":
			return "2026-01-01"
		case "uri", "url", "iri":
			return "https://example.test/canary"
		case "ipv4":
			return "127.0.0.1"
		case "ipv6":
			return "::1"
		case "hostname":
			return "example.test"
		case "byte":
			return "Y2FuYXJ5"
		case "binary":
			return "canary-file-content"
		default:
			return "canary"
		}
	default:
		return "canary"
	}
}

func scoreVariantCandidate(val any) int {
	switch v := val.(type) {
	case map[string]any:
		return 100 + len(v)
	case []any:
		return 50 + len(v)
	case string:
		return 20
	case nil:
		return 0
	default:
		return 10
	}
}

func synthesizeSchemaSample(doc map[string]any, schema map[string]any, visited map[string]bool, depth int) any {
	if schema == nil || depth > maxSchemaDepth {
		return nil
	}
	resolved, _, nextVisited, cyclic := resolveOpenAPIRef(doc, schema, visited, depth)
	if cyclic {
		return map[string]any{}
	}
	if resolved == nil {
		return nil
	}

	// Explicit object/array/scalar example takes precedence only for scalar or explicitly provided values
	pType := schemaPrimaryType(resolved)
	if pType != "object" && pType != "array" {
		if _, hasAll := resolved["allOf"]; !hasAll {
			if _, hasOne := resolved["oneOf"]; !hasOne {
				if _, hasAny := resolved["anyOf"]; !hasAny {
					return synthesizeScalarSample(resolved, pType)
				}
			}
		}
	}

	mergedObj := make(map[string]any)
	hasMergedObj := false

	// 1. Compose allOf branches
	if allOf, ok := resolved["allOf"].([]any); ok {
		for _, sub := range allOf {
			subMap, ok := sub.(map[string]any)
			if !ok {
				continue
			}
			val := synthesizeSchemaSample(doc, subMap, nextVisited, depth+1)
			if obj, ok := val.(map[string]any); ok {
				mergedObj = deepMergeObjectMaps(mergedObj, obj)
				hasMergedObj = true
			}
		}
	}

	// 2. Synthesize direct properties
	if props, ok := resolved["properties"].(map[string]any); ok && len(props) > 0 {
		for _, k := range sortedMapKeys(props) {
			if pMap, ok := props[k].(map[string]any); ok {
				mergedObj[k] = synthesizeSchemaSample(doc, pMap, nextVisited, depth+1)
			} else {
				mergedObj[k] = "canary"
			}
		}
		hasMergedObj = true
	} else if addProps, ok := resolved["additionalProperties"].(map[string]any); ok && !hasMergedObj {
		mergedObj["key"] = synthesizeSchemaSample(doc, addProps, nextVisited, depth+1)
		hasMergedObj = true
	}

	// 3. Resolve oneOf / anyOf by choosing the richest non-null branch
	for _, comb := range []string{"oneOf", "anyOf"} {
		branches, ok := resolved[comb].([]any)
		if !ok || len(branches) == 0 {
			continue
		}
		var bestVal any
		bestScore := -1
		var bestDiscKey, bestDiscVal string
		for idx, rawBranch := range branches {
			branchMap, ok := rawBranch.(map[string]any)
			if !ok || isNullSchema(doc, branchMap, nextVisited, depth+1) {
				continue
			}
			_, refName, _, _ := resolveOpenAPIRef(doc, branchMap, nextVisited, depth+1)
			if refName == "" {
				if title, ok := branchMap["title"].(string); ok && strings.TrimSpace(title) != "" {
					refName = strings.TrimSpace(title)
				} else {
					refName = fmt.Sprintf("variant_%d", idx+1)
				}
			}
			cand := synthesizeSchemaSample(doc, branchMap, nextVisited, depth+1)
			sc := scoreVariantCandidate(cand)
			if sc > bestScore {
				bestScore = sc
				bestVal = cand
				bestDiscKey, bestDiscVal = discriminatorValueForBranch(resolved, branchMap, refName)
			}
		}
		if bestVal != nil {
			if bestObj, ok := bestVal.(map[string]any); ok {
				if bestDiscKey != "" {
					bestObj[bestDiscKey] = bestDiscVal
				}
				mergedObj = deepMergeObjectMaps(mergedObj, bestObj)
				hasMergedObj = true
			} else if !hasMergedObj {
				return bestVal
			}
		}
	}

	if hasMergedObj {
		return mergedObj
	}

	// 4. Array synthesis
	if pType == "array" {
		if itemsMap, ok := resolved["items"].(map[string]any); ok {
			itemVal := synthesizeSchemaSample(doc, itemsMap, nextVisited, depth+1)
			if itemVal != nil {
				return []any{itemVal}
			}
		}
		return []any{"canary"}
	}

	// 5. Fallback empty object or scalar
	if pType == "object" {
		if ex, ok := resolved["example"].(map[string]any); ok {
			return ex
		}
		return map[string]any{}
	}

	return synthesizeScalarSample(resolved, pType)
}

func deepCloneAny(v any) any {
	switch val := v.(type) {
	case map[string]any:
		cp := make(map[string]any, len(val))
		for k, elem := range val {
			cp[k] = deepCloneAny(elem)
		}
		return cp
	case []any:
		cp := make([]any, len(val))
		for i, elem := range val {
			cp[i] = deepCloneAny(elem)
		}
		return cp
	default:
		return val
	}
}

type stringLeafRef struct {
	dotPath string
	setFn   func(string)
}

func collectStringLeaves(node any, prefix string, out *[]stringLeafRef) {
	switch val := node.(type) {
	case map[string]any:
		for _, k := range sortedMapKeys(val) {
			elem := val[k]
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			if _, isStr := elem.(string); isStr {
				key := k
				m := val
				*out = append(*out, stringLeafRef{
					dotPath: p,
					setFn: func(s string) {
						m[key] = s
					},
				})
			} else {
				collectStringLeaves(elem, p, out)
			}
		}
	case []any:
		for idx, elem := range val {
			p := prefix + "[]"
			if _, isStr := elem.(string); isStr {
				i := idx
				sl := val
				*out = append(*out, stringLeafRef{
					dotPath: p,
					setFn: func(s string) {
						sl[i] = s
					},
				})
			} else {
				collectStringLeaves(elem, p, out)
			}
		}
	}
}

func collectScalarLeaves(node any, prefix string, out *[]stringLeafRef) {
	switch val := node.(type) {
	case map[string]any:
		for _, k := range sortedMapKeys(val) {
			elem := val[k]
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			switch elem.(type) {
			case map[string]any, []any, nil:
				collectScalarLeaves(elem, p, out)
			default:
				key := k
				m := val
				*out = append(*out, stringLeafRef{
					dotPath: p,
					setFn: func(s string) {
						m[key] = s
					},
				})
			}
		}
	case []any:
		for idx, elem := range val {
			p := prefix + "[]"
			switch elem.(type) {
			case map[string]any, []any, nil:
				collectScalarLeaves(elem, p, out)
			default:
				i := idx
				sl := val
				*out = append(*out, stringLeafRef{
					dotPath: p,
					setFn: func(s string) {
						sl[i] = s
					},
				})
			}
		}
	}
}

// synthesizeJSONBodyTemplate clones sample, injects "{{PAYLOAD}}" into the highest-priority
// string leaf (preferring required non-discriminator fields, falling back to scalar leaves
// when no string leaf exists), and returns compact single-line JSON.
func synthesizeJSONBodyTemplate(sample any, requiredPaths []string, discriminatorLeaf string) string {
	if sample == nil {
		return ""
	}
	cloned := deepCloneAny(sample)
	var leaves []stringLeafRef
	collectStringLeaves(cloned, "", &leaves)
	if len(leaves) == 0 {
		collectScalarLeaves(cloned, "", &leaves)
	}

	reqLookup := make(map[string]bool, len(requiredPaths))
	for _, r := range requiredPaths {
		reqLookup[r] = true
	}

	var chosen *stringLeafRef
	// Priority 1: required string leaf that is not the discriminator property
	for i := range leaves {
		if reqLookup[leaves[i].dotPath] && (discriminatorLeaf == "" || leaves[i].dotPath != discriminatorLeaf) {
			chosen = &leaves[i]
			break
		}
	}
	// Priority 2: any string leaf that is not the discriminator property
	if chosen == nil {
		for i := range leaves {
			if discriminatorLeaf == "" || leaves[i].dotPath != discriminatorLeaf {
				chosen = &leaves[i]
				break
			}
		}
	}
	// Priority 3: fallback to first string leaf even if discriminator
	if chosen == nil && len(leaves) > 0 {
		chosen = &leaves[0]
	}
	if chosen != nil {
		chosen.setFn("{{PAYLOAD}}")
	}

	raw, err := json.Marshal(cloned)
	if err != nil {
		return ""
	}
	return string(raw)
}

func synthesizeFormBodyTemplate(fields []string, required []string, sample any) string {
	ordered := make([]string, 0, len(fields))
	seen := make(map[string]bool, len(fields))
	for _, r := range required {
		if !seen[r] {
			seen[r] = true
			ordered = append(ordered, r)
		}
	}
	for _, f := range fields {
		if !seen[f] {
			seen[f] = true
			ordered = append(ordered, f)
		}
	}
	if len(ordered) == 0 {
		return ""
	}
	sampleMap, _ := sample.(map[string]any)
	parts := make([]string, 0, len(ordered))
	for idx, key := range ordered {
		if idx == 0 {
			parts = append(parts, url.QueryEscape(key)+"={{PAYLOAD}}")
			continue
		}
		valStr := "canary"
		if sampleMap != nil {
			if sv, ok := sampleMap[key]; ok && sv != nil {
				valStr = fmt.Sprintf("%v", sv)
			}
		}
		parts = append(parts, url.QueryEscape(key)+"="+url.QueryEscape(valStr))
	}
	return strings.Join(parts, "&")
}

func extractPolymorphicVariants(doc map[string]any, schema map[string]any, visited map[string]bool, depth int) []PolymorphicVariantSpec {
	if schema == nil || depth > maxSchemaDepth {
		return nil
	}
	resolved, _, nextVisited, cyclic := resolveOpenAPIRef(doc, schema, visited, depth)
	if cyclic || resolved == nil {
		return nil
	}

	// Synthesize shared base object properties from direct properties + non-polymorphic allOf entries
	baseObj := make(map[string]any)
	if props, ok := resolved["properties"].(map[string]any); ok {
		for _, k := range sortedMapKeys(props) {
			if pMap, ok := props[k].(map[string]any); ok {
				baseObj[k] = synthesizeSchemaSample(doc, pMap, nextVisited, depth+1)
			}
		}
	}
	var allOfPolySub map[string]any
	if allOf, ok := resolved["allOf"].([]any); ok {
		for _, sub := range allOf {
			subMap, ok := sub.(map[string]any)
			if !ok {
				continue
			}
			subRes, _, subVis, subCyc := resolveOpenAPIRef(doc, subMap, nextVisited, depth+1)
			if subCyc || subRes == nil {
				continue
			}
			if _, hasOne := subRes["oneOf"].([]any); hasOne {
				allOfPolySub = subRes
				continue
			}
			if _, hasAny := subRes["anyOf"].([]any); hasAny {
				allOfPolySub = subRes
				continue
			}
			if obj, ok := synthesizeSchemaSample(doc, subRes, subVis, depth+1).(map[string]any); ok {
				baseObj = deepMergeObjectMaps(baseObj, obj)
			}
		}
	}

	var variants []PolymorphicVariantSpec
	expandCombinator := func(hostSchema map[string]any, comb string, propWrapper string) {
		branches, ok := hostSchema[comb].([]any)
		if !ok {
			return
		}
		for idx, rawBranch := range branches {
			branchMap, ok := rawBranch.(map[string]any)
			if !ok || isNullSchema(doc, branchMap, nextVisited, depth+1) {
				continue
			}
			branchRes, refName, branchVis, branchCyc := resolveOpenAPIRef(doc, branchMap, nextVisited, depth+1)
			if branchCyc || branchRes == nil {
				continue
			}
			vName := refName
			if vName == "" {
				if title, ok := branchRes["title"].(string); ok && strings.TrimSpace(title) != "" {
					vName = strings.TrimSpace(title)
				} else {
					vName = fmt.Sprintf("variant_%d", idx+1)
				}
			}
			if propWrapper != "" {
				vName = propWrapper + ":" + vName
			}

			branchSample := synthesizeSchemaSample(doc, branchRes, branchVis, depth+1)
			discKey, discVal := discriminatorValueForBranch(hostSchema, branchMap, refName)

			var fullSample any
			if propWrapper != "" {
				wrapped := deepCloneAny(baseObj).(map[string]any)
				if bObj, ok := branchSample.(map[string]any); ok && discKey != "" {
					bObj[discKey] = discVal
				}
				wrapped[propWrapper] = branchSample
				fullSample = wrapped
			} else if bObj, ok := branchSample.(map[string]any); ok {
				merged := deepCloneAny(baseObj).(map[string]any)
				merged = deepMergeObjectMaps(merged, bObj)
				if discKey != "" {
					merged[discKey] = discVal
				}
				fullSample = merged
			} else {
				fullSample = branchSample
			}

			var branchAcc fieldAccumulator
			collectSchemaFields(doc, branchRes, propWrapper, true, branchVis, depth+1, &branchAcc)
			sort.Strings(branchAcc.required)

			discLabel := ""
			discLeafPath := ""
			if discKey != "" {
				discLabel = discKey + "=" + discVal
				if propWrapper != "" {
					discLeafPath = propWrapper + "." + discKey
				} else {
					discLeafPath = discKey
				}
			}

			variants = append(variants, PolymorphicVariantSpec{
				Name:           vName,
				Combinator:     comb,
				Discriminator:  discLabel,
				RequiredFields: branchAcc.required,
				SamplePayload:  fullSample,
				BodyTemplate:   synthesizeJSONBodyTemplate(fullSample, branchAcc.required, discLeafPath),
			})
		}
	}

	// Root oneOf / anyOf
	expandCombinator(resolved, "oneOf", "")
	expandCombinator(resolved, "anyOf", "")

	// Polymorphic branch embedded inside allOf
	if len(variants) == 0 && allOfPolySub != nil {
		expandCombinator(allOfPolySub, "oneOf", "")
		expandCombinator(allOfPolySub, "anyOf", "")
	}

	// Nested property-level oneOf / anyOf (e.g. {"payment": {"oneOf": [...]}})
	if len(variants) == 0 {
		if props, ok := resolved["properties"].(map[string]any); ok {
			for _, propName := range sortedMapKeys(props) {
				propMap, ok := props[propName].(map[string]any)
				if !ok {
					continue
				}
				propRes, _, _, propCyc := resolveOpenAPIRef(doc, propMap, nextVisited, depth+1)
				if propCyc || propRes == nil {
					continue
				}
				if _, ok := propRes["oneOf"].([]any); ok {
					expandCombinator(propRes, "oneOf", propName)
				}
				if _, ok := propRes["anyOf"].([]any); ok {
					expandCombinator(propRes, "anyOf", propName)
				}
			}
		}
	}

	return variants
}

func extractMultipartFields(doc map[string]any, mediaObj map[string]any, schema map[string]any) ([]MultipartFieldSpec, []string, []string, string, string) {
	resolved, _, visited, cyclic := resolveOpenAPIRef(doc, schema, nil, 0)
	if cyclic || resolved == nil {
		return nil, nil, nil, "", ""
	}

	// Merge properties and required sets across schema + allOf
	props := make(map[string]any)
	reqSet := extractRequiredSet(resolved)
	if directProps, ok := resolved["properties"].(map[string]any); ok {
		for k, v := range directProps {
			props[k] = v
		}
	}
	if allOf, ok := resolved["allOf"].([]any); ok {
		for _, sub := range allOf {
			if subMap, ok := sub.(map[string]any); ok {
				subRes, _, _, subCyc := resolveOpenAPIRef(doc, subMap, visited, 1)
				if subCyc || subRes == nil {
					continue
				}
				for rk := range extractRequiredSet(subRes) {
					reqSet[rk] = true
				}
				if sp, ok := subRes["properties"].(map[string]any); ok {
					for k, v := range sp {
						props[k] = v
					}
				}
			}
		}
	}

	encodingMap, _ := mediaObj["encoding"].(map[string]any)

	var fields []MultipartFieldSpec
	var bodyFields []string
	var requiredFields []string

	for _, name := range sortedMapKeys(props) {
		bodyFields = appendUniqueString(bodyFields, name)
		isReq := reqSet[name]
		if isReq {
			requiredFields = appendUniqueString(requiredFields, name)
		}

		var propRes map[string]any
		if pm, ok := props[name].(map[string]any); ok {
			propRes, _, _, _ = resolveOpenAPIRef(doc, pm, visited, 1)
		}
		pType := schemaPrimaryType(propRes)
		if pType == "" {
			pType = "string"
		}
		pFormat, _ := propRes["format"].(string)
		pFormat = strings.ToLower(strings.TrimSpace(pFormat))

		isFile := pType == "file" || pFormat == "binary" || pFormat == "byte"
		if !isFile && propRes != nil {
			if _, hasCMT := propRes["contentMediaType"]; hasCMT {
				isFile = true
			}
			if pType == "array" {
				if itemsMap, ok := propRes["items"].(map[string]any); ok {
					itemRes, _, _, _ := resolveOpenAPIRef(doc, itemsMap, visited, 2)
					if itemRes != nil {
						if f, _ := itemRes["format"].(string); strings.EqualFold(f, "binary") || strings.EqualFold(f, "byte") {
							isFile = true
						}
					}
				}
			}
		}

		partCT := ""
		if encodingMap != nil {
			if encObj, ok := encodingMap[name].(map[string]any); ok {
				if ct, ok := encObj["contentType"].(string); ok {
					partCT = strings.TrimSpace(ct)
				}
			}
		}

		var sampleVal string
		var filename string
		switch {
		case isFile:
			filename = name + ".txt"
			if strings.Contains(strings.ToLower(partCT), "pdf") || strings.Contains(strings.ToLower(name), "pdf") {
				filename = name + ".pdf"
			} else if strings.Contains(strings.ToLower(partCT), "png") {
				filename = name + ".png"
			} else if strings.Contains(strings.ToLower(partCT), "jpeg") || strings.Contains(strings.ToLower(partCT), "jpg") {
				filename = name + ".jpg"
			}
			if partCT == "" {
				partCT = "application/octet-stream"
			}
			sampleVal = "rric00-canary-upload-payload"
		case pType == "object" || pType == "array":
			if partCT == "" {
				partCT = "application/json"
			}
			objSample := synthesizeSchemaSample(doc, propRes, visited, 1)
			if raw, err := json.Marshal(objSample); err == nil {
				sampleVal = string(raw)
			} else {
				sampleVal = "{}"
			}
		default:
			if partCT == "" {
				partCT = "text/plain"
			}
			sampleVal = fmt.Sprintf("%v", synthesizeScalarSample(propRes, pType))
		}

		fields = append(fields, MultipartFieldSpec{
			Name:        name,
			Type:        pType,
			Format:      pFormat,
			Required:    isReq,
			IsFile:      isFile,
			Filename:    filename,
			ContentType: partCT,
			SampleValue: sampleVal,
		})
	}

	boundary := defaultMultipartBound
	sampleBody := buildMultipartSampleBody(fields, boundary)
	return fields, bodyFields, requiredFields, boundary, sampleBody
}

func buildMultipartSampleBody(fields []MultipartFieldSpec, boundary string) string {
	if len(fields) == 0 {
		return ""
	}
	var b strings.Builder
	for _, f := range fields {
		b.WriteString("--")
		b.WriteString(boundary)
		b.WriteString("\r\n")
		if f.IsFile {
			fn := f.Filename
			if fn == "" {
				fn = f.Name + ".bin"
			}
			b.WriteString(fmt.Sprintf("Content-Disposition: form-data; name=%q; filename=%q\r\n", f.Name, fn))
			ct := f.ContentType
			if ct == "" {
				ct = "application/octet-stream"
			}
			b.WriteString(fmt.Sprintf("Content-Type: %s\r\n\r\n", ct))
			b.WriteString(f.SampleValue)
			b.WriteString("\r\n")
		} else {
			b.WriteString(fmt.Sprintf("Content-Disposition: form-data; name=%q\r\n", f.Name))
			if f.ContentType != "" && f.ContentType != "text/plain" {
				b.WriteString(fmt.Sprintf("Content-Type: %s\r\n", f.ContentType))
			}
			b.WriteString("\r\n")
			b.WriteString(f.SampleValue)
			b.WriteString("\r\n")
		}
	}
	b.WriteString("--")
	b.WriteString(boundary)
	b.WriteString("--\r\n")
	return b.String()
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
	// Prefer explicit media-level example when provided and non-nil
	if mediaObj != nil {
		if ex, ok := mediaObj["example"]; ok && ex != nil {
			sample = ex
		}
	}
	res.SamplePayload = sample

	if strings.Contains(lowCT, "form-urlencoded") {
		res.BodyTemplate = synthesizeFormBodyTemplate(res.BodyFields, res.RequiredBodyFields, sample)
	} else {
		discLeaf := ""
		if len(variants) > 0 && variants[0].Discriminator != "" {
			if k, _, ok := strings.Cut(variants[0].Discriminator, "="); ok {
				if pfx, _, hasWrap := strings.Cut(variants[0].Name, ":"); hasWrap {
					discLeaf = pfx + "." + k
				} else {
					discLeaf = k
				}
			}
		}
		res.BodyTemplate = synthesizeJSONBodyTemplate(sample, res.RequiredBodyFields, discLeaf)
	}
}
