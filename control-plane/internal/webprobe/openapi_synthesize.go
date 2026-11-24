package webprobe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

func marshalJSONCompactNoEscapeHTML(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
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
	if c, ok := schema["const"]; ok && c != nil {
		return c
	}
	if ex, ok := schema["example"]; ok && ex != nil {
		return ex
	}
	if exList, ok := schema["examples"].([]any); ok {
		for _, ex := range exList {
			if ex != nil {
				return ex
			}
		}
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
		if minV, ok := schemaNumber(schema["minimum"]); ok {
			return int64(minV)
		}
		return int64(1)
	case "number":
		if minV, ok := schemaNumber(schema["minimum"]); ok {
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

func schemaNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	default:
		return 0, false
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

	// 2. Synthesize direct properties (deep-merging nested objects onto allOf compositions)
	if props, ok := resolved["properties"].(map[string]any); ok && len(props) > 0 {
		for _, k := range sortedMapKeys(props) {
			var synthesized any = "canary"
			if pMap, ok := props[k].(map[string]any); ok {
				synthesized = synthesizeSchemaSample(doc, pMap, nextVisited, depth+1)
			}
			if existingObj, ok1 := mergedObj[k].(map[string]any); ok1 {
				if incomingObj, ok2 := synthesized.(map[string]any); ok2 {
					mergedObj[k] = deepMergeObjectMaps(existingObj, incomingObj)
					continue
				}
			}
			mergedObj[k] = synthesized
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
// string leaf (preferring required unconstrained non-discriminator fields, falling back to
// constrained/discriminator or scalar leaves when necessary), and returns compact single-line JSON.
func synthesizeJSONBodyTemplate(
	sample any,
	requiredPaths []string,
	discriminatorLeaves map[string]bool,
	constrainedLeaves map[string]bool,
) string {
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

	isDisc := func(path string) bool { return discriminatorLeaves != nil && discriminatorLeaves[path] }
	isConstrained := func(path string) bool { return constrainedLeaves != nil && constrainedLeaves[path] }

	var chosen *stringLeafRef
	// Priority 1: required free-form leaf (not discriminator and not const/enum)
	for i := range leaves {
		p := leaves[i].dotPath
		if reqLookup[p] && !isDisc(p) && !isConstrained(p) {
			chosen = &leaves[i]
			break
		}
	}
	// Priority 2: any free-form leaf (not discriminator and not const/enum)
	if chosen == nil {
		for i := range leaves {
			p := leaves[i].dotPath
			if !isDisc(p) && !isConstrained(p) {
				chosen = &leaves[i]
				break
			}
		}
	}
	// Priority 3: required non-discriminator leaf (even if constrained)
	if chosen == nil {
		for i := range leaves {
			p := leaves[i].dotPath
			if reqLookup[p] && !isDisc(p) {
				chosen = &leaves[i]
				break
			}
		}
	}
	// Priority 4: any non-discriminator leaf
	if chosen == nil {
		for i := range leaves {
			if !isDisc(leaves[i].dotPath) {
				chosen = &leaves[i]
				break
			}
		}
	}
	// Priority 5: fallback to first leaf
	if chosen == nil && len(leaves) > 0 {
		chosen = &leaves[0]
	}
	if chosen != nil {
		chosen.setFn("{{PAYLOAD}}")
	}

	raw, err := marshalJSONCompactNoEscapeHTML(cloned)
	if err != nil {
		return ""
	}
	return raw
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

func setNestedMapPath(root map[string]any, dotPath string, val any) {
	parts := strings.Split(dotPath, ".")
	if len(parts) == 0 {
		return
	}
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		next, ok := cur[seg].(map[string]any)
		if !ok || next == nil {
			next = make(map[string]any)
			cur[seg] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = val
}

func collectMergedObjectProperties(doc map[string]any, resolved map[string]any, visited map[string]bool, depth int) map[string]any {
	out := make(map[string]any)
	if resolved == nil || depth > maxSchemaDepth {
		return out
	}
	if allOf, ok := resolved["allOf"].([]any); ok {
		for _, sub := range allOf {
			subMap, ok := sub.(map[string]any)
			if !ok {
				continue
			}
			subRes, _, subVis, subCyc := resolveOpenAPIRef(doc, subMap, visited, depth+1)
			if subCyc || subRes == nil {
				continue
			}
			for k, v := range collectMergedObjectProperties(doc, subRes, subVis, depth+1) {
				out[k] = v
			}
		}
	}
	if props, ok := resolved["properties"].(map[string]any); ok {
		for k, v := range props {
			out[k] = v
		}
	}
	return out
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
	var allOfPolySubs []map[string]any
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
			oneB, hasOne := subRes["oneOf"].([]any)
			anyB, hasAny := subRes["anyOf"].([]any)
			if (hasOne && len(nonNullCombinatorBranches(doc, oneB, subVis, depth+1)) >= 2) ||
				(hasAny && len(nonNullCombinatorBranches(doc, anyB, subVis, depth+1)) >= 2) {
				allOfPolySubs = append(allOfPolySubs, subRes)
				continue
			}
			if obj, ok := synthesizeSchemaSample(doc, subRes, subVis, depth+1).(map[string]any); ok {
				baseObj = deepMergeObjectMaps(baseObj, obj)
			}
		}
	}
	if props, ok := resolved["properties"].(map[string]any); ok {
		for _, k := range sortedMapKeys(props) {
			if pMap, ok := props[k].(map[string]any); ok {
				synth := synthesizeSchemaSample(doc, pMap, nextVisited, depth+1)
				if existing, ok1 := baseObj[k].(map[string]any); ok1 {
					if incoming, ok2 := synth.(map[string]any); ok2 {
						baseObj[k] = deepMergeObjectMaps(existing, incoming)
						continue
					}
				}
				baseObj[k] = synth
			}
		}
	}

	var variants []PolymorphicVariantSpec
	expandCombinator := func(hostSchema map[string]any, comb string, propWrapper string) {
		branches, ok := hostSchema[comb].([]any)
		if !ok {
			return
		}
		nnBranches := nonNullCombinatorBranches(doc, branches, nextVisited, depth)
		if len(nnBranches) < 2 {
			return
		}
		for idx, branchMap := range nnBranches {
			if len(variants) >= maxPolymorphicVariants {
				return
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
				wrapped, ok := deepCloneAny(baseObj).(map[string]any)
				if !ok {
					wrapped = make(map[string]any)
				}
				if bObj, ok := branchSample.(map[string]any); ok && discKey != "" {
					bObj[discKey] = discVal
				}
				setNestedMapPath(wrapped, propWrapper, branchSample)
				fullSample = wrapped
			} else if bObj, ok := branchSample.(map[string]any); ok {
				merged, ok := deepCloneAny(baseObj).(map[string]any)
				if !ok {
					merged = make(map[string]any)
				}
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
			var discLeaves map[string]bool
			if discKey != "" {
				discLabel = discKey + "=" + discVal
				discLeaves = make(map[string]bool, 1)
				if propWrapper != "" {
					discLeaves[propWrapper+"."+discKey] = true
				} else {
					discLeaves[discKey] = true
				}
			}
			constrainedLeaves := make(map[string]bool, len(branchAcc.constrained))
			for _, c := range branchAcc.constrained {
				constrainedLeaves[c] = true
			}

			variants = append(variants, PolymorphicVariantSpec{
				Name:           vName,
				Combinator:     comb,
				Discriminator:  discLabel,
				RequiredFields: branchAcc.required,
				SamplePayload:  fullSample,
				BodyTemplate:   synthesizeJSONBodyTemplate(fullSample, branchAcc.required, discLeaves, constrainedLeaves),
			})
		}
	}

	// Root oneOf / anyOf
	expandCombinator(resolved, "oneOf", "")
	expandCombinator(resolved, "anyOf", "")

	// Polymorphic branches embedded inside allOf
	if len(variants) == 0 && len(allOfPolySubs) > 0 {
		for _, polySub := range allOfPolySubs {
			expandCombinator(polySub, "oneOf", "")
			expandCombinator(polySub, "anyOf", "")
		}
	}

	// Nested property-level oneOf / anyOf (including properties composed via allOf and multi-level objects up to depth 3)
	if len(variants) == 0 {
		var walkNested func(propsMap map[string]any, prefix string, vis map[string]bool, nestedDepth int)
		walkNested = func(propsMap map[string]any, prefix string, vis map[string]bool, nestedDepth int) {
			if nestedDepth > 3 || len(variants) >= maxPolymorphicVariants {
				return
			}
			for _, propName := range sortedMapKeys(propsMap) {
				if len(variants) >= maxPolymorphicVariants {
					return
				}
				propMap, ok := propsMap[propName].(map[string]any)
				if !ok {
					continue
				}
				propRes, _, propVis, propCyc := resolveOpenAPIRef(doc, propMap, vis, depth+nestedDepth)
				if propCyc || propRes == nil {
					continue
				}
				propPath := propName
				if prefix != "" {
					propPath = prefix + "." + propName
				}
				before := len(variants)
				expandCombinator(propRes, "oneOf", propPath)
				expandCombinator(propRes, "anyOf", propPath)
				if len(variants) > before {
					continue
				}
				subProps := collectMergedObjectProperties(doc, propRes, propVis, depth+nestedDepth)
				if len(subProps) > 0 {
					walkNested(subProps, propPath, propVis, nestedDepth+1)
				}
			}
		}
		mergedProps := collectMergedObjectProperties(doc, resolved, nextVisited, depth)
		walkNested(mergedProps, "", nextVisited, 1)
	}

	return variants
}
