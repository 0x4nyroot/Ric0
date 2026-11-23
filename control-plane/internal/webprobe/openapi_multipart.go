package webprobe

import (
	"fmt"
	"strings"
)

func extractMultipartFields(doc map[string]any, mediaObj map[string]any, schema map[string]any) ([]MultipartFieldSpec, []string, []string, string, string) {
	resolved, _, visited, cyclic := resolveOpenAPIRef(doc, schema, nil, 0)
	if cyclic || resolved == nil {
		return nil, nil, nil, "", ""
	}

	// Merge properties and required sets recursively across schema + allOf + oneOf/anyOf
	props := make(map[string]any)
	reqSet := extractRequiredSet(resolved)
	var mergePropsAndReq func(sub map[string]any, vis map[string]bool, d int)
	mergePropsAndReq = func(sub map[string]any, vis map[string]bool, d int) {
		if sub == nil || d > maxSchemaDepth {
			return
		}
		subRes, _, subVis, subCyc := resolveOpenAPIRef(doc, sub, vis, d)
		if subCyc || subRes == nil {
			return
		}
		for rk := range extractRequiredSet(subRes) {
			reqSet[rk] = true
		}
		if sp, ok := subRes["properties"].(map[string]any); ok {
			for k, v := range sp {
				if _, exists := props[k]; !exists {
					props[k] = v
				}
			}
		}
		if nestedAll, ok := subRes["allOf"].([]any); ok {
			for _, na := range nestedAll {
				if naMap, ok := na.(map[string]any); ok {
					mergePropsAndReq(naMap, subVis, d+1)
				}
			}
		}
		for _, comb := range []string{"oneOf", "anyOf"} {
			if branches, ok := subRes[comb].([]any); ok {
				for _, bMap := range nonNullCombinatorBranches(doc, branches, subVis, d+1) {
					mergePropsAndReq(bMap, subVis, d+1)
				}
			}
		}
	}
	if directProps, ok := resolved["properties"].(map[string]any); ok {
		for k, v := range directProps {
			props[k] = v
		}
	}
	if allOf, ok := resolved["allOf"].([]any); ok {
		for _, sub := range allOf {
			if subMap, ok := sub.(map[string]any); ok {
				mergePropsAndReq(subMap, visited, 1)
			}
		}
	}
	for _, comb := range []string{"oneOf", "anyOf"} {
		if branches, ok := resolved[comb].([]any); ok {
			for _, subMap := range nonNullCombinatorBranches(doc, branches, visited, 1) {
				mergePropsAndReq(subMap, visited, 1)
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
		propVis := visited
		if pm, ok := props[name].(map[string]any); ok {
			propRes, _, propVis, _ = resolveOpenAPIRef(doc, pm, visited, 1)
			propRes, propVis = unwrapNullableSchema(doc, propRes, propVis, 1)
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
			if enc, ok := propRes["contentEncoding"].(string); ok && strings.TrimSpace(enc) != "" {
				isFile = true
			}
			if pType == "array" {
				if itemsMap, ok := propRes["items"].(map[string]any); ok {
					itemRes, _, _, _ := resolveOpenAPIRef(doc, itemsMap, propVis, 2)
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
					trimmedCT := strings.TrimSpace(ct)
					if !HasCRLFOrCtrl(trimmedCT) {
						partCT = trimmedCT
					}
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
			objSample := synthesizeSchemaSample(doc, propRes, propVis, 1)
			if raw, err := marshalJSONCompactNoEscapeHTML(objSample); err == nil {
				sampleVal = raw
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

func sanitizeMIMEHeaderValue(v, fallback string) string {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || HasCRLFOrCtrl(trimmed) {
		return fallback
	}
	return trimmed
}

func buildMultipartSampleBody(fields []MultipartFieldSpec, boundary string) string {
	if len(fields) == 0 {
		return ""
	}
	safeBound := sanitizeMIMEHeaderValue(boundary, defaultMultipartBound)
	var b strings.Builder
	for _, f := range fields {
		b.WriteString("--")
		b.WriteString(safeBound)
		b.WriteString("\r\n")
		if f.IsFile {
			fn := sanitizeMIMEHeaderValue(f.Filename, f.Name+".bin")
			b.WriteString(fmt.Sprintf("Content-Disposition: form-data; name=%q; filename=%q\r\n", f.Name, fn))
			ct := sanitizeMIMEHeaderValue(f.ContentType, "application/octet-stream")
			b.WriteString(fmt.Sprintf("Content-Type: %s\r\n\r\n", ct))
			b.WriteString(f.SampleValue)
			b.WriteString("\r\n")
		} else {
			b.WriteString(fmt.Sprintf("Content-Disposition: form-data; name=%q\r\n", f.Name))
			ct := sanitizeMIMEHeaderValue(f.ContentType, "")
			if ct != "" && ct != "text/plain" {
				b.WriteString(fmt.Sprintf("Content-Type: %s\r\n", ct))
			}
			b.WriteString("\r\n")
			b.WriteString(f.SampleValue)
			b.WriteString("\r\n")
		}
	}
	b.WriteString("--")
	b.WriteString(safeBound)
	b.WriteString("--\r\n")
	return b.String()
}
