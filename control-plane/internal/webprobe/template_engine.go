package webprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

//go:embed templates/http/*.yaml
var embeddedHTTPTemplatesFS embed.FS

// TemplateInfo carries metadata for a YAML HTTP vulnerability template.
type TemplateInfo struct {
	Name        string   `yaml:"name" json:"name"`
	Author      string   `yaml:"author,omitempty" json:"author,omitempty"`
	Severity    string   `yaml:"severity" json:"severity"` // critical, high, medium, low, info
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
	CWE         string   `yaml:"cwe,omitempty" json:"cwe,omitempty"`
	OWASPRef    string   `yaml:"owasp_ref,omitempty" json:"owasp_ref,omitempty"`
	Tags        []string `yaml:"tags,omitempty" json:"tags,omitempty"`
	Remediation string   `yaml:"remediation,omitempty" json:"remediation,omitempty"`
}

// UnmarshalYAML normalizes Nuclei-style scalar or sequence fields (e.g. comma-separated tags, metadata.tags, classification.cwe-id).
func (t *TemplateInfo) UnmarshalYAML(value *yaml.Node) error {
	var raw struct {
		Name           string    `yaml:"name"`
		Author         yaml.Node `yaml:"author"`
		Severity       string    `yaml:"severity"`
		Description    string    `yaml:"description"`
		CWE            yaml.Node `yaml:"cwe"`
		OWASPRef       string    `yaml:"owasp_ref"`
		Tags           yaml.Node `yaml:"tags"`
		Remediation    string    `yaml:"remediation"`
		Metadata       struct {
			Tags yaml.Node `yaml:"tags"`
		} `yaml:"metadata"`
		Classification struct {
			CWEID yaml.Node `yaml:"cwe-id"`
		} `yaml:"classification"`
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	t.Name = raw.Name
	t.Severity = raw.Severity
	t.Description = raw.Description
	t.OWASPRef = raw.OWASPRef
	t.Remediation = raw.Remediation

	if authors, err := decodeFlexibleStringList(&raw.Author, false); err != nil {
		return err
	} else if len(authors) > 0 {
		t.Author = strings.Join(authors, ", ")
	}

	tags, err := decodeFlexibleStringList(&raw.Tags, true)
	if err != nil {
		return err
	}
	if len(tags) == 0 {
		if metaTags, mErr := decodeFlexibleStringList(&raw.Metadata.Tags, true); mErr == nil {
			tags = metaTags
		}
	}
	t.Tags = tags

	if cwes, err := decodeFlexibleStringList(&raw.CWE, true); err != nil {
		return err
	} else if len(cwes) > 0 {
		t.CWE = cwes[0]
	} else if clsCWEs, cErr := decodeFlexibleStringList(&raw.Classification.CWEID, true); cErr == nil && len(clsCWEs) > 0 {
		t.CWE = clsCWEs[0]
	}
	return nil
}

// TemplateMatcher evaluates whether an HTTP response satisfies a vulnerability condition.
type TemplateMatcher struct {
	Type            string   `yaml:"type" json:"type"` // status, word, regex, dsl, oast_callback
	Part            string   `yaml:"part,omitempty" json:"part,omitempty"` // body, header, all (default body)
	Words           []string `yaml:"words,omitempty" json:"words,omitempty"`
	Regex           []string `yaml:"regex,omitempty" json:"regex,omitempty"`
	Status          []int    `yaml:"status,omitempty" json:"status,omitempty"`
	DSL             []string `yaml:"dsl,omitempty" json:"dsl,omitempty"`
	Condition       string   `yaml:"condition,omitempty" json:"condition,omitempty"` // or (default), and
	CaseInsensitive bool     `yaml:"case-insensitive,omitempty" json:"case_insensitive,omitempty"`
	Negative        bool     `yaml:"negative,omitempty" json:"negative,omitempty"`
	Internal        bool     `yaml:"internal,omitempty" json:"internal,omitempty"`
}

// UnmarshalYAML accepts scalar strings or sequences for matcher list fields.
func (m *TemplateMatcher) UnmarshalYAML(value *yaml.Node) error {
	var raw struct {
		Type            string    `yaml:"type"`
		Part            yaml.Node `yaml:"part"`
		Words           yaml.Node `yaml:"words"`
		Regex           yaml.Node `yaml:"regex"`
		Status          yaml.Node `yaml:"status"`
		DSL             yaml.Node `yaml:"dsl"`
		Condition       string    `yaml:"condition"`
		CaseInsensitive bool      `yaml:"case-insensitive"`
		Negative        bool      `yaml:"negative"`
		Internal        bool      `yaml:"internal"`
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	m.Type = raw.Type
	m.Condition = raw.Condition
	m.CaseInsensitive = raw.CaseInsensitive
	m.Negative = raw.Negative
	m.Internal = raw.Internal

	if parts, err := decodeFlexibleStringList(&raw.Part, false); err != nil {
		return err
	} else if len(parts) > 0 {
		m.Part = parts[0]
	}
	var err error
	if m.Words, err = decodeFlexibleStringList(&raw.Words, false); err != nil {
		return err
	}
	if m.Regex, err = decodeFlexibleStringList(&raw.Regex, false); err != nil {
		return err
	}
	if m.DSL, err = decodeFlexibleStringList(&raw.DSL, false); err != nil {
		return err
	}
	if raw.Status.Kind == yaml.SequenceNode {
		if err := raw.Status.Decode(&m.Status); err != nil {
			return err
		}
	} else if raw.Status.Kind == yaml.ScalarNode && raw.Status.Tag != "!!null" && strings.TrimSpace(raw.Status.Value) != "" {
		var code int
		if err := raw.Status.Decode(&code); err != nil {
			return err
		}
		m.Status = []int{code}
	}
	return nil
}

// TemplateExtractor pulls dynamic values from responses into per-workflow template variables.
type TemplateExtractor struct {
	Name      string   `yaml:"name" json:"name"`
	Type      string   `yaml:"type" json:"type"` // regex, json, kval
	Part      string   `yaml:"part,omitempty" json:"part,omitempty"`
	Regex     string   `yaml:"regex,omitempty" json:"regex,omitempty"`
	Regexes   []string `yaml:"-" json:"-"`
	Group     int      `yaml:"group,omitempty" json:"group,omitempty"`
	JSON      string   `yaml:"json,omitempty" json:"json,omitempty"`
	JSONPaths []string `yaml:"-" json:"-"`
	KVal      string   `yaml:"kval,omitempty" json:"kval,omitempty"`
	KValKeys  []string `yaml:"-" json:"-"`
	Internal  bool     `yaml:"internal,omitempty" json:"internal,omitempty"`
}

// UnmarshalYAML allows regex/json/kval/part to be either a scalar string or a YAML sequence (Nuclei style).
func (e *TemplateExtractor) UnmarshalYAML(value *yaml.Node) error {
	var raw struct {
		Name     string    `yaml:"name"`
		Type     string    `yaml:"type"`
		Part     yaml.Node `yaml:"part"`
		Regex    yaml.Node `yaml:"regex"`
		Group    int       `yaml:"group"`
		JSON     yaml.Node `yaml:"json"`
		KVal     yaml.Node `yaml:"kval"`
		Internal bool      `yaml:"internal"`
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	e.Name = raw.Name
	e.Type = raw.Type
	e.Group = raw.Group
	e.Internal = raw.Internal

	if parts, err := decodeFlexibleStringList(&raw.Part, false); err != nil {
		return err
	} else if len(parts) > 0 {
		e.Part = parts[0]
	}
	var err error
	if e.Regexes, err = decodeFlexibleStringList(&raw.Regex, false); err != nil {
		return err
	} else if len(e.Regexes) > 0 {
		e.Regex = e.Regexes[0]
	}
	if e.JSONPaths, err = decodeFlexibleStringList(&raw.JSON, false); err != nil {
		return err
	} else if len(e.JSONPaths) > 0 {
		e.JSON = e.JSONPaths[0]
	}
	if e.KValKeys, err = decodeFlexibleStringList(&raw.KVal, false); err != nil {
		return err
	} else if len(e.KValKeys) > 0 {
		e.KVal = e.KValKeys[0]
	}
	return nil
}

// TemplateRequestStep defines one HTTP exchange inside a YAML template.
type TemplateRequestStep struct {
	Method           string              `yaml:"method,omitempty" json:"method,omitempty"`
	Path             []string            `yaml:"path,omitempty" json:"path,omitempty"`
	Headers          map[string]string   `yaml:"headers,omitempty" json:"headers,omitempty"`
	Body             string              `yaml:"body,omitempty" json:"body,omitempty"`
	Raw              []string            `yaml:"raw,omitempty" json:"raw,omitempty"`
	CookieReuse      bool                `yaml:"cookie-reuse,omitempty" json:"cookie_reuse,omitempty"`
	Payloads         map[string][]string `yaml:"payloads,omitempty" json:"payloads,omitempty"`
	Attack           string              `yaml:"attack,omitempty" json:"attack,omitempty"` // batteringram, pitchfork, clusterbomb
	Redirects        bool                `yaml:"redirects,omitempty" json:"redirects,omitempty"`
	MaxRedirects     int                 `yaml:"max-redirects,omitempty" json:"max_redirects,omitempty"`
	StopAtFirstMatch bool                `yaml:"stop-at-first-match,omitempty" json:"stop_at_first_match,omitempty"`
	MatchersCond     string              `yaml:"matchers-condition,omitempty" json:"matchers_condition,omitempty"` // and (default), or
	Matchers         []TemplateMatcher   `yaml:"matchers,omitempty" json:"matchers,omitempty"`
	Extractors       []TemplateExtractor `yaml:"extractors,omitempty" json:"extractors,omitempty"`
}

// UnmarshalYAML accepts scalar or sequence values for path, raw, and payloads entries.
func (s *TemplateRequestStep) UnmarshalYAML(value *yaml.Node) error {
	var raw struct {
		Method           string               `yaml:"method"`
		Path             yaml.Node            `yaml:"path"`
		Headers          map[string]string    `yaml:"headers"`
		Body             string               `yaml:"body"`
		Raw              yaml.Node            `yaml:"raw"`
		CookieReuse      bool                 `yaml:"cookie-reuse"`
		Payloads         map[string]yaml.Node `yaml:"payloads"`
		Attack           string               `yaml:"attack"`
		Redirects        bool                 `yaml:"redirects"`
		MaxRedirects     int                  `yaml:"max-redirects"`
		StopAtFirstMatch bool                 `yaml:"stop-at-first-match"`
		MatchersCond     string               `yaml:"matchers-condition"`
		Matchers         []TemplateMatcher    `yaml:"matchers"`
		Extractors       []TemplateExtractor  `yaml:"extractors"`
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	s.Method = raw.Method
	s.Headers = raw.Headers
	s.Body = raw.Body
	s.CookieReuse = raw.CookieReuse
	s.Attack = raw.Attack
	s.Redirects = raw.Redirects
	s.MaxRedirects = raw.MaxRedirects
	s.StopAtFirstMatch = raw.StopAtFirstMatch
	s.MatchersCond = raw.MatchersCond
	s.Matchers = raw.Matchers
	s.Extractors = raw.Extractors

	var err error
	if s.Path, err = decodeFlexibleStringList(&raw.Path, false); err != nil {
		return err
	}
	if s.Raw, err = decodeFlexibleStringList(&raw.Raw, false); err != nil {
		return err
	}
	if len(raw.Payloads) > 0 {
		s.Payloads = make(map[string][]string, len(raw.Payloads))
		for k, vNode := range raw.Payloads {
			nodeCopy := vNode
			vals, pErr := decodeFlexibleStringList(&nodeCopy, false)
			if pErr != nil {
				return pErr
			}
			s.Payloads[k] = vals
		}
	}
	return nil
}

func decodeFlexibleStringList(node *yaml.Node, splitComma bool) ([]string, error) {
	if node == nil || node.Kind == 0 || node.Tag == "!!null" {
		return nil, nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	switch node.Kind {
	case yaml.SequenceNode:
		out := make([]string, 0, len(node.Content))
		for _, item := range node.Content {
			if item.Kind == yaml.AliasNode && item.Alias != nil {
				item = item.Alias
			}
			if item.Kind == yaml.ScalarNode && item.Tag != "!!null" {
				val := strings.TrimSpace(item.Value)
				if val != "" {
					out = append(out, val)
				}
			}
		}
		return out, nil
	case yaml.ScalarNode:
		raw := strings.TrimSpace(node.Value)
		if raw == "" {
			return nil, nil
		}
		if !splitComma {
			return []string{raw}, nil
		}
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("expected scalar or sequence YAML node, got kind %d", node.Kind)
	}
}

// HTTPWorkflowTemplate mirrors Nuclei-style YAML template semantics natively in Ric0.
type HTTPWorkflowTemplate struct {
	ID       string                `yaml:"id" json:"id"`
	Info     TemplateInfo          `yaml:"info" json:"info"`
	Flow     string                `yaml:"flow,omitempty" json:"flow,omitempty"`
	Requests []TemplateRequestStep `yaml:"requests,omitempty" json:"requests,omitempty"`
	HTTP     []TemplateRequestStep `yaml:"http,omitempty" json:"http,omitempty"`
}

func (t HTTPWorkflowTemplate) effectiveSteps() []TemplateRequestStep {
	if len(t.HTTP) > 0 {
		return t.HTTP
	}
	return t.Requests
}

// OASTCallbackChecker verifies whether an injected out-of-band nonce received an interaction.
type OASTCallbackChecker func(ctx context.Context, nonce string) (bool, string)

// OASTBroker pre-registers out-of-band nonces with an OAST correlator and polls asynchronously.
type OASTBroker interface {
	AllocateNonce(ctx context.Context, tag string) (nonce string, fqdn string, err error)
	PollInteraction(ctx context.Context, nonce string, wait time.Duration) (bool, string)
}

const defaultOASTPollWindow = 1500 * time.Millisecond

// TemplateScanOptions configures YAML template execution against an HTTP/S target.
type TemplateScanOptions struct {
	TargetHost        string                                                            `json:"target_host"`
	TargetPort        int                                                               `json:"target_port"`
	UseTLS            bool                                                              `json:"use_tls"`
	StrictTLS         bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM         string                                                            `json:"ca_cert_pem,omitempty"`
	EnableHTTP2       *bool                                                             `json:"enable_http2,omitempty"`
	TimeoutSec        int                                                               `json:"timeout_seconds,omitempty"`
	Concurrency       int                                                               `json:"concurrency,omitempty"`
	Tags              []string                                                          `json:"tags,omitempty"`
	TemplateIDs       []string                                                          `json:"template_ids,omitempty"`
	TemplateDirs      []string                                                          `json:"template_dirs,omitempty"`
	InlineTemplates   []string                                                          `json:"inline_templates,omitempty"`
	UseEmbedded       *bool                                                             `json:"use_embedded,omitempty"`
	UseCached         *bool                                                             `json:"use_cached,omitempty"`
	OASTBaseDomain    string                                                            `json:"oast_base_domain,omitempty"`
	OASTChecker       OASTCallbackChecker                                               `json:"-"`
	OASTBroker        OASTBroker                                                        `json:"-"`
	OASTPollWindow    time.Duration                                                     `json:"-"`
	Profiles          []AuthProfile                                                     `json:"profiles,omitempty"`
	ProfileName       string                                                            `json:"profile_name,omitempty"`
	DegradationPolicy *DegradationPolicy                                                `json:"degradation_policy,omitempty"`
	BasePaths         []string                                                          `json:"base_paths,omitempty"`
	DialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// TemplateFinding represents one matched vulnerability/misconfiguration from a YAML template.
type TemplateFinding struct {
	TemplateID   string            `json:"template_id"`
	Name         string            `json:"name"`
	Severity     string            `json:"severity"`
	CWE          string            `json:"cwe,omitempty"`
	OWASPRef     string            `json:"owasp_ref,omitempty"`
	CVSSv4Vector string            `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score  float64           `json:"cvss_v4_score,omitempty"`
	MatchedURL   string            `json:"matched_url"`
	Method       string            `json:"method"`
	HTTPStatus   int               `json:"http_status"`
	Extracted    map[string]string `json:"extracted,omitempty"`
	Evidence     string            `json:"evidence"`
	Remediation  string            `json:"remediation,omitempty"`
	CurlPoC      string            `json:"curl_poc,omitempty"`
	BodySHA256   string            `json:"body_sha256,omitempty"`
}

// TemplateScanReport summarizes YAML template scanning execution.
type TemplateScanReport struct {
	GeneratedAt       string             `json:"generated_at"`
	TargetHost        string             `json:"target_host"`
	TargetPort        int                `json:"target_port"`
	UseTLS            bool               `json:"use_tls"`
	TemplatesLoaded   int                `json:"templates_loaded"`
	TemplatesExecuted int                `json:"templates_executed"`
	RequestsSent      int                `json:"requests_sent"`
	FindingsCount     int                `json:"findings_count"`
	Findings          []TemplateFinding  `json:"findings"`
	OverallVerdict    string             `json:"overall_verdict"`
	DegradationReport *DegradationReport `json:"degradation_report,omitempty"`
	DurationMs        int64              `json:"duration_ms"`
}

// ParseHTTPWorkflowTemplates parses a single YAML document or multi-document YAML stream.
func ParseHTTPWorkflowTemplates(raw []byte) ([]HTTPWorkflowTemplate, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var out []HTTPWorkflowTemplate
	for {
		var tpl HTTPWorkflowTemplate
		err := dec.Decode(&tpl)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse YAML template: %w", err)
		}
		if strings.TrimSpace(tpl.ID) == "" {
			continue
		}
		if len(tpl.effectiveSteps()) == 0 {
			return nil, fmt.Errorf("template %q defines no requests/http steps", tpl.ID)
		}
		out = append(out, tpl)
	}
	return out, nil
}

// LoadEmbeddedHTTPTemplates loads all built-in HTTP YAML templates bundled via go:embed.
func LoadEmbeddedHTTPTemplates() ([]HTTPWorkflowTemplate, error) {
	entries, err := embeddedHTTPTemplatesFS.ReadDir("templates/http")
	if err != nil {
		return nil, fmt.Errorf("read embedded templates: %w", err)
	}
	var all []HTTPWorkflowTemplate
	for _, e := range entries {
		if e.IsDir() || (!strings.HasSuffix(e.Name(), ".yaml") && !strings.HasSuffix(e.Name(), ".yml")) {
			continue
		}
		b, rErr := embeddedHTTPTemplatesFS.ReadFile("templates/http/" + e.Name())
		if rErr != nil {
			return nil, rErr
		}
		parsed, pErr := ParseHTTPWorkflowTemplates(b)
		if pErr != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), pErr)
		}
		all = append(all, parsed...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	return all, nil
}

// LoadHTTPTemplatesFromDir reads all .yaml/.yml templates recursively from a local directory.
func LoadHTTPTemplatesFromDir(dir string) ([]HTTPWorkflowTemplate, error) {
	var all []HTTPWorkflowTemplate
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".yaml") && !strings.HasSuffix(d.Name(), ".yml") {
			return nil
		}
		b, rErr := os.ReadFile(p)
		if rErr != nil {
			return rErr
		}
		parsed, pErr := ParseHTTPWorkflowTemplates(b)
		if pErr != nil {
			return fmt.Errorf("%s: %w", p, pErr)
		}
		all = append(all, parsed...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return all, nil
}

// ExecuteTemplateScan runs filtered embedded, disk, and inline YAML templates against the target.
func ExecuteTemplateScan(ctx context.Context, opts TemplateScanOptions) (*TemplateScanReport, error) {
	start := time.Now()
	normHost, err := ValidateAndNormalizeTargetHost(opts.TargetHost)
	if err != nil {
		return nil, err
	}
	port := opts.TargetPort
	if port <= 0 {
		if opts.UseTLS {
			port = 443
		} else {
			port = 80
		}
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("target_port must be between 1 and 65535")
	}
	if port == 5432 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is prohibited")
	}

	var mgr *AuthProfileManager
	if len(opts.Profiles) > 0 {
		mgr, err = NewAuthProfileManager(opts.Profiles)
		if err != nil {
			return nil, err
		}
		defer mgr.Zeroize()
	}

	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 60 {
		timeout = 10
	}
	enableHTTP2 := true
	if opts.EnableHTTP2 != nil {
		enableHTTP2 = *opts.EnableHTTP2
	}
	client, err := NewWebProbeHTTPClientWithTLS(
		time.Duration(timeout)*time.Second,
		enableHTTP2,
		opts.DialContext,
		&TLSClientOptions{
			ServerName: normHost,
			StrictTLS:  opts.StrictTLS,
			CACertPEM:  opts.CACertPEM,
		},
	)
	if err != nil {
		return nil, err
	}

	// Load templates from requested sources.
	useEmbedded := true
	if opts.UseEmbedded != nil {
		useEmbedded = *opts.UseEmbedded
	}
	useCached := true
	if opts.UseCached != nil {
		useCached = *opts.UseCached
	}
	byID := make(map[string]HTTPWorkflowTemplate)
	if useEmbedded {
		emb, eErr := LoadEmbeddedHTTPTemplates()
		if eErr != nil {
			return nil, eErr
		}
		for _, t := range emb {
			byID[t.ID] = t
		}
	}
	if useCached {
		for _, t := range loadValidCachedTemplates(DefaultTemplateCacheDir()) {
			byID[t.ID] = t
		}
	}
	for _, dir := range opts.TemplateDirs {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		loaded, lErr := LoadHTTPTemplatesFromDir(dir)
		if lErr != nil {
			return nil, lErr
		}
		for _, t := range loaded {
			byID[t.ID] = t
		}
	}
	for _, rawYAML := range opts.InlineTemplates {
		if strings.TrimSpace(rawYAML) == "" {
			continue
		}
		parsed, pErr := ParseHTTPWorkflowTemplates([]byte(rawYAML))
		if pErr != nil {
			return nil, pErr
		}
		for _, t := range parsed {
			byID[t.ID] = t
		}
	}

	idFilter := toLowerSet(opts.TemplateIDs)
	tagFilter := toLowerSet(opts.Tags)
	var templates []HTTPWorkflowTemplate
	for _, t := range byID {
		if len(idFilter) > 0 && !idFilter[strings.ToLower(t.ID)] {
			continue
		}
		if len(tagFilter) > 0 && !hasAnyTag(t.Info.Tags, tagFilter) {
			continue
		}
		templates = append(templates, t)
	}
	sort.Slice(templates, func(i, j int) bool { return templates[i].ID < templates[j].ID })

	scheme := "http"
	if opts.UseTLS {
		scheme = "https"
	}
	baseURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(normHost, fmt.Sprintf("%d", port)))
	oastDomain := strings.TrimSpace(opts.OASTBaseDomain)
	if oastDomain == "" {
		oastDomain = "oast.rico.local"
	}

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 8
	}
	if concurrency > 32 {
		concurrency = 32
	}

	guard := NewDegradationGuard(opts.DegradationPolicy)
	report := &TemplateScanReport{
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		TargetHost:      normHost,
		TargetPort:      port,
		UseTLS:          opts.UseTLS,
		TemplatesLoaded: len(templates),
		Findings:        make([]TemplateFinding, 0),
	}

	var mu sync.Mutex
	jobCh := make(chan HTTPWorkflowTemplate, len(templates))
	for _, tpl := range templates {
		jobCh <- tpl
	}
	close(jobCh)

	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for tpl := range jobCh {
				if ctx.Err() != nil || guard.Tripped() {
					return
				}
				found, reqsSent := runSingleTemplate(ctx, client, mgr, opts.ProfileName, baseURL, scheme, normHost, port, oastDomain, opts.OASTChecker, opts.OASTBroker, opts.OASTPollWindow, opts.BasePaths, guard, tpl)
				mu.Lock()
				report.TemplatesExecuted++
				report.RequestsSent += reqsSent
				report.Findings = append(report.Findings, found...)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	// Calibrate Soft-404 catch-all filtering on unmatched-path word false positives if needed,
	// preserving deterministic order in final findings.
	sort.Slice(report.Findings, func(i, j int) bool {
		if report.Findings[i].TemplateID != report.Findings[j].TemplateID {
			return report.Findings[i].TemplateID < report.Findings[j].TemplateID
		}
		return report.Findings[i].MatchedURL < report.Findings[j].MatchedURL
	})
	report.FindingsCount = len(report.Findings)
	deg := guard.Report()
	report.DegradationReport = deg
	if deg != nil && deg.Triggered {
		report.OverallVerdict = "ABORTED_TARGET_DEGRADED"
	} else if report.FindingsCount > 0 {
		report.OverallVerdict = "VULNERABILITIES_OR_EXPOSURES_DETECTED"
	} else {
		report.OverallVerdict = "NO_TEMPLATE_MATCHES_CLEAN"
	}
	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

func runSingleTemplate(
	ctx context.Context,
	client *http.Client,
	mgr *AuthProfileManager,
	profileName string,
	baseURL, scheme, host string,
	port int,
	oastDomain string,
	oastChecker OASTCallbackChecker,
	oastBroker OASTBroker,
	oastPollWindow time.Duration,
	basePaths []string,
	guard *DegradationGuard,
	tpl HTTPWorkflowTemplate,
) ([]TemplateFinding, int) {
	var nonce, oastHost, oastHTTP string
	if oastBroker != nil && templateUsesOAST(tpl) {
		nonce, oastHost, oastHTTP = resolveOASTVars(ctx, oastBroker, oastDomain, tpl.ID)
	} else {
		nonce, oastHost, oastHTTP = resolveOASTVars(ctx, nil, oastDomain, tpl.ID)
	}
	vars := map[string]string{
		"BaseURL":         baseURL,
		"Hostname":        host,
		"Port":            strconv.Itoa(port),
		"OAST":            oastHost,
		"OASTHTTP":        oastHTTP,
		"interactsh-url":  oastHost,
		"RandInt":         strconv.Itoa(int(time.Now().UnixNano() % 100000)),
		"EndpointPath":    "/",
	}

	tplClient := client
	if templateUsesCookieReuse(tpl) {
		if jar, jErr := cookiejar.New(nil); jErr == nil {
			cp := *client
			cp.Jar = jar
			tplClient = &cp
		}
	}

	steps := tpl.effectiveSteps()
	stepCache := make(map[int]bool, len(steps))
	stepFindings := make([][]TemplateFinding, len(steps))
	sent := 0

	execStep := func(stepIdx int) bool {
		if stepIdx < 0 || stepIdx >= len(steps) {
			return false
		}
		if cached, done := stepCache[stepIdx]; done {
			return cached
		}
		step := steps[stepIdx]
		internalGate := stepIsInternalGate(step)
		varSets := expandStepVarSets(step, vars, basePaths)
		stepMatched := false
		var localFindings []TemplateFinding

		for _, stepVars := range varSets {
			reqs, err := expandStepRequests(step, baseURL, stepVars)
			if err != nil {
				continue
			}
			for _, spec := range reqs {
				if ctx.Err() != nil || guard.Tripped() {
					break
				}
				execClient := tplClient
				if !step.Redirects {
					execClient = cloneClientNoRedirects(tplClient)
				}
				req, rErr := http.NewRequestWithContext(ctx, spec.method, spec.fullURL, spec.bodyReader())
				if rErr != nil {
					continue
				}
				req.Header.Set("User-Agent", "Ric0-TemplateEngine/1.0")
				for k, v := range spec.headers {
					if strings.EqualFold(k, "Host") {
						req.Host = v
					} else {
						req.Header.Set(k, v)
					}
				}
				t0 := time.Now()
				var resp *http.Response
				var dErr error
				if mgr != nil && profileName != "" {
					var bodySnap []byte
					if spec.body != "" {
						bodySnap = []byte(spec.body)
					}
					resp, dErr = mgr.DoRequestWithRecovery(ctx, profileName, req, bodySnap, execClient, tplClient, baseURL)
				} else {
					resp, dErr = execClient.Do(req)
				}
				latMs := time.Since(t0).Milliseconds()
				sent++
				if dErr != nil {
					guard.Observe(0, latMs, dErr)
					continue
				}
				bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, MaxDiffBodySize))
				_ = resp.Body.Close()
				guard.Observe(resp.StatusCode, latMs, nil)

				hdrText := flattenHeaderString(resp.Header)
				bodyStr := string(bodyBytes)

				extracted := applyExtractors(step.Extractors, resp.StatusCode, hdrText, bodyStr)
				for k, v := range extracted {
					vars[k] = v
				}

				oastHit := false
				oastSummary := ""
				if usesOASTMatcher(step.Matchers) {
					oastHit, oastSummary = checkOASTCallback(ctx, oastBroker, oastChecker, nonce, oastPollWindow)
				}

				if len(step.Matchers) == 0 {
					continue
				}
				matched, evDetail := evaluateTemplateMatchersWithDuration(step.Matchers, step.MatchersCond, resp.StatusCode, hdrText, bodyStr, latMs, oastHit, oastSummary)
				if matched {
					stepMatched = true
					if !internalGate {
						sum := sha256.Sum256(bodyBytes)
						cls := ClassifyFinding(tpl.ID, "", tpl.Info.CWE, tpl.Info.Severity)
						pocCurl := BuildRedactedCurlPoC(HTTPPoCSpec{
							Method:      spec.method,
							Scheme:      scheme,
							TargetHost:  host,
							TargetPort:  port,
							Path:        spec.reqPath,
							Headers:     spec.headers,
							ContentType: spec.headers["Content-Type"],
							Body:        spec.body,
						})
						localFindings = append(localFindings, TemplateFinding{
							TemplateID:   tpl.ID,
							Name:         tpl.Info.Name,
							Severity:     tpl.Info.Severity,
							CWE:          tpl.Info.CWE,
							OWASPRef:     tpl.Info.OWASPRef,
							CVSSv4Vector: cls.CVSSv4Vector,
							CVSSv4Score:  cls.CVSSv4Score,
							MatchedURL:   spec.fullURL,
							Method:       spec.method,
							HTTPStatus:   resp.StatusCode,
							Extracted:    extracted,
							Evidence:     evDetail,
							Remediation:  tpl.Info.Remediation,
							CurlPoC:      pocCurl,
							BodySHA256:   hex.EncodeToString(sum[:]),
						})
					}
					if step.StopAtFirstMatch {
						break
					}
				}
			}
			if stepMatched && step.StopAtFirstMatch {
				break
			}
		}

		stepCache[stepIdx] = stepMatched
		stepFindings[stepIdx] = localFindings
		return stepMatched
	}

	if strings.TrimSpace(tpl.Flow) != "" {
		if flowOK, parsed := evalNucleiFlow(tpl.Flow, func(oneBased int) bool {
			return execStep(oneBased - 1)
		}); parsed {
			if !flowOK {
				return nil, sent
			}
			var findings []TemplateFinding
			for idx := range steps {
				if stepCache[idx] && len(stepFindings[idx]) > 0 {
					findings = append(findings, stepFindings[idx]...)
				}
			}
			return findings, sent
		}
	}

	var findings []TemplateFinding
	for idx, step := range steps {
		if ctx.Err() != nil || guard.Tripped() {
			break
		}
		matched := execStep(idx)
		if stepIsInternalGate(step) {
			// Internal gating steps must pass before later steps execute, and never emit findings.
			if !matched {
				break
			}
			continue
		}
		if matched && len(stepFindings[idx]) > 0 {
			findings = append(findings, stepFindings[idx]...)
			if step.StopAtFirstMatch {
				break
			}
		}
	}

	return findings, sent
}

func templateUsesCookieReuse(tpl HTTPWorkflowTemplate) bool {
	for _, st := range tpl.effectiveSteps() {
		if st.CookieReuse {
			return true
		}
	}
	return false
}

func stepUsesEndpointVar(step TemplateRequestStep) bool {
	if strings.Contains(step.Body, "{{EndpointPath}}") {
		return true
	}
	for _, p := range step.Path {
		if strings.Contains(p, "{{EndpointPath}}") {
			return true
		}
	}
	for _, r := range step.Raw {
		if strings.Contains(r, "{{EndpointPath}}") {
			return true
		}
	}
	return false
}

func cloneVarsMap(src map[string]string) map[string]string {
	out := make(map[string]string, len(src)+4)
	for k, v := range src {
		out[k] = v
	}
	return out
}

func expandStepVarSets(step TemplateRequestStep, baseVars map[string]string, basePaths []string) []map[string]string {
	epPaths := []string{baseVars["EndpointPath"]}
	if stepUsesEndpointVar(step) && len(basePaths) > 0 {
		epPaths = epPaths[:0]
		seen := make(map[string]bool)
		for _, p := range basePaths {
			trimmed := strings.TrimSpace(p)
			if trimmed == "" || seen[trimmed] {
				continue
			}
			seen[trimmed] = true
			epPaths = append(epPaths, trimmed)
			if len(epPaths) >= 64 {
				break
			}
		}
		if len(epPaths) == 0 {
			epPaths = []string{"/"}
		}
	}

	var payloadSets []map[string]string
	if len(step.Payloads) == 0 {
		payloadSets = []map[string]string{nil}
	} else {
		keys := make([]string, 0, len(step.Payloads))
		for k, vals := range step.Payloads {
			if len(vals) > 0 {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		if len(keys) == 0 {
			payloadSets = []map[string]string{nil}
		} else {
			mode := strings.ToLower(strings.TrimSpace(step.Attack))
			if mode == "" {
				mode = "batteringram"
			}
			switch mode {
			case "pitchfork":
				maxLen := len(step.Payloads[keys[0]])
				for _, k := range keys[1:] {
					if l := len(step.Payloads[k]); l < maxLen {
						maxLen = l
					}
				}
				for i := 0; i < maxLen && len(payloadSets) < 512; i++ {
					m := make(map[string]string, len(keys))
					for _, k := range keys {
						m[k] = step.Payloads[k][i]
					}
					payloadSets = append(payloadSets, m)
				}
			case "clusterbomb":
				payloadSets = append(payloadSets, map[string]string{})
				for _, k := range keys {
					vals := step.Payloads[k]
					next := make([]map[string]string, 0, len(payloadSets)*len(vals))
					for _, existing := range payloadSets {
						for _, v := range vals {
							if len(next) >= 512 {
								break
							}
							cp := cloneVarsMap(existing)
							cp[k] = v
							next = append(next, cp)
						}
						if len(next) >= 512 {
							break
						}
					}
					payloadSets = next
				}
			default: // batteringram
				for _, k := range keys {
					for _, v := range step.Payloads[k] {
						if len(payloadSets) >= 512 {
							break
						}
						m := make(map[string]string, len(keys))
						for _, allK := range keys {
							m[allK] = v
						}
						payloadSets = append(payloadSets, m)
					}
				}
			}
		}
	}

	out := make([]map[string]string, 0, len(epPaths)*len(payloadSets))
	for _, ep := range epPaths {
		for _, pSet := range payloadSets {
			m := cloneVarsMap(baseVars)
			if ep != "" {
				m["EndpointPath"] = ep
			}
			for k, v := range pSet {
				m[k] = v
			}
			out = append(out, m)
			if len(out) >= 512 {
				return out
			}
		}
	}
	return out
}

type expandedHTTPReq struct {
	method  string
	reqPath string
	fullURL string
	headers map[string]string
	body    string
}

func (e expandedHTTPReq) bodyReader() io.Reader {
	if e.body == "" {
		return nil
	}
	return strings.NewReader(e.body)
}

func expandStepRequests(step TemplateRequestStep, baseURL string, vars map[string]string) ([]expandedHTTPReq, error) {
	var out []expandedHTTPReq
	for _, rawText := range step.Raw {
		parsed, err := parseRawHTTPRequest(rawText, baseURL, vars)
		if err == nil {
			out = append(out, parsed)
		}
	}
	method := strings.ToUpper(strings.TrimSpace(step.Method))
	if method == "" {
		method = http.MethodGet
	}
	for _, rawPath := range step.Path {
		p := substituteTemplateVars(rawPath, vars)
		fullURL := p
		reqPath := p
		if strings.HasPrefix(p, baseURL) {
			reqPath = strings.TrimPrefix(p, baseURL)
			if reqPath == "" {
				reqPath = "/"
			}
		} else if strings.HasPrefix(p, "/") {
			fullURL = baseURL + p
		} else {
			reqPath = "/" + p
			fullURL = baseURL + reqPath
		}
		hdrs := make(map[string]string, len(step.Headers))
		for k, v := range step.Headers {
			hdrs[k] = substituteTemplateVars(v, vars)
		}
		out = append(out, expandedHTTPReq{
			method:  method,
			reqPath: reqPath,
			fullURL: fullURL,
			headers: hdrs,
			body:    substituteTemplateVars(step.Body, vars),
		})
	}
	return out, nil
}

func parseRawHTTPRequest(raw, baseURL string, vars map[string]string) (expandedHTTPReq, error) {
	sub := substituteTemplateVars(strings.ReplaceAll(raw, "\r\n", "\n"), vars)
	parts := strings.SplitN(sub, "\n\n", 2)
	headLines := strings.Split(parts[0], "\n")
	if len(headLines) == 0 {
		return expandedHTTPReq{}, fmt.Errorf("empty raw request")
	}
	first := strings.Fields(strings.TrimSpace(headLines[0]))
	if len(first) < 2 {
		return expandedHTTPReq{}, fmt.Errorf("invalid raw request line: %q", headLines[0])
	}
	method := strings.ToUpper(first[0])
	reqPath := first[1]
	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}
	hdrs := make(map[string]string)
	for _, line := range headLines[1:] {
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		hdrs[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:])
	}
	body := ""
	if len(parts) == 2 {
		body = parts[1]
	}
	return expandedHTTPReq{
		method:  method,
		reqPath: reqPath,
		fullURL: baseURL + reqPath,
		headers: hdrs,
		body:    body,
	}, nil
}

func substituteTemplateVars(in string, vars map[string]string) string {
	out := in
	for k, v := range vars {
		out = strings.ReplaceAll(out, "{{"+k+"}}", v)
	}
	return out
}

func applyExtractors(extractors []TemplateExtractor, status int, hdrText, body string) map[string]string {
	if len(extractors) == 0 {
		return nil
	}
	res := make(map[string]string)
	for _, ext := range extractors {
		name := strings.TrimSpace(ext.Name)
		if name == "" {
			continue
		}
		hay := selectPart(ext.Part, hdrText, body)
		switch strings.ToLower(strings.TrimSpace(ext.Type)) {
		case "regex":
			patterns := ext.Regexes
			if len(patterns) == 0 && ext.Regex != "" {
				patterns = []string{ext.Regex}
			}
			for _, pat := range patterns {
				if pat == "" {
					continue
				}
				re, err := regexp.Compile(pat)
				if err != nil {
					continue
				}
				m := re.FindStringSubmatch(hay)
				grp := ext.Group
				if grp < 0 || grp >= len(m) {
					grp = 0
				}
				if len(m) > grp && m[grp] != "" {
					res[name] = m[grp]
					break
				}
			}
		case "json":
			var doc any
			if err := json.Unmarshal([]byte(body), &doc); err != nil {
				continue
			}
			jsonPaths := ext.JSONPaths
			if len(jsonPaths) == 0 && ext.JSON != "" {
				jsonPaths = []string{ext.JSON}
			}
			for _, jp := range jsonPaths {
				if val, ok := lookupJSONDotPath(doc, jp); ok && val != "" {
					res[name] = val
					break
				}
			}
		case "kval":
			kvalKeys := ext.KValKeys
			if len(kvalKeys) == 0 && ext.KVal != "" {
				kvalKeys = []string{ext.KVal}
			}
			for _, line := range strings.Split(hdrText, "\n") {
				idx := strings.Index(line, ":")
				if idx <= 0 {
					continue
				}
				hdrKey := strings.TrimSpace(line[:idx])
				hdrKeyNorm := strings.ReplaceAll(hdrKey, "-", "_")
				matchedKey := false
				for _, k := range kvalKeys {
					kTrim := strings.TrimSpace(k)
					if strings.EqualFold(hdrKey, kTrim) || strings.EqualFold(hdrKeyNorm, kTrim) {
						matchedKey = true
						break
					}
				}
				if matchedKey {
					res[name] = strings.TrimSpace(line[idx+1:])
					break
				}
			}
		}
	}
	if len(res) == 0 {
		return nil
	}
	_ = status
	return res
}

func lookupJSONDotPath(doc any, dotPath string) (string, bool) {
	cur := doc
	for _, seg := range strings.Split(strings.TrimSpace(dotPath), ".") {
		if seg == "" {
			continue
		}
		switch typed := cur.(type) {
		case map[string]any:
			nxt, ok := typed[seg]
			if !ok {
				return "", false
			}
			cur = nxt
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(typed) {
				return "", false
			}
			cur = typed[idx]
		default:
			return "", false
		}
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(v), true
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return "", false
		}
		return string(b), true
	}
}

func evaluateTemplateMatchersWithDuration(
	matchers []TemplateMatcher,
	outerCond string,
	status int,
	hdrText, body string,
	durationMs int64,
	oastHit bool,
	oastSummary string,
) (bool, string) {
	condAnd := !strings.EqualFold(strings.TrimSpace(outerCond), "or")
	var matchedNotes []string
	allMatched := true
	anyMatched := false

	for _, m := range matchers {
		ok, note := evalSingleMatcher(m, status, hdrText, body, durationMs, oastHit, oastSummary)
		if m.Negative {
			ok = !ok
			if ok {
				note = "negative(" + note + ")"
			}
		}
		if ok {
			anyMatched = true
			matchedNotes = append(matchedNotes, note)
		} else {
			allMatched = false
		}
	}
	if (condAnd && allMatched) || (!condAnd && anyMatched) {
		return true, strings.Join(matchedNotes, "; ")
	}
	return false, ""
}

func evalSingleMatcher(m TemplateMatcher, status int, hdrText, body string, durationMs int64, oastHit bool, oastSummary string) (bool, string) {
	partName := strings.ToLower(strings.TrimSpace(m.Part))
	if strings.HasPrefix(partName, "interactsh_") {
		if !oastHit {
			return false, "oast_interactsh"
		}
		mType := strings.ToLower(strings.TrimSpace(m.Type))
		andMode := strings.EqualFold(strings.TrimSpace(m.Condition), "and")
		switch mType {
		case "word":
			if len(m.Words) > 0 {
				hay := oastSummary
				if m.CaseInsensitive || partName == "interactsh_protocol" {
					hay = strings.ToLower(oastSummary)
				}
				hits := 0
				for _, w := range m.Words {
					needle := w
					if m.CaseInsensitive || partName == "interactsh_protocol" {
						needle = strings.ToLower(w)
					}
					if needle != "" && strings.Contains(hay, needle) {
						hits++
					}
				}
				if (andMode && hits == len(m.Words)) || (!andMode && hits > 0) {
					return true, fmt.Sprintf("oast=%s", oastSummary)
				}
				// Only protocol matchers allow generic broker protocol tokens; request/response matchers must actually match.
				if partName == "interactsh_protocol" {
					lowSum := strings.ToLower(oastSummary)
					if strings.Contains(lowSum, "callback") || strings.Contains(lowSum, "http") || strings.Contains(lowSum, "dns") {
						return true, fmt.Sprintf("oast=%s", oastSummary)
					}
				}
				return false, "oast_interactsh"
			}
		case "regex":
			if len(m.Regex) > 0 {
				hits := 0
				for _, pat := range m.Regex {
					if m.CaseInsensitive && !strings.HasPrefix(pat, "(?i)") {
						pat = "(?i)" + pat
					}
					if re, err := regexp.Compile(pat); err == nil && re.MatchString(oastSummary) {
						hits++
					}
				}
				if (andMode && hits == len(m.Regex)) || (!andMode && hits > 0) {
					return true, fmt.Sprintf("oast=%s", oastSummary)
				}
				return false, "oast_interactsh"
			}
		}
		return true, "oast=" + oastSummary
	}

	part := selectPart(m.Part, hdrText, body)
	andMode := strings.EqualFold(strings.TrimSpace(m.Condition), "and")

	switch strings.ToLower(strings.TrimSpace(m.Type)) {
	case "status":
		for _, code := range m.Status {
			if status == code {
				return true, fmt.Sprintf("status=%d", status)
			}
		}
		return false, "status"

	case "word":
		if len(m.Words) == 0 {
			return false, "word"
		}
		hay := part
		if m.CaseInsensitive {
			hay = strings.ToLower(part)
		}
		var hits []string
		for _, w := range m.Words {
			needle := w
			if m.CaseInsensitive {
				needle = strings.ToLower(w)
			}
			if needle != "" && strings.Contains(hay, needle) {
				hits = append(hits, w)
			}
		}
		if (andMode && len(hits) == len(m.Words)) || (!andMode && len(hits) > 0) {
			return true, fmt.Sprintf("word=%v", hits[0])
		}
		return false, "word"

	case "regex":
		if len(m.Regex) == 0 {
			return false, "regex"
		}
		var matched []string
		for _, pat := range m.Regex {
			if m.CaseInsensitive && !strings.HasPrefix(pat, "(?i)") {
				pat = "(?i)" + pat
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				continue
			}
			if loc := re.FindString(part); loc != "" {
				if len(loc) > 80 {
					loc = loc[:80]
				}
				matched = append(matched, loc)
			}
		}
		if (andMode && len(matched) == len(m.Regex)) || (!andMode && len(matched) > 0) {
			return true, fmt.Sprintf("regex=%q", matched[0])
		}
		return false, "regex"

	case "dsl":
		if len(m.DSL) == 0 {
			return false, "dsl"
		}
		hits := 0
		for _, expr := range m.DSL {
			if evalSimpleDSLWithDuration(expr, status, hdrText, body, durationMs) {
				hits++
			}
		}
		if (andMode && hits == len(m.DSL)) || (!andMode && hits > 0) {
			return true, fmt.Sprintf("dsl=%s", m.DSL[0])
		}
		return false, "dsl"

	case "oast_callback":
		if oastHit {
			return true, "oast=" + oastSummary
		}
		return false, "oast_callback"
	}
	return false, m.Type
}

func evalSimpleDSLWithDuration(expr string, status int, hdrText, body string, durationMs int64) bool {
	orClauses := strings.Split(expr, "||")
	for _, orClause := range orClauses {
		andTerms := strings.Split(orClause, "&&")
		andOK := true
		for _, term := range andTerms {
			if !evalDSLAtom(strings.TrimSpace(term), status, hdrText, body, durationMs) {
				andOK = false
				break
			}
		}
		if andOK {
			return true
		}
	}
	return false
}

func resolveDSLStringExpr(expr, hdrText, body string) string {
	expr = strings.TrimSpace(expr)
	switch {
	case strings.HasPrefix(expr, "base64(") && strings.HasSuffix(expr, ")"):
		inner := resolveDSLStringExpr(expr[len("base64("):len(expr)-1], hdrText, body)
		return base64.StdEncoding.EncodeToString([]byte(inner))
	case strings.HasPrefix(expr, "sha256(") && strings.HasSuffix(expr, ")"):
		inner := resolveDSLStringExpr(expr[len("sha256("):len(expr)-1], hdrText, body)
		sum := sha256.Sum256([]byte(inner))
		return hex.EncodeToString(sum[:])
	case strings.EqualFold(expr, "body"):
		return body
	case strings.EqualFold(expr, "header") || strings.EqualFold(expr, "all_headers"):
		return hdrText
	case strings.EqualFold(expr, "all"):
		return hdrText + "\r\n\r\n" + body
	default:
		return strings.Trim(expr, "'\"")
	}
}

func compareIntOp(lhs int64, op string, rhsStr string) bool {
	rhs, err := strconv.ParseInt(strings.TrimSpace(rhsStr), 10, 64)
	if err != nil {
		return false
	}
	switch op {
	case "==":
		return lhs == rhs
	case "!=":
		return lhs != rhs
	case ">=":
		return lhs >= rhs
	case "<=":
		return lhs <= rhs
	case ">":
		return lhs > rhs
	case "<":
		return lhs < rhs
	}
	return false
}

func evalNumericComparison(expr string, lhs int64) (bool, bool) {
	for _, op := range []string{">=", "<=", "==", "!=", ">", "<"} {
		if idx := strings.Index(expr, op); idx >= 0 {
			return compareIntOp(lhs, op, expr[idx+len(op):]), true
		}
	}
	return false, false
}

func evalDSLAtom(atom string, status int, hdrText, body string, durationMs int64) bool {
	neg := false
	if strings.HasPrefix(atom, "!") && !strings.HasPrefix(atom, "!=") {
		neg = true
		atom = strings.TrimSpace(atom[1:])
	}
	res := false
	switch {
	case strings.HasPrefix(atom, "status_code"):
		rest := strings.TrimSpace(strings.TrimPrefix(atom, "status_code"))
		if ok, matched := evalNumericComparison(rest, int64(status)); matched {
			res = ok
		}
	case strings.HasPrefix(atom, "duration"):
		rest := strings.TrimSpace(strings.TrimPrefix(atom, "duration"))
		if ok, matched := evalNumericComparison(rest, durationMs); matched {
			res = ok
		}
	case strings.HasPrefix(atom, "len("):
		if closeIdx := strings.Index(atom, ")"); closeIdx > 4 {
			target := resolveDSLStringExpr(atom[4:closeIdx], hdrText, body)
			rest := strings.TrimSpace(atom[closeIdx+1:])
			if ok, matched := evalNumericComparison(rest, int64(len(target))); matched {
				res = ok
			}
		}
	case strings.HasPrefix(atom, "contains(") && strings.HasSuffix(atom, ")"):
		inner := atom[len("contains(") : len(atom)-1]
		args := strings.SplitN(inner, ",", 2)
		if len(args) == 2 {
			hay := resolveDSLStringExpr(args[0], hdrText, body)
			needle := resolveDSLStringExpr(args[1], hdrText, body)
			res = needle != "" && strings.Contains(hay, needle)
		}
	case strings.HasPrefix(atom, "regex(") && strings.HasSuffix(atom, ")"):
		inner := atom[len("regex(") : len(atom)-1]
		args := strings.SplitN(inner, ",", 2)
		if len(args) == 2 {
			arg0 := strings.TrimSpace(args[0])
			arg1 := strings.TrimSpace(args[1])
			var hay, pat string
			if strings.EqualFold(arg1, "body") || strings.EqualFold(arg1, "header") || strings.EqualFold(arg1, "all_headers") || strings.EqualFold(arg1, "all") {
				pat = resolveDSLStringExpr(arg0, hdrText, body)
				hay = resolveDSLStringExpr(arg1, hdrText, body)
			} else {
				hay = resolveDSLStringExpr(arg0, hdrText, body)
				pat = resolveDSLStringExpr(arg1, hdrText, body)
			}
			if re, err := regexp.Compile(pat); err == nil {
				res = re.MatchString(hay)
			}
		}
	}
	if neg {
		return !res
	}
	return res
}

func selectPart(part, hdrText, body string) string {
	switch strings.ToLower(strings.TrimSpace(part)) {
	case "header", "headers":
		return hdrText
	case "all":
		return hdrText + "\r\n\r\n" + body
	default:
		return body
	}
}

func flattenHeaderString(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteString("\n")
		}
	}
	return b.String()
}

func usesOASTMatcher(matchers []TemplateMatcher) bool {
	for _, m := range matchers {
		if strings.EqualFold(strings.TrimSpace(m.Type), "oast_callback") ||
			strings.HasPrefix(strings.ToLower(strings.TrimSpace(m.Part)), "interactsh_") {
			return true
		}
	}
	return false
}

func templateUsesOAST(tpl HTTPWorkflowTemplate) bool {
	containsOASTToken := func(s string) bool {
		return strings.Contains(s, "{{OAST") || strings.Contains(s, "{{interactsh-url")
	}
	for _, st := range tpl.effectiveSteps() {
		if usesOASTMatcher(st.Matchers) {
			return true
		}
		if containsOASTToken(st.Body) {
			return true
		}
		for _, p := range st.Path {
			if containsOASTToken(p) {
				return true
			}
		}
		for _, r := range st.Raw {
			if containsOASTToken(r) {
				return true
			}
		}
		for _, v := range st.Headers {
			if containsOASTToken(v) {
				return true
			}
		}
	}
	return false
}

func stepIsInternalGate(step TemplateRequestStep) bool {
	if len(step.Matchers) == 0 {
		return false
	}
	for _, m := range step.Matchers {
		if !m.Internal {
			return false
		}
	}
	return true
}

var (
	flowFuncRe    = regexp.MustCompile(`(?s)(?:let|var|const)?\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*function\s*\(\s*\)\s*\{(.*?)\}|function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*\)\s*\{(.*?)\}`)
	flowReturnRe  = regexp.MustCompile(`return\s+([^;]+);`)
	flowGuardIfRe = regexp.MustCompile(`if\s*\(\s*!\s*((?:http|request)\(\s*\d+\s*\))\s*\)\s*return\s+false`)
)

// evalNucleiFlow evaluates Nuclei boolean flow expressions such as
// "http(1) && http(2)" or JS helper wrappers ("base_check() || endpoint_check()").
func evalNucleiFlow(flow string, evalStep func(oneBased int) bool) (bool, bool) {
	trimmed := strings.TrimSpace(flow)
	if trimmed == "" {
		return true, false
	}
	// Inline simple JS function definitions (e.g. "let base_check = function () { return http(1) && http(2); };").
	helpers := make(map[string]string)
	cleaned := flowFuncRe.ReplaceAllStringFunc(trimmed, func(block string) string {
		m := flowFuncRe.FindStringSubmatch(block)
		name := m[1]
		body := m[2]
		if name == "" {
			name = m[3]
			body = m[4]
		}
		if strings.Contains(body, "iterate(") {
			// Guard-only reduction for iterate(template.endpoints): must pass pre-loop guard and cannot succeed without external endpoints list.
			if gm := flowGuardIfRe.FindStringSubmatch(body); len(gm) == 2 {
				helpers[name] = "(" + gm[1] + " && false)"
			} else {
				helpers[name] = "false"
			}
		} else if rm := flowReturnRe.FindStringSubmatch(body); len(rm) == 2 {
			helpers[name] = "(" + strings.TrimSpace(rm[1]) + ")"
		}
		return ""
	})
	expr := strings.TrimSpace(cleaned)
	// Keep the last non-empty statement if multiple semicolon-separated lines remain.
	if parts := strings.Split(expr, ";"); len(parts) > 1 {
		for i := len(parts) - 1; i >= 0; i-- {
			if s := strings.TrimSpace(parts[i]); s != "" {
				expr = s
				break
			}
		}
	}
	for name, body := range helpers {
		expr = strings.ReplaceAll(expr, name+"()", body)
	}
	if !strings.Contains(expr, "http(") && !strings.Contains(expr, "request(") {
		return false, false
	}

	p := &flowParser{src: expr, evalStep: evalStep}
	val, ok := p.parseOr()
	p.skipWS()
	if !ok || p.pos < len(p.src) {
		return false, false
	}
	return val, true
}

type flowParser struct {
	src      string
	pos      int
	evalStep func(int) bool
}

func (p *flowParser) skipWS() {
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			p.pos++
		} else {
			break
		}
	}
}

func (p *flowParser) parseOr() (bool, bool) {
	left, ok := p.parseAnd()
	if !ok {
		return false, false
	}
	for {
		p.skipWS()
		if strings.HasPrefix(p.src[p.pos:], "||") {
			p.pos += 2
			if left {
				// Short-circuit: parse RHS syntax without executing steps.
				saved := p.evalStep
				p.evalStep = nil
				_, rhsOK := p.parseAnd()
				p.evalStep = saved
				if !rhsOK {
					return false, false
				}
				continue
			}
			right, rOK := p.parseAnd()
			if !rOK {
				return false, false
			}
			left = left || right
		} else {
			break
		}
	}
	return left, true
}

func (p *flowParser) parseAnd() (bool, bool) {
	left, ok := p.parseUnary()
	if !ok {
		return false, false
	}
	for {
		p.skipWS()
		if strings.HasPrefix(p.src[p.pos:], "&&") {
			p.pos += 2
			if !left {
				saved := p.evalStep
				p.evalStep = nil
				_, rhsOK := p.parseUnary()
				p.evalStep = saved
				if !rhsOK {
					return false, false
				}
				continue
			}
			right, rOK := p.parseUnary()
			if !rOK {
				return false, false
			}
			left = left && right
		} else {
			break
		}
	}
	return left, true
}

func (p *flowParser) parseUnary() (bool, bool) {
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '!' {
		p.pos++
		v, ok := p.parseUnary()
		return !v, ok
	}
	if p.pos < len(p.src) && p.src[p.pos] == '(' {
		p.pos++
		v, ok := p.parseOr()
		if !ok {
			return false, false
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return false, false
		}
		p.pos++
		return v, true
	}
	for _, lit := range []string{"true", "false"} {
		if strings.HasPrefix(p.src[p.pos:], lit) {
			p.pos += len(lit)
			return lit == "true", true
		}
	}
	for _, fn := range []string{"http(", "request("} {
		if strings.HasPrefix(p.src[p.pos:], fn) {
			p.pos += len(fn)
			p.skipWS()
			start := p.pos
			for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
				p.pos++
			}
			if start == p.pos {
				return false, false
			}
			idx, err := strconv.Atoi(p.src[start:p.pos])
			if err != nil {
				return false, false
			}
			p.skipWS()
			if p.pos >= len(p.src) || p.src[p.pos] != ')' {
				return false, false
			}
			p.pos++
			if p.evalStep == nil {
				return false, true
			}
			return p.evalStep(idx), true
		}
	}
	return false, false
}

func resolveOASTVars(ctx context.Context, broker OASTBroker, fallbackDomain, tag string) (nonce, oastHost, oastHTTP string) {
	dom := strings.TrimSpace(fallbackDomain)
	if dom == "" {
		dom = "oast.rico.local"
	}
	if broker != nil {
		if n, fqdn, err := broker.AllocateNonce(ctx, tag); err == nil && strings.TrimSpace(n) != "" {
			nonce = strings.TrimSpace(n)
			oastHost = strings.TrimSpace(fqdn)
			if oastHost == "" {
				oastHost = nonce + "." + dom
			}
			oastHTTP = "http://" + oastHost + "/oast/" + nonce
			return nonce, oastHost, oastHTTP
		}
	}
	nonce = randomHexNonce(6)
	oastHost = nonce + "." + dom
	oastHTTP = "http://" + oastHost + "/oast/" + nonce
	return nonce, oastHost, oastHTTP
}

func checkOASTCallback(ctx context.Context, broker OASTBroker, checker OASTCallbackChecker, nonce string, wait time.Duration) (bool, string) {
	if broker != nil {
		if wait <= 0 {
			wait = defaultOASTPollWindow
		}
		if hit, summary := broker.PollInteraction(ctx, nonce, wait); hit {
			return true, summary
		}
	}
	if checker != nil {
		return checker(ctx, nonce)
	}
	return false, ""
}

func cloneClientNoRedirects(base *http.Client) *http.Client {
	cp := *base
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

func toLowerSet(items []string) map[string]bool {
	out := make(map[string]bool)
	for _, x := range items {
		t := strings.ToLower(strings.TrimSpace(x))
		if t != "" {
			out[t] = true
		}
	}
	return out
}

func hasAnyTag(tags []string, filter map[string]bool) bool {
	for _, tg := range tags {
		if filter[strings.ToLower(strings.TrimSpace(tg))] {
			return true
		}
	}
	return false
}

func randomHexNonce(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
