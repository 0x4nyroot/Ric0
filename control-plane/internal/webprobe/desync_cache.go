package webprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// DesyncCacheAuditOptions configures raw-socket HTTP desync (CL.TE/TE.CL/H2.CL/H2.TE)
// and Web Cache Deception / Poisoning verification.
type DesyncCacheAuditOptions struct {
	TargetHost    string       `json:"target_host"`
	TargetPort    int          `json:"target_port"`
	UseTLS        bool         `json:"use_tls,omitempty"`
	StrictTLS     bool         `json:"strict_tls,omitempty"`
	CACertPEM     string       `json:"ca_cert_pem,omitempty"`
	Path          string       `json:"path,omitempty"`
	ProtectedPath string       `json:"protected_path,omitempty"`
	Profile       *AuthProfile `json:"profile,omitempty"`
	TimeoutSec    int          `json:"timeout_seconds,omitempty"`
}

// DesyncCacheFinding records a confirmed HTTP request smuggling or cache deception/poisoning gap.
type DesyncCacheFinding struct {
	CheckID      string  `json:"check_id"`
	Category     string  `json:"category"` // desync, h2_desync, cache_deception, cache_poisoning
	Title        string  `json:"title"`
	Verdict      string  `json:"verdict"`
	Severity     string  `json:"severity"`
	CWE          string  `json:"cwe"`
	CVSSv4Vector string  `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score  float64 `json:"cvss_v4_score,omitempty"`
	Evidence     string  `json:"evidence"`
	Remediation  string  `json:"remediation"`
}

// DesyncCacheAuditReport summarizes raw-socket HTTP/1.1 & H2 desync and cache security checks.
type DesyncCacheAuditReport struct {
	TargetURL         string               `json:"target_url"`
	BaselineLatencyMs int64                `json:"baseline_latency_ms"`
	FindingsCount     int                  `json:"findings_count"`
	Findings          []DesyncCacheFinding `json:"findings"`
	OverallVerdict    string               `json:"overall_verdict"`
	DurationMs        int64                `json:"duration_ms"`
}

// ExecuteDesyncAndCacheAudit runs safe differential CL.TE, TE.CL, H2.CL, H2.TE desync checks
// and Web Cache Deception / Unkeyed Header Cache Poisoning checks.
func ExecuteDesyncAndCacheAudit(ctx context.Context, opts DesyncCacheAuditOptions) (*DesyncCacheAuditReport, error) {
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
	if port == 5432 {
		return nil, fmt.Errorf("SCOPE_VIOLATION: port 5432 is prohibited")
	}
	reqPath := strings.TrimSpace(opts.Path)
	if reqPath == "" {
		reqPath = "/"
	}
	if !strings.HasPrefix(reqPath, "/") || HasHTTPControlOrSpace(reqPath) {
		return nil, fmt.Errorf("invalid path %q", opts.Path)
	}
	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 30 {
		timeout = 4
	}
	scheme := "http"
	if opts.UseTLS {
		scheme = "https"
	}
	addr := net.JoinHostPort(normHost, fmt.Sprintf("%d", port))
	baseURL := fmt.Sprintf("%s://%s", scheme, addr)

	rep := &DesyncCacheAuditReport{
		TargetURL: baseURL + reqPath,
		Findings:  make([]DesyncCacheFinding, 0),
	}
	addFinding := func(id, cat, title, verdict, sev, cwe, ev, rem string) {
		cls := ClassifyFinding(verdict, "OWASP-WSTG-INPV-15", cwe, sev)
		rep.Findings = append(rep.Findings, DesyncCacheFinding{
			CheckID: id, Category: cat, Title: title, Verdict: verdict,
			Severity: sev, CWE: cwe, CVSSv4Vector: cls.CVSSv4Vector, CVSSv4Score: cls.CVSSv4Score,
			Evidence: ev, Remediation: rem,
		})
	}

	probeTimeout := time.Duration(timeout) * time.Second

	// 1. Clean HTTP/1.1 Baseline Timing
	cleanReq := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping", reqPath, addr)
	baseSt, _, baseLat, _ := rawHTTP1Send(ctx, normHost, addr, opts.UseTLS, opts.StrictTLS, opts.CACertPEM, cleanReq, probeTimeout)
	rep.BaselineLatencyMs = baseLat

	// 2. CL.TE differential timing & ambiguous framing acceptance check
	// Front-end using Content-Length: 4 forwards "1\r\nZ"; back-end using TE stalls waiting for terminating chunk, OR server accepts ambiguous CL+TE without 400!
	clteReq := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\nZ\r\nQ", reqPath, addr)
	clteSt, clteTimedOut, clteLat, clteErr := rawHTTP1Send(ctx, normHost, addr, opts.UseTLS, opts.StrictTLS, opts.CACertPEM, clteReq, time.Duration(minInt(timeout, 2))*time.Second)
	if clteErr == nil && (clteTimedOut || clteLat > baseLat+1200) && baseSt > 0 && baseSt != 400 {
		addFinding("http_desync_cl_te", "desync", "HTTP/1.1 CL.TE Ambiguous Framing Timing Anomaly",
			"HTTP_DESYNC_CL_TE_SUSPECT", "high", "CWE-444",
			fmt.Sprintf("CL+TE probe caused timeout/delay (%dms vs baseline %dms, timedOut=%v)", clteLat, baseLat, clteTimedOut),
			"Reject requests containing both Content-Length and Transfer-Encoding with HTTP 400.")
	} else if clteSt >= 200 && clteSt < 300 {
		addFinding("http_desync_cl_te_accepted", "desync", "HTTP/1.1 Accepts Ambiguous Content-Length + Transfer-Encoding",
			"HTTP_AMBIGUOUS_CL_TE_ACCEPTED", "medium", "CWE-444",
			fmt.Sprintf("Server returned HTTP %d instead of 400 Bad Request for dual CL+TE headers.", clteSt),
			"Enforce RFC 9112 Section 6.3 and reject messages with both Content-Length and Transfer-Encoding.")
	}

	// 3. TE.CL differential timing check
	teclReq := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\nX", reqPath, addr)
	teclSt, teclTimedOut, teclLat, teclErr := rawHTTP1Send(ctx, normHost, addr, opts.UseTLS, opts.StrictTLS, opts.CACertPEM, teclReq, time.Duration(minInt(timeout, 2))*time.Second)
	if teclErr == nil && (teclTimedOut || teclLat > baseLat+1200) && baseSt > 0 && baseSt != 400 {
		addFinding("http_desync_te_cl", "desync", "HTTP/1.1 TE.CL Ambiguous Framing Timing Anomaly",
			"HTTP_DESYNC_TE_CL_SUSPECT", "high", "CWE-444",
			fmt.Sprintf("TE+CL probe caused timeout/delay (%dms vs baseline %dms, timedOut=%v)", teclLat, baseLat, teclTimedOut),
			"Reject requests containing both Transfer-Encoding and Content-Length with HTTP 400.")
	} else if teclSt >= 200 && teclSt < 300 && clteSt != teclSt {
		addFinding("http_desync_te_cl_accepted", "desync", "HTTP/1.1 TE.CL Framing Accepted",
			"HTTP_AMBIGUOUS_TE_CL_ACCEPTED", "medium", "CWE-444",
			fmt.Sprintf("Server returned HTTP %d for TE.CL dual-header probe.", teclSt),
			"Reject ambiguous Transfer-Encoding + Content-Length requests fail-closed.")
	}

	// 4. H2.CL & H2.TE check (via HTTP/2 ALPN if TLS enabled)
	if opts.UseTLS {
		if h2St, h2Err := rawH2HeaderSmuggleCheck(ctx, normHost, addr, scheme, reqPath, opts.StrictTLS, opts.CACertPEM, "transfer-encoding", "chunked", probeTimeout); h2Err == nil && h2St >= 200 && h2St < 300 {
			addFinding("http2_h2_te_accepted", "h2_desync", "HTTP/2 Accepted Forbidden Transfer-Encoding Header (H2.TE)",
				"H2_TE_DESYNC_RISK", "high", "CWE-444",
				fmt.Sprintf("HTTP/2 endpoint returned HTTP %d when forbidden header transfer-encoding: chunked was supplied.", h2St),
				"Reject HTTP/2 requests containing connection-specific headers (Transfer-Encoding, Connection) per RFC 9113.")
		}
		if h2CLSt, h2CLErr := rawH2MismatchedCLCheck(ctx, normHost, addr, scheme, reqPath, opts.StrictTLS, opts.CACertPEM, probeTimeout); h2CLErr == nil && h2CLSt >= 200 && h2CLSt < 300 {
			addFinding("http2_h2_cl_mismatch", "h2_desync", "HTTP/2 Accepted Mismatched Content-Length Header (H2.CL)",
				"H2_CL_DESYNC_RISK", "high", "CWE-444",
				fmt.Sprintf("HTTP/2 endpoint returned HTTP %d despite mismatched Content-Length vs DATA frame length.", h2CLSt),
				"Validate that HTTP/2 content-length strictly matches summed DATA frame bytes per RFC 9113 Section 8.1.1.")
		}
	}

	// 5. Web Cache Poisoning (unkeyed X-Forwarded-Host / X-Original-URL reflection persisted on clean replay)
	client, err := NewWebProbeHTTPClientWithTLS(probeTimeout, true, nil, &TLSClientOptions{
		StrictTLS: opts.StrictTLS || strings.TrimSpace(opts.CACertPEM) != "",
		CACertPEM: opts.CACertPEM,
	})
	if err == nil {
		buster := fmt.Sprintf("rico_cb_%d", time.Now().UnixNano()%1000000)
		sep := "?"
		if strings.Contains(reqPath, "?") {
			sep = "&"
		}
		poisonPath := reqPath + sep + buster + "=1"
		poisonCanary := "poison-canary.rric00.invalid"

		pReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+poisonPath, nil)
		pReq.Header.Set("X-Forwarded-Host", poisonCanary)
		pReq.Header.Set("X-Host", poisonCanary)
		if pResp, pErr := client.Do(pReq); pErr == nil {
			pb, _ := io.ReadAll(io.LimitReader(pResp.Body, 64*1024))
			_ = pResp.Body.Close()
			if strings.Contains(string(pb), poisonCanary) || strings.Contains(pResp.Header.Get("Location"), poisonCanary) {
				// Clean replay without poisoned headers
				cReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+poisonPath, nil)
				if cResp, cErr := client.Do(cReq); cErr == nil {
					cb, _ := io.ReadAll(io.LimitReader(cResp.Body, 64*1024))
					_ = cResp.Body.Close()
					if strings.Contains(string(cb), poisonCanary) || strings.Contains(cResp.Header.Get("Location"), poisonCanary) {
						addFinding("web_cache_poisoning", "cache_poisoning", "Web Cache Poisoning via Unkeyed X-Forwarded-Host",
							"WEB_CACHE_POISONING_CONFIRMED", "high", "CWE-444",
							fmt.Sprintf("Poisoned canary %q persisted in unauthenticated clean replay of %s.", poisonCanary, poisonPath),
							"Exclude unkeyed forwarding headers from cacheable responses or include them in Vary/cache keys.")
					}
				}
			}
		}

		// 6. Web Cache Deception (authenticated path with static .css suffix cached and served unauthenticated)
		protPath := strings.TrimSpace(opts.ProtectedPath)
		if protPath != "" && opts.Profile != nil {
			if !strings.HasPrefix(protPath, "/") {
				protPath = "/" + protPath
			}
			decepPath := strings.TrimRight(protPath, "/") + "/rico_deception_" + buster + ".css"
			mgr, mErr := NewAuthProfileManager([]AuthProfile{*opts.Profile})
			if mErr == nil {
				defer mgr.Zeroize()
				aReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+decepPath, nil)
				_ = mgr.ApplyToRequest(ctx, opts.Profile.Name, aReq, client, baseURL)
				if aResp, aErr := client.Do(aReq); aErr == nil {
					ab, _ := io.ReadAll(io.LimitReader(aResp.Body, 64*1024))
					_ = aResp.Body.Close()
					if aResp.StatusCode == http.StatusOK && len(ab) > 4 {
						uReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+decepPath, nil)
						if uResp, uErr := client.Do(uReq); uErr == nil {
							ub, _ := io.ReadAll(io.LimitReader(uResp.Body, 64*1024))
							_ = uResp.Body.Close()
							if uResp.StatusCode == http.StatusOK && bytes.Equal(ab, ub) {
								addFinding("web_cache_deception", "cache_deception", "Web Cache Deception Exposed Authenticated Payload on Static Suffix",
									"WEB_CACHE_DECEPTION_CONFIRMED", "high", "CWE-525",
									fmt.Sprintf("Unauthenticated request to %s returned identical 200 OK body (%d bytes) as authenticated user.", decepPath, len(ub)),
									"Do not cache authenticated dynamic routes by URL file extension; enforce Cache-Control: no-store and strict route matching.")
							}
						}
					}
				}
			}
		}
	}

	rep.FindingsCount = len(rep.Findings)
	if rep.FindingsCount > 0 {
		rep.OverallVerdict = "DESYNC_OR_CACHE_FINDINGS_CONFIRMED"
	} else {
		rep.OverallVerdict = "DESYNC_AND_CACHE_CONTROLS_VERIFIED"
	}
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

func rawHTTP1Send(ctx context.Context, host, addr string, useTLS, strictTLS bool, caPEM, rawReq string, timeout time.Duration) (int, bool, int64, error) {
	conn, err := dialRawSocket(ctx, host, addr, useTLS, strictTLS, caPEM, []string{"http/1.1"}, timeout)
	if err != nil {
		return 0, false, 0, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	t0 := time.Now()
	if _, err := io.WriteString(conn, rawReq); err != nil {
		return 0, false, time.Since(t0).Milliseconds(), err
	}
	resp, rErr := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	lat := time.Since(t0).Milliseconds()
	if rErr != nil {
		timedOut := false
		if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
			timedOut = true
		}
		return 0, timedOut, lat, nil
	}
	_ = resp.Body.Close()
	return resp.StatusCode, false, lat, nil
}

func rawH2HeaderSmuggleCheck(ctx context.Context, host, addr, scheme, reqPath string, strictTLS bool, caPEM, hdrName, hdrVal string, timeout time.Duration) (int, error) {
	return sendRawH2HeadersFrame(ctx, host, addr, scheme, http.MethodPost, reqPath, strictTLS, caPEM, map[string]string{hdrName: hdrVal}, []byte("ping"), timeout)
}

func rawH2MismatchedCLCheck(ctx context.Context, host, addr, scheme, reqPath string, strictTLS bool, caPEM string, timeout time.Duration) (int, error) {
	return sendRawH2HeadersFrame(ctx, host, addr, scheme, http.MethodPost, reqPath, strictTLS, caPEM, map[string]string{"content-length": "99"}, []byte("ping"), timeout)
}

func sendRawH2HeadersFrame(ctx context.Context, host, addr, scheme, method, reqPath string, strictTLS bool, caPEM string, extra map[string]string, body []byte, timeout time.Duration) (int, error) {
	conn, err := dialRawSocket(ctx, host, addr, true, strictTLS, caPEM, []string{"h2"}, timeout)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	if tc, ok := conn.(*tls.Conn); ok && tc.ConnectionState().NegotiatedProtocol != "h2" {
		return 0, fmt.Errorf("h2 not negotiated")
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		return 0, err
	}
	fr := http2.NewFramer(conn, conn)
	_ = fr.WriteSettings()

	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	_ = enc.WriteField(hpack.HeaderField{Name: ":method", Value: method})
	_ = enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: scheme})
	_ = enc.WriteField(hpack.HeaderField{Name: ":authority", Value: addr})
	_ = enc.WriteField(hpack.HeaderField{Name: ":path", Value: reqPath})
	for k, v := range extra {
		_ = enc.WriteField(hpack.HeaderField{Name: k, Value: v})
	}
	_ = fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: hb.Bytes(),
		EndHeaders:    true,
		EndStream:     len(body) == 0,
	})
	if len(body) > 0 {
		_ = fr.WriteData(1, true, body)
	}
	dec := hpack.NewDecoder(4096, nil)
	for {
		f, fErr := fr.ReadFrame()
		if fErr != nil {
			return 0, fErr
		}
		switch v := f.(type) {
		case *http2.SettingsFrame:
			if !v.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			fields, _ := dec.DecodeFull(v.HeaderBlockFragment())
			for _, hf := range fields {
				if hf.Name == ":status" {
					var st int
					_, _ = fmt.Sscanf(hf.Value, "%d", &st)
					return st, nil
				}
			}
		case *http2.RSTStreamFrame:
			return 400, nil
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
