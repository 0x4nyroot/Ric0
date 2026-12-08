package webprobe

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 - RFC 6455 Sec-WebSocket-Accept handshake requires SHA-1
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"context"
)

// WSAuditOptions configures deep RFC 6455 WebSocket security validation (CSWSH, AuthZ replay, message fuzzing).
type WSAuditOptions struct {
	TargetHost      string                                                            `json:"target_host"`
	TargetPort      int                                                               `json:"target_port"`
	UseTLS          bool                                                              `json:"use_tls,omitempty"`
	StrictTLS       bool                                                              `json:"strict_tls,omitempty"`
	CACertPEM       string                                                            `json:"ca_cert_pem,omitempty"`
	Path            string                                                            `json:"ws_path,omitempty"`
	UntrustedOrigin string                                                            `json:"untrusted_origin,omitempty"`
	SampleMessages  []string                                                          `json:"sample_messages,omitempty"`
	Profiles        []AuthProfile                                                     `json:"profiles,omitempty"`
	TimeoutSec      int                                                               `json:"timeout_seconds,omitempty"`
	DialContext     func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
}

// WSFinding records one confirmed WebSocket vulnerability.
type WSFinding struct {
	CheckID      string  `json:"check_id"`
	Title        string  `json:"title"`
	Verdict      string  `json:"verdict"`
	Severity     string  `json:"severity"`
	CWE          string  `json:"cwe"`
	CVSSv4Vector string  `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score  float64 `json:"cvss_v4_score,omitempty"`
	Evidence     string  `json:"evidence"`
	Remediation  string  `json:"remediation"`
}

// WSAuditReport summarizes WebSocket handshake, schema capture, replay AuthZ, and frame fuzzing checks.
type WSAuditReport struct {
	TargetURL             string      `json:"target_url"`
	HandshakeSucceeded    bool        `json:"handshake_succeeded"`
	CSWSHVulnerable       bool        `json:"cswsh_vulnerable"`
	UnauthReplayAllowed   bool        `json:"unauth_replay_allowed"`
	CapturedSchemaSamples []string    `json:"captured_schema_samples,omitempty"`
	ObservedMessageKeys   []string    `json:"observed_message_keys,omitempty"`
	FindingsCount         int         `json:"findings_count"`
	Findings              []WSFinding `json:"findings"`
	OverallVerdict        string      `json:"overall_verdict"`
	DurationMs            int64       `json:"duration_ms"`
}

// ExecuteWebSocketAudit runs CSWSH origin validation, message schema capture,
// unauthenticated/low-priv replay checks, and JSON/text frame fuzzing over RFC 6455.
func ExecuteWebSocketAudit(ctx context.Context, opts WSAuditOptions) (*WSAuditReport, error) {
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
	wsPath := strings.TrimSpace(opts.Path)
	if wsPath == "" {
		wsPath = "/ws"
	}
	if !strings.HasPrefix(wsPath, "/") {
		wsPath = "/" + wsPath
	}
	if HasHTTPControlOrSpace(wsPath) {
		return nil, fmt.Errorf("invalid ws_path %q", opts.Path)
	}
	untrustedOrigin := strings.TrimSpace(opts.UntrustedOrigin)
	if untrustedOrigin == "" {
		untrustedOrigin = "https://untrusted.example.invalid"
	}
	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 30 {
		timeout = 5
	}

	scheme := "ws"
	if opts.UseTLS {
		scheme = "wss"
	}
	rep := &WSAuditReport{
		TargetURL: fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(normHost, fmt.Sprintf("%d", port)), wsPath),
		Findings:  make([]WSFinding, 0),
	}

	addFinding := func(id, title, verdict, sev, cwe, ev, rem string) {
		cls := ClassifyFinding(verdict, "OWASP-WSTG-CLNT-10", cwe, sev)
		rep.Findings = append(rep.Findings, WSFinding{
			CheckID: id, Title: title, Verdict: verdict, Severity: sev, CWE: cwe,
			CVSSv4Vector: cls.CVSSv4Vector, CVSSv4Score: cls.CVSSv4Score,
			Evidence: ev, Remediation: rem,
		})
	}

	// 1. CSWSH check (untrusted Origin)
	cswshConn, _, stCSWSH, errCSWSH := dialWebSocket(ctx, normHost, port, opts.UseTLS, opts.StrictTLS, opts.CACertPEM, wsPath, untrustedOrigin, nil, time.Duration(timeout)*time.Second)
	if errCSWSH == nil && stCSWSH == http.StatusSwitchingProtocols {
		rep.CSWSHVulnerable = true
		rep.HandshakeSucceeded = true
		_ = cswshConn.Close()
		addFinding("ws_cswsh_origin_accepted", "Cross-Site WebSocket Hijacking (CSWSH) Untrusted Origin Accepted",
			"CSWSH_ORIGIN_BYPASS_CONFIRMED", "high", "CWE-1385",
			fmt.Sprintf("WebSocket upgrade succeeded (101 Switching Protocols) with untrusted Origin: %s", untrustedOrigin),
			"Validate the Origin header strictly against an explicit allowlist during WebSocket handshake.")
	} else if cswshConn != nil {
		_ = cswshConn.Close()
	}

	// 2. Authorized handshake + initial message schema capture + frame fuzzing
	var authProf *AuthProfile
	if len(opts.Profiles) > 0 {
		authProf = &opts.Profiles[0]
	}
	sameOrigin := fmt.Sprintf("http://%s", net.JoinHostPort(normHost, fmt.Sprintf("%d", port)))
	if opts.UseTLS {
		sameOrigin = fmt.Sprintf("https://%s", net.JoinHostPort(normHost, fmt.Sprintf("%d", port)))
	}
	conn, br, stAuth, errAuth := dialWebSocket(ctx, normHost, port, opts.UseTLS, opts.StrictTLS, opts.CACertPEM, wsPath, sameOrigin, authProf, time.Duration(timeout)*time.Second)
	if errAuth != nil || stAuth != http.StatusSwitchingProtocols {
		rep.FindingsCount = len(rep.Findings)
		if rep.FindingsCount > 0 {
			rep.OverallVerdict = "WEBSOCKET_VULNERABILITIES_CONFIRMED"
		} else {
			rep.OverallVerdict = "WEBSOCKET_HARDENED_OR_UNAVAILABLE"
		}
		rep.DurationMs = time.Since(start).Milliseconds()
		return rep, nil
	}
	rep.HandshakeSucceeded = true
	defer func() { _ = conn.Close() }()

	// Capture any server-push greeting message to infer JSON schema.
	_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if msg, rErr := readWSFrameText(br); rErr == nil && msg != "" {
		rep.CapturedSchemaSamples = append(rep.CapturedSchemaSamples, truncateProofSnippet(msg, 512))
		rep.ObservedMessageKeys = uniqueNonEmptyStrings(append(rep.ObservedMessageKeys, extractJSONObjectKeys(msg)...))
	}

	// Replay check: if auth profile was provided, test whether an unauthenticated handshake + message succeeds.
	replayMsgs := append([]string(nil), opts.SampleMessages...)
	if len(replayMsgs) == 0 {
		if len(rep.ObservedMessageKeys) > 0 {
			replayMsgs = append(replayMsgs, buildJSONTemplate(rep.ObservedMessageKeys, nil))
		} else {
			replayMsgs = append(replayMsgs, `{"action":"ping"}`)
		}
	}

	if authProf != nil && authProf.Role != "anonymous" {
		unauthConn, ubr, ust, uerr := dialWebSocket(ctx, normHost, port, opts.UseTLS, opts.StrictTLS, opts.CACertPEM, wsPath, sameOrigin, nil, time.Duration(timeout)*time.Second)
		if uerr == nil && ust == http.StatusSwitchingProtocols {
			_ = writeWSFrameText(unauthConn, replayMsgs[0])
			_ = unauthConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if reply, rrErr := readWSFrameText(ubr); rrErr == nil && reply != "" && !strings.Contains(strings.ToLower(reply), "unauthorized") && !strings.Contains(strings.ToLower(reply), "forbidden") {
				rep.UnauthReplayAllowed = true
				addFinding("ws_unauthenticated_replay", "WebSocket Allows Unauthenticated Message Replay",
					"WS_UNAUTHENTICATED_REPLAY_CONFIRMED", "high", "CWE-306",
					fmt.Sprintf("Unauthenticated WebSocket client received non-error reply: %s", truncateProofSnippet(reply, 200)),
					"Authenticate every WebSocket upgrade and validate authorization per message.")
			}
			_ = unauthConn.Close()
		}
	}

	// In-frame fuzzing (SQL error / SSTI evaluation / reflected XSS echo in JSON/text frames)
	fuzzPayloads := []struct {
		kind  string
		cwe   string
		value string
		check func(string) bool
	}{
		{"ssti_eval", "CWE-1336", "{{1337*7}}", func(r string) bool { return strings.Contains(r, "9359") && !strings.Contains(r, "1337*7") }},
		{"sqli_error", "CWE-89", "' OR '1'='1", func(r string) bool {
			low := strings.ToLower(r)
			return strings.Contains(low, "sql syntax") || strings.Contains(low, "sqlite") || strings.Contains(low, "postgresql")
		}},
		{"xss_unescaped", "CWE-79", "<rico-ws-xss>", func(r string) bool { return strings.Contains(r, "<rico-ws-xss>") }},
	}

	for _, fp := range fuzzPayloads {
		if ctx.Err() != nil {
			break
		}
		var framePayload string
		if len(rep.ObservedMessageKeys) > 0 {
			m := map[string]string{}
			for _, k := range rep.ObservedMessageKeys {
				m[k] = fp.value
			}
			b, _ := json.Marshal(m)
			framePayload = string(b)
		} else {
			framePayload = fmt.Sprintf(`{"message":%q}`, fp.value)
		}
		if wErr := writeWSFrameText(conn, framePayload); wErr != nil {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if reply, rErr := readWSFrameText(br); rErr == nil && fp.check(reply) {
			addFinding("ws_frame_fuzz_"+fp.kind, "WebSocket Message Frame Injection Signal ("+fp.kind+")",
				"WS_INJECTION_SIGNAL_CONFIRMED", "high", fp.cwe,
				fmt.Sprintf("Payload %q produced response: %s", framePayload, truncateProofSnippet(reply, 200)),
				"Validate, parameterize, and sanitize all inbound WebSocket message frames.")
		}
	}

	rep.FindingsCount = len(rep.Findings)
	if rep.FindingsCount > 0 {
		rep.OverallVerdict = "WEBSOCKET_VULNERABILITIES_CONFIRMED"
	} else {
		rep.OverallVerdict = "WEBSOCKET_CONTROLS_VERIFIED"
	}
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

func dialWebSocket(
	ctx context.Context,
	host string,
	port int,
	useTLS, strictTLS bool,
	caPEM, wsPath, origin string,
	prof *AuthProfile,
	timeout time.Duration,
) (net.Conn, *bufio.Reader, int, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	var err error
	if useTLS {
		tlsCfg := &tls.Config{InsecureSkipVerify: !strictTLS, ServerName: host} //nolint:gosec // controlled by strictTLS
		if strings.TrimSpace(caPEM) != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(caPEM)) {
				return nil, nil, 0, fmt.Errorf("invalid ca_cert_pem")
			}
			tlsCfg.RootCAs = pool
		}
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, nil, 0, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\n", wsPath)
	fmt.Fprintf(&req, "Host: %s\r\n", addr)
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&req, "Sec-WebSocket-Key: %s\r\n", wsKey)
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	if origin != "" {
		fmt.Fprintf(&req, "Origin: %s\r\n", origin)
	}
	if prof != nil {
		if prof.AuthBearer != "" {
			fmt.Fprintf(&req, "Authorization: Bearer %s\r\n", prof.AuthBearer)
		}
		if len(prof.Cookies) > 0 {
			var cks []string
			for k, v := range prof.Cookies {
				cks = append(cks, k+"="+v)
			}
			fmt.Fprintf(&req, "Cookie: %s\r\n", strings.Join(cks, "; "))
		}
	}
	req.WriteString("\r\n")

	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = conn.Close()
		return nil, nil, 0, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, nil, 0, err
	}
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusSwitchingProtocols {
		h := sha1.New() //nolint:gosec // RFC 6455 Sec-WebSocket-Accept handshake mandate
		h.Write([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		expectedAccept := base64.StdEncoding.EncodeToString(h.Sum(nil))
		if !strings.EqualFold(strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")), expectedAccept) {
			_ = conn.Close()
			return nil, nil, resp.StatusCode, fmt.Errorf("invalid Sec-WebSocket-Accept")
		}
	}
	return conn, br, resp.StatusCode, nil
}

func writeWSFrameText(conn net.Conn, text string) error {
	payload := []byte(text)
	var hdr []byte
	hdr = append(hdr, 0x81) // FIN=1, opcode=1 (text)
	plen := len(payload)
	if plen < 126 {
		hdr = append(hdr, byte(0x80|plen)) // MASK=1
	} else if plen <= 65535 {
		hdr = append(hdr, 0x80|126)
		ext := [2]byte{byte((plen >> 8) & 0xff), byte(plen & 0xff)} // #nosec G115 - plen bounded to <= 65535
		hdr = append(hdr, ext[:]...)
	} else {
		return fmt.Errorf("ws payload too large")
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	hdr = append(hdr, mask[:]...)
	masked := make([]byte, plen)
	for i := 0; i < plen; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := conn.Write(hdr); err != nil {
		return err
	}
	_, err := conn.Write(masked)
	return err
}

func readWSFrameText(br *bufio.Reader) (string, error) {
	b1, err := br.ReadByte()
	if err != nil {
		return "", err
	}
	b2, err := br.ReadByte()
	if err != nil {
		return "", err
	}
	_ = b1
	masked := (b2 & 0x80) != 0
	plen := uint64(b2 & 0x7f)
	if plen == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return "", err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	} else if plen == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return "", err
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}
	if plen > 256*1024 {
		return "", fmt.Errorf("ws frame too large")
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return "", err
		}
	}
	data := make([]byte, plen)
	if _, err := io.ReadFull(br, data); err != nil {
		return "", err
	}
	if masked {
		for i := range data {
			data[i] ^= mask[i%4]
		}
	}
	return string(data), nil
}
