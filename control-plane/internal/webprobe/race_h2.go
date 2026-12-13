package webprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// SinglePacketRaceOptions configures HTTP/2 multiplexed single-packet or HTTP/1.1 last-byte-sync race testing.
type SinglePacketRaceOptions struct {
	TargetHost    string            `json:"target_host"`
	TargetPort    int               `json:"target_port"`
	UseTLS        bool              `json:"use_tls,omitempty"`
	StrictTLS     bool              `json:"strict_tls,omitempty"`
	CACertPEM     string            `json:"ca_cert_pem,omitempty"`
	ForceH2C      bool              `json:"force_h2c,omitempty"`
	Method        string            `json:"method,omitempty"`
	Path          string            `json:"path"`
	ContentType   string            `json:"content_type,omitempty"`
	Body          string            `json:"body,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	Profile       *AuthProfile      `json:"profile,omitempty"`
	Concurrency   int               `json:"concurrency,omitempty"`   // 2..20 (default 8)
	MaxAllowed2xx int               `json:"max_allowed_2xx,omitempty"`
	TimeoutSec    int               `json:"timeout_seconds,omitempty"`
}

// SinglePacketRaceReport summarizes synchronized single-packet / last-byte-sync concurrency testing.
type SinglePacketRaceReport struct {
	TargetURL       string      `json:"target_url"`
	TransportMode   string      `json:"transport_mode"` // h2_single_packet, h1_last_byte_sync
	Concurrency     int         `json:"concurrency"`
	MaxAllowed2xx   int         `json:"max_allowed_2xx"`
	StatusCodes     []int       `json:"status_codes"`
	Count2xx        int         `json:"count_2xx"`
	Count409Or429   int         `json:"count_409_or_429"`
	LatencySpreadMs int64       `json:"latency_spread_ms"`
	RaceConfirmed   bool        `json:"race_confirmed"`
	Verdict         string      `json:"verdict"`
	CWE             string      `json:"cwe,omitempty"`
	CVSSv4Vector    string      `json:"cvss_v4_vector,omitempty"`
	CVSSv4Score     float64     `json:"cvss_v4_score,omitempty"`
	Evidence        string      `json:"evidence"`
	DurationMs      int64       `json:"duration_ms"`
}

// ExecuteSinglePacketRace executes an HTTP/2 multiplexed single-packet race attack (with HTTP/1.1
// last-byte-sync fallback) to detect TOCTOU/concurrency/idempotency/quota race conditions.
func ExecuteSinglePacketRace(ctx context.Context, opts SinglePacketRaceOptions) (*SinglePacketRaceReport, error) {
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
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") || HasHTTPControlOrSpace(reqPath) {
		return nil, fmt.Errorf("invalid path %q", opts.Path)
	}
	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = http.MethodPost
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = 8
	}
	if conc > 20 {
		conc = 20
	}
	maxAllowed := opts.MaxAllowed2xx
	if maxAllowed <= 0 {
		maxAllowed = 1
	}
	timeout := opts.TimeoutSec
	if timeout <= 0 || timeout > 30 {
		timeout = 8
	}

	scheme := "http"
	if opts.UseTLS {
		scheme = "https"
	}
	addr := net.JoinHostPort(normHost, fmt.Sprintf("%d", port))
	targetURL := fmt.Sprintf("%s://%s%s", scheme, addr, reqPath)

	reqHeaders := make(map[string]string)
	for k, v := range opts.Headers {
		reqHeaders[k] = v
	}
	if opts.ContentType != "" {
		reqHeaders["Content-Type"] = opts.ContentType
	} else if opts.Body != "" && headerLookupCI(reqHeaders, "Content-Type") == "" {
		reqHeaders["Content-Type"] = "application/json"
	}
	if opts.Profile != nil {
		if opts.Profile.AuthBearer != "" {
			reqHeaders["Authorization"] = "Bearer " + opts.Profile.AuthBearer
		}
		if len(opts.Profile.Cookies) > 0 {
			reqHeaders["Cookie"] = formatCookieJar(opts.Profile.Cookies)
		}
		for k, v := range opts.Profile.ExtraHeaders {
			reqHeaders[k] = v
		}
	}

	var statuses []int
	var mode string
	var spreadMs int64

	if opts.UseTLS || opts.ForceH2C {
		st, sp, h2Err := runH2SinglePacketBurst(ctx, normHost, addr, scheme, method, reqPath, reqHeaders, []byte(opts.Body), conc, opts.UseTLS, opts.StrictTLS, opts.CACertPEM, time.Duration(timeout)*time.Second)
		if h2Err == nil && len(st) > 0 {
			statuses = st
			spreadMs = sp
			mode = "h2_single_packet"
		}
	}
	if len(statuses) == 0 {
		st, sp, h1Err := runH1LastByteSyncBurst(ctx, normHost, addr, method, reqPath, reqHeaders, []byte(opts.Body), conc, opts.UseTLS, opts.StrictTLS, opts.CACertPEM, time.Duration(timeout)*time.Second)
		if h1Err != nil {
			return nil, h1Err
		}
		statuses = st
		spreadMs = sp
		mode = "h1_last_byte_sync"
	}

	count2xx := 0
	countConflict := 0
	for _, s := range statuses {
		if s >= 200 && s < 300 {
			count2xx++
		} else if s == http.StatusConflict || s == http.StatusTooManyRequests {
			countConflict++
		}
	}

	confirmed := count2xx > maxAllowed
	verdict := "RACE_CONDITION_MITIGATED"
	cwe := ""
	var vec string
	var score float64
	if confirmed {
		verdict = "RACE_CONDITION_CONFIRMED"
		cls := ClassifyFinding(verdict, "OWASP-API4:2023", "CWE-362", "high")
		cwe = cls.CWE
		vec = cls.CVSSv4Vector
		score = cls.CVSSv4Score
	}

	return &SinglePacketRaceReport{
		TargetURL:       targetURL,
		TransportMode:   mode,
		Concurrency:     conc,
		MaxAllowed2xx:   maxAllowed,
		StatusCodes:     statuses,
		Count2xx:        count2xx,
		Count409Or429:   countConflict,
		LatencySpreadMs: spreadMs,
		RaceConfirmed:   confirmed,
		Verdict:         verdict,
		CWE:             cwe,
		CVSSv4Vector:    vec,
		CVSSv4Score:     score,
		Evidence:        fmt.Sprintf("mode=%s concurrency=%d count_2xx=%d (max_allowed=%d) conflicts=%d spread_ms=%d", mode, conc, count2xx, maxAllowed, countConflict, spreadMs),
		DurationMs:      time.Since(start).Milliseconds(),
	}, nil
}

func runH2SinglePacketBurst(
	ctx context.Context,
	host, addr, scheme, method, reqPath string,
	headers map[string]string,
	body []byte,
	conc int,
	useTLS, strictTLS bool,
	caPEM string,
	timeout time.Duration,
) ([]int, int64, error) {
	conn, err := dialRawSocket(ctx, host, addr, useTLS, strictTLS, caPEM, []string{"h2"}, timeout)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = conn.Close() }()
	if tc, ok := conn.(*tls.Conn); ok {
		if tc.ConnectionState().NegotiatedProtocol != "h2" {
			return nil, 0, fmt.Errorf("server did not negotiate h2 ALPN")
		}
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		return nil, 0, err
	}
	framer := http2.NewFramer(conn, conn)
	if err := framer.WriteSettings(); err != nil {
		return nil, 0, err
	}

	var hbuf bytes.Buffer
	enc := hpack.NewEncoder(&hbuf)
	_ = enc.WriteField(hpack.HeaderField{Name: ":method", Value: method})
	_ = enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: scheme})
	_ = enc.WriteField(hpack.HeaderField{Name: ":authority", Value: addr})
	_ = enc.WriteField(hpack.HeaderField{Name: ":path", Value: reqPath})
	for k, v := range headers {
		_ = enc.WriteField(hpack.HeaderField{Name: strings.ToLower(k), Value: v})
	}
	hdrBytes := hbuf.Bytes()

	// Stage all N HEADERS + partial DATA frames (leaving final byte / END_STREAM for single-packet flush).
	var preBuf bytes.Buffer
	var gateBuf bytes.Buffer
	preFramer := http2.NewFramer(&preBuf, bytes.NewReader(nil))
	gateFramer := http2.NewFramer(&gateBuf, bytes.NewReader(nil))

	for i := 0; i < conc; i++ {
		sid := streamIDForBurstIndex(i)
		if len(body) > 0 {
			_ = preFramer.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      sid,
				BlockFragment: hdrBytes,
				EndHeaders:    true,
				EndStream:     false,
			})
			if len(body) > 1 {
				_ = preFramer.WriteData(sid, false, body[:len(body)-1])
			}
			_ = gateFramer.WriteData(sid, true, body[len(body)-1:])
		} else {
			_ = gateFramer.WriteHeaders(http2.HeadersFrameParam{
				StreamID:      sid,
				BlockFragment: hdrBytes,
				EndHeaders:    true,
				EndStream:     true,
			})
		}
	}

	if preBuf.Len() > 0 {
		if _, err := conn.Write(preBuf.Bytes()); err != nil {
			return nil, 0, err
		}
	}
	// Release all N final frames in a single TCP/TLS write (Single-Packet Attack).
	tGate := time.Now()
	if _, err := conn.Write(gateBuf.Bytes()); err != nil {
		return nil, 0, err
	}

	dec := hpack.NewDecoder(4096, nil)
	statusMap := make(map[uint32]int, conc)
	times := make([]time.Duration, 0, conc)
	doneStreams := 0

	for doneStreams < conc {
		f, fErr := framer.ReadFrame()
		if fErr != nil {
			break
		}
		switch fr := f.(type) {
		case *http2.SettingsFrame:
			if !fr.IsAck() {
				_ = framer.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !fr.IsAck() {
				_ = framer.WritePing(true, fr.Data)
			}
		case *http2.MetaHeadersFrame:
			for _, hf := range fr.Fields {
				if hf.Name == ":status" {
					var st int
					_, _ = fmt.Sscanf(hf.Value, "%d", &st)
					statusMap[fr.StreamID] = st
				}
			}
			if fr.StreamEnded() {
				doneStreams++
				times = append(times, time.Since(tGate))
			}
		case *http2.HeadersFrame:
			fields, _ := dec.DecodeFull(fr.HeaderBlockFragment())
			for _, hf := range fields {
				if hf.Name == ":status" {
					var st int
					_, _ = fmt.Sscanf(hf.Value, "%d", &st)
					statusMap[fr.StreamID] = st
				}
			}
			if fr.StreamEnded() {
				doneStreams++
				times = append(times, time.Since(tGate))
			}
		case *http2.DataFrame:
			if fr.StreamEnded() {
				doneStreams++
				times = append(times, time.Since(tGate))
			}
		case *http2.RSTStreamFrame:
			doneStreams++
		case *http2.GoAwayFrame:
			doneStreams = conc
		}
	}

	out := make([]int, 0, conc)
	for i := 0; i < conc; i++ {
		sid := streamIDForBurstIndex(i)
		if st, ok := statusMap[sid]; ok {
			out = append(out, st)
		}
	}
	var spreadMs int64
	if len(times) > 1 {
		minT, maxT := times[0], times[0]
		for _, t := range times[1:] {
			if t < minT {
				minT = t
			}
			if t > maxT {
				maxT = t
			}
		}
		spreadMs = (maxT - minT).Milliseconds()
	}
	return out, spreadMs, nil
}

func streamIDForBurstIndex(i int) uint32 {
	if i < 0 || i > (math.MaxUint32-1)/2 {
		return 1
	}
	return uint32(1 + i*2) // #nosec G115 - bounded to valid RFC 9113 client odd stream ID range
}

func runH1LastByteSyncBurst(
	ctx context.Context,
	host, addr, method, reqPath string,
	headers map[string]string,
	body []byte,
	conc int,
	useTLS, strictTLS bool,
	caPEM string,
	timeout time.Duration,
) ([]int, int64, error) {
	var rawReq bytes.Buffer
	fmt.Fprintf(&rawReq, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, reqPath, addr)
	for k, v := range headers {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Connection") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		fmt.Fprintf(&rawReq, "%s: %s\r\n", k, v)
	}
	if len(body) > 0 {
		fmt.Fprintf(&rawReq, "Content-Length: %d\r\n", len(body))
	}
	rawReq.WriteString("Connection: close\r\n\r\n")
	rawReq.Write(body)
	wire := rawReq.Bytes()
	if len(wire) < 2 {
		return nil, 0, fmt.Errorf("empty raw request")
	}
	prefix := wire[:len(wire)-1]
	lastByte := wire[len(wire)-1:]

	conns := make([]net.Conn, conc)
	for i := 0; i < conc; i++ {
		c, err := dialRawSocket(ctx, host, addr, useTLS, strictTLS, caPEM, []string{"http/1.1"}, timeout)
		if err != nil {
			for j := 0; j < i; j++ {
				_ = conns[j].Close()
			}
			return nil, 0, err
		}
		_ = c.SetDeadline(time.Now().Add(timeout))
		if _, wErr := c.Write(prefix); wErr != nil {
			_ = c.Close()
			for j := 0; j < i; j++ {
				_ = conns[j].Close()
			}
			return nil, 0, wErr
		}
		conns[i] = c
	}

	var readyWg sync.WaitGroup
	var doneWg sync.WaitGroup
	gate := make(chan struct{})
	statuses := make([]int, conc)
	latencies := make([]int64, conc)

	for i := 0; i < conc; i++ {
		readyWg.Add(1)
		doneWg.Add(1)
		go func(idx int, c net.Conn) {
			defer doneWg.Done()
			defer func() { _ = c.Close() }()
			readyWg.Done()
			<-gate
			t0 := time.Now()
			if _, err := c.Write(lastByte); err != nil {
				return
			}
			resp, rErr := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
			latencies[idx] = time.Since(t0).Milliseconds()
			if rErr == nil {
				statuses[idx] = resp.StatusCode
				_ = resp.Body.Close()
			}
		}(i, conns[i])
	}

	readyWg.Wait()
	close(gate)
	doneWg.Wait()

	var minL, maxL int64 = -1, 0
	var valid []int
	for i, s := range statuses {
		if s > 0 {
			valid = append(valid, s)
			if minL < 0 || latencies[i] < minL {
				minL = latencies[i]
			}
			if latencies[i] > maxL {
				maxL = latencies[i]
			}
		}
	}
	var spread int64
	if minL >= 0 {
		spread = maxL - minL
	}
	return valid, spread, nil
}

func dialRawSocket(
	ctx context.Context,
	host, addr string,
	useTLS, strictTLS bool,
	caPEM string,
	nextProtos []string,
	timeout time.Duration,
) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	if !useTLS {
		return d.DialContext(ctx, "tcp", addr)
	}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: !strictTLS, //nolint:gosec // controlled by strictTLS
		ServerName:         host,
		NextProtos:         nextProtos,
	}
	if strings.TrimSpace(caPEM) != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, fmt.Errorf("invalid ca_cert_pem")
		}
		tlsCfg.RootCAs = pool
	}
	return tls.DialWithDialer(d, "tcp", addr, tlsCfg)
}
