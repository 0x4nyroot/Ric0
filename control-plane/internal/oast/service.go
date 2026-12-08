package oast

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Protocol enumerates supported centralized OAST callback protocols.
const (
	ProtocolDNS  = "dns"
	ProtocolHTTP = "http"
	ProtocolSMTP = "smtp"
)

// Interaction captures a single out-of-band callback correlated to an OAST nonce.
type Interaction struct {
	ID             string    `json:"id"`
	RunID          string    `json:"run_id"`
	PlaybookRunID  string    `json:"playbook_run_id,omitempty"`
	StepID         string    `json:"step_id"`
	Nonce          string    `json:"oast_nonce"`
	Protocol       string    `json:"protocol"`
	SourceIP       string    `json:"source_ip"`
	RequestSummary string    `json:"request_summary"`
	SHA256Digest   string    `json:"sha256_digest"`
	ReceivedAt     time.Time `json:"received_at"`
}

// ServiceStatus summarizes centralized OAST listener and correlation state.
type ServiceStatus struct {
	Enabled           bool   `json:"enabled"`
	BaseDomain        string `json:"base_domain"`
	HTTPListenAddr    string `json:"http_listen_addr,omitempty"`
	DNSListenAddr     string `json:"dns_listen_addr,omitempty"`
	SMTPListenAddr    string `json:"smtp_listen_addr,omitempty"`
	TotalInteractions int    `json:"total_interactions"`
	ActiveNonces      int    `json:"active_nonces"`
}

type nonceRegistration struct {
	RunID         string
	PlaybookRunID string
	StepID        string
	CreatedAt     time.Time
}

// Service implements the Control Plane centralized OAST callback correlator (DNS/HTTP/SMTP).
type Service struct {
	baseDomain string
	hmacKey    []byte

	mu           sync.RWMutex
	nonces       map[string]nonceRegistration
	interactions []Interaction
	maxStored    int

	httpSrv  *http.Server
	httpAddr string
	dnsConn  *net.UDPConn
	dnsAddr  string
	smtpLn   net.Listener
	smtpAddr string

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
	seq      atomic.Uint64
}

// ServiceBroker adapts *Service to allocate pre-registered OAST nonces and poll asynchronously.
type ServiceBroker struct {
	svc   *Service
	runID string
}

// NewBroker creates an OASTBroker-compatible adapter bound to runID.
func (s *Service) NewBroker(runID string) *ServiceBroker {
	cleanRun := strings.TrimSpace(runID)
	if cleanRun == "" {
		cleanRun = fmt.Sprintf("webprobe-%d", time.Now().UnixNano())
	}
	return &ServiceBroker{svc: s, runID: cleanRun}
}

// AllocateNonce registers a deterministic, server-tracked OAST nonce and returns (nonce, fqdn, err).
func (b *ServiceBroker) AllocateNonce(_ context.Context, tag string) (string, string, error) {
	if b == nil || b.svc == nil {
		return "", "", errors.New("oast broker: service is nil")
	}
	cleanTag := strings.TrimSpace(tag)
	if cleanTag == "" {
		cleanTag = "probe"
	}
	n := b.svc.seq.Add(1)
	stepID := fmt.Sprintf("%s-%d", cleanTag, n)
	nonce, err := b.svc.GenerateNonce(b.runID, stepID, "")
	if err != nil {
		return "", "", err
	}
	st := b.svc.Status()
	domain := strings.TrimSpace(st.BaseDomain)
	if domain == "" {
		domain = "oast.rico.local"
	}
	// When running on an explicit loopback/IP listener without custom wildcard domain,
	// return the HTTP listener host:port directly so HTTP callbacks route without external DNS.
	if st.HTTPListenAddr != "" && (domain == "oast.rico.local" || net.ParseIP(strings.Split(domain, ":")[0]) != nil) {
		return nonce, st.HTTPListenAddr, nil
	}
	return nonce, nonce + "." + domain, nil
}

// PollInteraction polls the OAST service for a recorded callback matching nonce up to wait duration.
func (b *ServiceBroker) PollInteraction(ctx context.Context, nonce string, wait time.Duration) (bool, string) {
	if b == nil || b.svc == nil || strings.TrimSpace(nonce) == "" {
		return false, ""
	}
	check := func() (bool, string) {
		hits := b.svc.QueryInteractions("", nonce, "")
		if len(hits) > 0 {
			return true, fmt.Sprintf("%s:%s", hits[0].Protocol, hits[0].RequestSummary)
		}
		return false, ""
	}
	if hit, summary := check(); hit {
		return true, summary
	}
	if wait <= 0 {
		return false, ""
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return check()
		case <-deadline.C:
			return check()
		case <-ticker.C:
			if hit, summary := check(); hit {
				return true, summary
			}
		}
	}
}

// NewService constructs an OAST correlation service using an ephemeral 32-byte HMAC key if none is supplied.
func NewService(baseDomain string, hmacKey []byte) (*Service, error) {
	domain := strings.TrimSpace(strings.TrimSuffix(baseDomain, "."))
	if domain == "" {
		domain = "oast.rico.local"
	}
	key := make([]byte, 32)
	if len(hmacKey) >= 16 {
		key = append([]byte(nil), hmacKey...)
	} else {
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("oast: generate hmac key: %w", err)
		}
	}
	return &Service{
		baseDomain: domain,
		hmacKey:    key,
		nonces:     make(map[string]nonceRegistration),
		maxStored:  4096,
		stopCh:     make(chan struct{}),
	}, nil
}

// GenerateNonce creates and registers a single-use HMAC-SHA256(run_id, step_id) OAST nonce.
func (s *Service) GenerateNonce(runID, stepID, playbookRunID string) (string, error) {
	r := strings.TrimSpace(runID)
	st := strings.TrimSpace(stepID)
	if r == "" || st == "" {
		return "", errors.New("oast: run_id and step_id are required")
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	mac.Write([]byte(r + "|" + st))
	nonce := hex.EncodeToString(mac.Sum(nil))[:24]

	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonces[nonce] = nonceRegistration{
		RunID:         r,
		PlaybookRunID: strings.TrimSpace(playbookRunID),
		StepID:        st,
		CreatedAt:     time.Now().UTC(),
	}
	return nonce, nil
}

// VerifyNonce checks whether a nonce matches HMAC-SHA256(run_id, step_id) in constant time.
func (s *Service) VerifyNonce(nonce, runID, stepID string) bool {
	if len(nonce) != 24 || runID == "" || stepID == "" {
		return false
	}
	mac := hmac.New(sha256.New, s.hmacKey)
	mac.Write([]byte(runID + "|" + stepID))
	expected := hex.EncodeToString(mac.Sum(nil))[:24]
	return hmac.Equal([]byte(strings.ToLower(nonce)), []byte(expected))
}

// RecordInteraction validates and stores an observed OAST callback with SHA-256 evidence hashing.
func (s *Service) RecordInteraction(protocol, nonce, sourceIP, summary string) (Interaction, bool) {
	cleanNonce := strings.ToLower(strings.TrimSpace(nonce))
	if cleanNonce == "" {
		return Interaction{}, false
	}
	proto := strings.ToLower(strings.TrimSpace(protocol))
	switch proto {
	case ProtocolDNS, ProtocolHTTP, ProtocolSMTP:
	default:
		return Interaction{}, false
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	reg, ok := s.nonces[cleanNonce]
	if !ok {
		return Interaction{}, false
	}
	if len(summary) > 1024 {
		summary = summary[:1024]
	}
	sum := sha256.Sum256([]byte(proto + "|" + cleanNonce + "|" + sourceIP + "|" + summary))
	var idBytes [16]byte
	_, _ = rand.Read(idBytes[:])
	rec := Interaction{
		ID:             hex.EncodeToString(idBytes[:]),
		RunID:          reg.RunID,
		PlaybookRunID:  reg.PlaybookRunID,
		StepID:         reg.StepID,
		Nonce:          cleanNonce,
		Protocol:       proto,
		SourceIP:       strings.TrimSpace(sourceIP),
		RequestSummary: summary,
		SHA256Digest:   hex.EncodeToString(sum[:]),
		ReceivedAt:     time.Now().UTC(),
	}
	if len(s.interactions) >= s.maxStored {
		copy(s.interactions, s.interactions[1:])
		s.interactions[len(s.interactions)-1] = rec
	} else {
		s.interactions = append(s.interactions, rec)
	}
	return rec, true
}

// QueryInteractions returns recorded callbacks filtered by runID, nonce, and protocol.
func (s *Service) QueryInteractions(runID, nonce, protocol string) []Interaction {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Interaction, 0)
	for _, it := range s.interactions {
		if runID != "" && it.RunID != runID && it.PlaybookRunID != runID {
			continue
		}
		if nonce != "" && !strings.EqualFold(it.Nonce, nonce) {
			continue
		}
		if protocol != "" && !strings.EqualFold(it.Protocol, protocol) {
			continue
		}
		out = append(out, it)
	}
	return out
}

// Status returns current OAST listener addresses and counters.
func (s *Service) Status() ServiceStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ServiceStatus{
		Enabled:           true,
		BaseDomain:        s.baseDomain,
		HTTPListenAddr:    s.httpAddr,
		DNSListenAddr:     s.dnsAddr,
		SMTPListenAddr:    s.smtpAddr,
		TotalInteractions: len(s.interactions),
		ActiveNonces:      len(s.nonces),
	}
}

// StartHTTPListener binds an HTTP OAST callback listener on addr (e.g. "127.0.0.1:0").
func (s *Service) StartHTTPListener(addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		nonce := extractNonceFromHTTP(r, s.baseDomain)
		if nonce == "" {
			http.Error(w, "missing oast nonce", http.StatusNotFound)
			return
		}
		bodyPreview, _ := io.ReadAll(io.LimitReader(r.Body, 512))
		summary := fmt.Sprintf("%s %s host=%s body=%s", r.Method, r.URL.Path, r.Host, string(bodyPreview))
		hostIP, _, _ := net.SplitHostPort(r.RemoteAddr)
		if hostIP == "" {
			hostIP = r.RemoteAddr
		}
		if rec, ok := s.RecordInteraction(ProtocolHTTP, nonce, hostIP, summary); ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"observed":true,"oast_nonce":%q,"sha256":%q}`, rec.Nonce, rec.SHA256Digest)
			return
		}
		http.Error(w, "unknown nonce", http.StatusNotFound)
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}
	s.mu.Lock()
	s.httpSrv = srv
	s.httpAddr = ln.Addr().String()
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// StartDNSListener binds a UDP DNS OAST callback listener on addr (e.g. "127.0.0.1:0").
func (s *Service) StartDNSListener(addr string) (string, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return "", err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.dnsConn = conn
	s.dnsAddr = conn.LocalAddr().String()
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, 512)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, raddr, rErr := conn.ReadFromUDP(buf)
			if rErr != nil {
				select {
				case <-s.stopCh:
					return
				default:
					if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
						continue
					}
					return
				}
			}
			if n < 13 {
				continue
			}
			qname := parseDNSQName(buf[:n])
			nonce := extractNonceFromDomain(qname, s.baseDomain)
			if nonce != "" {
				s.RecordInteraction(ProtocolDNS, nonce, raddr.IP.String(), "DNS QUERY "+qname)
			}
			resp := buildMinimalDNSResponse(buf[:n])
			if len(resp) > 0 {
				_, _ = conn.WriteToUDP(resp, raddr)
			}
		}
	}()
	return conn.LocalAddr().String(), nil
}

// StartSMTPListener binds a lightweight SMTP OAST callback listener on addr.
func (s *Service) StartSMTPListener(addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.smtpLn = ln
	s.smtpAddr = ln.Addr().String()
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				select {
				case <-s.stopCh:
					return
				default:
					return
				}
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = c.Write([]byte("220 oast.rico.local ESMTP Rric00\r\n"))
				buf := make([]byte, 1024)
				for {
					n, rErr := c.Read(buf)
					if n > 0 {
						line := string(buf[:n])
						upper := strings.ToUpper(line)
						if strings.Contains(upper, "RCPT TO:") {
							if nonce := extractNonceFromEmail(line); nonce != "" {
								hostIP, _, _ := net.SplitHostPort(c.RemoteAddr().String())
								s.RecordInteraction(ProtocolSMTP, nonce, hostIP, strings.TrimSpace(line))
							}
							_, _ = c.Write([]byte("250 OK\r\n"))
						} else if strings.Contains(upper, "QUIT") {
							_, _ = c.Write([]byte("221 Bye\r\n"))
							return
						} else {
							_, _ = c.Write([]byte("250 OK\r\n"))
						}
					}
					if rErr != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), nil
}

// Stop gracefully shuts down all active OAST listeners and waits for all goroutines.
func (s *Service) Stop(ctx context.Context) error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.mu.RLock()
	httpSrv := s.httpSrv
	dnsConn := s.dnsConn
	smtpLn := s.smtpLn
	s.mu.RUnlock()

	var firstErr error
	if httpSrv != nil {
		if err := httpSrv.Shutdown(ctx); err != nil {
			firstErr = err
		}
	}
	if dnsConn != nil {
		_ = dnsConn.Close()
	}
	if smtpLn != nil {
		_ = smtpLn.Close()
	}
	s.wg.Wait()
	return firstErr
}

func extractNonceFromHTTP(r *http.Request, baseDomain string) string {
	trimmed := strings.Trim(r.URL.Path, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) >= 2 && (parts[0] == "oast" || parts[0] == "ssrf" || parts[0] == "xxe") {
		return parts[1]
	}
	if len(parts) == 1 && len(parts[0]) == 24 {
		return parts[0]
	}
	hostOnly := strings.Split(r.Host, ":")[0]
	return extractNonceFromDomain(hostOnly, baseDomain)
}

func extractNonceFromDomain(qname, baseDomain string) string {
	clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	suffix := "." + strings.ToLower(baseDomain)
	if strings.HasSuffix(clean, suffix) {
		sub := strings.TrimSuffix(clean, suffix)
		labels := strings.Split(sub, ".")
		return labels[len(labels)-1]
	}
	labels := strings.Split(clean, ".")
	if len(labels) > 0 && len(labels[0]) == 24 {
		return labels[0]
	}
	return ""
}

func extractNonceFromEmail(line string) string {
	atIdx := strings.Index(line, "@")
	if atIdx <= 0 {
		return ""
	}
	left := line[:atIdx]
	left = strings.TrimSpace(left)
	if lt := strings.LastIndex(left, "<"); lt >= 0 {
		left = left[lt+1:]
	} else if colon := strings.LastIndex(left, ":"); colon >= 0 {
		left = strings.TrimSpace(left[colon+1:])
	}
	return left
}

func parseDNSQName(pkt []byte) string {
	if len(pkt) < 13 {
		return ""
	}
	pos := 12
	var labels []string
	for pos < len(pkt) {
		l := int(pkt[pos])
		if l == 0 {
			break
		}
		if l > 63 || pos+1+l > len(pkt) {
			return ""
		}
		labels = append(labels, string(pkt[pos+1:pos+1+l]))
		pos += 1 + l
	}
	return strings.Join(labels, ".")
}

func buildMinimalDNSResponse(req []byte) []byte {
	if len(req) < 12 {
		return nil
	}
	resp := make([]byte, len(req))
	copy(resp, req)
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=0
	resp[6] = 0
	resp[7] = 0
	return resp
}
