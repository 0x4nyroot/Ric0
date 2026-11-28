package cluster

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc/credentials"
)

var (
	// ErrMTLSConfigMissing is returned when strict mTLS credentials (CA, cert, key) are incomplete.
	ErrMTLSConfigMissing = errors.New("cluster: fail-closed mTLS requires CA, certificate, and private key")
)

// ClusterTLSConfig configures strict TLS 1.3 mutual authentication (mTLS) between
// Master Control Plane, Regional/Zone Slaves, and MCP Gateways.
type ClusterTLSConfig struct {
	CAFile     string
	CertFile   string
	KeyFile    string
	CAPEM      []byte
	CertPEM    []byte
	KeyPEM     []byte
	ServerName string
}

func (c ClusterTLSConfig) loadPEMBytes() (caPEM, certPEM, keyPEM []byte, err error) {
	caPEM = c.CAPEM
	if len(caPEM) == 0 && c.CAFile != "" {
		caPEM, err = os.ReadFile(c.CAFile)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed reading mTLS CA file '%s': %w", c.CAFile, err)
		}
	}
	certPEM = c.CertPEM
	if len(certPEM) == 0 && c.CertFile != "" {
		certPEM, err = os.ReadFile(c.CertFile)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed reading mTLS cert file '%s': %w", c.CertFile, err)
		}
	}
	keyPEM = c.KeyPEM
	if len(keyPEM) == 0 && c.KeyFile != "" {
		keyPEM, err = os.ReadFile(c.KeyFile)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("failed reading mTLS key file '%s': %w", c.KeyFile, err)
		}
	}
	if len(caPEM) == 0 || len(certPEM) == 0 || len(keyPEM) == 0 {
		return nil, nil, nil, ErrMTLSConfigMissing
	}
	return caPEM, certPEM, keyPEM, nil
}

func parseTLSPairAndCA(cfg ClusterTLSConfig) (tls.Certificate, *x509.CertPool, error) {
	caPEM, certPEM, keyPEM, err := cfg.loadPEMBytes()
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("cluster: invalid mTLS certificate/key pair: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return tls.Certificate{}, nil, errors.New("cluster: failed to parse any valid certificate from mTLS CA PEM")
	}
	return cert, caPool, nil
}

// LoadServerTLSCredentials loads fail-closed TLS 1.3 mTLS server credentials requiring valid CA-signed client certs.
func LoadServerTLSCredentials(cfg ClusterTLSConfig) (credentials.TransportCredentials, error) {
	cert, caPool, err := parseTLSPairAndCA(cfg)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		MinVersion:   tls.VersionTLS13,
	}
	return credentials.NewTLS(tlsCfg), nil
}

// LoadClientTLSCredentials loads fail-closed TLS 1.3 mTLS client credentials verifying Master's server certificate.
func LoadClientTLSCredentials(cfg ClusterTLSConfig) (credentials.TransportCredentials, error) {
	cert, caPool, err := parseTLSPairAndCA(cfg)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		ServerName:   cfg.ServerName,
		MinVersion:   tls.VersionTLS13,
	}
	return credentials.NewTLS(tlsCfg), nil
}

// GeneratedClusterPKI holds an ephemeral ECDSA P-256 cluster CA and leaf certificates
// for Master, Slave, and MCP Gateway mTLS communication.
type GeneratedClusterPKI struct {
	CAPEM         []byte
	CAKeyPEM      []byte
	MasterCertPEM []byte
	MasterKeyPEM  []byte
	SlaveCertPEM  []byte
	SlaveKeyPEM   []byte
	MCPCertPEM    []byte
	MCPKeyPEM     []byte

	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
}

// MasterTLSConfig returns ClusterTLSConfig ready for Master gRPC listener.
func (p *GeneratedClusterPKI) MasterTLSConfig() ClusterTLSConfig {
	return ClusterTLSConfig{
		CAPEM:   p.CAPEM,
		CertPEM: p.MasterCertPEM,
		KeyPEM:  p.MasterKeyPEM,
	}
}

// SlaveTLSConfig returns ClusterTLSConfig ready for Slave outbound gRPC dialer.
func (p *GeneratedClusterPKI) SlaveTLSConfig() ClusterTLSConfig {
	return ClusterTLSConfig{
		CAPEM:   p.CAPEM,
		CertPEM: p.SlaveCertPEM,
		KeyPEM:  p.SlaveKeyPEM,
	}
}

// MCPClientTLSConfig returns ClusterTLSConfig ready for MCP gRPC client.
func (p *GeneratedClusterPKI) MCPClientTLSConfig() ClusterTLSConfig {
	return ClusterTLSConfig{
		CAPEM:   p.CAPEM,
		CertPEM: p.MCPCertPEM,
		KeyPEM:  p.MCPKeyPEM,
	}
}

// WriteToDir persists generated cluster PEM artifacts to disk with restrictive key permissions.
func (p *GeneratedClusterPKI) WriteToDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"ca.crt", p.CAPEM, 0o644},
		{"ca.key", p.CAKeyPEM, 0o600},
		{"master.crt", p.MasterCertPEM, 0o644},
		{"master.key", p.MasterKeyPEM, 0o600},
		{"slave.crt", p.SlaveCertPEM, 0o644},
		{"slave.key", p.SlaveKeyPEM, 0o600},
		{"mcp-client.crt", p.MCPCertPEM, 0o644},
		{"mcp-client.key", p.MCPKeyPEM, 0o600},
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return fmt.Errorf("failed writing %s: %w", f.name, err)
		}
	}
	return nil
}

// GenerateClusterPKI generates a fresh ECDSA P-256 cluster CA plus Master, Slave, and MCP mTLS leaf certificates.
func GenerateClusterPKI(extraHosts []string) (*GeneratedClusterPKI, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed generating CA key: %w", err)
	}
	caSerial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().Add(-5 * time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "rric00-cluster-ca", Organization: []string{"Rric00 Cluster Authority"}},
		NotBefore:             now,
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("failed creating cluster CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	caPEM := encodeCertPEM(caDER)
	caKeyPEM, err := encodeECKeyPEM(caKey)
	if err != nil {
		return nil, err
	}

	dnsNames := []string{"localhost", "master.rico.internal", "rico-master"}
	ipAddrs := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, h := range extraHosts {
		if ip := net.ParseIP(h); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else if h != "" {
			dnsNames = append(dnsNames, h)
		}
	}

	masterCert, masterKey, err := signLeafCert(caCert, caKey, "master.rico.internal", nil, dnsNames, ipAddrs,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, 180)
	if err != nil {
		return nil, err
	}
	slaveCert, slaveKey, err := signLeafCert(caCert, caKey, "slave.rico.internal", nil,
		[]string{"localhost", "slave.rico.internal"}, ipAddrs,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, 180)
	if err != nil {
		return nil, err
	}
	mcpCert, mcpKey, err := signLeafCert(caCert, caKey, "mcp.rico.internal", nil,
		[]string{"localhost", "mcp.rico.internal"}, ipAddrs,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, 180)
	if err != nil {
		return nil, err
	}

	return &GeneratedClusterPKI{
		CAPEM:         caPEM,
		CAKeyPEM:      caKeyPEM,
		MasterCertPEM: masterCert,
		MasterKeyPEM:  masterKey,
		SlaveCertPEM:  slaveCert,
		SlaveKeyPEM:   slaveKey,
		MCPCertPEM:    mcpCert,
		MCPKeyPEM:     mcpKey,
		caCert:        caCert,
		caKey:         caKey,
	}, nil
}

// SignAdditionalSlaveCert issues a new Slave mTLS certificate signed by this cluster CA.
func (p *GeneratedClusterPKI) SignAdditionalSlaveCert(slaveID string) (ClusterTLSConfig, error) {
	if p.caCert == nil || p.caKey == nil {
		return ClusterTLSConfig{}, errors.New("cluster: PKI missing signing CA state")
	}
	certPEM, keyPEM, err := signLeafCert(p.caCert, p.caKey, slaveID, nil,
		[]string{"localhost", slaveID}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, 180)
	if err != nil {
		return ClusterTLSConfig{}, err
	}
	return ClusterTLSConfig{
		CAPEM:   p.CAPEM,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

// ClusterCA holds a persistent ECDSA P-256 Certificate Authority used to mint
// production mTLS certificates for Master, Slave, and MCP nodes across real domains and VPN/public IPs.
type ClusterCA struct {
	CertPEM []byte
	KeyPEM  []byte
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
}

// NodeCertOptions parameterizes issuing an mTLS leaf certificate for a cluster node or tenant gateway.
type NodeCertOptions struct {
	Role       string // master, slave, or mcp
	CommonName string
	TenantID   string
	Zone       string
	Hosts      []string // Arbitrary DNS SANs and IP SANs
	ValidDays  int
}

// InitClusterCA creates a new persistent ECDSA P-256 cluster CA under caDir (if caDir is non-empty)
// and writes ca.crt (0644) and ca.key (0600).
func InitClusterCA(caDir, org string, validDays int) (*ClusterCA, error) {
	if strings.TrimSpace(org) == "" {
		org = "Rric00 Cluster Authority"
	}
	if validDays <= 0 {
		validDays = 1095
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed generating CA key: %w", err)
	}
	caSerial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().Add(-5 * time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "rric00-cluster-ca", Organization: []string{org}},
		NotBefore:             now,
		NotAfter:              now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("failed creating cluster CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	caPEM := encodeCertPEM(caDER)
	caKeyPEM, err := encodeECKeyPEM(caKey)
	if err != nil {
		return nil, err
	}
	ca := &ClusterCA{
		CertPEM: caPEM,
		KeyPEM:  caKeyPEM,
		Cert:    caCert,
		Key:     caKey,
	}
	if strings.TrimSpace(caDir) != "" {
		if err := os.MkdirAll(caDir, 0o700); err != nil {
			return nil, fmt.Errorf("create CA dir: %w", err)
		}
		if err := os.WriteFile(filepath.Join(caDir, "ca.crt"), caPEM, 0o600); err != nil {
			return nil, fmt.Errorf("write ca.crt: %w", err)
		}
		if err := os.WriteFile(filepath.Join(caDir, "ca.key"), caKeyPEM, 0o600); err != nil {
			return nil, fmt.Errorf("write ca.key: %w", err)
		}
	}
	return ca, nil
}

// LoadClusterCA loads an existing ca.crt and ca.key pair from caDir.
func LoadClusterCA(caDir string) (*ClusterCA, error) {
	caPEM, err := os.ReadFile(filepath.Join(caDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	caKeyPEM, err := os.ReadFile(filepath.Join(caDir, "ca.key"))
	if err != nil {
		return nil, fmt.Errorf("read ca.key: %w", err)
	}
	certBlock, _ := pem.Decode(caPEM)
	if certBlock == nil {
		return nil, errors.New("invalid ca.crt PEM")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ca.crt: %w", err)
	}
	keyBlock, _ := pem.Decode(caKeyPEM)
	if keyBlock == nil {
		return nil, errors.New("invalid ca.key PEM")
	}
	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse ca.key: %w", err)
	}
	return &ClusterCA{
		CertPEM: caPEM,
		KeyPEM:  caKeyPEM,
		Cert:    caCert,
		Key:     caKey,
	}, nil
}

// IssueNodeCertificate signs a role-scoped mTLS leaf certificate containing arbitrary DNS/IP SANs
// and embedded X.509 OrganizationalUnit metadata (`role:...`, `tenant:...`, `zone:...`).
func (ca *ClusterCA) IssueNodeCertificate(opts NodeCertOptions) (certPEM []byte, keyPEM []byte, err error) {
	if ca == nil || ca.Cert == nil || ca.Key == nil {
		return nil, nil, errors.New("cluster CA not initialized")
	}
	role := strings.ToLower(strings.TrimSpace(opts.Role))
	if role == "" {
		return nil, nil, errors.New("node certificate role is required (master, slave, or mcp)")
	}
	var eku []x509.ExtKeyUsage
	switch role {
	case "master":
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	case "slave":
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	case "mcp":
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	default:
		return nil, nil, fmt.Errorf("invalid node certificate role %q (want master, slave, or mcp)", opts.Role)
	}

	cn := strings.TrimSpace(opts.CommonName)
	if cn == "" {
		cn = role + ".rico.internal"
	}

	var ous []string
	ous = append(ous, "role:"+role)
	if tid := strings.TrimSpace(opts.TenantID); tid != "" {
		ous = append(ous, "tenant:"+tid)
	}
	if z := strings.TrimSpace(opts.Zone); z != "" {
		ous = append(ous, "zone:"+z)
	}

	dnsSeen := make(map[string]struct{})
	ipSeen := make(map[string]struct{})
	var dnsNames []string
	var ipAddrs []net.IP
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if host, _, splitErr := net.SplitHostPort(h); splitErr == nil {
			h = host
		}
		if ip := net.ParseIP(h); ip != nil {
			c := ip.String()
			if _, ok := ipSeen[c]; !ok {
				ipSeen[c] = struct{}{}
				ipAddrs = append(ipAddrs, ip)
			}
			return
		}
		if _, ok := dnsSeen[h]; !ok {
			dnsSeen[h] = struct{}{}
			dnsNames = append(dnsNames, h)
		}
	}
	for _, h := range opts.Hosts {
		addHost(h)
	}
	if role == "master" && len(dnsNames) == 0 && len(ipAddrs) == 0 {
		addHost("localhost")
		addHost("127.0.0.1")
	}

	days := opts.ValidDays
	if days <= 0 {
		days = 365
	}
	return signLeafCert(ca.Cert, ca.Key, cn, ous, dnsNames, ipAddrs, eku, days)
}

// ParseNodeCertificateMetadata extracts Rric00 role, tenant, and zone metadata from X.509 OU fields.
func ParseNodeCertificateMetadata(cert *x509.Certificate) (role, tenantID, zone string) {
	if cert == nil {
		return "", "", ""
	}
	for _, ou := range cert.Subject.OrganizationalUnit {
		switch {
		case strings.HasPrefix(ou, "role:"):
			role = strings.TrimPrefix(ou, "role:")
		case strings.HasPrefix(ou, "tenant:"):
			tenantID = strings.TrimPrefix(ou, "tenant:")
		case strings.HasPrefix(ou, "zone:"):
			zone = strings.TrimPrefix(ou, "zone:")
		}
	}
	return role, tenantID, zone
}

func signLeafCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, ous []string, dnsNames []string, ipAddrs []net.IP, eku []x509.ExtKeyUsage, validDays int) ([]byte, []byte, error) {
	if validDays <= 0 {
		validDays = 180
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         cn,
			Organization:       []string{"Rric00 Cluster Node"},
			OrganizationalUnit: ous,
		},
		NotBefore:             now,
		NotAfter:              now.Add(time.Duration(validDays) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           eku,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := encodeECKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return encodeCertPEM(der), keyPEM, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func encodeCertPEM(der []byte) []byte {
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	return buf.Bytes()
}

func encodeECKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	_ = pem.Encode(&buf, &pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	return buf.Bytes(), nil
}

// ResolveTLSConfig builds a ClusterTLSConfig from explicit CLI flag values with
// RICO_MTLS_* environment variable fallbacks.
func ResolveTLSConfig(caFile, certFile, keyFile, serverName string) ClusterTLSConfig {
	pick := func(flagVal, envKey string) string {
		if flagVal != "" {
			return flagVal
		}
		return os.Getenv(envKey)
	}
	return ClusterTLSConfig{
		CAFile:     pick(caFile, "RICO_MTLS_CA"),
		CertFile:   pick(certFile, "RICO_MTLS_CERT"),
		KeyFile:    pick(keyFile, "RICO_MTLS_KEY"),
		ServerName: pick(serverName, "RICO_MTLS_SERVER_NAME"),
	}
}

// ResolveOrInitDevPKI resolves mTLS credentials or, when autoDir is explicitly configured,
// initializes and reuses dev ECDSA P-256 cluster PKI files under autoDir.
func ResolveOrInitDevPKI(cfg ClusterTLSConfig, autoDir, role string) (ClusterTLSConfig, error) {
	if cfg.CAFile != "" && cfg.CertFile != "" && cfg.KeyFile != "" {
		return cfg, nil
	}
	if autoDir == "" {
		return cfg, ErrMTLSConfigMissing
	}

	caPath := filepath.Join(autoDir, "ca.crt")
	var certName, keyName string
	switch role {
	case "master":
		certName, keyName = "master.crt", "master.key"
	case "slave":
		certName, keyName = "slave.crt", "slave.key"
	case "mcp":
		certName, keyName = "mcp-client.crt", "mcp-client.key"
	default:
		return cfg, fmt.Errorf("unknown cluster PKI role %q", role)
	}
	certPath := filepath.Join(autoDir, certName)
	keyPath := filepath.Join(autoDir, keyName)

	if _, err := os.Stat(caPath); err != nil {
		pki, genErr := GenerateClusterPKI(nil)
		if genErr != nil {
			return cfg, genErr
		}
		if wErr := pki.WriteToDir(autoDir); wErr != nil {
			return cfg, wErr
		}
	}
	cfg.CAFile = caPath
	cfg.CertFile = certPath
	cfg.KeyFile = keyPath
	return cfg, nil
}
