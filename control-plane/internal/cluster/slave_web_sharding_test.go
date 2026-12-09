package cluster

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/internal/webprobe"
)

func TestCluster_DistributedAutonomousWebScan_TwoSlavesShardedAndMerged(t *testing.T) {
	repos := store.NewMemoryRepositories()
	pki, err := GenerateClusterPKI(nil)
	if err != nil {
		t.Fatalf("GenerateClusterPKI failed: %v", err)
	}

	master, err := NewMasterServer(MasterConfig{
		MasterID:   "master-dist-web",
		ListenAddr: "127.0.0.1:0",
		TLS: ClusterTLSConfig{
			CAPEM:   pki.CAPEM,
			CertPEM: pki.MasterCertPEM,
			KeyPEM:  pki.MasterKeyPEM,
		},
		Repos:             repos,
		DBPort:            store.DefaultDBPort,
		HeartbeatInterval: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewMasterServer failed: %v", err)
	}
	if err := master.Start(); err != nil {
		t.Fatalf("Master Start failed: %v", err)
	}
	defer master.Stop()

	scopeID := seedScopeRepo(t, repos, master.TokenSigner(), []string{"10.241.0.0/24"})

	// Multi-parameter vulnerable backend isolated behind 10.241.0.55.
	mux := http.NewServeMux()
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n\tbare = false\n"))
	})
	mux.HandleFunc("/api/items", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") || strings.Contains(strings.ToUpper(id), "UNION") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("SQLite syntax error near UNION SELECT"))
			return
		}
		_, _ = w.Write([]byte(`{"id":1,"name":"widget"}`))
	})
	mux.HandleFunc("/api/file", func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("path")
		if strings.Contains(f, "/etc/passwd") {
			data, _ := os.ReadFile("/etc/passwd")
			_, _ = w.Write(data)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, "<html><body>%s</body></html>", q)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	srvURL, _ := url.Parse(srv.URL)
	dialFn := func(dCtx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(dCtx, network, srvURL.Host)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for _, sid := range []string{"slave-web-1", "slave-web-2"} {
		sl, sErr := NewSlaveNode(SlaveConfig{
			SlaveID:        sid,
			Zone:           "dmz-sharded",
			Region:         "eu-central",
			MasterAddr:     master.Addr(),
			WireListenAddr: "127.0.0.1:0",
			Capabilities:   []string{CapabilitySlaveHTTPRelay},
			TLS: ClusterTLSConfig{
				CAPEM:      pki.CAPEM,
				CertPEM:    pki.SlaveCertPEM,
				KeyPEM:     pki.SlaveKeyPEM,
				ServerName: "rico-master",
			},
			HTTPDialContext:   dialFn,
			HeartbeatInterval: 150 * time.Millisecond,
		})
		if sErr != nil {
			t.Fatalf("NewSlaveNode %s failed: %v", sid, sErr)
		}
		if err := sl.Start(); err != nil {
			t.Fatalf("Slave %s Start failed: %v", sid, err)
		}
		defer func(node *SlaveNode) { _ = node.Stop() }(sl)
	}

	// Wait for both healthy slaves to register with Master.
	deadline := time.Now().Add(4 * time.Second)
	for len(master.listEligibleSlavesForWebRelay("dmz-sharded")) < 2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if got := len(master.listEligibleSlavesForWebRelay("dmz-sharded")); got != 2 {
		t.Fatalf("expected 2 connected slaves, got %d", got)
	}

	falseVal := false
	trueVal := true
	distRes, err := master.RunDistributedAutonomousScan(ctx, scopeID, "", "dmz-sharded", webprobe.AutonomousScanOptions{
		TargetHost:          "10.241.0.55",
		TargetPort:          8080,
		Profile:             "full_exploit",
		SeedPaths:           []string{"/api/items?id=1", "/api/file?path=readme", "/search?q=hello"},
		TemplateTags:        []string{"git"},
		EnableDiscovery:     &falseVal,
		EnableWAFTamper:     &falseVal,
		EnableTemplates:     &trueVal,
		EnableFuzz:          &trueVal,
		EnableExploit:       &trueVal,
		EnableSaaSPosture:   &falseVal,
		EnableCRUDIsolation: &falseVal,
		EnableDOMExploit:    &falseVal,
		TimeoutSec:          15,
	})
	if err != nil {
		t.Fatalf("RunDistributedAutonomousScan failed: %v", err)
	}
	if len(distRes.Shards) != 2 {
		t.Fatalf("expected 2 shard summaries, got %d", len(distRes.Shards))
	}
	for _, sh := range distRes.Shards {
		if sh.Error != "" {
			t.Fatalf("shard %d (%s) returned error: %s", sh.ShardIndex, sh.SlaveID, sh.Error)
		}
		if sh.RunID == "" {
			t.Fatalf("expected persisted RunID on shard %d", sh.ShardIndex)
		}
	}
	if distRes.MergedReport == nil || distRes.MergedReport.FindingsCount < 2 {
		t.Fatalf("expected merged findings from sharded scan, got %+v", distRes.MergedReport)
	}
}
