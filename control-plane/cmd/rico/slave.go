package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rric00/control-plane/internal/cluster"
	"github.com/spf13/cobra"
)

var (
	slaveID             string
	slaveZone           string
	slaveRegion         string
	slaveMasterAddr     string
	slaveWireAddr       string
	slaveWSReverse      bool
	slaveWSAddr         string
	slaveWSPath         string
	slaveHeartbeat      time.Duration
	slaveMTLSCA         string
	slaveMTLSCert       string
	slaveMTLSKey        string
	slaveMTLSServerName string
	slaveAutoPKIDir     string
)

var slaveCmd = &cobra.Command{
	Use:   "slave",
	Short: "Manage Regional/Zone Slave Control Plane nodes",
	Long: `Manage Regional/Zone Slave Control Plane nodes for distributed Master/Slave topologies.

A Slave node runs inside a target network zone (DMZ, cloud VPC, branch office), connects
outbound to the central Master Control Plane over mTLS gRPC (:9443), and relays signed tasks
to local C11 Ephemeral Runners over Wire Protocol v3 (:8443) or WebSocket reverse tunnel.`,
	Example: `  # Connect a DMZ Slave to a Master node using issued mTLS certificates
  rico slave start \
    --master-addr 198.51.100.10:9443 \
    --zone dmz-a \
    --mtls-ca .rric00/pki/ca.crt \
    --mtls-cert .rric00/pki/slave-dmz-a.crt \
    --mtls-key .rric00/pki/slave-dmz-a.key`,
}

var slaveStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start a Regional Slave Control Plane bridging Master gRPC (mTLS) to Wire v3 C Runners",
	Long: `Start a Regional Slave Control Plane node.

The Slave authenticates to the Master using mutual TLS (fail-closed if certificates are missing)
and opens a local Wire Protocol v3 listener (--wire-addr) for C11 Ephemeral Runners. For networks
that restrict outbound raw TCP, enable the WebSocket reverse gateway with --ws-reverse.`,
	Example: `  # 1. Production Slave with certificates issued via 'rico cluster pki' or 'rico cluster onboard'
  rico slave start \
    --master-addr 198.51.100.10:9443 \
    --zone dmz-banking \
    --region eu-central-1 \
    --wire-addr :8443 \
    --mtls-ca .rric00/pki/ca.crt \
    --mtls-cert .rric00/pki/slave-dmz-banking.crt \
    --mtls-key .rric00/pki/slave-dmz-banking.key

  # 2. Egress-restricted zone with WebSocket reverse tunnel gateway
  rico slave start \
    --master-addr 198.51.100.10:9443 \
    --zone restricted-vpc \
    --ws-reverse --ws-addr :8444 \
    --mtls-ca .rric00/pki/ca.crt \
    --mtls-cert .rric00/pki/slave.crt \
    --mtls-key .rric00/pki/slave.key

  # 3. Quick local lab Slave sharing auto-generated dev PKI with a local Master
  rico slave start \
    --master-addr 127.0.0.1:9443 \
    --zone lab-a \
    --mtls-auto-gen-dir .rric00/pki`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runSlaveStart()
	},
}

func init() {
	slaveStartCmd.Flags().StringVar(&slaveID, "slave-id", "", "Unique Slave Control Plane identifier (default: auto-derived from zone+hostname)")
	slaveStartCmd.Flags().StringVar(&slaveZone, "zone", "dmz-a", "Regional zone / enclave name (e.g. dmz-a, cloud-b)")
	slaveStartCmd.Flags().StringVar(&slaveRegion, "region", "local", "Cloud or datacenter region label")
	slaveStartCmd.Flags().StringVar(&slaveMasterAddr, "master-addr", "127.0.0.1:9443", "Master Control Plane gRPC mTLS address")
	slaveStartCmd.Flags().StringVar(&slaveWireAddr, "wire-addr", ":8443", "Wire Protocol v3 TCP listen address for C Runners")
	slaveStartCmd.Flags().BoolVar(&slaveWSReverse, "ws-reverse", false, "Enable WebSocket reverse tunnel gateway (/wire/v3) for egress-restricted runners")
	slaveStartCmd.Flags().StringVar(&slaveWSAddr, "ws-addr", ":8444", "Listen address for WebSocket reverse gateway")
	slaveStartCmd.Flags().StringVar(&slaveWSPath, "ws-path", "/wire/v3", "WebSocket reverse tunnel URI path")
	slaveStartCmd.Flags().DurationVar(&slaveHeartbeat, "heartbeat", 2*time.Second, "Heartbeat interval pushed to Master Control Plane")
	slaveStartCmd.Flags().StringVar(&slaveMTLSCA, "mtls-ca", "", "Path to cluster CA certificate PEM (or RICO_MTLS_CA)")
	slaveStartCmd.Flags().StringVar(&slaveMTLSCert, "mtls-cert", "", "Path to Slave certificate PEM (or RICO_MTLS_CERT)")
	slaveStartCmd.Flags().StringVar(&slaveMTLSKey, "mtls-key", "", "Path to Slave private key PEM (or RICO_MTLS_KEY)")
	slaveStartCmd.Flags().StringVar(&slaveMTLSServerName, "mtls-server-name", "", "Expected Master gRPC TLS server name (or RICO_MTLS_SERVER_NAME)")
	slaveStartCmd.Flags().StringVar(&slaveAutoPKIDir, "mtls-auto-gen-dir", "", "Optional dev directory to auto-generate mTLS PKI if missing")

	slaveCmd.AddCommand(slaveStartCmd)
	rootCmd.AddCommand(slaveCmd)
}

func runSlaveStart() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tlsCfg := cluster.ResolveTLSConfig(slaveMTLSCA, slaveMTLSCert, slaveMTLSKey, slaveMTLSServerName)
	var err error
	tlsCfg, err = cluster.ResolveOrInitDevPKI(tlsCfg, slaveAutoPKIDir, "slave")
	if err != nil {
		return fmt.Errorf("slave mTLS configuration failed (fail-closed): %w", err)
	}

	return startAndWaitSlave(ctx, cluster.SlaveConfig{
		SlaveID:                slaveID,
		Zone:                   slaveZone,
		Region:                 slaveRegion,
		MasterAddr:             slaveMasterAddr,
		TLS:                    tlsCfg,
		WireListenAddr:         slaveWireAddr,
		EnableWebSocketGateway: slaveWSReverse,
		WebSocketListenAddr:    slaveWSAddr,
		WebSocketPath:          slaveWSPath,
		HeartbeatInterval:      slaveHeartbeat,
	})
}

func startAndWaitSlave(ctx context.Context, cfg cluster.SlaveConfig) error {
	node, err := cluster.NewSlaveNode(cfg)
	if err != nil {
		return err
	}
	if err := node.Start(); err != nil {
		return err
	}
	defer func() {
		_ = node.Stop()
	}()

	log.Printf("[INFO] Slave Control Plane started (zone=%s, master=%s, wire_listen=%s, wire_cp_key=%s)\n",
		cfg.Zone, cfg.MasterAddr, node.WireListenAddr(), node.WirePubKeyHex())

	<-ctx.Done()
	log.Println("[INFO] Slave Control Plane shutting down cleanly...")
	return nil
}
