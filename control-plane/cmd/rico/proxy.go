package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/rric00/control-plane/internal/webprobe"
	"github.com/spf13/cobra"
)

var (
	proxyCACertOut   string
	proxyCAKeyOut    string
	proxyCACN        string
	proxyCADays      int
	proxyListen      string
	proxyAllowHosts  []string
	proxyOutFile     string
	proxyEnableMITM  bool
	proxyUpstreamCA  string
	proxyStrictTLS   bool
)

var proxyCmd = &cobra.Command{
	Use:   "proxy",
	Short: "Manage local HTTPS MITM CA and fail-closed passive traffic recording proxy",
}

var proxyInitCACmd = &cobra.Command{
	Use:   "init-ca",
	Short: "Generate or verify the local ECDSA Root CA used by the HTTPS MITM passive proxy",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleProxyInitCA()
	},
}

var proxyStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the local fail-closed HTTP/HTTPS MITM passive proxy and export TrafficImportResult on exit",
	RunE: func(cmd *cobra.Command, args []string) error {
		return handleProxyStart(cmd.Context())
	},
}

func init() {
	home, _ := os.UserHomeDir()
	defCert := filepath.Join(home, ".rric00", "proxy-ca.crt")
	defKey := filepath.Join(home, ".rric00", "proxy-ca.key")

	proxyInitCACmd.Flags().StringVar(&proxyCACertOut, "cert-out", defCert, "Output path for MITM Root CA certificate PEM")
	proxyInitCACmd.Flags().StringVar(&proxyCAKeyOut, "key-out", defKey, "Output path for MITM Root CA private key PEM")
	proxyInitCACmd.Flags().StringVar(&proxyCACN, "cn", "Ric0 Passive Proxy Root CA", "Common Name for the Root CA")
	proxyInitCACmd.Flags().IntVar(&proxyCADays, "days", 365, "CA validity period in days")

	proxyStartCmd.Flags().StringVar(&proxyListen, "listen", "127.0.0.1:8888", "Local proxy listen address")
	proxyStartCmd.Flags().StringSliceVar(&proxyAllowHosts, "allow-host", nil, "In-scope allowed target host(s) (required, fail-closed)")
	proxyStartCmd.Flags().BoolVar(&proxyEnableMITM, "mitm", true, "Enable HTTPS TLS MITM interception")
	proxyStartCmd.Flags().StringVar(&proxyCACertOut, "ca-cert", defCert, "MITM Root CA certificate PEM path")
	proxyStartCmd.Flags().StringVar(&proxyCAKeyOut, "ca-key", defKey, "MITM Root CA private key PEM path")
	proxyStartCmd.Flags().StringVar(&proxyUpstreamCA, "upstream-ca", "", "Optional upstream custom CA PEM file")
	proxyStartCmd.Flags().BoolVar(&proxyStrictTLS, "strict-tls", false, "Enforce strict upstream TLS verification")
	proxyStartCmd.Flags().StringVar(&proxyOutFile, "out", "", "Optional path to write exported TrafficImportResult JSON on stop")

	proxyCmd.AddCommand(proxyInitCACmd, proxyStartCmd)
	rootCmd.AddCommand(proxyCmd)
}

func handleProxyInitCA() error {
	_, _, created, err := webprobe.LoadOrGenerateMITMCA(proxyCACertOut, proxyCAKeyOut, proxyCACN, proxyCADays)
	if err != nil {
		return err
	}
	if jsonOut {
		b, _ := json.MarshalIndent(map[string]any{
			"status":    "OK",
			"created":   created,
			"cert_path": proxyCACertOut,
			"key_path":  proxyCAKeyOut,
		}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	action := "Loaded existing"
	if created {
		action = "Generated new"
	}
	fmt.Printf("%s MITM Root CA:\n  Cert: %s\n  Key:  %s\n", action, proxyCACertOut, proxyCAKeyOut)
	return nil
}

func handleProxyStart(ctx context.Context) error {
	if len(proxyAllowHosts) == 0 {
		return fmt.Errorf("SCOPE_VIOLATION: at least one --allow-host is required")
	}
	var mitmCertPEM, mitmKeyPEM string
	if proxyEnableMITM {
		cPEM, kPEM, _, err := webprobe.LoadOrGenerateMITMCA(proxyCACertOut, proxyCAKeyOut, proxyCACN, proxyCADays)
		if err != nil {
			return fmt.Errorf("failed initializing MITM CA: %w", err)
		}
		mitmCertPEM = cPEM
		mitmKeyPEM = kPEM
	}
	var upstreamCAPEM string
	if strings.TrimSpace(proxyUpstreamCA) != "" {
		b, err := os.ReadFile(strings.TrimSpace(proxyUpstreamCA))
		if err != nil {
			return fmt.Errorf("failed reading --upstream-ca: %w", err)
		}
		upstreamCAPEM = string(b)
	}

	rec, err := webprobe.NewPassiveProxyRecorder(webprobe.PassiveProxyOptions{
		ListenAddr:    proxyListen,
		AllowedHosts:  proxyAllowHosts,
		EnableMITM:    proxyEnableMITM,
		MITMCACertPEM: mitmCertPEM,
		MITMCAKeyPEM:  mitmKeyPEM,
		StrictTLS:     proxyStrictTLS || upstreamCAPEM != "",
		CACertPEM:     upstreamCAPEM,
	})
	if err != nil {
		return err
	}

	runCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	addr, err := rec.Start(runCtx)
	if err != nil {
		return err
	}
	fmt.Printf("Ric0 Passive Proxy listening on %s (MITM=%v, Allowed=%v)\n", addr, proxyEnableMITM, proxyAllowHosts)
	<-runCtx.Done()

	res, err := rec.ExportTrafficResult(webprobe.TrafficImportOptions{})
	if err != nil {
		return err
	}
	if strings.TrimSpace(proxyOutFile) != "" {
		b, _ := json.MarshalIndent(res, "", "  ")
		if err := os.WriteFile(strings.TrimSpace(proxyOutFile), b, 0600); err != nil {
			return err
		}
		fmt.Printf("Exported %d endpoints to %s\n", len(res.Endpoints), proxyOutFile)
	}
	return nil
}
