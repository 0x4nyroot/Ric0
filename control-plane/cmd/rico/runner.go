package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
)

var runnerCmd = &cobra.Command{
	Use:                "runner [subcommand]",
	Short:              "Manage and run C Ephemeral Runner probes",
	DisableFlagParsing: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRunnerCommand(args)
	},
}

func init() {
	rootCmd.AddCommand(runnerCmd)
}

var systemDataDirs = []string{
	"/usr/share/ric0",
	"/usr/local/share/ric0",
}

func isProjectRootDir(dir string) bool {
	if info, err := os.Stat(filepath.Join(dir, "plugins")); err == nil && info.IsDir() {
		if _, err := os.Stat(filepath.Join(dir, "Makefile")); err == nil {
			return true
		}
		if pbInfo, err := os.Stat(filepath.Join(dir, "playbooks")); err == nil && pbInfo.IsDir() {
			return true
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "deployments", "docker", "docker-compose.yml")); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(dir, "GEMINI.md")); err == nil {
		if _, cpErr := os.Stat(filepath.Join(dir, "control-plane", "go.mod")); cpErr == nil {
			return true
		}
	}
	return false
}

func findProjectRoot() string {
	if root := os.Getenv("RICO_ROOT"); root != "" {
		return root
	}

	if dir, err := os.Getwd(); err == nil {
		for {
			if isProjectRootDir(dir) {
				return dir
			}
			if _, err := os.Stat(filepath.Join(dir, "plan", "ARCHITECTURE.md")); err == nil {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}

	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for {
			if isProjectRootDir(dir) {
				return dir
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}

	for _, sysDir := range systemDataDirs {
		if info, err := os.Stat(filepath.Join(sysDir, "plugins")); err == nil && info.IsDir() {
			return sysDir
		}
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		userDir := filepath.Join(home, ".local", "share", "ric0")
		if info, err := os.Stat(filepath.Join(userDir, "plugins")); err == nil && info.IsDir() {
			return userDir
		}
	}

	return "."
}

func findRunnerBinary() (string, error) {
	root := findProjectRoot()
	candidates := []string{
		filepath.Join(root, "bin", "rico-runner"),
		filepath.Join(root, "runner", "bin", "rico-runner"),
	}

	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}

	if path, err := exec.LookPath("rico-runner"); err == nil {
		return path, nil
	}

	return "", fmt.Errorf("rico-runner binary not found (looked in: %v and PATH). Run 'make bin/rico-runner' or install the ric0 package", candidates)
}

func getRunnerPIDFile() string {
	root := findProjectRoot()
	return filepath.Join(root, ".rico-runner.pid")
}

func runRunnerCommand(args []string) error {
	if len(args) == 0 {
		printRunnerHelp()
		return nil
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "start", "run":
		return handleRunnerStart(subArgs)
	case "stop":
		return handleRunnerStop()
	case "status":
		return handleRunnerStatus()
	case "test", "self-test":
		return handleRunnerSelfTest()
	case "exec":
		return handleRunnerExec(subArgs)
	case "help", "--help", "-h":
		printRunnerHelp()
		return nil
	default:
		return fmt.Errorf("unknown runner subcommand '%s'. Run 'rico runner help' for usage", subcmd)
	}
}

func printRunnerHelp() {
	fmt.Println(`Usage:
  rico runner <subcommand> [flags]

Subcommands:
  start     Start the C Ephemeral Runner in Wire Protocol v3 network mode
  stop      Stop background daemonized runner probe
  status    Check runner daemon status and PID
  test      Execute in-situ self-test and arena memory verification
  exec      Run a command or plugin directly in local memory harness

Flags for 'rico runner start':
  --server <host>       Control Plane TCP host (default: 127.0.0.1)
  --port <port>         Control Plane TCP port (default: 8443)
  --stream-id <id>      Logical stream ID (default: 1)
  --cp-key <hex>        Control Plane master Ed25519 public key (64 hex characters)
  --daemon              Run probe in background as daemon`)
}

func handleRunnerStart(args []string) error {
	fs := flag.NewFlagSet("runner start", flag.ExitOnError)
	serverHost := fs.String("server", "127.0.0.1", "Control Plane TCP host")
	serverPort := fs.Int("port", 8443, "Control Plane TCP port")
	streamID := fs.Int("stream-id", 1, "Logical stream ID")
	cpKey := fs.String("cp-key", "", "Control Plane master Ed25519 public key (64 hex)")
	daemon := fs.Bool("daemon", false, "Run in background as daemon")

	if err := fs.Parse(args); err != nil {
		return err
	}

	binPath, err := findRunnerBinary()
	if err != nil {
		return err
	}

	cmdArgs := []string{
		"--server", *serverHost,
		"--port", strconv.Itoa(*serverPort),
		"--stream-id", strconv.Itoa(*streamID),
	}
	if *cpKey != "" {
		cmdArgs = append(cmdArgs, "--cp-key", *cpKey)
	}

	cmd := exec.Command(binPath, cmdArgs...)

	if *daemon {
		cmd.Stdout = nil
		cmd.Stderr = nil
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

		if err := cmd.Start(); err != nil {
			return fmt.Errorf("failed to start runner daemon: %w", err)
		}

		pid := cmd.Process.Pid
		_ = os.WriteFile(getRunnerPIDFile(), []byte(strconv.Itoa(pid)), 0600)
		fmt.Printf("[INFO] Ephemeral Runner probe started in background (PID: %d, Server: %s:%d, StreamID: %d)\n",
			pid, *serverHost, *serverPort, *streamID)
		return nil
	}

	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	fmt.Printf("[INFO] Starting Ephemeral Runner probe -> %s:%d (StreamID=%d)...\n", *serverHost, *serverPort, *streamID)
	return cmd.Run()
}

func handleRunnerStop() error {
	pidFile := getRunnerPIDFile()
	data, err := os.ReadFile(pidFile)
	if err != nil {
		return fmt.Errorf("no active runner daemon found (missing PID file: %s)", pidFile)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		_ = os.Remove(pidFile)
		return fmt.Errorf("invalid PID stored in %s", pidFile)
	}

	process, err := os.FindProcess(pid)
	if err != nil {
		_ = os.Remove(pidFile)
		return fmt.Errorf("process with PID %d not found", pid)
	}

	if err := process.Signal(syscall.SIGTERM); err != nil {
		_ = os.Remove(pidFile)
		return fmt.Errorf("failed to send SIGTERM to process %d: %w", pid, err)
	}

	_ = os.Remove(pidFile)
	fmt.Printf("[INFO] Runner probe process %d terminated gracefully (SIGTERM sent).\n", pid)
	return nil
}

func handleRunnerStatus() error {
	pidFile := getRunnerPIDFile()
	data, err := os.ReadFile(pidFile)
	if err != nil {
		fmt.Println("[STATUS] Runner: Inactive (no daemon PID file)")
		return nil
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		_ = os.Remove(pidFile)
		fmt.Println("[STATUS] Runner: Inactive (corrupted PID file removed)")
		return nil
	}

	process, err := os.FindProcess(pid)
	if err != nil {
		_ = os.Remove(pidFile)
		fmt.Println("[STATUS] Runner: Inactive (process not found)")
		return nil
	}

	// Signal 0 tests process existence without delivering a signal
	if err := process.Signal(syscall.Signal(0)); err != nil {
		_ = os.Remove(pidFile)
		fmt.Println("[STATUS] Runner: Inactive (process not running)")
		return nil
	}

	fmt.Printf("[STATUS] Runner: Active (PID: %d, background daemon running)\n", pid)
	return nil
}

func handleRunnerSelfTest() error {
	binPath, err := findRunnerBinary()
	if err != nil {
		return err
	}

	cmd := exec.Command(binPath, "--self-test")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func handleRunnerExec(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: rico runner exec <command> [args...]")
	}

	binPath, err := findRunnerBinary()
	if err != nil {
		return err
	}

	execArgs := append([]string{"--exec"}, args...)
	cmd := exec.Command(binPath, execArgs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	return cmd.Run()
}
