package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/spf13/cobra"
)

var recommendCmd = &cobra.Command{
	Use:                "recommend [subcommand]",
	Short:              "Autonomous POMDP reinforcement learning recommender and policy gate",
	DisableFlagParsing: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRecommendCommand(args)
	},
}

func init() {
	rootCmd.AddCommand(recommendCmd)
}

func runRecommendCommand(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		printRecommendHelp()
		return nil
	}

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "run", "infer":
		return handleRecommendRun(subArgs)
	case "train":
		return handleRecommendTrain(subArgs)
	case "benchmark", "bench":
		return handleRecommendBenchmark(subArgs)
	default:
		return fmt.Errorf("unknown recommend subcommand '%s'. Run 'rico recommend help' for usage", subcmd)
	}
}

func printRecommendHelp() {
	fmt.Println(`Usage:
  rico recommend <subcommand> [flags]

Subcommands:
  run [flags]          Execute live POMDP inference on target scenario to recommend probe
  train [flags]        Execute offline behavioral cloning and PPO policy refinement
  benchmark [flags]    Execute 3-model comparative benchmark harness across holdout scenarios

Flags for 'run':
  --scenario, -s <id>  Target scenario ID (e.g. linux_web_dmz, windows_domain_controller, ambiguous_honeypot)
  --approve            Explicitly grant human operator approval and seal intent with Ed25519 signature
  --operator <id>      Operator ID approving the execution (default: 0x4nyroot)
  --json               Output structured JSON

Flags for 'train':
  --epochs <N>         Number of behavioral cloning pre-training epochs (default: 140)
  --timesteps <N>      Number of PPO rollout timesteps (default: 640)
  --lr <float>         Learning rate for optimizer (default: 0.002)

Flags for 'benchmark':
  --episodes <N>       Number of holdout episodes to evaluate (default: 50)
  --json-out <path>    Path to export JSON benchmark summary`)
}

func handleRecommendRun(args []string) error {
	root := findProjectRoot()
	cmdArgs := append([]string{"-m", "recommender.cli", "run"}, args...)

	cmd := exec.Command("python3", cmdArgs...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), fmt.Sprintf("PYTHONPATH=%s", root))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	return cmd.Run()
}

func handleRecommendTrain(args []string) error {
	root := findProjectRoot()
	cmdArgs := append([]string{"-m", "recommender.cli", "train"}, args...)

	cmd := exec.Command("python3", cmdArgs...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), fmt.Sprintf("PYTHONPATH=%s", root))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	return cmd.Run()
}

func handleRecommendBenchmark(args []string) error {
	root := findProjectRoot()
	benchmarkScript := filepath.Join(root, "recommender", "benchmark_harness.py")
	cmdArgs := append([]string{benchmarkScript}, args...)

	cmd := exec.Command("python3", cmdArgs...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), fmt.Sprintf("PYTHONPATH=%s", root))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	return cmd.Run()
}
