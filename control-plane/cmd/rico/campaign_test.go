package main

import (
	"bytes"
	"testing"
)

func TestCampaignCmd_HelpAndFlags(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"campaign", "--help"})

	err := rootCmd.Execute()
	if err != nil {
		t.Fatalf("campaign --help failed: %v", err)
	}

	out := buf.String()
	if !bytes.Contains([]byte(out), []byte("campaign [command]")) && !bytes.Contains([]byte(out), []byte("create")) {
		t.Errorf("expected campaign help output, got:\n%s", out)
	}
}

func TestCampaignCmd_SubcommandsRegistered(t *testing.T) {
	cmds := campaignCmd.Commands()
	subcmdNames := make(map[string]bool)
	for _, c := range cmds {
		subcmdNames[c.Name()] = true
	}

	requiredSubcmds := []string{"create", "list", "status", "matrix"}
	for _, req := range requiredSubcmds {
		if !subcmdNames[req] {
			t.Errorf("expected subcmd '%s' to be registered under campaignCmd", req)
		}
	}
}
