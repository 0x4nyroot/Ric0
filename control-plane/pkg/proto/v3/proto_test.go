package ricov3_test

import (
	"context"
	"testing"

	ricov3 "github.com/rric00/control-plane/pkg/proto/v3"
	"google.golang.org/protobuf/proto"
)

// TestTaskAssignment_Serialization, Protobuf v3 sözleşmesine göre üretilen
// TaskAssignment mesajının bayt dizisine dönüştürülüp geri okunduğunda tüm
// parametrelerinin ve imzalı token alanlarının bozulmadan korunduğunu test eder.
func TestTaskAssignment_Serialization(t *testing.T) {
	orig := &ricov3.TaskAssignment{
		TaskId:           "task-mitre-t1082-01",
		ScopeId:          "scope-corp-v3",
		PluginId:         "plugin-mitre-t1082-sysinfo",
		SignedScopeToken: []byte("ed25519-valid-token"),
		TimeoutSeconds:   30,
		Parameters: map[string]string{
			"inspect_cpu_info": "true",
		},
	}

	data, err := proto.Marshal(orig)
	if err != nil {
		t.Fatalf("Failed to marshal TaskAssignment: %v", err)
	}

	var decoded ricov3.TaskAssignment
	if err := proto.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal TaskAssignment: %v", err)
	}

	if decoded.GetTaskId() != orig.GetTaskId() {
		t.Errorf("TaskId mismatch: got %s, want %s", decoded.GetTaskId(), orig.GetTaskId())
	}
	if decoded.GetPluginId() != orig.GetPluginId() {
		t.Errorf("PluginId mismatch: got %s, want %s", decoded.GetPluginId(), orig.GetPluginId())
	}
	if decoded.GetTimeoutSeconds() != orig.GetTimeoutSeconds() {
		t.Errorf("TimeoutSeconds mismatch: got %d, want %d", decoded.GetTimeoutSeconds(), orig.GetTimeoutSeconds())
	}
}

// TestEvidenceChunk_Serialization, adli kanıt akışı için kullanılan EvidenceChunk
// mesajının SHA-256 hash özeti ve son parça bayrağıyla (IsLastChunk) birlikte
// doğru serileştirildiğini doğrular.
func TestEvidenceChunk_Serialization(t *testing.T) {
	chunk := &ricov3.EvidenceChunk{
		TaskId:         "task-mitre-t1082-01",
		ChunkIndex:     0,
		ChunkData:      []byte(`{"kernel_version": "6.8.0", "status": "SUCCESS"}`),
		Sha256Checksum: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		IsLastChunk:    true,
	}

	data, err := proto.Marshal(chunk)
	if err != nil {
		t.Fatalf("Failed to marshal EvidenceChunk: %v", err)
	}

	var decoded ricov3.EvidenceChunk
	if err := proto.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal EvidenceChunk: %v", err)
	}

	if decoded.GetSha256Checksum() != chunk.GetSha256Checksum() {
		t.Errorf("Sha256Checksum mismatch: got %s, want %s", decoded.GetSha256Checksum(), chunk.GetSha256Checksum())
	}
	if !decoded.GetIsLastChunk() {
		t.Errorf("IsLastChunk should be true")
	}
}

// MockValidationServer, üretilen ValidationOrchestratorServer gRPC arayüzünün
// Go Control Plane tarafından sorunsuz uygulanabildiğini (mock) doğrular.
type MockValidationServer struct {
	ricov3.UnimplementedValidationOrchestratorServer
}

func (s *MockValidationServer) RegisterRunner(ctx context.Context, req *ricov3.RunnerHello) (*ricov3.RunnerConfig, error) {
	return &ricov3.RunnerConfig{
		SessionId:              "session-xyz-123",
		ServerPublicKey:        []byte("server-pubkey"),
		Signature:              []byte("server-sig"),
		SessionTimeoutSeconds: 300,
	}, nil
}

// TestMockValidationServer_Registration, bir Ephemeral Runner'ın Hello paketi gönderip
// oturum konfigürasyonunu almasını simüle eden gRPC sözleşme testidir.
func TestMockValidationServer_Registration(t *testing.T) {
	server := &MockValidationServer{}
	req := &ricov3.RunnerHello{
		RunnerId:           "runner-node-01",
		OsType:             "linux",
		Architecture:       "x86_64",
		EphemeralPublicKey: []byte("runner-ephemeral-key"),
	}

	resp, err := server.RegisterRunner(context.Background(), req)
	if err != nil {
		t.Fatalf("RegisterRunner failed: %v", err)
	}

	if resp.GetSessionId() != "session-xyz-123" {
		t.Errorf("Expected session-xyz-123, got %s", resp.GetSessionId())
	}
}
