package evidence

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
	"time"

	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

func TestMerkleTree_BuildAndVerifyInclusion(t *testing.T) {
	testSizes := []int{1, 2, 3, 4, 7, 16}

	for _, size := range testSizes {
		artifacts := make([]store.EvidenceArtifact, size)
		now := time.Now().UTC()
		for i := 0; i < size; i++ {
			artifacts[i] = store.EvidenceArtifact{
				ID:           hex.EncodeToString([]byte{byte(i + 1), 0xAA, 0xBB, 0xCC}),
				RunID:        "run-merkle-1",
				ArtifactType: "log",
				SHA256Digest: hex.EncodeToString(make([]byte, 32)),
				CapturedAt:   now.Add(time.Duration(i) * time.Second),
			}
		}

		tree, err := BuildMerkleTree(artifacts)
		if err != nil {
			t.Fatalf("size %d: BuildMerkleTree failed: %v", size, err)
		}

		if len(tree.Leaves()) != size {
			t.Errorf("size %d: expected %d leaves, got %d", size, size, len(tree.Leaves()))
		}

		if tree.RootHash() == "" || len(tree.RootHash()) != 64 {
			t.Errorf("size %d: invalid root hash: %s", size, tree.RootHash())
		}

		// Verify inclusion proof for each leaf
		for i := 0; i < size; i++ {
			proof, err := tree.GenerateProof(i)
			if err != nil {
				t.Fatalf("size %d: GenerateProof(%d) failed: %v", size, i, err)
			}

			valid, err := VerifyInclusionProof(*proof)
			if err != nil || !valid {
				t.Fatalf("size %d: VerifyInclusionProof(%d) failed: %v", size, i, err)
			}
		}
	}
}

func TestMerkleTree_DomainSeparation_SecondPreimageDefense(t *testing.T) {
	// Assert RFC 6962 distinct domain prefixes
	if LeafPrefix == NodePrefix {
		t.Fatal("LeafPrefix and NodePrefix must be distinct for RFC 6962 security")
	}

	leaf := MerkleLeaf{
		Index:        0,
		ArtifactID:   "art-1",
		RunID:        "run-1",
		ArtifactType: "log",
		SHA256:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Timestamp:    time.Now().UTC(),
	}

	leafHash := ComputeLeafHash(leaf)
	nodeHash := ComputeNodeHash("dummyLeft", "dummyRight")

	if leafHash == nodeHash {
		t.Error("Leaf hash and node hash collided")
	}
}

func TestMerkleTree_TamperRejection(t *testing.T) {
	artifacts := []store.EvidenceArtifact{
		{ID: "art-1", RunID: "run-1", ArtifactType: "log", SHA256Digest: "1111111111111111111111111111111111111111111111111111111111111111", CapturedAt: time.Now()},
		{ID: "art-2", RunID: "run-1", ArtifactType: "pcap", SHA256Digest: "2222222222222222222222222222222222222222222222222222222222222222", CapturedAt: time.Now()},
		{ID: "art-3", RunID: "run-1", ArtifactType: "memdump", SHA256Digest: "3333333333333333333333333333333333333333333333333333333333333333", CapturedAt: time.Now()},
	}

	tree, _ := BuildMerkleTree(artifacts)
	proof, _ := tree.GenerateProof(0)

	// Tamper 1: Modified leaf hash
	tamperedProof := *proof
	tamperedProof.LeafHash = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if valid, err := VerifyInclusionProof(tamperedProof); valid || err == nil {
		t.Error("expected tampered leaf hash to be rejected")
	}

	// Tamper 2: Modified root hash
	tamperedRoot := *proof
	tamperedRoot.RootHash = "0000000000000000000000000000000000000000000000000000000000000000"
	if valid, err := VerifyInclusionProof(tamperedRoot); valid || err == nil {
		t.Error("expected tampered root hash to be rejected")
	}

	// Tamper 3: Modified sibling hash in audit path
	if len(proof.AuditPath) > 0 {
		tamperedStep := *proof
		tamperedStep.AuditPath[0].Hash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		if valid, err := VerifyInclusionProof(tamperedStep); valid || err == nil {
			t.Error("expected tampered audit path step to be rejected")
		}
	}
}

func TestEvidenceDossier_GenerateAndOfflineVerify(t *testing.T) {
	_, priv, err := protocol.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("failed generating master key: %v", err)
	}

	artifacts := []store.EvidenceArtifact{
		{ID: "art-101", RunID: "run-test-dossier", ArtifactType: "log", SHA256Digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", CapturedAt: time.Now()},
		{ID: "art-102", RunID: "run-test-dossier", ArtifactType: "output", SHA256Digest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", CapturedAt: time.Now()},
		{ID: "art-103", RunID: "run-test-dossier", ArtifactType: "pcap", SHA256Digest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", CapturedAt: time.Now()},
	}

	dossier, err := GenerateEvidenceDossier("run-test-dossier", "camp-sec-1", artifacts, priv)
	if err != nil {
		t.Fatalf("GenerateEvidenceDossier failed: %v", err)
	}

	// 1. Pristine verification succeeds
	valid, err := VerifyEvidenceDossier(dossier)
	if err != nil || !valid {
		t.Fatalf("expected pristine dossier verification to pass, got err: %v", err)
	}

	// 2. Tampered signature fails
	tamperedDossier := *dossier
	tamperedDossier.AttestationSignature = hex.EncodeToString(make([]byte, ed25519.SignatureSize))
	if valid, err := VerifyEvidenceDossier(&tamperedDossier); valid || err == nil {
		t.Error("expected tampered signature to fail verification")
	}

	// 3. Tampered leaf data fails
	tamperedLeaf := *dossier
	tamperedLeaf.Leaves[0].ArtifactType = "corrupted"
	if valid, err := VerifyEvidenceDossier(&tamperedLeaf); valid || err == nil {
		t.Error("expected tampered leaf content to fail verification")
	}
}
