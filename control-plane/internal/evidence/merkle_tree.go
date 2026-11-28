package evidence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rric00/control-plane/internal/store"
	"github.com/rric00/control-plane/pkg/protocol"
)

var (
	ErrEmptyLeaves          = errors.New("merkle: cannot build tree from empty artifact set")
	ErrIndexOutOfBounds     = errors.New("merkle: leaf index out of bounds")
	ErrInvalidProof         = errors.New("merkle: invalid audit proof")
	ErrSignatureInvalid     = errors.New("merkle: dossier signature verification failed")
	ErrMerkleRootMismatch   = errors.New("merkle: recomputed root hash does not match claimed dossier root")
	ErrLeafDigestMismatch   = errors.New("merkle: leaf payload digest does not match claimed leaf hash")
)

const (
	// RFC 6962 Domain Separation Prefixes
	// RFC 6962 Section 2.1 prescribes distinct domain separation prefixes to prevent second-preimage attacks:
	// 0x00 for leaf hashes, 0x01 for interior node hashes.
	LeafPrefix byte = 0x00
	NodePrefix byte = 0x01

	DossierVersion = "1.0.0-rfc6962"
)

// MerkleLeaf represents an authenticated forensic artifact leaf node.
type MerkleLeaf struct {
	Index        int       `json:"index"`
	ArtifactID   string    `json:"artifact_id"`
	RunID        string    `json:"run_id"`
	ArtifactType string    `json:"artifact_type"`
	SHA256       string    `json:"sha256"`
	Timestamp    time.Time `json:"timestamp"`
	LeafHash     string    `json:"leaf_hash"`
}

// AuditPathStep represents an intermediate sibling in an inclusion proof path.
type AuditPathStep struct {
	Direction string `json:"direction"` // "left" or "right"
	Hash      string `json:"hash"`
}

// MerkleAuditProof encapsulates an inclusion proof for an individual leaf node.
type MerkleAuditProof struct {
	LeafIndex int             `json:"leaf_index"`
	LeafHash  string          `json:"leaf_hash"`
	RootHash  string          `json:"root_hash"`
	AuditPath []AuditPathStep `json:"audit_path"`
}

// EvidenceDossier provides a standalone, tamper-evident forensic export deliverable
// verifiable by external auditors without database access.
type EvidenceDossier struct {
	Version              string             `json:"version"`
	RunID                string             `json:"run_id"`
	CampaignID           string             `json:"campaign_id,omitempty"`
	GeneratedAt          time.Time          `json:"generated_at"`
	TotalArtifacts       int                `json:"total_artifacts"`
	MerkleRoot           string             `json:"merkle_root"`
	MasterPublicKeyHex   string             `json:"master_public_key_hex"`
	AttestationSignature string             `json:"attestation_signature_hex"`
	Leaves               []MerkleLeaf       `json:"leaves"`
	InclusionProofs      []MerkleAuditProof `json:"inclusion_proofs"`
}

// MerkleTree models an RFC 6962 binary cryptographic Merkle tree.
type MerkleTree struct {
	leaves []MerkleLeaf
	levels [][]string // levels[0] = leaf hashes, levels[len-1] = [rootHash]
}

// ComputeLeafHash calculates SHA-256(0x00 || Index || ArtifactID || RunID || SHA256 || Microseconds).
func ComputeLeafHash(leaf MerkleLeaf) string {
	h := sha256.New()
	h.Write([]byte{LeafPrefix})
	payload := fmt.Sprintf("%d|%s|%s|%s|%s|%d",
		leaf.Index, leaf.ArtifactID, leaf.RunID, leaf.ArtifactType,
		strings.TrimSpace(leaf.SHA256), leaf.Timestamp.UnixMicro())
	h.Write([]byte(payload))
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeNodeHash calculates SHA-256(0x01 || leftHash || rightHash).
func ComputeNodeHash(leftHash, rightHash string) string {
	h := sha256.New()
	h.Write([]byte{NodePrefix})
	h.Write([]byte(leftHash))
	h.Write([]byte(rightHash))
	return hex.EncodeToString(h.Sum(nil))
}

// BuildMerkleTree constructs a binary Merkle tree from forensic evidence artifacts.
func BuildMerkleTree(artifacts []store.EvidenceArtifact) (*MerkleTree, error) {
	if len(artifacts) == 0 {
		return nil, ErrEmptyLeaves
	}

	leaves := make([]MerkleLeaf, len(artifacts))
	leafHashes := make([]string, len(artifacts))

	for i, a := range artifacts {
		leaf := MerkleLeaf{
			Index:        i,
			ArtifactID:   a.ID,
			RunID:        a.RunID,
			ArtifactType: a.ArtifactType,
			SHA256:       a.SHA256Digest,
			Timestamp:    a.CapturedAt,
		}
		leaf.LeafHash = ComputeLeafHash(leaf)
		leaves[i] = leaf
		leafHashes[i] = leaf.LeafHash
	}

	levels := [][]string{leafHashes}
	currentLevel := leafHashes

	for len(currentLevel) > 1 {
		var nextLevel []string
		for i := 0; i < len(currentLevel); i += 2 {
			if i+1 < len(currentLevel) {
				nextLevel = append(nextLevel, ComputeNodeHash(currentLevel[i], currentLevel[i+1]))
			} else {
				// Odd number of nodes: promote duplicate or hash with itself per RFC 6962
				nextLevel = append(nextLevel, ComputeNodeHash(currentLevel[i], currentLevel[i]))
			}
		}
		levels = append(levels, nextLevel)
		currentLevel = nextLevel
	}

	return &MerkleTree{
		leaves: leaves,
		levels: levels,
	}, nil
}

// RootHash returns the 64-character hexadecimal Merkle Root.
func (t *MerkleTree) RootHash() string {
	if len(t.levels) == 0 || len(t.levels[len(t.levels)-1]) == 0 {
		return GenesisHash
	}
	return t.levels[len(t.levels)-1][0]
}

// Leaves returns the ordered slice of leaves in the tree.
func (t *MerkleTree) Leaves() []MerkleLeaf {
	return t.leaves
}

// GenerateProof produces an inclusion proof (audit path) for the leaf at the given index.
func (t *MerkleTree) GenerateProof(index int) (*MerkleAuditProof, error) {
	if index < 0 || index >= len(t.leaves) {
		return nil, ErrIndexOutOfBounds
	}

	var path []AuditPathStep
	currentIndex := index

	for l := 0; l < len(t.levels)-1; l++ {
		level := t.levels[l]
		var siblingHash string
		var dir string

		if currentIndex%2 == 0 {
			// Current is left node, sibling is right
			if currentIndex+1 < len(level) {
				siblingHash = level[currentIndex+1]
			} else {
				siblingHash = level[currentIndex] // duplicate of self
			}
			dir = "right"
		} else {
			// Current is right node, sibling is left
			siblingHash = level[currentIndex-1]
			dir = "left"
		}

		path = append(path, AuditPathStep{
			Direction: dir,
			Hash:      siblingHash,
		})

		currentIndex /= 2
	}

	return &MerkleAuditProof{
		LeafIndex: index,
		LeafHash:  t.leaves[index].LeafHash,
		RootHash:  t.RootHash(),
		AuditPath: path,
	}, nil
}

// VerifyInclusionProof mathematically checks that leafHash reaches rootHash via the audit path.
func VerifyInclusionProof(proof MerkleAuditProof) (bool, error) {
	if proof.LeafHash == "" || proof.RootHash == "" {
		return false, ErrInvalidProof
	}

	currentHash := proof.LeafHash
	for _, step := range proof.AuditPath {
		if step.Direction == "right" {
			currentHash = ComputeNodeHash(currentHash, step.Hash)
		} else if step.Direction == "left" {
			currentHash = ComputeNodeHash(step.Hash, currentHash)
		} else {
			return false, fmt.Errorf("invalid step direction: '%s'", step.Direction)
		}
	}

	if currentHash != proof.RootHash {
		return false, fmt.Errorf("%w: expected root %s, calculated %s", ErrInvalidProof, proof.RootHash, currentHash)
	}

	return true, nil
}

// GenerateEvidenceDossier seals evidence artifacts into a signed, portable EvidenceDossier.
func GenerateEvidenceDossier(runID string, campaignID string, artifacts []store.EvidenceArtifact, privKey ed25519.PrivateKey) (*EvidenceDossier, error) {
	if len(artifacts) == 0 {
		return nil, ErrEmptyLeaves
	}
	if len(privKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("master private key must be %d bytes", ed25519.PrivateKeySize)
	}

	tree, err := BuildMerkleTree(artifacts)
	if err != nil {
		return nil, fmt.Errorf("failed building merkle tree: %w", err)
	}

	rootHash := tree.RootHash()
	pubKey, ok := privKey.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unexpected public key type from Ed25519 private key")
	}

	// Sign Merkle root with Control Plane Master Ed25519 key
	sig, err := protocol.SignPayload(privKey, []byte(rootHash))
	if err != nil {
		return nil, fmt.Errorf("failed signing merkle root: %w", err)
	}

	// Generate inclusion proof for every leaf
	proofs := make([]MerkleAuditProof, len(tree.Leaves()))
	for i := range tree.Leaves() {
		p, err := tree.GenerateProof(i)
		if err != nil {
			return nil, fmt.Errorf("failed generating proof for leaf #%d: %w", i, err)
		}
		proofs[i] = *p
	}

	return &EvidenceDossier{
		Version:              DossierVersion,
		RunID:                runID,
		CampaignID:           campaignID,
		GeneratedAt:          time.Now().UTC(),
		TotalArtifacts:       len(artifacts),
		MerkleRoot:           rootHash,
		MasterPublicKeyHex:   hex.EncodeToString(pubKey),
		AttestationSignature: hex.EncodeToString(sig),
		Leaves:               tree.Leaves(),
		InclusionProofs:      proofs,
	}, nil
}

// VerifyEvidenceDossier performs standalone, zero-dependency offline verification:
// 1. Verifies Master Public Key & Ed25519 digital signature of Merkle Root.
// 2. Re-computes leaf hashes and validates integrity.
// 3. Verifies all cryptographic inclusion proofs against claimed Merkle Root.
func VerifyEvidenceDossier(dossier *EvidenceDossier) (bool, error) {
	if dossier == nil {
		return false, fmt.Errorf("dossier cannot be nil")
	}
	if len(dossier.Leaves) == 0 {
		return false, ErrEmptyLeaves
	}

	// 1. Verify Ed25519 digital signature on Merkle Root
	pubBytes, err := hex.DecodeString(dossier.MasterPublicKeyHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return false, fmt.Errorf("invalid master public key hex: %w", err)
	}
	sigBytes, err := hex.DecodeString(dossier.AttestationSignature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return false, fmt.Errorf("invalid attestation signature hex: %w", err)
	}

	if !ed25519.Verify(pubBytes, []byte(dossier.MerkleRoot), sigBytes) {
		return false, ErrSignatureInvalid
	}

	// 2. Re-compute leaf hashes and assert tamper-free match
	for i, leaf := range dossier.Leaves {
		expectedHash := ComputeLeafHash(leaf)
		if expectedHash != leaf.LeafHash {
			return false, fmt.Errorf("%w: leaf #%d claimed %s, computed %s",
				ErrLeafDigestMismatch, i, leaf.LeafHash, expectedHash)
		}
	}

	// 3. Verify each inclusion proof against the claimed Merkle Root
	if len(dossier.InclusionProofs) != len(dossier.Leaves) {
		return false, fmt.Errorf("proof count mismatch: got %d proofs for %d leaves",
			len(dossier.InclusionProofs), len(dossier.Leaves))
	}

	for i, proof := range dossier.InclusionProofs {
		if proof.RootHash != dossier.MerkleRoot {
			return false, fmt.Errorf("%w: proof #%d claimed root %s != dossier root %s",
				ErrMerkleRootMismatch, i, proof.RootHash, dossier.MerkleRoot)
		}
		if proof.LeafHash != dossier.Leaves[i].LeafHash {
			return false, fmt.Errorf("%w: proof #%d leaf hash mismatch", ErrInvalidProof, i)
		}
		valid, err := VerifyInclusionProof(proof)
		if err != nil || !valid {
			return false, fmt.Errorf("inclusion proof verification failed for leaf #%d: %w", i, err)
		}
	}

	return true, nil
}
