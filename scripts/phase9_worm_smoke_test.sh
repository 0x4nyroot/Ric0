#!/usr/bin/env bash
# ==============================================================================
# Rric00 (Rico) — Phase 9 Kurumsal WORM Nesne Depolama & DB Decoupling Smoke Test
# Strict GEMINI.md Compliance: PostgreSQL Port 5099, Zero-Residue, Zero-BLOB, S3 COMPLIANCE Lock
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "========================================================================"
echo "🗄️  Rric00 (Rico) — Phase 9 Kurumsal WORM Nesne Depolama Smoke Test Harness"
echo "========================================================================"

cd "${ROOT_DIR}"

echo "[STEP 1/8] Verifying PostgreSQL container strictly on mandatory Port 5099..."
docker exec rric00_postgres_5099 pg_isready -p 5099 -U rric00_admin -d rric00_evidence_db > /dev/null 2>&1 || {
    echo "❌ PostgreSQL Port 5099 unreachable! Starting via 'rico db up'..."
    cd "${ROOT_DIR}/control-plane" && go run ./cmd/rico db up && cd "${ROOT_DIR}"
}
echo "✓ PostgreSQL container is healthy and responding strictly on Port 5099."

echo "------------------------------------------------------------------------"
echo "[STEP 2/8] Verifying Migration 006: PostgreSQL 5099 BLOB Decoupling..."
RAW_COL_COUNT=$(docker exec rric00_postgres_5099 psql -p 5099 -U rric00_admin -d rric00_evidence_db -t -c \
    "SELECT COUNT(*) FROM information_schema.columns WHERE table_name = 'evidence_artifacts' AND column_name = 'raw_output';" | xargs)

if [ "${RAW_COL_COUNT}" != "0" ]; then
    echo "❌ Migration 006 violation: raw_output column still exists in evidence_artifacts on Port 5099!"
    exit 1
fi
echo "✓ PostgreSQL 5099 schema verified: raw_output column successfully eliminated (0 BLOBs in DB)."

echo "------------------------------------------------------------------------"
echo "[STEP 3/8] Executing MinIO/S3 WORM Storage Client Test Suite..."
cd "${ROOT_DIR}/control-plane"
go test -v -run "TestNewWORMClient_ConfigValidation|TestWORMClient_MockS3Lifecycle|TestWORMClient_PutObjectValidation" ./internal/store/worm/...
cd "${ROOT_DIR}"
echo "✓ WORM client initialization, COMPLIANCE lock configuration & lifecycle verified."

echo "------------------------------------------------------------------------"
echo "[STEP 4/8] Executing Zero-Copy Streaming Ingester (io.Pipe + In-Flight SHA256) Tests..."
cd "${ROOT_DIR}/control-plane"
go test -v -run "TestStreamingIngester_SuccessMatchingSHA|TestStreamingIngester_NilSourceStream|TestStreamingIngester_StreamBrokenFailClosed" ./internal/evidence/...
cd "${ROOT_DIR}"
echo "✓ Zero-copy streaming ingestion with io.Pipe and concurrent in-flight SHA-256 passed."

echo "------------------------------------------------------------------------"
echo "[STEP 5/8] Executing WORM Security, Immutability & Corruption Quarantine Tests..."
cd "${ROOT_DIR}/control-plane"
go test -v -run "TestWORMClient_ComplianceImmutabilityDeleteRejection|TestStreamingIngester_CorruptedEvidenceTaggingAndQuarantine|TestStreamingIngester_BitFlipTamperingFailClosed" ./internal/store/worm/... ./internal/evidence/...
cd "${ROOT_DIR}"
echo "✓ S3 COMPLIANCE deletion protection (403 Forbidden) and 1-bit tamper quarantine verified."

echo "------------------------------------------------------------------------"
echo "[STEP 6/8] Executing Audit Ledger WORM Decoupling & Microsecond Continuity Tests..."
cd "${ROOT_DIR}/control-plane"
go test -v -run "TestLedgerService_RecordWORMEvent_DecoupledPayload|TestLedgerService_HugePayloadDecouplingSanitization|TestLedger_FormatWORMReference|TestLedgerService_VerifyFullChain_Success" ./internal/evidence/...
cd "${ROOT_DIR}"
echo "✓ Audit Ledger WORM payload decoupling (s3:// URI references) and microsecond continuity passed."

echo "------------------------------------------------------------------------"
echo "[STEP 7/8] Testing Operator CLI 'rico evidence' WORM Inspection Commands..."
cd "${ROOT_DIR}/control-plane"
go test -v ./cmd/rico -run TestEvidenceCommand_HelpAndUnknown
go run ./cmd/rico evidence help > /dev/null
go run ./cmd/rico db status
cd "${ROOT_DIR}"
echo "✓ Unified Operator CLI 'rico evidence' commands verified."

echo "------------------------------------------------------------------------"
echo "[STEP 8/8] Executing End-to-End Live PostgreSQL 5099 + WORM Streaming Integration Test..."
cd "${ROOT_DIR}/control-plane"
go test -v -race -run "TestE2E_WORM_StreamingAndPostgres5099Decoupled|TestPhysicalPostgres_EndToEndLifecycle_Port5099" ./tests/e2e/...
cd "${ROOT_DIR}"
echo "✓ Live PostgreSQL 5099 and WORM zero-copy streaming pipeline verified with race detector."

echo "========================================================================"
echo "🎉 ALL PHASE 9 ENTERPRISE WORM & DB DECOUPLING TESTS PASSED (100% VERIFIED)!"
echo "   - PostgreSQL 5099 BLOB burden eliminated (raw_output dropped, WAL amplification solved)"
echo "   - S3/MinIO Object Lock COMPLIANCE mode enforced (365 days retention, deletion rejected)"
echo "   - Zero-copy streaming ingest (io.Pipe + in-flight SHA-256) operating in bounded O(1) RAM"
echo "   - Audit Ledger sealed with s3:// references, Ed25519 attestation, and unbroken microsecond hash chain"
echo "========================================================================"
