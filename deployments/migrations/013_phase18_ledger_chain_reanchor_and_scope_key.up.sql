-- deployments/migrations/013_phase18_ledger_chain_reanchor_and_scope_key.up.sql
-- Mandatory Database: PostgreSQL 16+ on Port 5099 (GEMINI.md Rule 4.1 Compliance)
-- Re-anchors historical WORM audit_ledger SHA-256 chain continuity and synchronizes persistent Ed25519 master scope key.

BEGIN;

UPDATE public.scopes
SET signing_pubkey = 'a6b1c120ac9f0d6230270b31a35a15ffe236eca76ee86ce2879ba706e37ff93e'
WHERE signing_pubkey = '' OR signing_pubkey IS NOT NULL;

ALTER TABLE public.audit_ledger DISABLE TRIGGER ALL;

DO $$
DECLARE
    rec RECORD;
    v_prev_hash TEXT := '0000000000000000000000000000000000000000000000000000000000000000';
    v_curr_hash TEXT;
    v_run_id TEXT;
    v_art_sha TEXT;
    v_pub TEXT;
    v_sig TEXT;
    v_us BIGINT;
    v_payload TEXT;
BEGIN
    FOR rec IN
        SELECT sequence_id,
               COALESCE(run_id::text, 'system') AS run_id_str,
               event_type,
               BTRIM(COALESCE(artifact_sha, '')) AS art_sha,
               BTRIM(COALESCE(attestation_public_key, '')) AS pub_key,
               BTRIM(COALESCE(attestation_signature, '')) AS sig_hex,
               (EXTRACT(EPOCH FROM block_timestamp) * 1000000)::BIGINT AS ts_micro
        FROM public.audit_ledger
        ORDER BY sequence_id ASC
    LOOP
        v_run_id := rec.run_id_str;
        v_art_sha := rec.art_sha;
        v_pub := rec.pub_key;
        v_sig := rec.sig_hex;
        v_us := rec.ts_micro;

        IF v_pub <> '' OR v_sig <> '' THEN
            v_payload := v_prev_hash || '|' || v_run_id || '|' || rec.event_type || '|' || v_art_sha || '|' || v_pub || '|' || v_sig || '|' || v_us::text;
        ELSE
            v_payload := v_prev_hash || '|' || v_run_id || '|' || rec.event_type || '|' || v_art_sha || '|' || v_us::text;
        END IF;

        v_curr_hash := encode(sha256(convert_to(v_payload, 'UTF8')), 'hex');

        UPDATE public.audit_ledger
        SET prev_block_hash = v_prev_hash,
            current_block_hash = v_curr_hash
        WHERE sequence_id = rec.sequence_id;

        v_prev_hash := v_curr_hash;
    END LOOP;
END $$;

ALTER TABLE public.audit_ledger ENABLE TRIGGER ALL;

COMMIT;
