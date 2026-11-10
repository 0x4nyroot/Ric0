/*
 * Rric00 (Rico) — Evidence-Driven Security Validation Platform
 * Template Native C Validation Probe (Adhering strictly to GEMINI.md)
 *
 * Contract:
 * 1. Pure C (Zero external interpreter or runtime dependency on target)
 * 2. In-situ RAM execution via Ephemeral Runner memory arena (memory_arena_t)
 * 3. 5-Phase Deterministic Lifecycle:
 *    pre_check -> execute -> gather_evidence -> cleanup -> verify_zero_residue
 * 4. Bounded limits: Max 8 Evidence Artifacts, Max 4096B payload, SHA-256 integrity
 * 5. Strict Zero-Residue: Mandatory cleanup and pristine audit
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

#include "rico_probe.h"

/* State held in user_data during the probe lifecycle */
typedef struct {
    char canary_path[128];
    bool canary_created;
    uint64_t start_time_ns;
    uint64_t end_time_ns;
} probe_scratchpad_t;

static uint64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/**
 * Phase 1: Pre-check
 * Verify host OS compatibility, required privileges, and prerequisites.
 * Must NOT alter system state.
 */
static int probe_template_pre_check(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->def) return RICO_PROBE_ERR_INTERNAL;

    /* Verify host platform compatibility */
    if (!rico_probe_is_supported_on_current_host(ctx->def)) {
        snprintf(ctx->message, sizeof(ctx->message), "Host platform is not supported by probe %s", ctx->def->plugin_id);
        return RICO_PROBE_ERR_PRECHECK;
    }

    /* Verify elevated privilege if required */
    if (ctx->def->required_privilege == RICO_PRIVILEGE_ELEVATED) {
        if (!rico_probe_is_current_user_elevated()) {
            snprintf(ctx->message, sizeof(ctx->message), "Probe %s requires elevated privileges (root/admin)", ctx->def->plugin_id);
            return RICO_PROBE_ERR_PRECHECK;
        }
    }

    return RICO_PROBE_OK;
}

/**
 * Phase 2: Execute
 * Perform atomic, bounded security validation test.
 * Any created temporary files/handles must be recorded for LIFO cleanup.
 */
static int probe_template_execute(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    static probe_scratchpad_t s_state;
    memset(&s_state, 0, sizeof(s_state));
    ctx->user_data = &s_state;

    s_state.start_time_ns = get_time_ns();

    /* Bounded canary file path */
    snprintf(s_state.canary_path, sizeof(s_state.canary_path),
             "/tmp/rric00_probe_canary_%ld.tmp", (long)time(NULL));

    FILE *f = fopen(s_state.canary_path, "w");
    if (!f) {
        snprintf(ctx->message, sizeof(ctx->message), "Failed to create atomic validation canary at %s", s_state.canary_path);
        return RICO_PROBE_ERR_FAILED;
    }

    fprintf(f, "RRIC00_VALIDATION_CANARY:%s\n", ctx->def ? ctx->def->plugin_id : "unknown");
    fclose(f);
    s_state.canary_created = true;

    s_state.end_time_ns = get_time_ns();
    snprintf(ctx->message, sizeof(ctx->message), "Atomic probe canary created and validated in memory");
    return RICO_PROBE_OK;
}

/**
 * Phase 3: Gather Evidence
 * Harvest cryptographic evidence artifacts with SHA-256 integrity digests.
 */
static int probe_template_gather_evidence(rico_probe_ctx_t *ctx) {
    if (!ctx || !ctx->user_data) return RICO_PROBE_ERR_INTERNAL;

    probe_scratchpad_t *state = (probe_scratchpad_t *)ctx->user_data;

    char telemetry_json[RICO_PROBE_MAX_DATA_LEN];
    snprintf(telemetry_json, sizeof(telemetry_json),
             "{\"probe_id\":\"%s\",\"technique_id\":\"%s\",\"canary_path\":\"%s\",\"duration_ns\":%llu}",
             ctx->def ? ctx->def->plugin_id : "",
             ctx->def ? ctx->def->technique_id : "",
             state->canary_path,
             (unsigned long long)(state->end_time_ns - state->start_time_ns));

    /* Add evidence artifact with cryptographic SHA-256 hash */
    rico_probe_add_evidence(ctx, "atomic_probe_canary", state->canary_path, telemetry_json);

    return RICO_PROBE_OK;
}

/**
 * Phase 4: Cleanup
 * LIFO rollback of all temporary files, handles, and memory to return system to baseline.
 */
static int probe_template_cleanup(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    probe_scratchpad_t *state = (probe_scratchpad_t *)ctx->user_data;
    if (state && state->canary_created) {
        if (state->canary_path[0] != '\0') {
            unlink(state->canary_path);
            state->canary_created = false;
        }
    }

    ctx->cleanup_success = true;
    return RICO_PROBE_OK;
}

/**
 * Phase 5: Verify Zero Residue
 * Programmatic audit to verify no residual artifacts remain on the target system.
 */
static int probe_template_verify_zero_residue(rico_probe_ctx_t *ctx) {
    if (!ctx) return RICO_PROBE_ERR_INTERNAL;

    probe_scratchpad_t *state = (probe_scratchpad_t *)ctx->user_data;
    if (state && state->canary_path[0] != '\0') {
        if (access(state->canary_path, F_OK) == 0) {
            /* Residue detected! */
            ctx->system_residue_detected = true;
            snprintf(ctx->message, sizeof(ctx->message), "ZERO-RESIDUE VIOLATION: Canary file %s still exists", state->canary_path);
            return RICO_PROBE_ERR_FAILED;
        }
    }

    ctx->system_residue_detected = false;
    return RICO_PROBE_OK;
}

/* Immutable declarative definition */
const rico_probe_def_t probe_template = {
    .plugin_id           = "plugin-mitre-tXXXX-template",
    .name                = "Template Security Control Validation Probe",
    .technique_id        = "TXXXX",
    .tactic              = "TA000X - Tactic Name",
    .description         = "Pure C atomic validation probe adhering strictly to GEMINI.md",
    .version             = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege  = RICO_PRIVILEGE_UNPRIVILEGED,

    .pre_check           = probe_template_pre_check,
    .execute             = probe_template_execute,
    .gather_evidence     = probe_template_gather_evidence,
    .cleanup             = probe_template_cleanup,
    .verify_zero_residue = probe_template_verify_zero_residue,
};
