#ifndef RICO_PROBE_H
#define RICO_PROBE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * STATUS CONSTANTS & RETURN CODES
 * Aligned with Rric00 ValidationResult specification
 * ============================================================================ */

#define RICO_PROBE_STATUS_SUCCESS            "SUCCESS"
#define RICO_PROBE_STATUS_FAILED             "FAILED"
#define RICO_PROBE_STATUS_PRECHECK_FAILED    "PRECHECK_FAILED"
#define RICO_PROBE_STATUS_BLOCKED_BY_DEFENSE "BLOCKED_BY_DEFENSE"
#define RICO_PROBE_STATUS_TIMEOUT            "TIMEOUT"
#define RICO_PROBE_STATUS_ERROR              "ERROR"

#define RICO_PROBE_OK             0
#define RICO_PROBE_ERR_FAILED     1
#define RICO_PROBE_ERR_PRECHECK   2
#define RICO_PROBE_ERR_BLOCKED    3
#define RICO_PROBE_ERR_TIMEOUT    4
#define RICO_PROBE_ERR_INTERNAL   5
#define RICO_PROBE_ERR_INVALID    6

/* Buffer Limits (Bounded Memory Guarantees per GEMINI.md) */
#define RICO_PROBE_MAX_EVIDENCE   8
#define RICO_PROBE_MAX_STR_LEN    256
#define RICO_PROBE_MAX_DATA_LEN   4096
#define RICO_PROBE_SHA256_HEX_LEN 64

/* ============================================================================
 * PLATFORM & PRIVILEGE SPECIFICATIONS
 * ============================================================================ */

typedef enum {
    RICO_PLATFORM_ANY     = 0,
    RICO_PLATFORM_LINUX   = (1 << 0),
    RICO_PLATFORM_WINDOWS = (1 << 1),
    RICO_PLATFORM_MACOS   = (1 << 2)
} rico_probe_platform_t;

typedef enum {
    RICO_PRIVILEGE_ANY            = 0,
    RICO_PRIVILEGE_UNPRIVILEGED   = 1,
    RICO_PRIVILEGE_ELEVATED       = 2 /* root on Linux, Administrator on Windows */
} rico_probe_privilege_t;

/* ============================================================================
 * DATA STRUCTURES
 * ============================================================================ */

/**
 * Forensic Evidence Artifact produced by a probe.
 * Holds typed telemetry, JSON payload, and SHA-256 integrity digest.
 */
typedef struct {
    char artifact_type[64];
    char identifier[96];
    char sha256_hex[RICO_PROBE_SHA256_HEX_LEN + 1];
    char data_json[RICO_PROBE_MAX_DATA_LEN];
} rico_probe_evidence_t;

struct rico_probe_ctx;
typedef struct rico_probe_ctx rico_probe_ctx_t;

/**
 * Declarative Probe Definition.
 * Function pointers represent the immutable lifecycle contract:
 * pre_check -> execute -> gather_evidence -> cleanup -> verify_zero_residue.
 */
typedef struct rico_probe_def {
    const char *plugin_id;
    const char *name;
    const char *technique_id;
    const char *tactic;
    const char *description;
    const char *version;
    uint32_t supported_platforms; /* Bitmask of rico_probe_platform_t */
    rico_probe_privilege_t required_privilege;

    int (*pre_check)(rico_probe_ctx_t *ctx);
    int (*execute)(rico_probe_ctx_t *ctx);
    int (*gather_evidence)(rico_probe_ctx_t *ctx);
    int (*cleanup)(rico_probe_ctx_t *ctx);
    int (*verify_zero_residue)(rico_probe_ctx_t *ctx);
} rico_probe_def_t;

/**
 * Probe Execution Context.
 * Carries runtime parameters, scratchpad memory, evidence store, and timing.
 */
struct rico_probe_ctx {
    const rico_probe_def_t *def;
    const char *params_json;
    void *arena; /* Pointer to memory_arena_t if running in arena */

    const char *status_str;
    uint64_t start_ms;
    uint64_t end_ms;
    double duration_ms;

    char message[256];
    char telemetry_json[2048];

    rico_probe_evidence_t evidence[RICO_PROBE_MAX_EVIDENCE];
    size_t evidence_count;

    bool cleanup_success;
    bool system_residue_detected;

    void *user_data;
};

/* ============================================================================
 * FUNCTION CONTRACTS
 * ============================================================================ */

/**
 * Initializes a probe context before execution.
 */
int rico_probe_init_ctx(rico_probe_ctx_t *ctx,
                        const rico_probe_def_t *def,
                        const char *params_json,
                        void *arena);

/**
 * Adds an evidence artifact to the context. Automatically computes
 * SHA-256 hex digest of data_json.
 */
int rico_probe_add_evidence(rico_probe_ctx_t *ctx,
                            const char *artifact_type,
                            const char *identifier,
                            const char *data_json);

/**
 * Sets raw JSON telemetry data in the context.
 */
int rico_probe_set_telemetry(rico_probe_ctx_t *ctx, const char *telemetry_json);

/**
 * Executes the entire lifecycle for a probe context safely with rollback guarantees.
 */
int rico_probe_execute_lifecycle(rico_probe_ctx_t *ctx);

/**
 * Formats the final execution result as standard ValidationResult JSON.
 */
int rico_probe_format_result_json(const rico_probe_ctx_t *ctx,
                                  char *out_buf,
                                  size_t max_len);

/**
 * Wipes sensitive data, temporary buffers, and zeros out context memory.
 */
void rico_probe_secure_cleanup(rico_probe_ctx_t *ctx);

/* ============================================================================
 * PLATFORM & PRIVILEGE DISCOVERY UTILITIES
 * ============================================================================ */

uint32_t rico_probe_get_current_platform(void);
bool rico_probe_is_current_user_elevated(void);
bool rico_probe_is_supported_on_current_host(const rico_probe_def_t *def);

/* ============================================================================
 * PARAMETER EXTRACTION UTILITIES (Fail-Closed, Zero Alloc)
 * ============================================================================ */

int rico_probe_param_get_str(const char *json,
                             const char *key,
                             char *out_buf,
                             size_t max_len,
                             const char *default_val);

bool rico_probe_param_get_bool(const char *json,
                              const char *key,
                              bool default_val);

int64_t rico_probe_param_get_int(const char *json,
                                 const char *key,
                                 int64_t default_val);

/* ============================================================================
 * STANDALONE PROBE HARNESS
 * ============================================================================ */

int rico_probe_standalone_main(const rico_probe_def_t *def, int argc, char **argv);

#ifdef __cplusplus
}
#endif

#endif /* RICO_PROBE_H */
