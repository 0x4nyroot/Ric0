#ifndef RICO_PROBE_H
#define RICO_PROBE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <io.h>
#include <ctype.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#ifndef S_ISUID
#define S_ISUID 0004000
#endif

#ifndef S_ISGID
#define S_ISGID 0002000
#endif

#ifndef S_ISVTX
#define S_ISVTX 0001000
#endif

#ifndef explicit_bzero
#define explicit_bzero(buf, len) SecureZeroMemory((buf), (len))
#endif

#ifndef close
#define close closesocket
#endif

#ifndef F_GETFL
#define F_GETFL 0
#endif
#ifndef F_SETFL
#define F_SETFL 1
#endif
#ifndef O_NONBLOCK
#define O_NONBLOCK 1
#endif

static inline int rico_win32_fcntl(int fd, int cmd, ...) {
    if (cmd == F_GETFL) return 0;
    if (cmd == F_SETFL) {
        u_long mode = 1;
        return ioctlsocket((SOCKET)fd, FIONBIO, &mode);
    }
    return -1;
}
#ifndef fcntl
#define fcntl rico_win32_fcntl
#endif

#ifndef EINPROGRESS
#define EINPROGRESS WSAEWOULDBLOCK
#endif

static inline int rico_win32_sock_connect(SOCKET s, const struct sockaddr *name, int namelen) {
    int res = connect(s, name, namelen);
    if (res != 0) {
        errno = WSAGetLastError();
    }
    return res;
}
#define connect rico_win32_sock_connect

static inline char *rico_win32_strcasestr(const char *h, const char *n) {
    if (!h || !n) return NULL;
    if (!*n) return (char *)(uintptr_t)h;
    for (; *h; h++) {
        const char *h_p = h;
        const char *n_p = n;
        while (*h_p && *n_p && tolower((unsigned char)*h_p) == tolower((unsigned char)*n_p)) {
            h_p++; n_p++;
        }
        if (!*n_p) return (char *)(uintptr_t)h;
    }
    return NULL;
}
#ifndef strcasestr
#define strcasestr rico_win32_strcasestr
#endif

#endif /* _WIN32 */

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
uint64_t rico_probe_now_ms(void);

/* ============================================================================
 * PARAMETER EXTRACTION & JSON UTILITIES (Fail-Closed, Zero Alloc)
 * ============================================================================ */

size_t rico_probe_json_escape(const char *in, size_t in_len, char *out, size_t out_max);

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
 * BOUNDED ZERO-DEPENDENCY NETWORK & HTTP HELPERS
 * ============================================================================ */

typedef struct {
    int http_status;
    char resp_buf[RICO_PROBE_MAX_DATA_LEN];
    size_t resp_len;
    bool connection_success;
    bool timeout_or_reset;
    bool tls_established;
    char tls_version[16];
    char tls_cipher[64];
    char error_msg[128];
} rico_probe_http_response_t;

int rico_probe_http_exchange(
    const char *target_host,
    int target_port,
    const char *http_req,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp
);

int rico_probe_https_exchange(
    const char *target_host,
    int target_port,
    const char *http_req,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp
);

int rico_probe_resolve_http_path(
    const char *params_json,
    const char *default_path,
    char *out_buf,
    size_t out_cap
);

/* ============================================================================
 * FILESYSTEM, REGISTRY & ZERO-RESIDUE AUDIT HELPERS
 * ============================================================================ */

typedef enum {
    RICO_PATH_MISSING       = 0,
    RICO_PATH_WRITE_BLOCKED = 1,
    RICO_PATH_WRITABLE      = 2,
    RICO_PATH_AUDIT_ERROR   = 3
} rico_probe_path_status_t;

typedef enum {
    RICO_REG_HKLM = 0,
    RICO_REG_HKCU = 1,
    RICO_REG_HKCR = 2,
    RICO_REG_HKU  = 3
} rico_reg_root_t;

void rico_probe_secure_zero(void *ptr, size_t len);
const char *rico_probe_path_status_str(rico_probe_path_status_t status);
const char *rico_probe_boundary_verdict(
    rico_probe_path_status_t st1,
    rico_probe_path_status_t st2
);
const char *rico_probe_reg_verdict(rico_probe_path_status_t status);
bool rico_probe_extract_kv_token(
    const char *text,
    const char *prefix,
    char *out_buf,
    size_t out_cap
);
void rico_probe_sanitize_json_ascii(
    const char *src,
    char *dst,
    size_t dst_cap
);
int rico_probe_exec_boundary_audit(
    rico_probe_ctx_t *ctx,
    const char *technique_id,
    rico_reg_root_t win_root,
    const char *win_subkey,
    const char *linux_path1,
    const char *linux_path2
);
rico_probe_path_status_t rico_probe_audit_path(
    const char *path,
    bool *exists_out,
    bool *write_blocked_out
);
rico_probe_path_status_t rico_probe_audit_reg_write(
    rico_reg_root_t root,
    const char *subkey
);
int rico_probe_read_reg_dword(
    rico_reg_root_t root,
    const char *subkey,
    const char *value_name,
    uint32_t *out_val
);
int rico_probe_read_text_bounded(
    const char *path,
    char *buf,
    size_t buf_cap,
    size_t *out_len
);
int rico_probe_stage_canary_file(
    const char *path,
    const char *content,
    bool *staged_out
);
void rico_probe_remove_canary_file(const char *path);
int rico_probe_set_nonblock(int sock);

/* ============================================================================
 * STANDALONE PROBE HARNESS
 * ============================================================================ */

int rico_probe_standalone_main(const rico_probe_def_t *def, int argc, char **argv);

#ifdef __cplusplus
}
#endif

#endif /* RICO_PROBE_H */
