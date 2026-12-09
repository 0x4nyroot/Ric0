#ifndef RICO_PROBE_H
#define RICO_PROBE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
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

int rico_probe_http_exchange_len(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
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

int rico_probe_https_exchange_len(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp
);

int rico_probe_http_exchange_unbound(
    const char *target_host,
    int target_port,
    const char *http_req,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp
);

int rico_probe_http_exchange_ex(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    bool force_tls,
    bool suppress_auto_bind_and_auth,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp
);

typedef struct {
    bool force_tls;
    bool enable_http2;
    bool force_h2c;
    bool follow_redirects;
    uint8_t max_redirects;
    bool allow_cross_host_redirect;
    bool decode_chunked;
    bool decode_gzip;
    bool suppress_auto_bind_and_auth;
} rico_http_exchange_opts_t;

int rico_probe_http_exchange_opts(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    const rico_http_exchange_opts_t *opts,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp
);

int rico_probe_http2_exchange(
    const char *target_host,
    int target_port,
    const char *method,
    const char *path,
    const char *extra_headers,
    const char *body,
    size_t body_len,
    bool force_tls,
    uint32_t timeout_sec,
    rico_probe_http_response_t *out_resp
);

int rico_probe_resolve_http_path(
    const char *params_json,
    const char *default_path,
    char *out_buf,
    size_t out_cap
);

int rico_probe_resolve_http_path_key(
    const char *params_json,
    const char *path_key,
    const char *default_path,
    char *out_buf,
    size_t out_cap
);

bool rico_probe_has_auth_context(
    const char *params_json,
    bool secondary
);

int rico_probe_http_exchange_as_role(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    uint32_t timeout_sec,
    bool use_secondary_auth,
    rico_probe_http_response_t *out_resp
);

typedef struct {
    bool multi_user_executed;
    int self_status_a;
    int owner_status_b;
    int attacker_status_a;
    size_t owner_body_len;
    size_t attacker_body_len;
    bool identical_body_leak;
    char victim_path[512];
    const char *verdict;
} rico_probe_authz_diff_t;

int rico_probe_evaluate_multiuser_authz(
    const rico_probe_ctx_t *ctx,
    const char *target_host,
    int target_port,
    const char *method,
    const char *default_path,
    const char *extra_headers,
    const char *req_body,
    size_t req_body_len,
    uint32_t timeout_sec,
    rico_probe_authz_diff_t *out_diff
);

int rico_probe_finish_multiuser_authz(
    rico_probe_ctx_t *ctx,
    const char *probe_id,
    const char *label,
    const char *target_host,
    int target_port,
    const rico_probe_authz_diff_t *diff
);

/* ============================================================================
 * DYNAMIC HTTP REQUEST BINDING, BLIND TIMING, OAST CALLBACK, WS & H2/gRPC
 * ============================================================================ */

int rico_probe_bind_http_request(
    const char *params_json,
    const char *http_req,
    size_t req_len,
    char *out_buf,
    size_t out_cap,
    size_t *out_len
);

typedef struct {
    int concurrency;
    int count_2xx;
    int count_401_403;
    int count_409_429;
    int count_4xx_other;
    int count_5xx;
    int count_failed;
    int last_status;
    uint64_t burst_elapsed_ms;
    char sample_2xx_body[512];
    char verdict[64];
} rico_probe_burst_result_t;

int rico_probe_concurrent_http_burst(
    const char *target_host,
    int target_port,
    const char *http_req,
    size_t req_len,
    int concurrency,
    uint32_t timeout_sec,
    rico_probe_burst_result_t *out_res
);

typedef struct {
    uint64_t baseline_median_ms;
    uint64_t baseline_max_ms;
    uint64_t probe_median_ms;
    uint64_t probe_min_ms;
    int64_t delta_ms;
    int baseline_status;
    int probe_status;
    int samples_run;
    bool statistically_significant;
    bool connection_reset;
    char verdict[64];
} rico_probe_time_stats_t;

int rico_probe_measure_time_anomaly(
    const char *target_host,
    int target_port,
    const char *baseline_req,
    size_t baseline_len,
    const char *probe_req,
    size_t probe_len,
    int samples,
    uint64_t threshold_ms,
    uint32_t timeout_sec,
    rico_probe_time_stats_t *out_stats
);

typedef struct {
    int listen_port;
    int trigger_http_status;
    bool trigger_sent;
    bool callback_received;
    bool nonce_matched;
    bool timeout_or_reset;
    char callback_url[256];
    char observed_method[16];
    char observed_path[256];
    char observed_ua[128];
    char verdict[64];
} rico_probe_callback_result_t;

int rico_probe_local_callback_audit(
    const char *params_json,
    const char *target_host,
    int target_port,
    const char *method,
    const char *default_path,
    uint32_t wait_ms,
    uint32_t timeout_sec,
    rico_probe_callback_result_t *out_res
);

typedef struct {
    int http_status;
    bool handshake_ok;
    bool tls_established;
    bool accept_verified;
    bool frame_sent;
    bool frame_received;
    uint8_t recv_opcode;
    size_t recv_payload_len;
    char recv_payload[512];
    char error_msg[128];
} rico_probe_ws_response_t;

int rico_probe_ws_exchange(
    const char *target_host,
    int target_port,
    const char *path,
    const char *origin,
    const char *send_text,
    uint32_t timeout_sec,
    rico_probe_ws_response_t *out_resp
);

typedef struct {
    bool connected;
    bool tls_established;
    bool h2_settings_acked;
    bool response_headers_ok;
    bool goaway_received;
    int http_status;
    int grpc_status;
    char alpn_negotiated[32];
    char grpc_message[192];
    size_t data_len;
    uint8_t data_preview[256];
    char error_msg[128];
} rico_probe_h2_response_t;

int rico_probe_h2_grpc_exchange(
    const char *target_host,
    int target_port,
    const char *method,
    const char *path,
    const char *content_type,
    const uint8_t *grpc_msg,
    size_t grpc_msg_len,
    bool force_tls,
    uint32_t timeout_sec,
    rico_probe_h2_response_t *out_resp
);

int rico_probe_h2_security_audit(
    const char *target_host,
    int target_port,
    const char *path,
    bool force_tls,
    bool send_crlf_header,
    bool send_continuation_flood,
    uint32_t timeout_sec,
    rico_probe_h2_response_t *out_resp
);

typedef struct {
    int base_status;
    int true_status;
    int false_status;
    size_t base_body_len;
    size_t true_body_len;
    size_t false_body_len;
    uint64_t base_hash;
    uint64_t true_hash;
    uint64_t false_hash;
    bool true_matches_base;
    bool false_diverges;
    bool differential_confirmed;
    char verdict[64];
} rico_probe_diff_result_t;

int rico_probe_differential_http_audit(
    const char *target_host,
    int target_port,
    const char *base_req,
    size_t base_len,
    const char *true_req,
    size_t true_len,
    const char *false_req,
    size_t false_len,
    uint32_t timeout_sec,
    rico_probe_diff_result_t *out_res
);

typedef enum {
    RICO_JWT_MUTATE_SIG_CORRUPT = 1,
    RICO_JWT_MUTATE_ALG_NONE    = 2,
    RICO_JWT_MUTATE_CLAIM_ADMIN = 3
} rico_jwt_mutation_mode_t;

int rico_probe_mutate_live_jwt(
    const char *params_json,
    rico_jwt_mutation_mode_t mode,
    char *out_jwt,
    size_t out_cap,
    bool *used_live_token_out
);

typedef struct {
    int first_status;
    int second_status;
    size_t first_len;
    size_t second_len;
    bool socket_reused;
    bool second_poisoned;
    bool timeout_or_reset;
    char verdict[64];
} rico_probe_pipeline_result_t;

int rico_probe_keepalive_pipeline_audit(
    const char *target_host,
    int target_port,
    const char *first_req,
    size_t first_len,
    const char *second_req,
    size_t second_len,
    uint32_t timeout_sec,
    rico_probe_pipeline_result_t *out_res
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

/* ============================================================================
 * EMPIRICAL OS, CONFIG, NETWORK & BINARY AUDIT HELPERS (Batch 5+ SDK)
 * ============================================================================ */

/**
 * Resolves standard target connection parameters (`target_host`, `target_port`)
 * from `ctx->params_json` and indicates whether the caller explicitly supplied
 * a valid non-zero port.
 */
void rico_probe_resolve_target_params(
    const rico_probe_ctx_t *ctx,
    char *host_out,
    size_t host_cap,
    int *port_out,
    bool *port_explicit_out,
    int default_port
);

/**
 * Reads an integer sysctl or procfs numeric file (e.g. /proc/sys/net/ipv4/ip_forward).
 * Returns RICO_PROBE_OK on success or RICO_PROBE_ERR_FAILED if missing/unparseable.
 */
int rico_probe_read_sysctl_int(const char *path, int *out_val);

/**
 * Streams a file (up to 512KB) in bounded chunks with boundary overlap and checks
 * whether any token in `tokens` appears verbatim. Securely wipes scratch buffers.
 */
int rico_probe_scan_file_tokens(
    const char *path,
    const char *const *tokens,
    size_t token_count,
    bool *matched_out,
    size_t *bytes_read_out,
    char *matched_token_out,
    size_t matched_tok_cap
);

/**
 * Audits all regular files directly inside a directory (`.d`, systemd units,
 * autostart, etc.) for writeability and optional directive substring match.
 */
int rico_probe_scan_dir_directive(
    const char *dir_path,
    const char *needle,
    int *files_scanned_out,
    int *writable_count_out,
    bool *directive_found_out,
    char *first_match_out,
    size_t first_match_cap
);

/**
 * Checks whether any binary candidate exists as an executable either by absolute
 * path or by resolving against PATH.
 */
int rico_probe_check_bin_in_path(
    const char *const *candidates,
    size_t count,
    char *found_path_out,
    size_t found_cap
);

/**
 * Performs a bounded non-blocking TCP connect + optional send + receive banner/reply.
 * Safe against silent servers (`send_len == 0` uses a short banner poll window).
 */
int rico_probe_tcp_exchange(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const void *send_buf,
    size_t send_len,
    bool *reachable_out,
    char *recv_buf,
    size_t recv_cap,
    size_t *recv_len_out
);

/**
 * Performs a bounded UDP request/response exchange.
 */
int rico_probe_udp_exchange(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const void *send_buf,
    size_t send_len,
    bool *replied_out,
    uint8_t *recv_buf,
    size_t recv_cap,
    size_t *recv_len_out
);

typedef struct {
    bool is_elf;
    bool is_64bit;
    bool is_pie;
    bool has_symtab;
    bool has_debug_info;
    bool has_pt_tls;
    bool has_wx_segment;
    bool has_nx_stack;
    uint16_t e_type;
    uint16_t section_count;
    uint64_t file_size;
    uint64_t section_end_offset;
    uint64_t overlay_bytes;
    double trailing_entropy;
} rico_probe_elf_info_t;

/**
 * Safely parses ELF32/ELF64 headers, program headers, and section headers without
 * relying on OS-specific `<elf.h>` so Windows/Linux/macOS cross-builds stay clean.
 */
int rico_probe_inspect_elf_file(const char *path, rico_probe_elf_info_t *info_out);

/**
 * Reads a Windows registry REG_SZ/REG_EXPAND_SZ/REG_MULTI_SZ value (bounded, no-op on POSIX).
 */
int rico_probe_read_reg_str(
    rico_reg_root_t root,
    const char *subkey,
    const char *value_name,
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
