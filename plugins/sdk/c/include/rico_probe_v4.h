#ifndef RICO_PROBE_V4_H
#define RICO_PROBE_V4_H

#include "rico_probe.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * STANDARD FAIL-CLOSED VERDICT VOCABULARY (GEMINI.md Rule 7.3)
 * ============================================================================ */

#define RICO_VERDICT_SCOPE_VIOLATION          "SCOPE_VIOLATION"
#define RICO_VERDICT_MUTATION_DENIED          "SCOPE_VIOLATION_MUTATION_DENIED"
#define RICO_VERDICT_INVALID_PARAM            "INVALID_PARAMETER_REJECTED"
#define RICO_VERDICT_ENDPOINT_NOT_FOUND_404   "ENDPOINT_NOT_FOUND_404"
#define RICO_VERDICT_RATE_LIMITED_429         "RATE_LIMITED_429"
#define RICO_VERDICT_SCHEMA_REJECTED_422      "SCHEMA_VALIDATION_REJECTED_422"
#define RICO_VERDICT_AUTH_REQUIRED_401        "AUTH_CONTEXT_REQUIRED_401"
#define RICO_VERDICT_CONTROL_ENFORCED         "CONTROL_ENFORCED"
#define RICO_VERDICT_BLOCKED_BY_DEFENSE       "BLOCKED_BY_DEFENSE"
#define RICO_VERDICT_CONTROL_GAP_CONFIRMED    "CONTROL_GAP_CONFIRMED"
#define RICO_VERDICT_RESIDUE_VIOLATION        "RESIDUE_VIOLATION"

/**
 * Classifies an HTTP status code through GEMINI.md Rule 7.3 fail-closed rules
 * BEFORE any vulnerability decision branch runs.
 * Returns true if status is a terminal fail-closed state (404/429/422/401)
 * and writes the canonical verdict into verdict_out.
 */
bool rico_v4_classify_fail_closed_http(
    int http_status,
    bool is_rate_limit_probe,
    bool requires_auth_context,
    char *verdict_out,
    size_t verdict_cap
);

/**
 * Checks an HTTP 2xx response body for positive control-gap acceptance
 * indicators (probe-specific key or explicit control_gap:true marker)
 * while rejecting explicit enforcement/error markers.
 */
bool rico_v4_has_acceptance_indicator(
    const char *resp_buf,
    const char *probe_specific_key
);

/**
 * Returns true if the caller supplied any real authentication context
 * (auth_token, auth_token_b, auth_header, cookie, cookie_b) in params_json.
 */
bool rico_v4_has_caller_auth(const char *params_json);

/** Portable byte-needle finder (zero GNU memmem dependency for MinGW/C11). */
const uint8_t *rico_v4_find_bytes(
    const uint8_t *haystack,
    size_t hay_len,
    const uint8_t *needle,
    size_t ndl_len
);

/** Case-insensitive HTTP response header presence check (searches header block only). */
bool rico_v4_has_header_ci(
    const char *resp_buf,
    const char *header_name
);

/** Case-insensitive HTTP header value substring check (searches named header line(s)). */
bool rico_v4_header_contains_ci(
    const char *resp_buf,
    const char *header_name,
    const char *substr
);

/** Case-sensitive substring search for any candidate needle in response buffer. */
bool rico_v4_body_contains_any(
    const char *resp_buf,
    const char *const needles[],
    size_t count
);

/** Case-insensitive substring search restricted to HTTP response body. */
bool rico_v4_body_contains_any_ci(
    const char *resp_buf,
    const char *const needles[],
    size_t count
);

/** True if response body is a diagnostic echo-mirror backend (Hostname + RemoteAddr). */
bool rico_v4_is_echo_mirror(const char *resp_buf);

/** True if response Content-Type is HTML or body begins with an HTML/SPA shell. */
bool rico_v4_is_html_shell(const char *resp_buf);

/** Returns pointer to HTTP response body (after header CRLFCRLF) or start if headers absent. */
const char *rico_v4_http_body(const char *resp_buf);

/** True if response body indicates a domain/application-level rejection or error. */
bool rico_v4_body_is_rejection(const char *resp_buf);

/** Extracts a JSON string value for exact key from HTTP response body. */
bool rico_v4_json_get_str(
    const char *resp_buf,
    const char *key,
    char *out,
    size_t out_cap
);

/** Extracts a numeric JSON value for exact key from HTTP response body. */
bool rico_v4_json_get_double(
    const char *resp_buf,
    const char *key,
    double *out_val
);

/** True if HTTP response body contains exact JSON key with boolean true/false value. */
bool rico_v4_json_has_kv_bool(
    const char *resp_buf,
    const char *key,
    bool expected
);

/** Extracts the trimmed value of the first matching HTTP response header. */
bool rico_v4_header_extract(
    const char *resp_buf,
    const char *header_name,
    char *out,
    size_t out_cap
);

/** Real HTTP proxy CONNECT probe (RFC 9110) against host:port -> dest_host:dest_port. */
int rico_v4_http_connect_audit(
    const char *proxy_host,
    int proxy_port,
    const char *dest_host,
    int dest_port,
    uint32_t timeout_ms,
    rico_probe_http_response_t *out_resp
);

/* ============================================================================
 * MODULE 1: STATEFUL HTTP SESSION & CSRF JAR (v4/rico_http_session.c)
 * ============================================================================ */

#define RICO_V4_MAX_COOKIES   16
#define RICO_V4_COOKIE_NAME   64
#define RICO_V4_COOKIE_VAL    256
#define RICO_V4_CSRF_MAX      256

typedef struct {
    char name[RICO_V4_COOKIE_NAME];
    char value[RICO_V4_COOKIE_VAL];
} rico_v4_cookie_t;

typedef struct {
    char target_host[256];
    int target_port;
    bool use_tls;
    uint32_t timeout_sec;
    rico_v4_cookie_t cookies[RICO_V4_MAX_COOKIES];
    size_t cookie_count;
    char csrf_header_name[64];
    char csrf_token[RICO_V4_CSRF_MAX];
    char auth_bearer[512];
    bool follow_redirects;
    uint8_t max_redirects;
    bool enable_http2;
} rico_http_session_t;

int rico_session_init(
    rico_http_session_t *sess,
    const char *target_host,
    int target_port,
    bool use_tls,
    uint32_t timeout_sec
);

int rico_session_set_cookie(
    rico_http_session_t *sess,
    const char *name,
    const char *value
);

/**
 * Parses a raw Cookie header string ("k1=v1; k2=v2" or single value) into the session jar.
 * If no '=' is present, falls back to setting cookie "rico_session".
 */
int rico_session_set_cookie_header(
    rico_http_session_t *sess,
    const char *raw_cookie_header
);

int rico_session_extract_csrf(
    rico_http_session_t *sess,
    const char *http_resp_buf,
    const char *token_key
);

int rico_session_request(
    rico_http_session_t *sess,
    const char *method,
    const char *path,
    const char *extra_headers,
    const char *body,
    size_t body_len,
    rico_probe_http_response_t *out_resp
);

/**
 * Performs smart LIFO canary rollback when an HTTP 2xx mutation succeeded:
 * extracts a created resource id/uuid/Location from orig_resp and sends DELETE <base_path>/<id>
 * if present, falling back to POST <target_path> with X-Rico-Canary-Rollback: true ONLY when
 * the target response explicitly indicates canary-rollback awareness.
 */
int rico_session_rollback_canary(
    rico_http_session_t *sess,
    const char *target_path,
    const rico_probe_http_response_t *orig_resp,
    const char *canary_id
);

void rico_session_clear(rico_http_session_t *sess);

typedef struct {
    int base_status;
    int probe_status;
    bool base_connected;
    bool probe_connected;
    bool is_echo;
    bool fail_closed;
    bool new_marker_matched;
    bool status_5xx_regression;
    bool body_diverged;
    uint64_t base_hash;
    uint64_t probe_hash;
    size_t base_body_len;
    size_t probe_body_len;
    char verdict[64];
} rico_v4_diff_outcome_t;

/**
 * Performs a 2-phase baseline vs probe differential HTTP check using an initialized
 * rico_http_session_t. Checks fail-closed 404/429/422, isolates headers vs body,
 * and ensures markers only trigger when absent from the baseline response.
 */
int rico_v4_baseline_diff_check(
    rico_http_session_t *sess,
    const char *base_method,
    const char *base_path,
    const char *probe_method,
    const char *probe_path,
    const char *extra_headers,
    const char *probe_body,
    size_t probe_body_len,
    const char *const markers[],
    size_t marker_count,
    bool is_rate_limit_probe,
    bool requires_auth_context,
    rico_v4_diff_outcome_t *out
);

/**
 * Differential baseline verification for injection/bypass probes:
 * requests clean baseline path (stripping query string) and confirms that neither
 * HTTP 5xx nor the matched signature markers appear in the baseline body.
 */
bool rico_v4_confirm_baseline_absent(
    const char *host,
    int port,
    uint32_t timeout_sec,
    const char *orig_path,
    const char *m1,
    const char *m2,
    int probe_status
);

/**
 * Soft-404 catch-all verification for resource exposure probes:
 * requests a random non-existent sibling path and confirms it does not
 * return HTTP 200 with an identical body.
 */
bool rico_v4_is_not_soft404(
    const char *host,
    int port,
    uint32_t timeout_sec,
    const char *probe_body
);

/**
 * Multi-signal confirmation for HTTP probes: rejects diagnostic echo mirrors,
 * HTML SPA catch-alls (unless allow_html), Soft-404 catch-all responders, and
 * baseline-present error/query signatures via a secondary differential request.
 */
bool rico_v4_confirm_http_finding(
    const char *host,
    int port,
    uint32_t timeout_sec,
    const char *orig_path,
    int probe_status,
    const char *resp_buf,
    const char *const markers[],
    size_t marker_count,
    bool allow_html
);

/**
 * Maps heterogeneous probe verdict strings onto the canonical RICO_VERDICT_*
 * taxonomy so every probe can emit standardized canonical_verdict telemetry.
 */
const char *rico_v4_canonical_verdict(const char *verdict);

/**
 * Checks whether the HTTP response body contains a structural JSON object key ("key": ...),
 * ignoring HTTP headers and escaped string literals.
 */
bool rico_v4_json_has_key(const char *resp_buf, const char *key);

/**
 * Evaluates multi-marker structural match against HTTP response body: returns true if
 * any structural JSON key in json_keys[] OR any case-insensitive body marker in text_markers[] matches.
 */
bool rico_v4_match_body_or_json_key(
    const char *resp_buf,
    const char *const json_keys[],
    size_t key_count,
    const char *const text_markers[],
    size_t marker_count
);

/**
 * Checks whether an HTML/JS body exhibits an actual DOM sink assignment (e.g.,
 * innerHTML/outerHTML/insertAdjacentHTML) in close proximity (<=120 bytes) to a
 * user-controlled DOM source (location., URLSearchParams, document.URL, window.name).
 */
bool rico_v4_has_dom_sink_dataflow(const char *resp_buf);

/* Pure C11 HTTP/1.1 chunked, gzip/deflate, and HPACK codecs (v4/rico_http_codec.c) */
int rico_codec_dechunk(const char *in, size_t in_len, char *out, size_t out_cap, size_t *out_len);
int rico_codec_inflate(const uint8_t *src, size_t src_len, bool is_gzip, uint8_t *dst, size_t dst_cap, size_t *dst_len);
int rico_codec_normalize_http1(char *resp_buf, size_t *resp_len_io, size_t buf_cap, bool do_dechunk, bool do_gunzip);
int rico_hpack_decode_huffman(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len);
int rico_hpack_decode_headers_to_http1(const uint8_t *blk, size_t blk_len, int *http_status_out, char *hdrs_out, size_t hdrs_cap, size_t *hdrs_len_out);

/* ============================================================================
 * MODULE 2: MULTI-ROLE / MULTI-TENANT MATRIX ENGINE (v4/rico_authz_matrix.c)
 * ============================================================================ */

#define RICO_V4_MAX_MATRIX_ROLES     4
#define RICO_V4_MAX_MATRIX_ENDPOINTS 8

typedef struct {
    char role_name[32];
    char auth_bearer[512];
    char cookie[512];
    char custom_header[256];
} rico_authz_role_t;

typedef struct {
    int statuses[RICO_V4_MAX_MATRIX_ROLES][RICO_V4_MAX_MATRIX_ENDPOINTS];
    bool gap_detected;
    bool fail_closed_triggered;
    bool has_caller_auth;
    bool auth_bypass_detected;
    bool all_roles_unauth_401;
    char sample_body[512];
    char verdict[64];
    char summary[256];
} rico_authz_matrix_result_t;

int rico_authz_matrix_run(
    const char *target_host,
    int target_port,
    bool use_tls,
    uint32_t timeout_sec,
    const rico_authz_role_t roles[RICO_V4_MAX_MATRIX_ROLES],
    const char *const endpoints[],
    size_t endpoint_count,
    rico_authz_matrix_result_t *out_res
);

int rico_authz_matrix_run_with_key(
    const char *target_host,
    int target_port,
    bool use_tls,
    uint32_t timeout_sec,
    const rico_authz_role_t roles[RICO_V4_MAX_MATRIX_ROLES],
    const char *const endpoints[],
    size_t endpoint_count,
    const char *probe_specific_key,
    rico_authz_matrix_result_t *out_res
);

/* ============================================================================
 * MODULE 3: ASN.1 BER/DER & LDAPv3 WIRE CODEC (v4/rico_asn1_ldap.c)
 * ============================================================================ */

typedef struct {
    uint8_t tag;
    bool constructed;
    size_t length;
    const uint8_t *value;
    size_t total_len;
    bool non_canonical_der;
} rico_asn1_tlv_t;

int rico_asn1_parse_tlv(
    const uint8_t *buf,
    size_t len,
    rico_asn1_tlv_t *out_tlv
);

typedef struct {
    bool connected;
    int result_code;
    bool signing_required;
    bool epa_enforced;
    bool anonymous_allowed;
    size_t sd_len;
    uint8_t sd_bytes[512];
    bool has_attr_value;
    char matched_attr[256];
    char root_dse_nc[256];
    char diagnostic_msg[256];
} rico_ldap_audit_result_t;

int rico_ldap_bind(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const char *bind_dn,
    const char *password,
    rico_ldap_audit_result_t *out_res
);

int rico_ldap_search_paged(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const char *base_dn,
    const char *filter_attr,
    rico_ldap_audit_result_t *out_res
);

int rico_ldap_parse_sd(
    const uint8_t *sd_buf,
    size_t sd_len,
    bool *has_dacl_out,
    uint16_t *ace_count_out
);

int rico_ldap_check_signing_epa(
    const char *host,
    int port,
    uint32_t timeout_ms,
    rico_ldap_audit_result_t *out_res
);

/* ============================================================================
 * MODULE 4: KERBEROS v5 (RFC 4120) CODEC (v4/rico_krb5_wire.c)
 * ============================================================================ */

typedef struct {
    bool kdc_reachable;
    int32_t krb_error_code;
    bool preauth_required;
    bool weak_rc4_accepted;
    bool weak_des_accepted;
    bool fast_supported;
    char realm[128];
} rico_krb5_audit_result_t;

int rico_krb5_build_as_req(
    const char *realm,
    const char *principal,
    const int32_t *enctypes,
    size_t enctype_count,
    bool include_padata,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

int rico_krb5_parse_err(
    const uint8_t *wire_buf,
    size_t wire_len,
    int32_t *error_code_out
);

int rico_krb5_check_enctypes(
    const char *kdc_host,
    int port,
    uint32_t timeout_ms,
    const char *realm,
    const char *principal,
    rico_krb5_audit_result_t *out_res
);

int rico_krb5_check_fast(
    const char *kdc_host,
    int port,
    uint32_t timeout_ms,
    const char *realm,
    rico_krb5_audit_result_t *out_res
);

/* ============================================================================
 * MODULE 5: SMB2/3 & NTLM NEGOTIATE CODEC (v4/rico_smb2_ntlm.c)
 * ============================================================================ */

typedef struct {
    bool reachable;
    bool signing_enabled;
    bool signing_required;
    bool smb3_encryption;
    bool smb1_accepted;
    uint16_t dialect_revision;
    bool ntlm_v1_negotiated;
    bool ntlm_mic_present;
    bool epa_enforced;
    bool rpc_bind_accepted;
} rico_smb2_audit_result_t;

int rico_smb2_negotiate(
    const char *host,
    int port,
    uint32_t timeout_ms,
    rico_smb2_audit_result_t *out_res
);

int rico_ntlm_parse_challenge(
    const uint8_t *msg_buf,
    size_t msg_len,
    uint32_t *flags_out,
    bool *has_target_info_out
);

int rico_smb2_tree_audit(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const char *share_name,
    rico_smb2_audit_result_t *out_res
);

int rico_rpc_bind_audit(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const uint8_t uuid_le[16],
    uint16_t if_ver,
    rico_smb2_audit_result_t *out_res
);

/* ============================================================================
 * MODULE 6: TLS / X.509 & CRYPTO AUDIT HELPER (v4/rico_tls_x509.c)
 * ============================================================================ */

typedef struct {
    bool tcp_reachable;
    bool tls_handshake_ok;
    uint16_t negotiated_version;
    uint16_t negotiated_cipher;
    bool weak_cipher_accepted;
    bool alt_svc_http3_advertised;
} rico_tls_probe_result_t;

int rico_tls_probe_suite(
    const char *host,
    int port,
    uint32_t timeout_ms,
    uint16_t max_tls_version,
    const uint16_t *cipher_suites,
    size_t suite_count,
    rico_tls_probe_result_t *out_res
);

int rico_x509_parse_eku_san(
    const uint8_t *der_cert,
    size_t der_len,
    bool *has_san_out,
    bool *has_eku_out,
    size_t *tbs_len_out
);

double rico_crypto_shannon_entropy(const uint8_t *data, size_t len);

int rico_http3_quic_probe(
    const char *host,
    int port,
    uint32_t timeout_ms,
    bool *quic_replied_out
);

int rico_tls_probe_alpn(
    const char *host,
    int port,
    uint32_t timeout_ms,
    const char *alpn_proto,
    bool *alpn_negotiated_out,
    bool *tls_ok_out
);

int rico_mqtt_probe_unauth(
    const char *host,
    int port,
    uint32_t timeout_ms,
    bool *connack_ok_out
);

int rico_coap_probe_wellknown(
    const char *host,
    int port,
    uint32_t timeout_ms,
    bool *replied_out
);

int rico_modbus_probe_fc03(
    const char *host,
    int port,
    uint8_t unit_id,
    uint32_t timeout_ms,
    bool *fc03_ok_out
);

int rico_opcua_probe_hello(
    const char *host,
    int port,
    uint32_t timeout_ms,
    bool *ack_ok_out
);

/* ============================================================================
 * MODULE 7: CLOUD SigV4 / OAuth2 / K8s API HELPER (v4/rico_cloud_k8s.c)
 * ============================================================================ */

int rico_aws_sigv4_sign(
    const char *access_key,
    const char *secret_key,
    const char *region,
    const char *service,
    const char *amz_date,
    const char *method,
    const char *canonical_uri,
    const char *canonical_query,
    const char *payload_sha256_hex,
    char *auth_header_out,
    size_t auth_cap
);

/** Splits full_path ("/uri?query") at '?' and signs canonical URI + query via rico_aws_sigv4_sign. */
int rico_aws_sigv4_sign_url_path(
    const char *access_key,
    const char *secret_key,
    const char *region,
    const char *service,
    const char *amz_date,
    const char *method,
    const char *full_path,
    const char *payload_sha256_hex,
    char *auth_header_out,
    size_t auth_cap
);

int rico_k8s_ssar_check(
    const char *api_host,
    int api_port,
    const char *bearer_token,
    const char *ns,
    const char *verb,
    const char *resource,
    uint32_t timeout_sec,
    bool *allowed_out,
    int *http_status_out
);

int rico_k8s_dryrun_request(
    const char *api_host,
    int api_port,
    const char *bearer_token,
    const char *resource_path,
    const char *pod_json,
    uint32_t timeout_sec,
    int *http_status_out,
    bool *rejected_by_admission_out
);

int rico_jwt_jwks_verify(
    const char *jwt_token,
    char *alg_out,
    size_t alg_cap,
    char *kid_out,
    size_t kid_cap,
    bool *has_jku_or_x5u_out
);

/* ============================================================================
 * MODULE 8: STRUCTURED DOCUMENT & ARCHIVE BUILDER (v4/rico_doc_builder.c)
 * ============================================================================ */

typedef struct {
    bool is_pe;
    bool has_aslr;
    bool has_high_entropy_va;
    bool has_nx;
    bool has_cfg;
    bool is_64bit;
} rico_pe_audit_info_t;

int rico_zip_build_canary(
    const char *entry_name,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out_zip,
    size_t out_cap,
    size_t *out_len
);

int rico_xml_build_safe_canary(
    const char *oast_url,
    const char *root_elem,
    char *out_xml,
    size_t out_cap,
    size_t *out_len
);

int rico_multipart_build(
    const char *boundary,
    const char *field_name,
    const char *filename,
    const char *content_type,
    const uint8_t *file_data,
    size_t file_len,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

/** Builds a POSIX ustar TAR archive (1024+512 bytes) containing a symlink entry (typeflag='2'). */
int rico_tar_build_symlink_canary(
    const char *link_name,
    const char *link_target,
    uint8_t *out_tar,
    size_t out_cap,
    size_t *out_len
);

int rico_pe_elf_audit(
    const uint8_t *bin_buf,
    size_t bin_len,
    rico_pe_audit_info_t *pe_out,
    rico_probe_elf_info_t *elf_out
);

/* ============================================================================
 * MODULE 9: DNS WIRE & OAST CLIENT HELPER (v4/rico_dns_oast.c)
 * ============================================================================ */

typedef struct {
    bool replied;
    uint16_t rcode;
    bool recursion_available;
    bool authentic_data;
    uint16_t answer_count;
    bool axfr_allowed;
} rico_dns_audit_result_t;

int rico_dns_query_raw(
    const char *dns_host,
    int dns_port,
    uint32_t timeout_ms,
    const char *qname,
    uint16_t qtype,
    bool recursion_desired,
    rico_dns_audit_result_t *out_res
);

int rico_dns_axfr_audit(
    const char *dns_host,
    int dns_port,
    uint32_t timeout_ms,
    const char *zone_name,
    rico_dns_audit_result_t *out_res
);

int rico_oast_format_token(
    const char *base_domain,
    const char *nonce,
    char *fqdn_out,
    size_t fqdn_cap
);

int rico_oast_poll_cp(
    const char *cp_host,
    int cp_port,
    const char *oast_nonce,
    uint32_t timeout_sec,
    bool *interaction_observed_out
);

/* ============================================================================
 * MODULE 10: PURE-C11 TLS 1.3 STATIC TRANSPORT (v4/rico_tls13_static.c)
 * ============================================================================ */

typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t buf[64];
} rico_v4_sha256_ctx_t;

void rico_v4_sha256_init(rico_v4_sha256_ctx_t *ctx);

void rico_v4_sha256_update(
    rico_v4_sha256_ctx_t *ctx,
    const uint8_t *data,
    size_t len
);

void rico_v4_sha256_final(
    rico_v4_sha256_ctx_t *ctx,
    uint8_t digest[32]
);

void rico_v4_sha256(
    const uint8_t *data,
    size_t len,
    uint8_t digest[32]
);

void rico_v4_hmac_sha256(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *msg,
    size_t msg_len,
    uint8_t out[32]
);

typedef struct {
    int sock;
    bool handshake_ok;
    bool closed;
    uint8_t c_ap_key[32];
    uint8_t c_ap_iv[12];
    uint64_t c_ap_seq;
    uint8_t s_ap_key[32];
    uint8_t s_ap_iv[12];
    uint64_t s_ap_seq;
    char selected_alpn[64];
    uint8_t rx_buf[16640];
    size_t rx_off;
    size_t rx_len;
} rico_v4_tls13_conn_t;

int rico_v4_tls13_connect(
    int sock,
    const char *server_name,
    const uint8_t *alpn_wire,
    size_t alpn_len,
    rico_v4_tls13_conn_t *conn,
    char *err_out,
    size_t err_cap
);

int rico_v4_tls13_write(
    rico_v4_tls13_conn_t *conn,
    const uint8_t *data,
    size_t len
);

int rico_v4_tls13_read(
    rico_v4_tls13_conn_t *conn,
    uint8_t *out,
    size_t out_cap
);

void rico_v4_tls13_close(rico_v4_tls13_conn_t *conn);

int rico_v4_tls13_http_exchange(
    int sock,
    const char *target_host,
    const char *http_req,
    size_t req_len,
    rico_probe_http_response_t *out_resp
);

void *rico_v4_tls13_open_handle(
    int sock,
    const char *server_name,
    const uint8_t *alpn_wire,
    size_t alpn_len,
    char *alpn_out,
    size_t alpn_cap,
    char *err_out,
    size_t err_cap
);
int rico_v4_tls13_handle_write(void *handle, const void *buf, int len);
int rico_v4_tls13_handle_read(void *handle, void *buf, int len);
void rico_v4_tls13_handle_free(void *handle);

#ifdef __cplusplus
}
#endif

#endif /* RICO_PROBE_V4_H */
