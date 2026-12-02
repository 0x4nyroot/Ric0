#define _DEFAULT_SOURCE
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "scope.h"
#include "crypto.h"
#include "hal/rico_hal.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

const char *runner_find_json_key(const char *json, size_t len, const char *key) {
    if (!json || !key || len == 0) return NULL;
    size_t key_len = strlen(key);

    for (size_t i = 0; i + key_len + 2 <= len; i++) {
        if (json[i] == '"' && memcmp(&json[i + 1], key, key_len) == 0 && json[i + 1 + key_len] == '"') {
            size_t p = i + 1 + key_len + 1;
            while (p < len && isspace((unsigned char)json[p])) p++;
            if (p < len && json[p] == ':') {
                p++;
                while (p < len && isspace((unsigned char)json[p])) p++;
                return &json[p];
            }
        }
    }
    return NULL;
}

static const char *find_json_key(const char *json, size_t len, const char *key) {
    return runner_find_json_key(json, len, key);
}

int runner_extract_json_string(const char *val_start, const char *json_end, char *out_buf, size_t max_len) {
    if (!val_start || val_start >= json_end || *val_start != '"' || !out_buf || max_len == 0) {
        return -1;
    }
    const char *p = val_start + 1;
    size_t out_idx = 0;

    while (p < json_end && *p != '"') {
        if (*p == '\\' && (p + 1) < json_end) {
            p++;
            char c = *p;
            switch (c) {
                case '"':
                case '\\':
                case '/':
                    if (out_idx + 1 < max_len) out_buf[out_idx++] = c;
                    break;
                case 'n':
                    if (out_idx + 1 < max_len) out_buf[out_idx++] = '\n';
                    break;
                case 't':
                    if (out_idx + 1 < max_len) out_buf[out_idx++] = '\t';
                    break;
                default:
                    if (out_idx + 1 < max_len) out_buf[out_idx++] = c;
                    break;
            }
        } else {
            if (out_idx + 1 < max_len) {
                out_buf[out_idx++] = *p;
            }
        }
        p++;
    }

    if (p >= json_end || *p != '"') {
        return -1; // unterminated string
    }

    out_buf[out_idx] = '\0';
    return 0;
}

static int extract_json_string(const char *val_start, const char *json_end, char *out_buf, size_t max_len) {
    return runner_extract_json_string(val_start, json_end, out_buf, max_len);
}

int runner_extract_json_int64(const char *val_start, const char *json_end, int64_t *out_val) {
    if (!val_start || val_start >= json_end || !out_val) {
        return -1;
    }
    const char *p = val_start;
    while (p < json_end && isspace((unsigned char)*p)) p++;

    int is_neg = 0;
    if (p < json_end && *p == '-') {
        is_neg = 1;
        p++;
    }

    if (p >= json_end || !isdigit((unsigned char)*p)) {
        return -1;
    }

    int64_t val = 0;
    while (p < json_end && isdigit((unsigned char)*p)) {
        val = val * 10 + (*p - '0');
        p++;
    }

    *out_val = is_neg ? -val : val;
    return 0;
}

static int extract_json_int64(const char *val_start, const char *json_end, int64_t *out_val) {
    return runner_extract_json_int64(val_start, json_end, out_val);
}

static const char *skip_json_whitespace(const char *p, const char *end) {
    while (p < end) {
        if (!isspace((unsigned char)*p)) {
            break;
        }
        p++;
    }
    return p;
}

int runner_extract_json_bool(const char *val_start, const char *json_end, bool *out_val) {
    if (!val_start || val_start >= json_end || !out_val) {
        return -1;
    }
    const char *p = skip_json_whitespace(val_start, json_end);
    if (p >= json_end) {
        return -1;
    }
    size_t rem = (size_t)(json_end - p);
    if (rem >= 4 && memcmp(p, "true", 4) == 0) {
        *out_val = true;
        return 0;
    }
    if (rem >= 5 && memcmp(p, "false", 5) == 0) {
        *out_val = false;
        return 0;
    }
    return -1;
}

void runner_scope_crl_init(runner_scope_crl_t *crl) {
    if (!crl) return;
    memset(crl, 0, sizeof(*crl));
}

int runner_scope_crl_add_revoked(runner_scope_crl_t *crl, const char *task_id) {
    if (!crl || !task_id || task_id[0] == '\0') {
        return -1;
    }
    for (size_t i = 0; i < crl->count; i++) {
        if (strncmp(crl->task_ids[i], task_id, RICO_SCOPE_MAX_ID_LEN) == 0) {
            return 0;
        }
    }
    if (crl->count >= RICO_SCOPE_CRL_MAX_ENTRIES) {
        return -1;
    }
    strncpy(crl->task_ids[crl->count], task_id, RICO_SCOPE_MAX_ID_LEN - 1);
    crl->task_ids[crl->count][RICO_SCOPE_MAX_ID_LEN - 1] = '\0';
    crl->count++;
    return 0;
}

bool runner_scope_crl_is_revoked(const runner_scope_crl_t *crl, const char *task_id) {
    if (!crl || !task_id || task_id[0] == '\0') {
        return false;
    }
    for (size_t i = 0; i < crl->count; i++) {
        if (strncmp(crl->task_ids[i], task_id, RICO_SCOPE_MAX_ID_LEN) == 0) {
            return true;
        }
    }
    return false;
}

void runner_scope_crl_clear(runner_scope_crl_t *crl) {
    if (!crl) return;
    crypto_secure_wipe(crl, sizeof(*crl));
}

int runner_scope_verify_and_parse_with_crl(
    const uint8_t *raw_json,
    size_t json_len,
    const uint8_t sig[RICO_ED25519_SIG_SIZE],
    const uint8_t master_pubkey[RICO_ED25519_PUBKEY_SIZE],
    time_t current_time,
    const runner_scope_crl_t *crl,
    runner_scope_payload_t *out_payload)
{
    if (!raw_json || json_len == 0 || !sig || !master_pubkey) {
        return RICO_SCOPE_ERR_INVALID_ARGS;
    }

    // 1. Fail-Closed: Verify Ed25519 signature over canonical JSON bytes
    if (crypto_verify_ed25519_msg(master_pubkey, raw_json, json_len, sig) != 0) {
        return RICO_SCOPE_ERR_SIG_FAIL;
    }

    // 2. Parse claims from canonical JSON
    const char *json_str = (const char *)raw_json;
    const char *json_end = json_str + json_len;

    runner_scope_payload_t payload;
    memset(&payload, 0, sizeof(payload));

    const char *p_task = find_json_key(json_str, json_len, "task_id");
    const char *p_scope = find_json_key(json_str, json_len, "scope_id");
    const char *p_ip = find_json_key(json_str, json_len, "target_ip");
    const char *p_plugin = find_json_key(json_str, json_len, "plugin_id");
    const char *p_issued = find_json_key(json_str, json_len, "issued_at");
    const char *p_until = find_json_key(json_str, json_len, "valid_until");
    const char *p_nonce = find_json_key(json_str, json_len, "nonce");

    if (!p_task || !p_scope || !p_ip || !p_plugin || !p_until) {
        return RICO_SCOPE_ERR_MALFORMED;
    }

    if (extract_json_string(p_task, json_end, payload.task_id, sizeof(payload.task_id)) != 0 ||
        extract_json_string(p_scope, json_end, payload.scope_id, sizeof(payload.scope_id)) != 0 ||
        extract_json_string(p_ip, json_end, payload.target_ip, sizeof(payload.target_ip)) != 0 ||
        extract_json_string(p_plugin, json_end, payload.plugin_id, sizeof(payload.plugin_id)) != 0 ||
        extract_json_int64(p_until, json_end, &payload.valid_until) != 0)
    {
        return RICO_SCOPE_ERR_MALFORMED;
    }

    if (p_issued) {
        (void)extract_json_int64(p_issued, json_end, &payload.issued_at);
    }

    if (p_nonce) {
        (void)extract_json_string(p_nonce, json_end, payload.nonce, sizeof(payload.nonce));
    }

    const char *p_bsha = find_json_key(json_str, json_len, "bundle_sha256");
    if (p_bsha) {
        (void)extract_json_string(p_bsha, json_end, payload.bundle_sha256, sizeof(payload.bundle_sha256));
    }

    const char *p_mut = find_json_key(json_str, json_len, "allow_controlled_mutation");
    if (p_mut) {
        (void)runner_extract_json_bool(p_mut, json_end, &payload.allow_controlled_mutation);
    }

    const char *p_canary = find_json_key(json_str, json_len, "allowed_canary_prefix");
    if (p_canary) {
        (void)extract_json_string(p_canary, json_end, payload.allowed_canary_prefix, sizeof(payload.allowed_canary_prefix));
    }

    // Mandatory fields check
    if (payload.task_id[0] == '\0' || payload.scope_id[0] == '\0' ||
        payload.target_ip[0] == '\0' || payload.plugin_id[0] == '\0')
    {
        return RICO_SCOPE_ERR_MALFORMED;
    }

    // 3. Fail-Closed: Check revocation list (CRL)
    if (crl && runner_scope_crl_is_revoked(crl, payload.task_id)) {
        return RICO_SCOPE_ERR_REVOKED;
    }

    // 4. Fail-Closed: Clock drift check (±60 seconds window)
    if (payload.issued_at > 0) {
        if ((int64_t)current_time < (payload.issued_at - 60)) {
            return RICO_SCOPE_ERR_TIME_DRIFT;
        }
    }

    // 5. Fail-Closed: Expiry check against system/reference time
    if (payload.valid_until < (int64_t)current_time) {
        return RICO_SCOPE_ERR_EXPIRED;
    }

    // 6. Fail-Closed: Verify target_ip matches an active local network interface (NIC)
    int nic_res = runner_verify_local_interface_ip(payload.target_ip);
    if (nic_res != RICO_SCOPE_OK) {
        return nic_res;
    }

    if (out_payload) {
        memcpy(out_payload, &payload, sizeof(runner_scope_payload_t));
    }

    return RICO_SCOPE_OK;
}

int runner_scope_verify_and_parse_at_time(
    const uint8_t *raw_json,
    size_t json_len,
    const uint8_t sig[RICO_ED25519_SIG_SIZE],
    const uint8_t master_pubkey[RICO_ED25519_PUBKEY_SIZE],
    time_t current_time,
    runner_scope_payload_t *out_payload)
{
    return runner_scope_verify_and_parse_with_crl(
        raw_json,
        json_len,
        sig,
        master_pubkey,
        current_time,
        NULL,
        out_payload
    );
}

int runner_scope_verify_and_parse(
    const uint8_t *raw_json,
    size_t json_len,
    const uint8_t sig[RICO_ED25519_SIG_SIZE],
    const uint8_t master_pubkey[RICO_ED25519_PUBKEY_SIZE],
    runner_scope_payload_t *out_payload)
{
    return runner_scope_verify_and_parse_at_time(
        raw_json,
        json_len,
        sig,
        master_pubkey,
        time(NULL),
        out_payload
    );
}

int runner_verify_local_interface_ip(const char *target_ip) {
    if (!target_ip || target_ip[0] == '\0') {
        return RICO_SCOPE_ERR_INVALID_ARGS;
    }
    return rico_hal_verify_local_interface_ip(target_ip) ? RICO_SCOPE_OK : RICO_SCOPE_ERR_HOST_MISMATCH;
}
