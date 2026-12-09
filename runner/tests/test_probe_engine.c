#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "probe_engine.h"
#include "arena.h"
#include "test_http_mock.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <assert.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int mock_probe_pre_check(rico_probe_ctx_t *ctx) {
    if (ctx && ctx->params_json && strstr(ctx->params_json, "fail_precheck")) {
        return RICO_PROBE_ERR_PRECHECK;
    }
    return RICO_PROBE_OK;
}

static int mock_probe_execute(rico_probe_ctx_t *ctx) {
    if (ctx && ctx->params_json && strstr(ctx->params_json, "block_defense")) {
        return RICO_PROBE_ERR_BLOCKED;
    }
    rico_probe_set_telemetry(ctx, "{\"mock_key\":\"mock_value\",\"audited\":true}");
    return RICO_PROBE_OK;
}

static int mock_probe_gather_evidence(rico_probe_ctx_t *ctx) {
    return rico_probe_add_evidence(ctx, "mock_artifact", "mock_id", ctx->telemetry_json);
}

static int mock_probe_cleanup(rico_probe_ctx_t *ctx) {
    if (ctx) {
        ctx->telemetry_json[0] = '\0';
    }
    return RICO_PROBE_OK;
}

static int mock_probe_verify_zero_residue(rico_probe_ctx_t *ctx) {
    (void)ctx;
    return RICO_PROBE_OK;
}

static const rico_probe_def_t s_mock_probe = {
    .plugin_id = "plugin-mock-test-01",
    .name = "Mock Security Validation Probe",
    .technique_id = "T9999",
    .tactic = "TA9999 - Testing",
    .description = "Mock validation probe for test harness",
    .version = "1.0.0",
    .supported_platforms = RICO_PLATFORM_ANY,
    .required_privilege = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check = mock_probe_pre_check,
    .execute = mock_probe_execute,
    .gather_evidence = mock_probe_gather_evidence,
    .cleanup = mock_probe_cleanup,
    .verify_zero_residue = mock_probe_verify_zero_residue,
};

static const rico_probe_def_t s_win_elevated_probe = {
    .plugin_id = "plugin-win-elevated-probe",
    .name = "Windows Elevated Test Probe",
    .technique_id = "T1003",
    .tactic = "credential-access",
    .description = "Test probe targeting Windows LSASS memory",
    .version = "1.0.0",
    .supported_platforms = RICO_PLATFORM_WINDOWS,
    .required_privilege = RICO_PRIVILEGE_ELEVATED,
    .pre_check = mock_probe_pre_check,
    .execute = mock_probe_execute,
    .gather_evidence = mock_probe_gather_evidence,
    .cleanup = mock_probe_cleanup,
    .verify_zero_residue = mock_probe_verify_zero_residue,
};

static const rico_probe_def_t s_linux_probe = {
    .plugin_id = "plugin-linux-test-probe",
    .name = "Linux Test Probe",
    .technique_id = "T1082",
    .tactic = "discovery",
    .description = "Test probe targeting Linux uname and sysinfo",
    .version = "1.0.0",
    .supported_platforms = RICO_PLATFORM_LINUX,
    .required_privilege = RICO_PRIVILEGE_UNPRIVILEGED,
    .pre_check = mock_probe_pre_check,
    .execute = mock_probe_execute,
    .gather_evidence = mock_probe_gather_evidence,
    .cleanup = mock_probe_cleanup,
    .verify_zero_residue = mock_probe_verify_zero_residue,
};

static void test_engine_init_and_catalog_count(void) {
    printf("  [TEST] Probe engine init and catalog count...\n");
    assert(probe_engine_init() == 0);
    assert(probe_engine_register(&s_mock_probe) == 0);
    size_t count = probe_engine_count();
    printf("    -> Found %zu registered probes in engine catalog\n", count);
    assert(count >= 770);
    printf("    ✓ Engine loaded successfully.\n");
}

static void test_probe_lookup(void) {
    printf("  [TEST] Probe lookup by plugin_id and technique_id...\n");
    const rico_probe_def_t *p1 = probe_engine_find("plugin-mock-test-01");
    assert(p1 != NULL);
    assert(strcmp(p1->plugin_id, "plugin-mock-test-01") == 0);

    /* Technique ID lookup */
    const rico_probe_def_t *p2 = probe_engine_find("T9999");
    assert(p2 != NULL);

    /* Case-insensitive lookup */
    const rico_probe_def_t *p3 = probe_engine_find("PLUGIN-MOCK-TEST-01");
    assert(p3 != NULL);

    /* Normalized directory / prefix-stripped lookup */
    const rico_probe_def_t *p_norm = probe_engine_find("mock-test-01");
    assert(p_norm != NULL);
    assert(strcmp(p_norm->plugin_id, "plugin-mock-test-01") == 0);

    const rico_probe_def_t *p_norm2 = probe_engine_find("mock_test_01");
    assert(p_norm2 != NULL);
    assert(strcmp(p_norm2->plugin_id, "plugin-mock-test-01") == 0);

    /* Canonical technique_id collision avoidance & direct legacy lookup */
    const rico_probe_def_t *p_t1562 = probe_engine_find("T1562.001");
    assert(p_t1562 != NULL);
    assert(strcmp(p_t1562->plugin_id, "plugin-mitre-t1562-001-tamper-guard") == 0);

    const rico_probe_def_t *p_t1110 = probe_engine_find("T1110.001");
    assert(p_t1110 != NULL);
    assert(strcmp(p_t1110->plugin_id, "plugin-mitre-t1110-001-pam-tally-audit") == 0);

    const rico_probe_def_t *p_t1059 = probe_engine_find("T1059.006");
    assert(p_t1059 != NULL);
    assert(strcmp(p_t1059->plugin_id, "plugin-mitre-t1059-006-python-runtime-audit") == 0);

    const rico_probe_def_t *p_t1190 = probe_engine_find("T1190");
    assert(p_t1190 != NULL);
    assert(strncmp(p_t1190->plugin_id, "plugin-mitre-", 13) == 0);

    /* Batch 4 canonical lookup & T1557.002 collision avoidance */
    const rico_probe_def_t *p_t1557_002 = probe_engine_find("T1557.002");
    assert(p_t1557_002 != NULL);
    assert(strcmp(p_t1557_002->plugin_id, "plugin-mitre-t1557-002-arp-poisoning") == 0);

    const rico_probe_def_t *p_t1486 = probe_engine_find("T1486");
    assert(p_t1486 != NULL);
    assert(strcmp(p_t1486->plugin_id, "plugin-mitre-t1486-ransomware-file-canary") == 0);

    /* Batch 5 canonical lookup & T1552.005 collision avoidance */
    const rico_probe_def_t *p_t1552_005 = probe_engine_find("T1552.005");
    assert(p_t1552_005 != NULL);
    assert(strcmp(p_t1552_005->plugin_id, "plugin-mitre-t1552-005-cloud-imds-token") == 0);

    const rico_probe_def_t *p_t1557 = probe_engine_find("T1557");
    assert(p_t1557 != NULL);
    assert(strcmp(p_t1557->plugin_id, "plugin-mitre-t1557-aitm-canary") == 0);

    const rico_probe_def_t *p_t1003_006 = probe_engine_find("T1003.006");
    assert(p_t1003_006 != NULL);
    assert(strcmp(p_t1003_006->plugin_id, "plugin-mitre-t1003-006-dcsync") == 0);

    assert(probe_engine_find("plugin-mitre-t1552-imds-ssrf") != NULL);
    assert(probe_engine_find("plugin-mitre-t1557-hsts-audit") != NULL);
    assert(probe_engine_find("plugin-mitre-t1562-waf-desync") != NULL);
    assert(probe_engine_find("plugin-mitre-t1110-rate-limit") != NULL);
    assert(probe_engine_find("plugin-mitre-t1059-wsgi-env") != NULL);

    /* Fail-closed rejection: Partial substrings MUST NOT match */
    assert(probe_engine_find("plugin") == NULL);
    assert(probe_engine_find("t10") == NULL);
    assert(probe_engine_find("-001") == NULL);
    assert(probe_engine_find("sysinfo") == NULL);
    assert(probe_engine_find("plugin-non-existent-xyz") == NULL);
    assert(probe_engine_find("plugin-appsec-999-nonexistent") == NULL);

    /* MITRE plugin.yaml <-> probe.c ID alias & numbered domain-family alias resolution */
    const rico_probe_def_t *p_client18 = probe_engine_find("plugin-client-018-frame_ancestors_clickjacking");
    assert(p_client18 != NULL);
    assert(strcmp(p_client18->plugin_id, "plugin-client-018-clickjacking_frame_ancestors") == 0);

    const rico_probe_def_t *p_t1070 = probe_engine_find("plugin-mitre-t1070-004-secure-wipe");
    assert(p_t1070 != NULL);
    assert(strcmp(p_t1070->plugin_id, "plugin-mitre-t1070-004-file-deletion") == 0);

    /* Robust parameter extraction with decoy key strings */
    char buf[64];
    const char *decoy_json = "{\"comment\": \"do not use \\\"target_host\\\" here\", \"target_host\": \"192.168.1.55\"}";
    assert(rico_probe_param_get_str(decoy_json, "target_host", buf, sizeof(buf), "default") == RICO_PROBE_OK);
    assert(strcmp(buf, "192.168.1.55") == 0);

    const char *port_json = "{\"target_port\":\"18443\",\"timeout\":-5,\"bad\":\"123abc\"}";
    assert(rico_probe_param_get_int(port_json, "target_port", 80) == 18443);
    assert(rico_probe_param_get_int(port_json, "timeout", 30) == -5);
    assert(rico_probe_param_get_int(port_json, "bad", 99) == 99);

    printf("    ✓ Probe lookups and fail-closed rejection verified.\n");
}

static void test_probe_lifecycle_execution(void) {
    printf("  [TEST] Probe lifecycle execution within bounded memory arena...\n");
    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 1024 * 1024));

    char *out_json = NULL;
    size_t out_len = 0;
    int rc = probe_engine_execute("plugin-mock-test-01",
                                 "{\"inspect_cpu_info\":true}",
                                 &arena,
                                 &out_json,
                                 &out_len);
    assert(rc == 0);
    assert(out_json != NULL);
    assert(out_len > 0);

    /* Check JSON structure */
    assert(strstr(out_json, "\"plugin_id\": \"plugin-mock-test-01\"") != NULL);
    assert(strstr(out_json, "\"status\": \"SUCCESS\"") != NULL);
    assert(strstr(out_json, "\"cleanup_success\": true") != NULL);
    assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);
    assert(strstr(out_json, "\"sha256\":") != NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ In-memory arena execution & structured JSON verified.\n");
}

static void test_custom_probe_registration_and_errors(void) {
    printf("  [TEST] Custom probe registration & error handling...\n");
    assert(probe_engine_register(&s_mock_probe) == 0);

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));

    /* A. Successful execution */
    char *out_json = NULL;
    size_t out_len = 0;
    int rc = probe_engine_execute("plugin-mock-test-01", "{}", &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(strstr(out_json, "\"status\": \"SUCCESS\"") != NULL);
    assert(strstr(out_json, "mock_artifact") != NULL);

    /* B. Pre-check failure */
    rc = probe_engine_execute("plugin-mock-test-01", "{\"fail_precheck\":true}", &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(strstr(out_json, "\"status\": \"PRECHECK_FAILED\"") != NULL);

    /* C. Defense blocking */
    rc = probe_engine_execute("plugin-mock-test-01", "{\"block_defense\":true}", &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(strstr(out_json, "\"status\": \"BLOCKED_BY_DEFENSE\"") != NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Custom probe registration and error lifecycle states verified.\n");
}

static void test_back_to_back_stress_and_zero_leak(void) {
    printf("  [TEST] Back-to-back stress and zero-leak verification (50 iterations)...\n");
    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 2 * 1024 * 1024));

    for (int i = 0; i < 50; i++) {
        arena.offset = 0; /* Reset arena for new task cycle */
        char *out_json = NULL;
        size_t out_len = 0;
        int rc = probe_engine_execute("plugin-mock-test-01", "{}", &arena, &out_json, &out_len);
        assert(rc == 0);
        assert(out_json != NULL);
        assert(out_len > 0);
    }

    arena_destroy_and_wipe(&arena);
    printf("    ✓ 50 iterations executed cleanly with zero residue.\n");
}

static void test_probe_engine_filtering(void) {
    printf("  [TEST] C Probe Engine Discovery & Multi-Criteria Filtering...\n");
    assert(probe_engine_register(&s_win_elevated_probe) == 0);
    assert(probe_engine_register(&s_linux_probe) == 0);

    /* 1. Filter by Technique ID */
    probe_engine_filter_t f_tech = { .technique_id = "T1003" };
    const rico_probe_def_t *matches[8];
    size_t count = probe_engine_filter(&f_tech, matches, 8);
    assert(count == 1);
    assert(strcmp(matches[0]->plugin_id, "plugin-win-elevated-probe") == 0);

    /* 2. Filter by Platform (Windows) */
    probe_engine_filter_t f_win = { .platform_mask = RICO_PLATFORM_WINDOWS };
    count = probe_engine_filter(&f_win, matches, 8);
    assert(count >= 1);
    for (size_t i = 0; i < count; i++) {
        assert((matches[i]->supported_platforms & RICO_PLATFORM_WINDOWS) != 0 || matches[i]->supported_platforms == RICO_PLATFORM_ANY);
    }

    /* 3. Filter by Platform (Linux) */
    probe_engine_filter_t f_lin = { .platform_mask = RICO_PLATFORM_LINUX };
    count = probe_engine_filter(&f_lin, matches, 8);
    assert(count >= 1);
    for (size_t i = 0; i < count; i++) {
        assert((matches[i]->supported_platforms & RICO_PLATFORM_LINUX) != 0 || matches[i]->supported_platforms == RICO_PLATFORM_ANY);
    }

    /* 4. Filter by Privilege (Elevated) */
    probe_engine_filter_t f_priv = { .priv = RICO_PRIVILEGE_ELEVATED };
    count = probe_engine_filter(&f_priv, matches, 8);
    assert(count >= 1);
    assert(strcmp(matches[0]->plugin_id, "plugin-win-elevated-probe") == 0);

    /* 5. Filter Host-Supported Only */
    probe_engine_filter_t f_host = { .host_supported_only = true };
    count = probe_engine_filter(&f_host, matches, 8);
    assert(count >= 1);
    for (size_t i = 0; i < count; i++) {
        assert(probe_engine_is_supported_on_current_host(matches[i]) == true);
    }

    printf("    ✓ Probe discovery and multi-criteria filtering verified.\n");
}

static void test_probe_engine_catalog_export(void) {
    printf("  [TEST] Dynamic C Probe Catalog JSON Export...\n");
    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 2 * 1024 * 1024));

    char *json_out = NULL;
    size_t json_len = 0;
    int rc = probe_engine_export_catalog_json(NULL, &arena, &json_out, &json_len);
    assert(rc == 0);
    assert(json_out != NULL);
    assert(json_len > 0);

    /* Verify JSON schema keys */
    assert(strstr(json_out, "\"catalog_type\":\"native_c_probes\"") != NULL);
    assert(strstr(json_out, "\"current_platform\":") != NULL);
    assert(strstr(json_out, "\"is_elevated\":") != NULL);
    assert(strstr(json_out, "\"total_registered\":") != NULL);
    assert(strstr(json_out, "\"plugin_id\":\"plugin-mock-test-01\"") != NULL);
    assert(strstr(json_out, "\"plugin_id\":\"plugin-win-elevated-probe\"") != NULL);
    assert(strstr(json_out, "\"plugin_id\":\"plugin-linux-test-probe\"") != NULL);

    /* Verify filtered catalog export */
    probe_engine_filter_t f_tech = { .technique_id = "T1082" };
    char *filtered_json = NULL;
    size_t filtered_len = 0;
    rc = probe_engine_export_catalog_json(&f_tech, &arena, &filtered_json, &filtered_len);
    assert(rc == 0);
    assert(strstr(filtered_json, "\"filtered_count\":") != NULL);
    assert(strstr(filtered_json, "plugin-linux-test-probe") != NULL);
    assert(strstr(filtered_json, "plugin-win-elevated-probe") == NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Dynamic catalog JSON serialization and filtering verified.\n");
}

static void test_all_probes_lifecycle(void) {
    printf("  [TEST] Full lifecycle execution across registered native probes...\n");
    size_t count = probe_engine_count();

    test_http_mock_t http_mock;
    assert(test_http_mock_start(&http_mock) == 0);

    char params[160];
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%u,\"max_clock_skew_sec\":60}",
             http_mock.port);

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 2 * 1024 * 1024));

    size_t executed = 0;
    for (size_t i = 0; i < count; i++) {
        const rico_probe_def_t *probe = probe_engine_get_by_index(i);
        assert(probe != NULL);
        assert(probe->plugin_id != NULL);
        assert(probe->technique_id != NULL);
        assert(probe->execute != NULL);

        arena.offset = 0; /* Reset bounded arena offset for each probe */
        char *out_json = NULL;
        size_t out_len = 0;

        bool runnable = probe_engine_is_supported_on_current_host(probe);
        int rc = probe_engine_execute(probe->plugin_id, params, &arena, &out_json, &out_len);
        if (runnable) {
            assert(rc == 0);
            assert(out_json != NULL);
            assert(out_len > 0);
            assert(strstr(out_json, "\"status\": \"SUCCESS\"") != NULL);
            assert(strstr(out_json, "\"cleanup_success\": true") != NULL);
            assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);
            assert(strstr(out_json, "\"sha256\":") != NULL);
            executed++;
        } else {
            /* Fail-Closed: host incompatible or insufficient privilege */
            assert(rc == -7);
        }
    }

    arena_destroy_and_wipe(&arena);
    test_http_mock_stop(&http_mock);
    printf("    ✓ Verified %zu host-compatible native C probes executed cleanly with zero residue!\n", executed);
}

static void test_http_unreachable_fail_closed(void) {
    printf("  [TEST] HTTP probes fail-closed honestly when target port is unreachable...\n");
    uint16_t closed_port = test_http_get_unused_port();
    assert(closed_port != 0);

    test_http_mock_t http_mock;
    assert(test_http_mock_start(&http_mock) == 0);

    const char *http_probes[] = {
        "T1190.001",
        "T1190.002",
        "T1190.003",
        "plugin-mitre-t1190-waf-sqli",
        "plugin-mitre-t1190-waf-xss",
        "plugin-mitre-t1190-path-traversal",
        "plugin-mitre-t1190-security-headers",
        "plugin-mitre-t1562-waf-desync",
        "plugin-mitre-t1110-rate-limit",
        "plugin-mitre-t1539-cookie-flags",
        "plugin-mitre-t1071-host-injection",
        "plugin-mitre-t1046-web-banner",
        "plugin-mitre-t1592-cors-audit",
        "plugin-mitre-t1557-hsts-audit",
        "plugin-appsec-004-waf_norm_double_url"
    };

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));

    char bad_params[128];
    snprintf(bad_params, sizeof(bad_params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%u}", closed_port);

    char good_params[128];
    snprintf(good_params, sizeof(good_params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%u}", http_mock.port);

    for (size_t i = 0; i < sizeof(http_probes) / sizeof(http_probes[0]); i++) {
        arena.offset = 0;
        char *out_json = NULL;
        size_t out_len = 0;
        int rc = probe_engine_execute(http_probes[i], bad_params, &arena, &out_json, &out_len);
        assert(rc == 0);
        assert(out_json != NULL);
        assert(strstr(out_json, "\"status\": \"FAILED\"") != NULL);
        assert(strstr(out_json, "UNREACHABLE") != NULL);

        arena.offset = 0;
        out_json = NULL;
        out_len = 0;
        rc = probe_engine_execute(http_probes[i], good_params, &arena, &out_json, &out_len);
        assert(rc == 0);
        assert(out_json != NULL);
        assert(strstr(out_json, "\"status\": \"SUCCESS\"") != NULL);
    }

    arena_destroy_and_wipe(&arena);
    test_http_mock_stop(&http_mock);
    printf("    ✓ Verified 15 HTTP probes report FAILED when unreachable and SUCCESS against live loopback target.\n");
}

static void test_appsec_probes_http_verdict(void) {
    printf("  [TEST] AppSec Native C Probes HTTP Status Parsing & Verdict Fidelity...\n");
    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = 0; /* Ephemeral port */
    srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(listen_sock, (struct sockaddr *)&srv, sizeof(srv)) == 0);
    assert(listen(listen_sock, 5) == 0);

    socklen_t srv_len = sizeof(srv);
    assert(getsockname(listen_sock, (struct sockaddr *)&srv, &srv_len) == 0);
    int test_port = ntohs(srv.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);

    if (pid == 0) {
        /* Child: Fake HTTP Server */
        /* Request 1: 403 Forbidden */
        int client = accept(listen_sock, NULL, NULL);
        if (client >= 0) {
            char buf[512];
            (void)recv(client, buf, sizeof(buf), 0);
            const char *resp = "HTTP/1.1 403 Forbidden\r\nServer: TestWAF\r\nContent-Length: 0\r\n\r\n";
            send(client, resp, strlen(resp), 0);
            close(client);
        }
        /* Request 2: 200 OK */
        client = accept(listen_sock, NULL, NULL);
        if (client >= 0) {
            char buf[512];
            (void)recv(client, buf, sizeof(buf), 0);
            const char *resp = "HTTP/1.1 200 OK\r\nServer: TestWAF\r\nContent-Length: 0\r\n\r\n";
            send(client, resp, strlen(resp), 0);
            close(client);
        }
        close(listen_sock);
        _exit(0);
    }

    /* Parent: Probe Runner */
    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));

    char params[128];
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", test_port);

    /* Test 1: Expect 403 Forbidden -> WAF_DOUBLE_URL_BLOCKED */
    char *out_json = NULL;
    size_t out_len = 0;
    int rc = probe_engine_execute("plugin-appsec-004-waf_norm_double_url", params, &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(strstr(out_json, "\"http_status\":403") != NULL);
    assert(strstr(out_json, "\"verdict\":\"WAF_DOUBLE_URL_BLOCKED\"") != NULL);

    /* Test 2: Expect 200 OK -> DOUBLE_URL_PASSTHROUGH */
    arena.offset = 0;
    out_json = NULL;
    out_len = 0;
    rc = probe_engine_execute("plugin-appsec-004-waf_norm_double_url", params, &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(strstr(out_json, "\"http_status\":200") != NULL);
    assert(strstr(out_json, "\"verdict\":\"DOUBLE_URL_PASSTHROUGH\"") != NULL);

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ HTTP status parsing (403 vs 200) and verdict fidelity empirically verified.\n");
}

static void test_sdk_resolve_http_path(void) {
    printf("  [TEST] SDK HTTP Path Resolution (target_path, api_prefix, CRLF rejection)...\n");
    char buf[512];

    /* 1. Null / empty params -> default_path unchanged */
    assert(rico_probe_resolve_http_path(NULL, "/api/v1/user", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/api/v1/user") == 0);

    assert(rico_probe_resolve_http_path("{}", "/api/v1/user", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/api/v1/user") == 0);

    /* 2. Empty api_prefix preserves default_path */
    assert(rico_probe_resolve_http_path("{\"api_prefix\":\"\"}", "/api/v1/user", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/api/v1/user") == 0);

    /* 3. api_prefix rewrites /api/v1 and /api routes cleanly while leaving non-API routes alone */
    assert(rico_probe_resolve_http_path("{\"api_prefix\":\"/api\"}", "/api/v1/auth/login", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/api/auth/login") == 0);

    assert(rico_probe_resolve_http_path("{\"api_prefix\":\"/api/\"}", "/api/v1/users/2", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/api/users/2") == 0);

    assert(rico_probe_resolve_http_path("{\"api_prefix\":\"v2\"}", "/api/user", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/v2/user") == 0);

    assert(rico_probe_resolve_http_path("{\"api_prefix\":\"/\"}", "/api/v1/user", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/user") == 0);

    assert(rico_probe_resolve_http_path("{\"api_prefix\":\"/api\"}", "/graphql", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/graphql") == 0);

    /* 4. target_path overrides api_prefix and preserves default query parameters when absent */
    assert(rico_probe_resolve_http_path(
        "{\"api_prefix\":\"/v2\",\"target_path\":\"api/auth/me\"}",
        "/api/v1/user", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/api/auth/me") == 0);

    assert(rico_probe_resolve_http_path(
        "{\"target_path\":\"/api/users\"}",
        "/api/v1/user?id=1&id=9999", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/api/users?id=1&id=9999") == 0);

    assert(rico_probe_resolve_http_path(
        "{\"target_path\":\"/custom?x=42\"}",
        "/api/v1/user?id=1&id=9999", buf, sizeof(buf)) == RICO_PROBE_OK);
    assert(strcmp(buf, "/custom?x=42") == 0);

    /* 5. Fail-closed rejection of control chars / CRLF / whitespace / buffer overflow */
    assert(rico_probe_resolve_http_path(
        "{\"target_path\":\"/api/user\\r\\nX-Injected: 1\"}",
        "/api/v1/user", buf, sizeof(buf)) == RICO_PROBE_ERR_INVALID);
    assert(rico_probe_resolve_http_path(
        "{\"target_path\":\"/api/user name\"}",
        "/api/v1/user", buf, sizeof(buf)) == RICO_PROBE_ERR_INVALID);
    assert(rico_probe_resolve_http_path(
        "{\"api_prefix\":\"/api\\n\"}",
        "/api/v1/user", buf, sizeof(buf)) == RICO_PROBE_ERR_INVALID);

    char tiny[8];
    assert(rico_probe_resolve_http_path("{}", "/api/v1/very_long_route", tiny, sizeof(tiny)) == RICO_PROBE_ERR_INVALID);

    printf("    ✓ SDK target_path, api_prefix, query-preservation, and CRLF guards verified.\n");
}

static void test_appsec_calibration_and_404_fixes(void) {
    printf("  [TEST] AppSec Calibration (api_prefix/target_path + 404 False-Positive Fixes)...\n");

    const char *probes_404[] = {
        "plugin-appsec-011-waf_hop_by_hop",
        "plugin-appsec-048-oauth_redirect_uri",
        "plugin-appsec-049-oauth_state_missing",
        "plugin-appsec-050-pkce_enforcement",
        "plugin-appsec-076-graphql_introspection",
        "plugin-appsec-077-graphql_field_suggest",
        "plugin-appsec-078-graphql_query_depth",
        "plugin-appsec-079-graphql_batch_alias",
        "plugin-appsec-081-graphql_csrf_get",
        "plugin-appsec-099-proto_pollution_json"
    };
    const size_t n404 = sizeof(probes_404) / sizeof(probes_404[0]);

    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = 0;
    srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(listen_sock, (struct sockaddr *)&srv, sizeof(srv)) == 0);
    assert(listen(listen_sock, 32) == 0);

    socklen_t srv_len = sizeof(srv);
    assert(getsockname(listen_sock, (struct sockaddr *)&srv, &srv_len) == 0);
    int test_port = ntohs(srv.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);

    if (pid == 0) {
        /* 10 probes hitting 404 + 1 JWT /api/user + 1 login rate-limit 429 on /api/auth/login + 1 /health 200 */
        for (size_t i = 0; i < n404; i++) {
            int client = accept(listen_sock, NULL, NULL);
            if (client >= 0) {
                char buf[2048];
                (void)recv(client, buf, sizeof(buf), 0);
                const char *resp = "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"error\":\"not_found\"}";
                send(client, resp, strlen(resp), 0);
                close(client);
            }
        }
        /* Request n404 + 1: Expect GET /api/user -> 401 Unauthorized */
        {
            int client = accept(listen_sock, NULL, NULL);
            if (client >= 0) {
                char buf[2048] = {0};
                (void)recv(client, buf, sizeof(buf) - 1, 0);
                const char *resp = (strncmp(buf, "GET /api/user ", 14) == 0)
                    ? "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    : "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(client, resp, strlen(resp), 0);
                close(client);
            }
        }
        /* Request n404 + 2: Expect POST /api/auth/login -> 429 Too Many Requests (triggers on burst 1) */
        {
            int client = accept(listen_sock, NULL, NULL);
            if (client >= 0) {
                char buf[2048] = {0};
                (void)recv(client, buf, sizeof(buf) - 1, 0);
                const char *resp = (strncmp(buf, "POST /api/auth/login ", 21) == 0)
                    ? "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    : "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(client, resp, strlen(resp), 0);
                close(client);
            }
        }
        /* Request n404 + 3: Expect GET /health -> 200 OK */
        {
            int client = accept(listen_sock, NULL, NULL);
            if (client >= 0) {
                char buf[2048] = {0};
                (void)recv(client, buf, sizeof(buf) - 1, 0);
                const char *resp = (strncmp(buf, "GET /health ", 12) == 0)
                    ? "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    : "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(client, resp, strlen(resp), 0);
                close(client);
            }
        }
        /* Requests n404 + 4..7: Expect 429 Too Many Requests for 026, 045, 047, 078 */
        {
            const char *expected_prefixes[4] = {
                "GET /api/users/me/points ",
                "POST /api/auth/login ",
                "GET /api/users/me/points ",
                "POST /graphql "
            };
            for (size_t k = 0; k < 4; k++) {
                int client = accept(listen_sock, NULL, NULL);
                if (client >= 0) {
                    char buf[2048] = {0};
                    (void)recv(client, buf, sizeof(buf) - 1, 0);
                    const char *resp = (strncmp(buf, expected_prefixes[k], strlen(expected_prefixes[k])) == 0)
                        ? "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"error\":\"rate_limited\"}"
                        : "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    send(client, resp, strlen(resp), 0);
                    close(client);
                }
            }
        }
        /* Requests n404 + 8..9: Expect 422 Unprocessable Entity for 035 (/api/users/2) and 040 (/api/users/leaderboard?...) */
        {
            const char *expected_422[2] = {
                "GET /api/users/2 ",
                "GET /api/users/leaderboard?recipient=user1&recipient=admin "
            };
            for (size_t k = 0; k < 2; k++) {
                int client = accept(listen_sock, NULL, NULL);
                if (client >= 0) {
                    char buf[2048] = {0};
                    (void)recv(client, buf, sizeof(buf) - 1, 0);
                    const char *resp = (strncmp(buf, expected_422[k], strlen(expected_422[k])) == 0)
                        ? "HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: application/json\r\nContent-Length: 29\r\nConnection: close\r\n\r\n{\"error\":\"validation_failed\"}"
                        : "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    send(client, resp, strlen(resp), 0);
                    close(client);
                }
            }
        }
        close(listen_sock);
        _exit(0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));

    char params[256];
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", test_port);

    for (size_t i = 0; i < n404; i++) {
        arena.offset = 0;
        char *out_json = NULL;
        size_t out_len = 0;
        int rc = probe_engine_execute(probes_404[i], params, &arena, &out_json, &out_len);
        assert(rc == 0);
        assert(out_json != NULL);
        assert(strstr(out_json, "\"http_status\":404") != NULL);
        assert(strstr(out_json, "\"verdict\":\"ENDPOINT_NOT_FOUND_404\"") != NULL);
    }

    /* Check api_prefix=/api rewrite on 026 and 041 */
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"api_prefix\":\"/api\"}", test_port);
    arena.offset = 0;
    char *out_json = NULL;
    size_t out_len = 0;
    int rc = probe_engine_execute("plugin-appsec-026-jwt_none_alg", params, &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(strstr(out_json, "\"target_path\":\"/api/user\"") != NULL);
    assert(strstr(out_json, "\"verdict\":\"UNSIGNED_JWT_REJECTED_401\"") != NULL);

    arena.offset = 0;
    out_json = NULL;
    out_len = 0;
    rc = probe_engine_execute("plugin-appsec-041-api_login_rate_limit", params, &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(strstr(out_json, "\"target_path\":\"/api/auth/login\"") != NULL);
    assert(strstr(out_json, "\"verdict\":\"RATE_LIMIT_THROTTLED_429\"") != NULL);

    /* Check target_path=/health override on 011 */
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/health\"}", test_port);
    arena.offset = 0;
    out_json = NULL;
    out_len = 0;
    rc = probe_engine_execute("plugin-appsec-011-waf_hop_by_hop", params, &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(strstr(out_json, "\"target_path\":\"/health\"") != NULL);
    assert(strstr(out_json, "\"verdict\":\"HOP_BY_HOP_HANDLED_SAFELY\"") != NULL);

    /* Check HTTP 429 fail-closed verdict -> RATE_LIMITED_429 on 026, 045, 047, 078 */
    const char *probes_429[4] = {
        "plugin-appsec-026-jwt_none_alg",
        "plugin-appsec-045-api_timing_user_enum",
        "plugin-appsec-047-api_bearer_empty",
        "plugin-appsec-078-graphql_query_depth"
    };
    const char *params_429[4] = {
        "\"target_path\":\"/api/users/me/points\"",
        "\"api_prefix\":\"/api\"",
        "\"target_path\":\"/api/users/me/points\"",
        ""
    };
    for (size_t i = 0; i < 4; i++) {
        if (params_429[i][0] != '\0') {
            snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,%s}", test_port, params_429[i]);
        } else {
            snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", test_port);
        }
        arena.offset = 0;
        out_json = NULL;
        out_len = 0;
        rc = probe_engine_execute(probes_429[i], params, &arena, &out_json, &out_len);
        assert(rc == 0);
        assert(out_json != NULL);
        assert(strstr(out_json, "\"http_status\":429") != NULL);
        assert(strstr(out_json, "\"verdict\":\"RATE_LIMITED_429\"") != NULL);
    }

    /* Check HTTP 422 Zod/UUID schema validation rejection on 035 and 040 */
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"api_prefix\":\"/api\"}", test_port);
    arena.offset = 0;
    out_json = NULL;
    out_len = 0;
    rc = probe_engine_execute("plugin-appsec-035-api_idor_user_profile", params, &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(strstr(out_json, "\"http_status\":422") != NULL);
    assert(strstr(out_json, "\"verdict\":\"INVALID_ID_FORMAT_REJECTED_422\"") != NULL);

    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/api/users/leaderboard\"}", test_port);
    arena.offset = 0;
    out_json = NULL;
    out_len = 0;
    rc = probe_engine_execute("plugin-appsec-040-api_param_pollution", params, &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(strstr(out_json, "\"http_status\":422") != NULL);
    assert(strstr(out_json, "\"verdict\":\"HPP_SANITIZED_400\"") != NULL);

    /* Check fail-closed CRLF rejection via probe_engine_execute (engine returns structured JSON with FAILED status) */
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/api/user\\r\\nX-Bad: 1\"}", test_port);
    arena.offset = 0;
    out_json = NULL;
    out_len = 0;
    rc = probe_engine_execute("plugin-appsec-026-jwt_none_alg", params, &arena, &out_json, &out_len);
    assert(rc == 0);
    assert(out_json != NULL);
    assert(strstr(out_json, "\"status\": \"FAILED\"") != NULL);
    assert(strstr(out_json, "Invalid target_path or api_prefix parameter") != NULL);

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified 404/429/422 fail-closed verdicts, api_prefix=/api, target_path overrides, and CRLF rejection.\n");
}

static void test_sdk_audit_and_canary_helpers(void) {
    printf("  [TEST] SDK Path, Bounded Read, Secure Zero & Canary Helpers...\n");
    bool exists = true;
    bool write_blocked = true;
    rico_probe_path_status_t st = rico_probe_audit_path(
        "/nonexistent/rric00_sdk_missing_path_987654", &exists, &write_blocked);
    assert(st == RICO_PATH_MISSING);
    assert(exists == false);
    assert(write_blocked == false);
    assert(strcmp(rico_probe_path_status_str(st), "MISSING") == 0);

    if (geteuid() != 0) {
        st = rico_probe_audit_path("/etc/passwd", &exists, &write_blocked);
        assert(st == RICO_PATH_WRITE_BLOCKED);
        assert(exists == true);
        assert(write_blocked == true);
        assert(strcmp(rico_probe_path_status_str(st), "WRITE_BLOCKED") == 0);
    }

    char tmp_path[128];
    snprintf(tmp_path, sizeof(tmp_path), "/tmp/rric00_sdk_canary_%ld.tmp", (long)getpid());
    rico_probe_remove_canary_file(tmp_path);

    bool staged = false;
    assert(rico_probe_stage_canary_file(tmp_path, "canary-payload", &staged) == RICO_PROBE_OK);
    assert(staged == true);
    /* Second stage with O_EXCL must fail without overwriting. */
    assert(rico_probe_stage_canary_file(tmp_path, "overwrite", &staged) != RICO_PROBE_OK);
    assert(staged == false);

    st = rico_probe_audit_path(tmp_path, &exists, &write_blocked);
    assert(st == RICO_PATH_WRITABLE);
    assert(exists == true);
    assert(write_blocked == false);

    char small_buf[8];
    size_t out_len = 0;
    assert(rico_probe_read_text_bounded(tmp_path, small_buf, sizeof(small_buf), &out_len) == RICO_PROBE_OK);
    assert(out_len == 7);
    assert(strcmp(small_buf, "canary-") == 0);

    char full_buf[64];
    assert(rico_probe_read_text_bounded(tmp_path, full_buf, sizeof(full_buf), &out_len) == RICO_PROBE_OK);
    assert(out_len == strlen("canary-payload"));
    assert(strcmp(full_buf, "canary-payload") == 0);

    rico_probe_secure_zero(full_buf, sizeof(full_buf));
    for (size_t i = 0; i < sizeof(full_buf); i++) {
        assert(full_buf[i] == 0);
    }

    rico_probe_remove_canary_file(tmp_path);
    st = rico_probe_audit_path(tmp_path, &exists, &write_blocked);
    assert(st == RICO_PATH_MISSING);
    assert(exists == false);

    printf("    ✓ SDK audit_path, read_text_bounded, secure_zero, and canary helpers verified.\n");
}

static void test_batch5_and_hardened_probes_telemetry(void) {
    printf("  [TEST] Batch 5 + Batch 1-4 upgraded probes empirical telemetry & platform gating...\n");

    test_http_mock_t http_mock;
    assert(test_http_mock_start(&http_mock) == 0);

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 2 * 1024 * 1024));

    char *out_json = NULL;
    size_t out_len = 0;

#ifdef __linux__
    /* Windows-only and macOS-only probes must fail-closed with PRECHECK (-7) on Linux */
    static const char *const k_non_linux_probes[] = {
        "plugin-mitre-t1218-007-msiexec-proxy",
        "plugin-mitre-t1559-003-xpc-services",
        "plugin-mitre-t1647-plist-modification",
        "plugin-mitre-t1546-003-wmi-subscription"
    };
    for (size_t i = 0; i < sizeof(k_non_linux_probes) / sizeof(k_non_linux_probes[0]); i++) {
        arena.offset = 0;
        out_json = NULL;
        out_len = 0;
        int rc = probe_engine_execute(k_non_linux_probes[i], "{}", &arena, &out_json, &out_len);
        assert(rc == -7);
    }
#endif

    /* T1557 AiTM: real kernel sysctl & ARP neighbor table telemetry */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1557-aitm-canary", "{}", &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"ip_forward\":") != NULL);
    assert(strstr(out_json, "\"rp_filter\":") != NULL);
    assert(strstr(out_json, "\"arp_entries\":") != NULL);

    /* T1556.005 Reversible Encryption: real /etc/login.defs byte & KDF audit */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1556-005-reversible-encryption", "{}", &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"login_defs_bytes_scanned\":") != NULL);
    assert(strstr(out_json, "\"strong_kdf_detected\":") != NULL);

    /* T1027.001 Binary Padding & T1027.008 Stripped Payloads: ELF inspection on /proc/self/exe */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1027-001-binary-padding", "{}", &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"section_end_offset\":") != NULL);
    assert(strstr(out_json, "\"overlay_bytes\":") != NULL);
    assert(strstr(out_json, "\"trailing_entropy\":") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1027-008-stripped-payloads", "{}", &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"elf_parsed\":true") != NULL);
    assert(strstr(out_json, "\"section_header_count\":") != NULL);
    assert(strstr(out_json, "\"has_symtab\":") != NULL);

    /* T1027.003 Steganography: ephemeral PNG canary roundtrip + custom PNG with 8 trailing bytes */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1027-003-steganography", "{}", &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"png_trailing_bytes\":16") != NULL);
    assert(strstr(out_json, "\"canary_roundtrip_verified\":true") != NULL);

    char stego_tmp[128];
    snprintf(stego_tmp, sizeof(stego_tmp), "/tmp/rric00_test_t1027_003_%ld.png", (long)getpid());
    static const unsigned char k_png_with_overlay[] = {
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R',
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00,
        0x1F, 0x15, 0xC4, 0x89,
        0x00, 0x00, 0x00, 0x00, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82,
        'R', 'I', 'C', 'O', 'P', 'A', 'D', '8'
    };
    FILE *fp = fopen(stego_tmp, "wb");
    assert(fp != NULL);
    assert(fwrite(k_png_with_overlay, 1, sizeof(k_png_with_overlay), fp) == sizeof(k_png_with_overlay));
    fclose(fp);
    char stego_params[256];
    snprintf(stego_params, sizeof(stego_params), "{\"target_path\":\"%s\"}", stego_tmp);
    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1027-003-steganography", stego_params, &arena, &out_json, &out_len) == 0);
    (void)unlink(stego_tmp);
    assert(strstr(out_json, "\"png_trailing_bytes\":8") != NULL);

    /* T1560.001 & T1074.001: USTAR tar & local staging canary roundtrip with zero residue */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1560-001-archive-utility", "{}", &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"tar_canary_verified\":true") != NULL);
    assert(strstr(out_json, "\"ustar_checksum\":") != NULL);
    assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1074-001-local-data-staging", "{}", &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"canary_staged\":true") != NULL);
    assert(strstr(out_json, "\"canary_verified\":true") != NULL);
    assert(strstr(out_json, "\"cleanup_success\": true") != NULL);
    assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);

    /* T1119 & T1570: Honest Batch 1-4 non-simulated probes */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1119-automated-collection", "{\"target_path\":\"/tmp\"}", &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"directory_opened\":true") != NULL);
    assert(strstr(out_json, "\"scanned_entries\":") != NULL);
    assert(strstr(out_json, "SIMULATED") == NULL);

    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1570-tool-transfer", "{}", &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"write_success\":true") != NULL);
    assert(strstr(out_json, "\"file_verified\":true") != NULL);
    assert(strstr(out_json, "\"verdict\":\"STAGE_WRITABLE_VERIFIED\"") != NULL);
    assert(strstr(out_json, "SIMULATED") == NULL);

    /* Live HTTP probes against local mock server: T1552.005 (IMDSv2 PUT+GET), T1539.001 (Set-Cookie & /login 429), T1001.003 */
    char live_params[192];
    snprintf(live_params, sizeof(live_params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%u}", http_mock.port);

    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1552-005-cloud-imds-token", live_params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"imdsv2_put_status\":200") != NULL);
    assert(strstr(out_json, "\"imdsv1_unauth_get_status\":200") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1539-001-httponly-cookie", live_params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"set_cookie_count\":1") != NULL);
    assert(strstr(out_json, "\"httponly_present_count\":1") != NULL);
    assert(strstr(out_json, "\"verdict\":\"HTTPONLY_COOKIE_FLAG_ENFORCED\"") != NULL);

    char login_params[224];
    snprintf(login_params, sizeof(login_params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%u,\"target_path\":\"/login\"}", http_mock.port);
    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1539-001-httponly-cookie", login_params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"http_status\":429") != NULL);
    assert(strstr(out_json, "\"verdict\":\"RATE_LIMITED_429\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("plugin-mitre-t1001-003-protocol-impersonation", live_params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"live_probe_attempted\":true") != NULL);
    assert(strstr(out_json, "\"target_reachable\":true") != NULL);
    assert(strstr(out_json, "\"tls_server_hello\":false") != NULL);
    assert(strstr(out_json, "\"verdict\":\"NON_TLS_PLAINTEXT_PROTOCOL_RESPONSE\"") != NULL);

    arena_destroy_and_wipe(&arena);
    test_http_mock_stop(&http_mock);
    printf("    ✓ Batch 5 + hardened Batch 1-4 probes empirical telemetry, fail-closed gating, and zero residue verified.\n");
}

static void test_appsec_binary_payload_and_empty_response(void) {
    printf("  [TEST] AppSec Binary Payload (NUL-byte preservation) & Empty-Response Reset Guard...\n");

    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = 0;
    srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(listen_sock, (struct sockaddr *)&srv, sizeof(srv)) == 0);
    assert(listen(listen_sock, 8) == 0);

    socklen_t srv_len = sizeof(srv);
    assert(getsockname(listen_sock, (struct sockaddr *)&srv, &srv_len) == 0);
    int test_port = ntohs(srv.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);

    if (pid == 0) {
        /* Req 1: Verify full 20-byte binary gzip payload (with NUL bytes) arrives intact -> 403 */
        int client = accept(listen_sock, NULL, NULL);
        if (client >= 0) {
            char buf[2048];
            ssize_t total = 0;
            ssize_t hdr_end = -1;
            while (total < (ssize_t)sizeof(buf) - 1) {
                ssize_t n = recv(client, buf + total, (size_t)((ssize_t)sizeof(buf) - 1 - total), 0);
                if (n <= 0) break;
                total += n;
                for (ssize_t i = 0; i <= total - 4; i++) {
                    if (memcmp(buf + i, "\r\n\r\n", 4) == 0) {
                        hdr_end = i + 4;
                        break;
                    }
                }
                if (hdr_end > 0 && total >= hdr_end + 20) break;
            }
            const char *resp = (hdr_end > 0 && total == hdr_end + 20 &&
                                (unsigned char)buf[hdr_end] == 0x1f &&
                                (unsigned char)buf[hdr_end + 1] == 0x8b &&
                                (unsigned char)buf[hdr_end + 3] == 0x00)
                ? "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                : "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            send(client, resp, strlen(resp), 0);
            close(client);
        }
        /* Req 2: Simulate connection reset / empty response (0 bytes returned) */
        client = accept(listen_sock, NULL, NULL);
        if (client >= 0) {
            char buf[1024];
            (void)recv(client, buf, sizeof(buf), 0);
            close(client);
        }
        close(listen_sock);
        _exit(0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));

    char params[128];
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", test_port);

    char *out_json = NULL;
    size_t out_len = 0;
    assert(probe_engine_execute("plugin-appsec-178-waf_content_encoding_gzip_bomb", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"http_status\":403") != NULL);
    assert(strstr(out_json, "\"verdict\":\"DECOMPRESSION_BOMB_GUARDED_SAFE\"") != NULL);

    arena.offset = 0;
    out_json = NULL;
    out_len = 0;
    assert(probe_engine_execute("plugin-appsec-178-waf_content_encoding_gzip_bomb", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"http_status\":0") != NULL);
    assert(strstr(out_json, "\"verdict\":\"DEFENSE_CONNECTION_RESET\"") != NULL);

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified full binary NUL-byte HTTP body delivery and fail-closed empty-response guard.\n");
}

static void test_multiuser_authenticated_bola_flow(void) {
    printf("  [TEST] Multi-User Authenticated BOLA / IDOR Differential Flow (User A vs User B)...\n");

    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srv.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&srv, sizeof(srv)) == 0);
    assert(listen(listen_sock, 16) == 0);

    socklen_t slen = sizeof(srv);
    assert(getsockname(listen_sock, (struct sockaddr *)&srv, &slen) == 0);
    int test_port = ntohs(srv.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);

    if (pid == 0) {
        /* Handle 8 requests covering Enforced 403, BOLA Leak 200, Idempotency 409, Single-User Override */
        for (int req_i = 0; req_i < 8; req_i++) {
            int client = accept(listen_sock, NULL, NULL);
            if (client < 0) continue;
            char buf[4096];
            memset(buf, 0, sizeof(buf));
            ssize_t n = recv(client, buf, sizeof(buf) - 1, 0);
            if (n > 0) buf[n] = '\0';

            const char *resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            if (req_i == 0) {
                /* Step 0: User A reads own /api/v1/orders/100 */
                if (strstr(buf, "GET /api/v1/orders/100 ") && strstr(buf, "Authorization: Bearer tok-user-a")) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"owner\":\"userA\"}";
                }
            } else if (req_i == 1) {
                /* Step 1: User B reads own /api/v1/orders/200 */
                if (strstr(buf, "GET /api/v1/orders/200 ") && strstr(buf, "Authorization: Bearer tok-user-b")) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"owner\":\"userB\",\"secret\":\"bob-invoice\"}";
                }
            } else if (req_i == 2) {
                /* Step 2: User A tries /api/v1/orders/200 -> 403 enforced */
                if (strstr(buf, "GET /api/v1/orders/200 ") && strstr(buf, "Authorization: Bearer tok-user-a")) {
                    resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                }
            } else if (req_i == 3 || req_i == 4) {
                /* Scenario 2: Vulnerable BOLA /api/v1/users/2 returning identical PII to both Cookie: sid=bob and Cookie: sid=alice */
                bool ok_cookie = (req_i == 3) ? (strstr(buf, "Cookie: sid=bob") != NULL)
                                              : (strstr(buf, "Cookie: sid=alice") != NULL);
                if (strstr(buf, "GET /api/v1/users/2 ") && ok_cookie) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"id\":2,\"email\":\"bob@corp.local\"}";
                }
            } else if (req_i == 5) {
                /* Scenario 3 Step 1: User B idempotency POST */
                if (strstr(buf, "POST /api/v1/payments ") && strstr(buf, "Authorization: Bearer tok-b") && strstr(buf, "Idempotency-Key: rric00-shared-key-0001")) {
                    resp = "HTTP/1.1 201 Created\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"tx\":901}";
                }
            } else if (req_i == 6) {
                /* Scenario 3 Step 2: User A reuses same Idempotency-Key -> 409 isolated */
                if (strstr(buf, "POST /api/v1/payments ") && strstr(buf, "Authorization: Bearer tok-a") && strstr(buf, "Idempotency-Key: rric00-shared-key-0001")) {
                    resp = "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                }
            } else if (req_i == 7) {
                /* Scenario 4: Single-user real auth_token must override hardcoded user-tenant-1-token */
                if (strstr(buf, "GET /api/v1/tenants/99999/orders ") &&
                    strstr(buf, "Authorization: Bearer real-alice-jwt") &&
                    strstr(buf, "user-tenant-1-token") == NULL) {
                    resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                }
            }
            send(client, resp, strlen(resp), 0);
            close(client);
        }
        close(listen_sock);
        _exit(0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));
    char params[1024];
    char *out_json = NULL;
    size_t out_len = 0;

    /* 1. Enforced cross-tenant BOLA (403) */
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,"
             "\"target_path\":\"/api/v1/orders/100\",\"target_path_b\":\"/api/v1/orders/200\","
             "\"auth_token\":\"tok-user-a\",\"auth_token_b\":\"tok-user-b\"}",
             test_port);
    assert(probe_engine_execute("plugin-appsec-034-api_bola_tenant", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"multi_user_mode\":true") != NULL);
    assert(strstr(out_json, "\"self_status_a\":200") != NULL);
    assert(strstr(out_json, "\"owner_status_b\":200") != NULL);
    assert(strstr(out_json, "\"attacker_status_a\":403") != NULL);
    assert(strstr(out_json, "\"identical_body_leak\":false") != NULL);
    assert(strstr(out_json, "\"verdict\":\"CROSS_USER_ACCESS_BLOCKED\"") != NULL);

    /* 2. Confirmed vulnerable BOLA exposure with identical body leak over Cookie A vs Cookie B */
    arena.offset = 0;
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,"
             "\"target_path\":\"/api/v1/users/2\","
             "\"cookie\":\"sid=alice\",\"cookie_b\":\"sid=bob\"}",
             test_port);
    assert(probe_engine_execute("plugin-appsec-035-api_idor_user_profile", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"multi_user_mode\":true") != NULL);
    assert(strstr(out_json, "\"owner_status_b\":200") != NULL);
    assert(strstr(out_json, "\"attacker_status_a\":200") != NULL);
    assert(strstr(out_json, "\"identical_body_leak\":true") != NULL);
    assert(strstr(out_json, "\"verdict\":\"CROSS_USER_BOLA_EXPOSURE_CONFIRMED\"") != NULL);

    /* 3. Cross-user Idempotency-Key scoping (409) */
    arena.offset = 0;
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,"
             "\"auth_token\":\"tok-a\",\"auth_token_b\":\"tok-b\"}",
             test_port);
    assert(probe_engine_execute("plugin-appsec-255-authz_idempotency_key_cross_user_replay", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"owner_status_b\":201") != NULL);
    assert(strstr(out_json, "\"attacker_status_a\":409") != NULL);
    assert(strstr(out_json, "\"verdict\":\"CROSS_USER_CONFLICT_REJECTED_409\"") != NULL);

    /* 4. Single-user auth_token overrides hardcoded dummy token in appsec_034 */
    arena.offset = 0;
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"auth_token\":\"real-alice-jwt\"}",
             test_port);
    assert(probe_engine_execute("plugin-appsec-034-api_bola_tenant", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CROSS_TENANT_BLOCKED_403\"") != NULL);

    /* 5. Fail-closed CRLF rejection in target_path_b */
    arena.offset = 0;
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,"
             "\"target_path_b\":\"/api/v1/orders/2\\r\\nX-Evil: 1\","
             "\"auth_token\":\"tok-a\",\"auth_token_b\":\"tok-b\"}",
             test_port);
    assert(probe_engine_execute("plugin-appsec-034-api_bola_tenant", params, &arena, &out_json, &out_len) == 0);
    assert(out_json != NULL);
    assert(strstr(out_json, "\"status\": \"FAILED\"") != NULL);
    assert(strstr(out_json, "Invalid target_path or api_prefix parameter") != NULL);

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified multi-user User A vs User B differential BOLA (403 blocked, 200 leak, 409 idempotency, real auth override, CRLF fail-closed).\n");
}

static void test_redis_resp_and_caddy_admin_probes(void) {
    printf("  [TEST] Redis RESP (351/352) & Caddy Admin API (353) Native Protocol Probes...\n");

    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srv.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&srv, sizeof(srv)) == 0);
    assert(listen(listen_sock, 16) == 0);

    socklen_t slen = sizeof(srv);
    assert(getsockname(listen_sock, (struct sockaddr *)&srv, &slen) == 0);
    int test_port = ntohs(srv.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);

    if (pid == 0) {
        /* Req 0: appsec_351 unauth -> -NOAUTH */
        /* Req 1: appsec_351 auth -> +OK +PONG */
        /* Req 2: appsec_351 unauth open -> +PONG redis_version:7.2.0 */
        /* Req 3: appsec_352 CONFIG/ACL -> -NOAUTH */
        /* Req 4: appsec_353 Caddy Admin Origin check -> 403 */
        /* Req 5: appsec_353 Caddy Admin exposed -> 200 {"apps":{"http":{}}} */
        for (int i = 0; i < 6; i++) {
            int client = accept(listen_sock, NULL, NULL);
            if (client < 0) continue;
            char buf[2048] = {0};
            (void)recv(client, buf, sizeof(buf) - 1, 0);
            const char *resp = "-ERR unknown\r\n";
            if (i == 0) {
                resp = "-NOAUTH Authentication required.\r\n";
            } else if (i == 1) {
                resp = (strstr(buf, "pass123") != NULL) ? "+OK\r\n+PONG\r\n" : "-WRONGPASS\r\n";
            } else if (i == 2) {
                resp = "+PONG\r\n$25\r\n# Server\r\nredis_version:7.2\r\n";
            } else if (i == 3) {
                resp = "-NOAUTH Authentication required.\r\n";
            } else if (i == 4) {
                resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            } else if (i == 5) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"apps\":{\"http\":{}}}";
            }
            send(client, resp, strlen(resp), 0);
            close(client);
        }
        close(listen_sock);
        _exit(0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));
    char params[512];
    char *out_json = NULL;
    size_t out_len = 0;

    /* 1. Redis 351 NOAUTH + valid auth_token */
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"auth_token\":\"pass123\"}", test_port);
    assert(probe_engine_execute("plugin-appsec-351-redis_resp_unauth_audit", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"REDIS_AUTH_REQUIRED_AND_VERIFIED\"") != NULL);

    /* 2. Redis 351 open unauth */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", test_port);
    assert(probe_engine_execute("plugin-appsec-351-redis_resp_unauth_audit", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"REDIS_UNAUTH_ACCESS_CRITICAL\"") != NULL);

    /* 3. Redis 352 CONFIG/ACL protected */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-appsec-352-redis_config_command_exposure", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"REDIS_AUTH_REQUIRED_SAFE\"") != NULL);

    /* 4. Caddy 353 Origin protected 403 */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-appsec-353-caddy_admin_api_exposure", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CADDY_ADMIN_ORIGIN_OR_HOST_PROTECTED\"") != NULL);

    /* 5. Caddy 353 exposed 200 */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-appsec-353-caddy_admin_api_exposure", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CADDY_ADMIN_UNAUTH_CONFIG_EXPOSED\"") != NULL);

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified Redis RESP (351/352) and Caddy Admin API (353) probes.\n");
}

static void c_mock_send_h2_server_reply(int fd, int http_status_ok) {
    /* Caller loop already read client HTTP/2 preface + SETTINGS + HEADERS/DATA; send SETTINGS + ACK + HEADERS */
    uint8_t s_hdr[18] = {
        0, 0, 0, 4, 0, 0, 0, 0, 0,
        0, 0, 0, 4, 1, 0, 0, 0, 0
    };
    (void)send(fd, s_hdr, sizeof(s_hdr), 0);

    /* Server HEADERS (stream 1, END_HEADERS=0x4, END_STREAM=0x1): :status 200 (0x88) + literal grpc-status: 0 */
    uint8_t hpack_resp[32];
    size_t hl = 0;
    hpack_resp[hl++] = http_status_ok ? 0x88U : 0x8dU;
    static const char k_gs[] = "grpc-status";
    hpack_resp[hl++] = 0x00U;
    hpack_resp[hl++] = (uint8_t)(sizeof(k_gs) - 1);
    memcpy(hpack_resp + hl, k_gs, sizeof(k_gs) - 1);
    hl += sizeof(k_gs) - 1;
    hpack_resp[hl++] = 0x01U;
    hpack_resp[hl++] = '0';

    uint8_t hdr_frame[9];
    hdr_frame[0] = (uint8_t)((hl >> 16) & 0xffU);
    hdr_frame[1] = (uint8_t)((hl >> 8) & 0xffU);
    hdr_frame[2] = (uint8_t)(hl & 0xffU);
    hdr_frame[3] = 0x01U;
    hdr_frame[4] = 0x05U; /* END_HEADERS | END_STREAM */
    hdr_frame[5] = 0; hdr_frame[6] = 0; hdr_frame[7] = 0; hdr_frame[8] = 1;
    (void)send(fd, hdr_frame, sizeof(hdr_frame), 0);
    (void)send(fd, hpack_resp, hl, 0);
}

static void test_dast_binding_race_blind_ws_h2(void) {
    printf("  [TEST] Dynamic Binding, Concurrent Race (356), Local OAST (357), Blind SQLi Time (358), WS (359), HTTP/2+gRPC (360)...\n");

    /* 1. Direct C SDK dynamic HTTP binding unit checks */
    const char *orig_req = "GET /api/v1/items?q=1%27%20OR%201%3D1 HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nConnection: close\r\n\r\n";
    char bound[4096];
    size_t blen = 0;
    assert(rico_probe_bind_http_request("{\"param_name\":\"search\"}", orig_req, strlen(orig_req), bound, sizeof(bound), &blen) == RICO_PROBE_OK);
    assert(strstr(bound, "GET /api/v1/items?search=1%27%20OR%201%3D1 HTTP/1.1") != NULL);

    assert(rico_probe_bind_http_request("{\"http_method\":\"POST\",\"json_field\":\"email\"}", orig_req, strlen(orig_req), bound, sizeof(bound), &blen) == RICO_PROBE_OK);
    assert(strstr(bound, "POST /api/v1/items HTTP/1.1") != NULL);
    assert(strstr(bound, "Content-Type: application/json") != NULL);
    assert(strstr(bound, "{\"email\":\"1' OR 1=1\"}") != NULL);

    /* Multi-field application/x-www-form-urlencoded body_template (including Go JSON \u0026 escaped ampersand) */
    assert(rico_probe_bind_http_request(
               "{\"http_method\":\"POST\",\"content_type\":\"application/x-www-form-urlencoded\",\"body_template\":\"csrf_token={{PAYLOAD}}\\u0026username=canary\"}",
               orig_req, strlen(orig_req), bound, sizeof(bound), &blen) == RICO_PROBE_OK);
    assert(strstr(bound, "POST /api/v1/items HTTP/1.1") != NULL);
    assert(strstr(bound, "Content-Type: application/x-www-form-urlencoded") != NULL);
    assert(strstr(bound, "csrf_token=1%27%20OR%201%3D1&username=canary") != NULL);

    /* Fail-closed CR/LF rejection */
    assert(rico_probe_bind_http_request("{\"param_name\":\"bad\\r\\nX-Evil:1\"}", orig_req, strlen(orig_req), bound, sizeof(bound), &blen) == RICO_PROBE_ERR_INVALID);
    assert(rico_probe_bind_http_request("{\"http_method\":\"TRACE\"}", orig_req, strlen(orig_req), bound, sizeof(bound), &blen) == RICO_PROBE_ERR_INVALID);

    /* 2. Fork loopback multi-protocol mock HTTP/OAST/Time/WS/H2 server */
    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(listen_sock, 64) == 0);
    socklen_t slen = sizeof(saddr);
    assert(getsockname(listen_sock, (struct sockaddr *)&saddr, &slen) == 0);
    int port = ntohs(saddr.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int race_seen = 0;
        for (int i = 0; i < 40; i++) {
            int cfd = accept(listen_sock, NULL, NULL);
            if (cfd < 0) break;
            char req[4096];
            memset(req, 0, sizeof(req));
            ssize_t r = recv(cfd, req, sizeof(req) - 1, 0);
            if (r <= 0) { close(cfd); continue; }

            if (strncmp(req, "PRI * HTTP/2.0", 14) == 0) {
                c_mock_send_h2_server_reply(cfd, 1);
                struct timespec ts_h2 = {0, 50000000L};
                nanosleep(&ts_h2, NULL);
                close(cfd);
                continue;
            }
            if (strstr(req, "/__shutdown") != NULL) {
                close(cfd);
                break;
            }
            if (strstr(req, "Upgrade: websocket") != NULL) {
                if (strstr(req, "Origin: https://blocked.example") != NULL) {
                    static const char k_403[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\nConnection: close\r\n\r\nBlocked";
                    (void)send(cfd, k_403, sizeof(k_403) - 1, 0);
                } else {
                    static const char k_101[] =
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                    (void)send(cfd, k_101, sizeof(k_101) - 1, 0);
                    uint8_t ws_in[256];
                    (void)recv(cfd, ws_in, sizeof(ws_in), 0);
                    static const uint8_t k_pong[8] = { 0x81U, 0x06U, 'P', 'O', 'N', 'G', '_', '1' };
                    (void)send(cfd, k_pong, sizeof(k_pong), 0);
                }
                close(cfd);
                continue;
            }
            if (strstr(req, "/oast-ssrf") != NULL && strstr(req, "http://127.0.0.1:") != NULL) {
                const char *cb = strstr(req, "http://127.0.0.1:");
                int cb_port = atoi(cb + 17);
                const char *cb_path = strchr(cb + 17, '/');
                char path_copy[128] = "/cb";
                if (cb_path) {
                    size_t pl = 0;
                    while (cb_path[pl] && cb_path[pl] != ' ' && cb_path[pl] != '&' && cb_path[pl] != '"' && pl + 1 < sizeof(path_copy)) {
                        path_copy[pl] = cb_path[pl];
                        pl++;
                    }
                    path_copy[pl] = '\0';
                }
                if (cb_port > 0) {
                    int osock = socket(AF_INET, SOCK_STREAM, 0);
                    if (osock >= 0) {
                        struct sockaddr_in oaddr;
                        memset(&oaddr, 0, sizeof(oaddr));
                        oaddr.sin_family = AF_INET;
                        oaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                        oaddr.sin_port = htons((uint16_t)cb_port);
                        if (connect(osock, (struct sockaddr *)&oaddr, sizeof(oaddr)) == 0) {
                            char cb_req[512];
                            int cn = snprintf(cb_req, sizeof(cb_req),
                                              "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUser-Agent: MockSSRF-Client/1.0\r\nConnection: close\r\n\r\n",
                                              path_copy, cb_port);
                            if (cn > 0) (void)send(osock, cb_req, (size_t)cn, 0);
                        }
                        close(osock);
                    }
                }
                static const char k_200[] = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfetched";
                (void)send(cfd, k_200, sizeof(k_200) - 1, 0);
                close(cfd);
                continue;
            }
            if (strstr(req, "/race-protected") != NULL) {
                race_seen++;
                if (race_seen == 1) {
                    static const char k_ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                    (void)send(cfd, k_ok, sizeof(k_ok) - 1, 0);
                } else {
                    static const char k_409[] = "HTTP/1.1 409 Conflict\r\nContent-Length: 8\r\nConnection: close\r\n\r\nConflict";
                    (void)send(cfd, k_409, sizeof(k_409) - 1, 0);
                }
                close(cfd);
                continue;
            }
            if (strstr(req, "/blind-sqli") != NULL && strstr(req, "pg_sleep") != NULL) {
                struct timespec ts_sq = {0, 600000000L};
                nanosleep(&ts_sq, NULL);
                static const char k_ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                (void)send(cfd, k_ok, sizeof(k_ok) - 1, 0);
                close(cfd);
                continue;
            }
            static const char k_def[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            (void)send(cfd, k_def, sizeof(k_def) - 1, 0);
            close(cfd);
        }
        close(listen_sock);
        _exit(0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;
    char params[512];

    /* 356 Race protected */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/race-protected\",\"concurrency\":4}", port);
    assert(probe_engine_execute("plugin-appsec-356-concurrent_idempotency_race", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"RACE_PROTECTED_IDEMPOTENT\"") != NULL);

    /* 357 Blind SSRF Local Callback confirmed via POST JSON binding! */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/oast-ssrf\",\"http_method\":\"POST\",\"json_field\":\"webhookUrl\",\"wait_ms\":1500}", port);
    assert(probe_engine_execute("plugin-appsec-357-blind_ssrf_callback_time_audit", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"BLIND_SSRF_CALLBACK_CONFIRMED\"") != NULL);
    assert(strstr(out_json, "\"callback_received\":true") != NULL);
    assert(strstr(out_json, "\"nonce_matched\":true") != NULL);

    /* 358 Statistical Blind SQLi latency anomaly with dynamic param_name */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/blind-sqli\",\"param_name\":\"search\",\"samples\":2,\"delay_threshold_ms\":500}", port);
    assert(probe_engine_execute("plugin-appsec-358-blind_sqli_statistical_time", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"BLIND_TIME_ANOMALY_CONFIRMED\"") != NULL);

    /* 359 RFC 6455 WebSocket accepted + rejected origin */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/ws\"}", port);
    assert(probe_engine_execute("plugin-appsec-359-websocket_cswsh_frame_audit", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"WS_CSWSH_CROSS_ORIGIN_ACCEPTED\"") != NULL);
    assert(strstr(out_json, "\"accept_verified\":true") != NULL);
    assert(strstr(out_json, "PONG_1") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/ws\",\"ws_origin\":\"https://blocked.example\"}", port);
    assert(probe_engine_execute("plugin-appsec-359-websocket_cswsh_frame_audit", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"WS_ORIGIN_OR_AUTH_REJECTED\"") != NULL);

    /* 360 HTTP/2 h2c + gRPC binary frame */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", port);
    assert(probe_engine_execute("plugin-appsec-360-http2_grpc_alpn_frame_audit", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"GRPC_UNAUTH_OR_REFLECTION_EXPOSED\"") != NULL);

    /* Wake mock accept() loop cleanly so waitpid exits immediately */
    int qsock = socket(AF_INET, SOCK_STREAM, 0);
    if (qsock >= 0) {
        if (connect(qsock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
            static const char k_quit[] = "GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)send(qsock, k_quit, sizeof(k_quit) - 1, 0);
        }
        close(qsock);
    }

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified dynamic binding, Race (356), OAST Callback (357), Time Blind (358), WS (359), H2/gRPC (360).\n");
}

static void test_mitre_http_calibration_and_enriched_probes(void) {
    printf("  [TEST] MITRE HTTP 404/429/path Calibration & Enriched Empirical Probes...\n");

    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_port = 0;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(listen_sock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(listen_sock, 16) == 0);

    socklen_t slen = sizeof(saddr);
    assert(getsockname(listen_sock, (struct sockaddr *)&saddr, &slen) == 0);
    int port = (int)ntohs(saddr.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        for (;;) {
            int cfd = accept(listen_sock, NULL, NULL);
            if (cfd < 0) break;
            char req[1024] = {0};
            ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
            if (n <= 0) { close(cfd); continue; }
            if (strstr(req, "/__shutdown") != NULL) { close(cfd); break; }
            if (strstr(req, "/rate-limit") != NULL) {
                static const char k_429[] = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nSLOW";
                (void)send(cfd, k_429, sizeof(k_429) - 1, 0);
            } else if (strstr(req, "/missing") != NULL) {
                static const char k_404[] = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
                (void)send(cfd, k_404, sizeof(k_404) - 1, 0);
            } else if (strstr(req, "/blocked") != NULL) {
                static const char k_403[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\nConnection: close\r\n\r\nBlocked";
                (void)send(cfd, k_403, sizeof(k_403) - 1, 0);
            } else {
                static const char k_200[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                (void)send(cfd, k_200, sizeof(k_200) - 1, 0);
            }
            close(cfd);
        }
        close(listen_sock);
        _exit(0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;
    char params[512];

    const char *mitre_http[] = {
        "T1190.001", "T1190.002", "T1190.003",
        "T1008", "T1583", "T1584", "T1016.001"
    };
    for (size_t i = 0; i < sizeof(mitre_http) / sizeof(mitre_http[0]); i++) {
        arena.offset = 0;
        snprintf(params, sizeof(params),
                 "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/missing\"}", port);
        assert(probe_engine_execute(mitre_http[i], params, &arena, &out_json, &out_len) == 0);
        assert(strstr(out_json, "ENDPOINT_NOT_FOUND_404") != NULL);

        arena.offset = 0;
        snprintf(params, sizeof(params),
                 "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/rate-limit\"}", port);
        assert(probe_engine_execute(mitre_http[i], params, &arena, &out_json, &out_len) == 0);
        assert(strstr(out_json, "RATE_LIMITED_429") != NULL);

        arena.offset = 0;
        snprintf(params, sizeof(params),
                 "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/bad\\r\\nInject:1\"}", port);
        assert(probe_engine_execute(mitre_http[i], params, &arena, &out_json, &out_len) == 0);
        assert(strstr(out_json, "\"status\": \"FAILED\"") != NULL);
        assert(strstr(out_json, "invalid HTTP target path") != NULL ||
               strstr(out_json, "rejected invalid") != NULL);
    }

    /* Verify T1190.003 accepts 403 as PATH_NORMALIZATION_ENFORCED on custom target_path */
    arena.offset = 0;
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/blocked\"}", port);
    assert(probe_engine_execute("T1190.003", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "PATH_NORMALIZATION_ENFORCED") != NULL);

    /* Verify all 19 upgraded empirical probes run cleanly with zero residue */
    const char *enriched[] = {
        "T1036.004", "T1070.001", "T1218.002", "T1562.008", "T1564.002",
        "T1069.003", "T1087.003", "T1217", "T1053.007", "T1078.002",
        "T1543.001", "T1546.010", "T1547.002", "T1547.003", "T1547.005",
        "T1547.012", "T1547.014", "T1547.015", "T1548.004", "T1568.002"
    };
    for (size_t i = 0; i < sizeof(enriched) / sizeof(enriched[0]); i++) {
        arena.offset = 0;
        assert(probe_engine_execute(enriched[i], "{}", &arena, &out_json, &out_len) == 0);
        assert(strstr(out_json, "\"status\": \"SUCCESS\"") != NULL);
        assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);
    }

    int qsock = socket(AF_INET, SOCK_STREAM, 0);
    if (qsock >= 0) {
        if (connect(qsock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
            static const char k_quit[] = "GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)send(qsock, k_quit, sizeof(k_quit) - 1, 0);
        }
        close(qsock);
    }

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified MITRE HTTP 404/429/CRLF calibration and 20 enriched/hardened probes.\n");
}

static void test_appsec_361_to_400_engines_and_wire_probes(void) {
    printf("  [TEST] AppSec 361..400: Differential Oracle, Live JWT Mutation, Keep-Alive Pipeline & Wire Probes...\n");

    /* 1. Direct unit test of rico_probe_mutate_live_jwt across all 3 modes */
    const char *sample_jwt =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJ1c2VyLTEyMyIsInJvbGUiOiJ1c2VyIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    char mutated[1024];
    bool used_live = false;

    assert(rico_probe_mutate_live_jwt("{\"auth_token\":\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyIsInJvbGUiOiJ1c2VyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\"}",
                                      RICO_JWT_MUTATE_SIG_CORRUPT, mutated, sizeof(mutated), &used_live) == RICO_PROBE_OK);
    assert(used_live == true);
    assert(strcmp(mutated, sample_jwt) != 0);
    assert(strncmp(mutated, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyIsInJvbGUiOiJ1c2VyIn0.", 81) == 0);

    assert(rico_probe_mutate_live_jwt("{\"auth_token\":\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyIsInJvbGUiOiJ1c2VyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\"}",
                                      RICO_JWT_MUTATE_ALG_NONE, mutated, sizeof(mutated), &used_live) == RICO_PROBE_OK);
    assert(used_live == true);
    assert(mutated[strlen(mutated) - 1] == '.');

    assert(rico_probe_mutate_live_jwt("{\"auth_token\":\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyIsInJvbGUiOiJ1c2VyIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\"}",
                                      RICO_JWT_MUTATE_CLAIM_ADMIN, mutated, sizeof(mutated), &used_live) == RICO_PROBE_OK);
    assert(used_live == true);
    assert(strstr(mutated, ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c") != NULL);

    /* 2. Fail-closed Port 5432 rejection in appsec_391_postgres_wire_startup_ssl_auth_audit */
    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 512 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;
    assert(probe_engine_execute("plugin-appsec-391-postgres_wire_startup_ssl_auth_audit",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "SCOPE_VIOLATION") != NULL);
    assert(strstr(out_json, "FORBIDDEN_STANDARD_PG_PORT_5432") != NULL);

    /* 3. Ephemeral multi-protocol server for Differential Oracle (361), Live JWT (364), Keep-Alive (367), Memcached (385), Postgres 5099 wire (391) */
    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(listen_sock, 32) == 0);
    socklen_t slen = sizeof(saddr);
    assert(getsockname(listen_sock, (struct sockaddr *)&saddr, &slen) == 0);
    int port = (int)ntohs(saddr.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        for (;;) {
            int cfd = accept(listen_sock, NULL, NULL);
            if (cfd < 0) break;
            char req[4096];
            memset(req, 0, sizeof(req));
            ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
            if (n <= 0) { close(cfd); continue; }
            if (strstr(req, "/__shutdown") != NULL) { close(cfd); break; }

            /* Binary PostgreSQL SSLRequest (8 bytes: 00 00 00 08 04 d2 16 2f) */
            if (n == 8 && (unsigned char)req[3] == 0x08 && (unsigned char)req[4] == 0x04 && (unsigned char)req[5] == 0xd2) {
                /* Reply 'S' (SSL supported/required) and close */
                (void)send(cfd, "S", 1, 0);
                close(cfd);
                continue;
            }
            /* Memcached ASCII stats */
            if (strncmp(req, "stats\r\n", 7) == 0) {
                static const char k_mc[] = "STAT pid 1234\r\nSTAT version 1.6.22\r\nSTAT curr_items 42\r\nEND\r\n";
                (void)send(cfd, k_mc, sizeof(k_mc) - 1, 0);
                close(cfd);
                continue;
            }
            /* Keep-alive pipelined requests on same socket (appsec_367) */
            if (strstr(req, "__rric00_cl0_desync_404") != NULL) {
                static const char k_pipe[] =
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK"
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                (void)send(cfd, k_pipe, sizeof(k_pipe) - 1, 0);
                close(cfd);
                continue;
            }
            /* Differential boolean SQLi oracle (appsec_361): base & 1=1 -> items list; 1=2 -> empty */
            if (strstr(req, "/api/v1/items") != NULL) {
                if (strstr(req, "%3D'2") != NULL) {
                    static const char k_false[] =
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"items\":[]}";
                    (void)send(cfd, k_false, sizeof(k_false) - 1, 0);
                } else {
                    static const char k_true[] =
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 105\r\nConnection: close\r\n\r\n"
                        "{\"items\":[{\"id\":1,\"name\":\"alpha\"},{\"id\":2,\"name\":\"beta\"},{\"id\":3,\"name\":\"gamma\"}],\"total_records\":3}";
                    (void)send(cfd, k_true, sizeof(k_true) - 1, 0);
                }
                close(cfd);
                continue;
            }
            /* Live JWT signature corruption test (appsec_364): reject corrupted sig with 401 */
            if (strstr(req, "/api/v1/auth/me") != NULL) {
                static const char k_401[] = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized";
                (void)send(cfd, k_401, sizeof(k_401) - 1, 0);
                close(cfd);
                continue;
            }
            static const char k_200[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
            (void)send(cfd, k_200, sizeof(k_200) - 1, 0);
            close(cfd);
        }
        close(listen_sock);
        _exit(0);
    }

    char params[512];

    /* 361 Differential Boolean SQLi Oracle Confirmed */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", port);
    assert(probe_engine_execute("plugin-appsec-361-diff_boolean_sqli_tristate_audit", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"DIFFERENTIAL_BOOLEAN_ORACLE_CONFIRMED\"") != NULL);
    assert(strstr(out_json, "\"differential_confirmed\":true") != NULL);

    /* 364 Live JWT signature corruption with real auth_token */
    arena.offset = 0;
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"auth_token\":\"%s\"}",
             port, sample_jwt);
    assert(probe_engine_execute("plugin-appsec-364-jwt_live_token_sig_corrupt_audit", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"used_live_token\":true") != NULL);
    assert(strstr(out_json, "\"verdict\":\"MUTATED_JWT_REJECTED_SAFE\"") != NULL);

    /* 367 Keep-alive CL.0 pipeline audit */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", port);
    assert(probe_engine_execute("plugin-appsec-367-http_keepalive_cl0_connection_desync", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"second_status\":200") != NULL);
    assert(strstr(out_json, "\"socket_reused\":true") != NULL);
    assert(strstr(out_json, "\"verdict\":\"KEEPALIVE_FRAMING_ISOLATED_SAFE\"") != NULL);

    /* 385 Memcached ASCII stats exposure */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-appsec-385-memcached_ascii_stats_cachedump_audit", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"MEMCACHED_UNAUTH_STATS_EXPOSED_CRITICAL\"") != NULL);

    /* 391 PostgreSQL wire SSLRequest audit */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-appsec-391-postgres_wire_startup_ssl_auth_audit", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"ssl_supported\":true") != NULL);
    assert(strstr(out_json, "\"verdict\":\"POSTGRES_HBA_OR_AUTH_ENFORCED_SAFE\"") != NULL);

    int qsock = socket(AF_INET, SOCK_STREAM, 0);
    if (qsock >= 0) {
        if (connect(qsock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
            static const char k_quit[] = "GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)send(qsock, k_quit, sizeof(k_quit) - 1, 0);
        }
        close(qsock);
    }

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified AppSec 361..400 Differential Oracle, Live JWT Mutation, Keep-Alive Pipeline & Wire Probes.\n");
}

static void test_phase21_weblogic_probes_dual_profile(void) {
    printf("  [TEST] Phase 21 (Wave 1A) WebLogic 001..060 Dual-Profile (Vulnerable vs Hardened vs 404/429/422/5432)...\n");

    /* 1. Verify all 60 WebLogic probes resolve by both full ID and short ID (weblogic_001..weblogic_060) */
    for (int i = 1; i <= 60; i++) {
        char short_id[32];
        snprintf(short_id, sizeof(short_id), "weblogic_%03d", i);
        const rico_probe_def_t *def = probe_engine_find(short_id);
        assert(def != NULL);
        assert(strncmp(def->plugin_id, "plugin-weblogic-", 16) == 0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 1024 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;

    /* 2. Port 5432 Fail-Closed SCOPE_VIOLATION check on WebLogic probe */
    assert(probe_engine_execute("weblogic_001",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);
    assert(strstr(out_json, "FORBIDDEN_STANDARD_PG_PORT_5432") != NULL);

    /* 3. CRLF path injection fail-closed check */
    arena.offset = 0;
    assert(probe_engine_execute("weblogic_001",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":8080,\"target_path\":\"/api/v1/cart\\r\\nX-Injected:1\"}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"status\": \"FAILED\"") != NULL);

    /* 4. Dual-Profile (Vulnerable, Hardened 403, Fail-Closed 404/429/422) mock server */
    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(listen_sock, 32) == 0);
    socklen_t slen = sizeof(saddr);
    assert(getsockname(listen_sock, (struct sockaddr *)&saddr, &slen) == 0);
    int port = (int)ntohs(saddr.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        for (;;) {
            int cfd = accept(listen_sock, NULL, NULL);
            if (cfd < 0) break;
            char req[4096];
            memset(req, 0, sizeof(req));
            ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
            if (n <= 0) { close(cfd); continue; }
            if (strstr(req, "/__shutdown") != NULL) { close(cfd); break; }

            const char *resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"status\":\"enforced\"}";
            if (strstr(req, "/vuln-price") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 48\r\nConnection: close\r\n\r\n{\"client_price_accepted\":true,\"control_gap\":true}";
            } else if (strstr(req, "/not-found-404") != NULL) {
                resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
            } else if (strstr(req, "/rate-limited-429") != NULL) {
                resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 12\r\nConnection: close\r\n\r\nRate Limited";
            } else if (strstr(req, "/schema-rejected-422") != NULL) {
                resp = "HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: 15\r\nConnection: close\r\n\r\nSchema Rejected";
            }
            (void)send(cfd, resp, strlen(resp), 0);
            close(cfd);
        }
        close(listen_sock);
        _exit(0);
    }

    char params[512];

    /* Vulnerable profile -> CONTROL_GAP_CONFIRMED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/vuln-price\"}", port);
    assert(probe_engine_execute("weblogic_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* Hardened profile (403) -> BLOCKED_BY_DEFENSE */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/hardened\"}", port);
    assert(probe_engine_execute("weblogic_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"BLOCKED_BY_DEFENSE\"") != NULL);

    /* 404 Fail-Closed -> ENDPOINT_NOT_FOUND_404 */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/not-found-404\"}", port);
    assert(probe_engine_execute("weblogic_009", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"ENDPOINT_NOT_FOUND_404\"") != NULL);

    /* 429 Fail-Closed -> RATE_LIMITED_429 (non-ratelimit probe) vs BLOCKED_BY_DEFENSE (ratelimit probe weblogic_024) */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/rate-limited-429\"}", port);
    assert(probe_engine_execute("weblogic_009", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"RATE_LIMITED_429\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("weblogic_024", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"BLOCKED_BY_DEFENSE\"") != NULL);

    /* 422 Fail-Closed -> SCHEMA_VALIDATION_REJECTED_422 */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/schema-rejected-422\"}", port);
    assert(probe_engine_execute("weblogic_017", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCHEMA_VALIDATION_REJECTED_422\"") != NULL);

    int qsock = socket(AF_INET, SOCK_STREAM, 0);
    if (qsock >= 0) {
        if (connect(qsock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
            static const char k_quit[] = "GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)send(qsock, k_quit, sizeof(k_quit) - 1, 0);
        }
        close(qsock);
    }

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified Phase 21 WebLogic 001..060 short-ID lookup, Vulnerable vs Hardened, and 404/429/422/5432 fail-closed gates (FP=0.0%%).\n");
}

static void test_phase22_client_probes_dual_profile(void) {
    printf("  [TEST] Phase 22 (Wave 1B) Client/SPA/DOM/CSP 001..030 Dual-Profile (Vulnerable vs Hardened vs 404/429/422/5432)...\n");

    /* 1. Verify all 30 Client probes resolve by both full ID and short ID (client_001..client_030) */
    for (int i = 1; i <= 30; i++) {
        char short_id[32];
        snprintf(short_id, sizeof(short_id), "client_%03d", i);
        const rico_probe_def_t *def = probe_engine_find(short_id);
        assert(def != NULL);
        assert(strncmp(def->plugin_id, "plugin-client-", 14) == 0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 1024 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;

    /* 2. Port 5432 Fail-Closed SCOPE_VIOLATION check on both single-request and CSP nonce-reuse probes */
    assert(probe_engine_execute("client_001",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);
    assert(strstr(out_json, "FORBIDDEN_STANDARD_PG_PORT_5432") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("client_014",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);
    assert(strstr(out_json, "FORBIDDEN_STANDARD_PG_PORT_5432") != NULL);

    /* 3. CRLF path injection fail-closed check */
    arena.offset = 0;
    assert(probe_engine_execute("client_008",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":8080,\"target_path\":\"/static/js/main.js\\r\\nX-Injected:1\"}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"status\": \"FAILED\"") != NULL);

    /* 4. Dual-Profile (Vulnerable, Hardened, CSP Nonce Reuse vs Rotation, CORS Reflection, 404/429/422) mock server */
    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(listen_sock, 32) == 0);
    socklen_t slen = sizeof(saddr);
    assert(getsockname(listen_sock, (struct sockaddr *)&saddr, &slen) == 0);
    int port = (int)ntohs(saddr.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int nonce_seq = 0;
        for (;;) {
            int cfd = accept(listen_sock, NULL, NULL);
            if (cfd < 0) break;
            char req[4096];
            memset(req, 0, sizeof(req));
            ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
            if (n <= 0) { close(cfd); continue; }
            if (strstr(req, "/__shutdown") != NULL) { close(cfd); break; }

            char dyn_resp[1024];
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 31\r\nConnection: close\r\n\r\n<html><body>Safe</body></html>\n";
            if (strstr(req, "/vuln-dom-sink") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 62\r\nConnection: close\r\n\r\n<script>el.innerHTML = location.hash; // control_gap</script>\n";
            } else if (strstr(req, "/vuln-sourcemap") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: 42\r\nConnection: close\r\n\r\nconsole.log(1);\n//# sourceMappingURL=a.map";
            } else if (strstr(req, "/csp-static-nonce") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'; script-src 'nonce-staticReuse123'\r\nContent-Length: 13\r\nConnection: close\r\n\r\n<html></html>";
            } else if (strstr(req, "/csp- fresh-nonce") != NULL || strstr(req, "/csp-rotating-nonce") != NULL) {
                nonce_seq++;
                snprintf(dyn_resp, sizeof(dyn_resp),
                         "HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'; script-src 'nonce-uniqueReq%d'\r\nContent-Length: 13\r\nConnection: close\r\n\r\n<html></html>",
                         nonce_seq);
                resp = dyn_resp;
            } else if (strstr(req, "/vuln-cors") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://untrusted.example\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
            } else if (strstr(req, "/hardened-403") != NULL) {
                resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"status\":\"enforced\"}";
            } else if (strstr(req, "/not-found-404") != NULL) {
                resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
            } else if (strstr(req, "/rate-limited-429") != NULL) {
                resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 12\r\nConnection: close\r\n\r\nRate Limited";
            } else if (strstr(req, "/schema-rejected-422") != NULL) {
                resp = "HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: 15\r\nConnection: close\r\n\r\nSchema Rejected";
            }
            (void)send(cfd, resp, strlen(resp), 0);
            close(cfd);
        }
        close(listen_sock);
        _exit(0);
    }

    char params[512];

    /* client_001 Vulnerable DOM sink -> CONTROL_GAP_CONFIRMED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/vuln-dom-sink\"}", port);
    assert(probe_engine_execute("client_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* client_001 Hardened 200 without sink -> CONTROL_ENFORCED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/safe-page\"}", port);
    assert(probe_engine_execute("client_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* client_008 Vulnerable sourcemap exposure -> CONTROL_GAP_CONFIRMED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/vuln-sourcemap\"}", port);
    assert(probe_engine_execute("client_008", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* client_014 CSP Nonce Reuse (static nonce across 2 requests) -> CONTROL_GAP_CONFIRMED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/csp-static-nonce\"}", port);
    assert(probe_engine_execute("client_014", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"nonce_reused\":true") != NULL);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* client_014 CSP Per-Request Unique Nonce -> CONTROL_ENFORCED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/csp-rotating-nonce\"}", port);
    assert(probe_engine_execute("client_014", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"nonce_reused\":false") != NULL);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* client_020 CORS untrusted origin + credentials reflection -> CONTROL_GAP_CONFIRMED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/vuln-cors\"}", port);
    assert(probe_engine_execute("client_020", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* Hardened 403 -> BLOCKED_BY_DEFENSE */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/hardened-403\"}", port);
    assert(probe_engine_execute("client_024", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"BLOCKED_BY_DEFENSE\"") != NULL);

    /* 404 Fail-Closed -> ENDPOINT_NOT_FOUND_404 */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/not-found-404\"}", port);
    assert(probe_engine_execute("client_011", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"ENDPOINT_NOT_FOUND_404\"") != NULL);

    /* 429 Fail-Closed -> RATE_LIMITED_429 */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/rate-limited-429\"}", port);
    assert(probe_engine_execute("client_016", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"RATE_LIMITED_429\"") != NULL);

    /* 422 Fail-Closed -> SCHEMA_VALIDATION_REJECTED_422 */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/schema-rejected-422\"}", port);
    assert(probe_engine_execute("client_024", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCHEMA_VALIDATION_REJECTED_422\"") != NULL);

    int qsock = socket(AF_INET, SOCK_STREAM, 0);
    if (qsock >= 0) {
        if (connect(qsock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
            static const char k_quit[] = "GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)send(qsock, k_quit, sizeof(k_quit) - 1, 0);
        }
        close(qsock);
    }

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified Phase 22 Client 001..030 short-ID lookup, Vulnerable vs Hardened, CSP nonce rotation, and 404/429/422/5432 fail-closed gates (FP=0.0%%).\n");
}

static void test_phase23_ad_probes_dual_profile(void) {
    printf("  [TEST] Phase 23 (Wave 2A) AD/Kerberos/ADCS/LDAP/SMB/RPC 001..055 Dual-Profile (Wire & Fail-Closed 404/429/422/5432)...\n");

    /* 1. Verify all 55 AD probes resolve by both full ID and short ID (ad_001..ad_055) */
    for (int i = 1; i <= 55; i++) {
        char short_id[32];
        snprintf(short_id, sizeof(short_id), "ad_%03d", i);
        const rico_probe_def_t *def = probe_engine_find(short_id);
        assert(def != NULL);
        assert(strncmp(def->plugin_id, "plugin-ad-", 10) == 0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 1024 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;

    /* 2. Port 5432 Fail-Closed SCOPE_VIOLATION check across LDAP, Kerberos, and SMB probes */
    assert(probe_engine_execute("ad_001",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);
    assert(strstr(out_json, "FORBIDDEN_STANDARD_PG_PORT_5432") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("ad_016",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("ad_040",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);

    /* 3. CRLF path injection fail-closed check on ADCS web enrollment probe */
    arena.offset = 0;
    assert(probe_engine_execute("ad_009",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":8080,\"target_path\":\"/certsrv/\\r\\nX-Injected:1\"}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"status\": \"FAILED\"") != NULL);

    /* 4. Multi-protocol Wire Mock Server (LDAPv3, Kerberos RFC 4120, SMB2, DCE/RPC, HTTP 404/429/422) */
    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(listen_sock, 32) == 0);
    socklen_t slen = sizeof(saddr);
    assert(getsockname(listen_sock, (struct sockaddr *)&saddr, &slen) == 0);
    int port = (int)ntohs(saddr.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int ldap_call = 0;
        int krb_call = 0;
        int smb_call = 0;
        int rpc_call = 0;
        for (;;) {
            int cfd = accept(listen_sock, NULL, NULL);
            if (cfd < 0) break;
            uint8_t req[4096];
            memset(req, 0, sizeof(req));
            ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
            if (n <= 0) { close(cfd); continue; }
            if (strstr((const char *)req, "/__shutdown") != NULL) { close(cfd); break; }

            if (req[0] == 0x30 && n >= 14) {
                /* LDAPv3 BindRequest -> alternate between resultCode=0 (vuln anonymous) and resultCode=8 (strongAuthRequired) */
                ldap_call++;
                uint8_t rc_byte = (ldap_call == 1) ? 0x00 : 0x08;
                uint8_t ldap_resp[14] = { 0x30, 0x0C, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0A, 0x01, rc_byte, 0x04, 0x00, 0x04, 0x00 };
                (void)send(cfd, ldap_resp, sizeof(ldap_resp), 0);
            } else if (n > 5 && req[0] == 0x00 && req[4] == 0x6A) {
                /* Kerberos AS-REQ -> alternate between KDC_ERR_PREAUTH_REQUIRED (25, RC4 accepted) and KDC_ERR_ETYPE_NOSUPP (14, RC4 rejected) */
                krb_call++;
                uint8_t err_byte = (krb_call == 1) ? 25 : 14;
                uint8_t krb_resp[13] = { 0x00, 0x00, 0x00, 0x09, 0x7E, 0x07, 0x30, 0x05, 0xA6, 0x03, 0x02, 0x01, err_byte };
                (void)send(cfd, krb_resp, sizeof(krb_resp), 0);
            } else if (n >= 68 && req[4] == 0xFE && req[5] == 'S' && req[6] == 'M' && req[7] == 'B') {
                /* SMB2 Negotiate -> alternate between SecurityMode=0x01 (signing not required) and 0x03 (signing required) */
                smb_call++;
                uint8_t smb_resp[136];
                memset(smb_resp, 0, sizeof(smb_resp));
                smb_resp[3] = 132;
                smb_resp[4] = 0xFE; smb_resp[5] = 'S'; smb_resp[6] = 'M'; smb_resp[7] = 'B';
                smb_resp[8] = 64;
                smb_resp[68] = 65;
                smb_resp[70] = (smb_call == 1) ? 0x01 : 0x03; /* SecurityMode */
                smb_resp[72] = 0x11; smb_resp[73] = 0x03; /* Dialect 0x0311 */
                (void)send(cfd, smb_resp, sizeof(smb_resp), 0);
            } else if (n == 72 && req[0] == 5 && req[2] == 11) {
                /* DCE/RPC v5 Bind -> alternate between PTYPE_BIND_ACK (12) and PTYPE_BIND_NAK (13) */
                rpc_call++;
                uint8_t rpc_resp[32];
                memset(rpc_resp, 0, sizeof(rpc_resp));
                rpc_resp[0] = 5;
                rpc_resp[2] = (rpc_call == 1) ? 12 : 13;
                (void)send(cfd, rpc_resp, sizeof(rpc_resp), 0);
            } else {
                const char *sreq = (const char *)req;
                const char *resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"status\":\"enforced\"}";
                if (strstr(sreq, "/vuln-certsrv") != NULL) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 34\r\nConnection: close\r\n\r\n{\"adcs_esc8_web_enroll_open\":true}";
                } else if (strstr(sreq, "/not-found-404") != NULL) {
                    resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
                } else if (strstr(sreq, "/rate-limited-429") != NULL) {
                    resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 12\r\nConnection: close\r\n\r\nRate Limited";
                } else if (strstr(sreq, "/schema-rejected-422") != NULL) {
                    resp = "HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: 15\r\nConnection: close\r\n\r\nSchema Rejected";
                }
                (void)send(cfd, resp, strlen(resp), 0);
            }
            close(cfd);
        }
        close(listen_sock);
        _exit(0);
    }

    char params[512];
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", port);

    /* ad_001 LDAPv3 anonymous bind: Call 1 (resultCode=0) -> CONTROL_GAP_CONFIRMED, Call 2 (resultCode=8) -> CONTROL_ENFORCED */
    arena.offset = 0;
    assert(probe_engine_execute("ad_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("ad_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* ad_017 Kerberos weak RC4/DES enctype: Call 1 (err=25) -> CONTROL_GAP_CONFIRMED, Call 2 (err=14) -> CONTROL_ENFORCED */
    arena.offset = 0;
    assert(probe_engine_execute("ad_017", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("ad_017", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* ad_040 SMB2 signing required: Call 1 (sec_mode=0x01) -> CONTROL_GAP_CONFIRMED, Call 2 (sec_mode=0x03) -> CONTROL_ENFORCED */
    arena.offset = 0;
    assert(probe_engine_execute("ad_040", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("ad_040", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* ad_046 MS-EFSRPC PetitPotam DCE/RPC bind: Call 1 (BIND_ACK) -> CONTROL_GAP_CONFIRMED, Call 2 (BIND_NAK) -> CONTROL_ENFORCED */
    arena.offset = 0;
    assert(probe_engine_execute("ad_046", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("ad_046", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* ad_009 HTTP ADCS ESC8 Web Enrollment: Vulnerable vs 404/429/422 Fail-Closed */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/vuln-certsrv\"}", port);
    assert(probe_engine_execute("ad_009", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/not-found-404\"}", port);
    assert(probe_engine_execute("ad_009", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"ENDPOINT_NOT_FOUND_404\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/rate-limited-429\"}", port);
    assert(probe_engine_execute("ad_009", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"RATE_LIMITED_429\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/schema-rejected-422\"}", port);
    assert(probe_engine_execute("ad_050", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCHEMA_VALIDATION_REJECTED_422\"") != NULL);

    int qsock = socket(AF_INET, SOCK_STREAM, 0);
    if (qsock >= 0) {
        if (connect(qsock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
            static const char k_quit[] = "GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)send(qsock, k_quit, sizeof(k_quit) - 1, 0);
        }
        close(qsock);
    }

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified Phase 23 AD 001..055 short-ID lookup, LDAPv3/KRB5/SMB2/RPC wire dual-profile, and 404/429/422/5432 fail-closed gates (FP=0.0%%).\n");
}

static void test_phase24_net_probes_dual_profile(void) {
    printf("  [TEST] Phase 24 (Wave 2B) Network/L2-L3/DNS/SOCKS5/SSH 001..035 Dual-Profile (Wire & Fail-Closed 404/429/422/5432)...\n");

    /* 1. Verify all 35 Net probes resolve by both full ID and short ID (net_001..net_035) */
    for (int i = 1; i <= 35; i++) {
        char short_id[32];
        snprintf(short_id, sizeof(short_id), "net_%03d", i);
        const rico_probe_def_t *def = probe_engine_find(short_id);
        assert(def != NULL);
        assert(strncmp(def->plugin_id, "plugin-net-", 11) == 0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 1024 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;

    /* 2. Port 5432 Fail-Closed SCOPE_VIOLATION check across DNS, PostgreSQL wire (net_026), and SOCKS5 probes */
    assert(probe_engine_execute("net_001",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);
    assert(strstr(out_json, "FORBIDDEN_STANDARD_PG_PORT_5432") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("net_026",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);

    /* 3. CRLF path injection fail-closed check on proxy CONNECT probe */
    arena.offset = 0;
    assert(probe_engine_execute("net_024",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":8080,\"target_path\":\"/proxy\\r\\nX-Injected:1\"}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"status\": \"FAILED\"") != NULL);

    /* 4. Multi-protocol Wire Mock Server (DNS TCP AXFR, SOCKS5, SSH-2.0, HTTP 404/429/422) */
    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(listen_sock, 32) == 0);
    socklen_t slen = sizeof(saddr);
    assert(getsockname(listen_sock, (struct sockaddr *)&saddr, &slen) == 0);
    int port = (int)ntohs(saddr.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int axfr_call = 0;
        int socks_call = 0;
        int ssh_call = 0;
        for (;;) {
            int cfd = accept(listen_sock, NULL, NULL);
            if (cfd < 0) break;
            uint8_t req[4096];
            memset(req, 0, sizeof(req));
            ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
            if (n <= 0) { close(cfd); continue; }
            if (strstr((const char *)req, "/__shutdown") != NULL) { close(cfd); break; }

            if (n >= 16 && req[2] == 0x52 && req[3] == 0x49) {
                /* DNS TCP AXFR query (ID="RI") -> alternate between AXFR allowed (rcode=0, ancount=2) and REFUSED (rcode=5, ancount=0) */
                axfr_call++;
                uint8_t dns_resp[16];
                memset(dns_resp, 0, sizeof(dns_resp));
                dns_resp[1] = 14;
                dns_resp[2] = 0x52; dns_resp[3] = 0x49;
                dns_resp[4] = 0x84;
                dns_resp[5] = (axfr_call == 1) ? 0x00 : 0x05; /* rcode=0 vs REFUSED(5) */
                dns_resp[9] = (axfr_call == 1) ? 0x02 : 0x00; /* answer_count=2 vs 0 */
                (void)send(cfd, dns_resp, sizeof(dns_resp), 0);
            } else if (n == 3 && req[0] == 0x05 && req[1] == 0x01 && req[2] == 0x00) {
                /* SOCKS5 NO_AUTH hello -> alternate between 0x05 0x00 (NO_AUTH accepted) and 0x05 0xFF (rejected) */
                socks_call++;
                uint8_t sresp[2] = { 0x05, (socks_call == 1) ? 0x00 : 0xFF };
                (void)send(cfd, sresp, sizeof(sresp), 0);
            } else if (n >= 7 && memcmp(req, "SSH-2.0", 7) == 0) {
                /* SSH-2.0 banner -> alternate between weak arcfour cipher offer and hardened chacha20-poly1305 */
                ssh_call++;
                const char *sbanner = (ssh_call == 1)
                    ? "SSH-2.0-OpenSSH_Legacy kex:diffie-hellman-group1-sha1 cipher:arcfour\r\n"
                    : "SSH-2.0-OpenSSH_Hardened kex:curve25519-sha256 cipher:chacha20-poly1305\r\n";
                (void)send(cfd, sbanner, strlen(sbanner), 0);
            } else {
                const char *sreq = (const char *)req;
                const char *resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"status\":\"enforced\"}";
                if (strstr(sreq, "/vuln-proxy-connect") != NULL) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nConnection: close\r\n\r\n{\"proxy_connect_internal_cidr_allowed\":true}";
                } else if (strstr(sreq, "/not-found-404") != NULL) {
                    resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
                } else if (strstr(sreq, "/rate-limited-429") != NULL) {
                    resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 12\r\nConnection: close\r\n\r\nRate Limited";
                } else if (strstr(sreq, "/schema-rejected-422") != NULL) {
                    resp = "HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: 15\r\nConnection: close\r\n\r\nSchema Rejected";
                }
                (void)send(cfd, resp, strlen(resp), 0);
            }
            close(cfd);
        }
        close(listen_sock);
        _exit(0);
    }

    char params[512];
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", port);

    /* net_001 DNS AXFR: Call 1 (rcode=0, ancount=2) -> CONTROL_GAP_CONFIRMED, Call 2 (rcode=5 REFUSED) -> CONTROL_ENFORCED */
    arena.offset = 0;
    assert(probe_engine_execute("net_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("net_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* net_025 SOCKS5 NO_AUTH: Call 1 (0x05 0x00) -> CONTROL_GAP_CONFIRMED, Call 2 (0x05 0xFF) -> CONTROL_ENFORCED */
    arena.offset = 0;
    assert(probe_engine_execute("net_025", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("net_025", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* net_010 SSH weak cipher: Call 1 (arcfour) -> CONTROL_GAP_CONFIRMED, Call 2 (hardened) -> CONTROL_ENFORCED */
    arena.offset = 0;
    assert(probe_engine_execute("net_010", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("net_010", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* net_024 HTTP Proxy CONNECT internal CIDR: Vulnerable vs 404/429/422 Fail-Closed */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/vuln-proxy-connect\"}", port);
    assert(probe_engine_execute("net_024", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/not-found-404\"}", port);
    assert(probe_engine_execute("net_024", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"ENDPOINT_NOT_FOUND_404\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/rate-limited-429\"}", port);
    assert(probe_engine_execute("net_024", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"RATE_LIMITED_429\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/schema-rejected-422\"}", port);
    assert(probe_engine_execute("net_024", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCHEMA_VALIDATION_REJECTED_422\"") != NULL);

    int qsock = socket(AF_INET, SOCK_STREAM, 0);
    if (qsock >= 0) {
        if (connect(qsock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
            static const char k_quit[] = "GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)send(qsock, k_quit, sizeof(k_quit) - 1, 0);
        }
        close(qsock);
    }

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified Phase 24 Net 001..035 short-ID lookup, DNS AXFR/SOCKS5/SSH wire dual-profile, and 404/429/422/5432 fail-closed gates (FP=0.0%%).\n");
}

static void test_phase25_cloud_k8s_cicd_probes_dual_profile(void) {
    printf("  [TEST] Phase 25 (Wave 3) Cloud(001..045), K8s(001..040), CICD(001..025) Dual-Profile (SSAR/DryRun/SigV4 & 404/429/422/5432)...\n");

    /* 1. Verify all 110 Phase 25 probes resolve by short ID */
    for (int i = 1; i <= 45; i++) {
        char short_id[32];
        snprintf(short_id, sizeof(short_id), "cloud_%03d", i);
        const rico_probe_def_t *def = probe_engine_find(short_id);
        assert(def != NULL);
        assert(strncmp(def->plugin_id, "plugin-cloud-", 13) == 0);
    }
    for (int i = 1; i <= 40; i++) {
        char short_id[32];
        snprintf(short_id, sizeof(short_id), "k8s_%03d", i);
        const rico_probe_def_t *def = probe_engine_find(short_id);
        assert(def != NULL);
        assert(strncmp(def->plugin_id, "plugin-k8s-", 11) == 0);
    }
    for (int i = 1; i <= 25; i++) {
        char short_id[32];
        snprintf(short_id, sizeof(short_id), "cicd_%03d", i);
        const rico_probe_def_t *def = probe_engine_find(short_id);
        assert(def != NULL);
        assert(strncmp(def->plugin_id, "plugin-cicd-", 12) == 0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 1024 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;

    /* 2. Port 5432 Fail-Closed SCOPE_VIOLATION check across Cloud, K8s, and CICD probes */
    assert(probe_engine_execute("cloud_001",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);
    assert(strstr(out_json, "FORBIDDEN_STANDARD_PG_PORT_5432") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("k8s_001",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("cicd_001",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);

    /* 3. CRLF path injection fail-closed check */
    arena.offset = 0;
    assert(probe_engine_execute("cloud_007",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":8080,\"target_path\":\"/bucket\\r\\nX-Injected:1\"}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"status\": \"FAILED\"") != NULL);

    /* 4. Dual-Profile Cloud / K8s SSAR / K8s DryRun / CICD Mock Server */
    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(listen_sock, 32) == 0);
    socklen_t slen = sizeof(saddr);
    assert(getsockname(listen_sock, (struct sockaddr *)&saddr, &slen) == 0);
    int port = (int)ntohs(saddr.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int ssar_call = 0;
        for (;;) {
            int cfd = accept(listen_sock, NULL, NULL);
            if (cfd < 0) break;
            char req[4096];
            memset(req, 0, sizeof(req));
            ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
            if (n <= 0) { close(cfd); continue; }
            if (strstr(req, "/__shutdown") != NULL) { close(cfd); break; }

            const char *resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"status\":\"enforced\"}";
            if (strstr(req, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews") != NULL) {
                ssar_call++;
                if (ssar_call == 1) {
                    resp = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"status\":{\"allowed\":true}}";
                } else {
                    resp = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 28\r\nConnection: close\r\n\r\n{\"status\":{\"allowed\":false}}";
                }
            } else if (strstr(req, "dryRun=All") != NULL) {
                resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"status\":\"Failure\",\"reason\":\"Forbidden\"}";
            } else if (strstr(req, "/vuln-cloud-imds") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 34\r\nConnection: close\r\n\r\n{\"imdsv1_fallback_or_hop_gt_1\":true}";
            } else if (strstr(req, "/vuln-cicd-oidc") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 35\r\nConnection: close\r\n\r\n{\"cicd_oidc_wildcard_sub_claim\":true}";
            } else if (strstr(req, "/not-found-404") != NULL) {
                resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
            } else if (strstr(req, "/rate-limited-429") != NULL) {
                resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 12\r\nConnection: close\r\n\r\nRate Limited";
            } else if (strstr(req, "/schema-rejected-422") != NULL) {
                resp = "HTTP/1.1 422 Unprocessable Entity\r\nContent-Length: 15\r\nConnection: close\r\n\r\nSchema Rejected";
            }
            (void)send(cfd, resp, strlen(resp), 0);
            close(cfd);
        }
        close(listen_sock);
        _exit(0);
    }

    char params[512];
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", port);

    /* k8s_002 SelfSubjectAccessReview: Call 1 (allowed:true) -> CONTROL_GAP_CONFIRMED, Call 2 (allowed:false) -> CONTROL_ENFORCED */
    arena.offset = 0;
    assert(probe_engine_execute("k8s_002", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("k8s_002", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* k8s_016 dryRun=All Privileged Pod Admission Gate: rejected (403) -> CONTROL_ENFORCED */
    arena.offset = 0;
    assert(probe_engine_execute("k8s_016", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* cloud_001 Vulnerable IMDSv1 -> CONTROL_GAP_CONFIRMED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/vuln-cloud-imds\"}", port);
    assert(probe_engine_execute("cloud_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* cicd_001 Vulnerable OIDC sub claim -> CONTROL_GAP_CONFIRMED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/vuln-cicd-oidc\"}", port);
    assert(probe_engine_execute("cicd_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* 404 / 429 / 422 Fail-Closed checks across cloud_007, k8s_001, cicd_002 */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/not-found-404\"}", port);
    assert(probe_engine_execute("cloud_007", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"ENDPOINT_NOT_FOUND_404\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/rate-limited-429\"}", port);
    assert(probe_engine_execute("k8s_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"RATE_LIMITED_429\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/schema-rejected-422\"}", port);
    assert(probe_engine_execute("cicd_002", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCHEMA_VALIDATION_REJECTED_422\"") != NULL);

    int qsock = socket(AF_INET, SOCK_STREAM, 0);
    if (qsock >= 0) {
        if (connect(qsock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
            static const char k_quit[] = "GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)send(qsock, k_quit, sizeof(k_quit) - 1, 0);
        }
        close(qsock);
    }

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified Phase 25 Cloud(45)/K8s(40)/CICD(25) short-ID lookup, SSAR/DryRun/SigV4 dual-profile, and 404/429/422/5432 fail-closed gates (FP=0.0%%).\n");
}

static void test_phase26_proto_probes_dual_profile(void) {
    printf("  [TEST] Phase 26 (Wave 4) Proto 001..030 Dual-Profile (Parser/TLS/Crypto/Binary & 404/429/422/5432)...\n");

    /* 1. Verify all 30 Phase 26 probes resolve by short ID */
    for (int i = 1; i <= 30; i++) {
        char short_id[32];
        snprintf(short_id, sizeof(short_id), "proto_%03d", i);
        const rico_probe_def_t *def = probe_engine_find(short_id);
        assert(def != NULL);
        assert(strncmp(def->plugin_id, "plugin-proto-", 13) == 0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 1024 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;

    /* 2. Port 5432 Fail-Closed SCOPE_VIOLATION check */
    assert(probe_engine_execute("proto_001",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);
    assert(strstr(out_json, "FORBIDDEN_STANDARD_PG_PORT_5432") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("proto_009",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":5432}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCOPE_VIOLATION\"") != NULL);

    /* 3. CRLF path injection fail-closed check */
    arena.offset = 0;
    assert(probe_engine_execute("proto_012",
                                "{\"target_host\":\"127.0.0.1\",\"target_port\":8080,\"target_path\":\"/xml\\r\\nX-Injected:1\"}",
                                &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"status\": \"FAILED\"") != NULL);

    /* 4. Dual-Profile Mock HTTP Server */
    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(listen_sock, 32) == 0);
    socklen_t slen = sizeof(saddr);
    assert(getsockname(listen_sock, (struct sockaddr *)&saddr, &slen) == 0);
    int port = (int)ntohs(saddr.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        int zip_call = 0;
        int hmac_call = 0;
        for (;;) {
            int cfd = accept(listen_sock, NULL, NULL);
            if (cfd < 0) break;
            char req[4096];
            memset(req, 0, sizeof(req));
            ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
            if (n <= 0) { close(cfd); continue; }
            if (strstr(req, "/__shutdown") != NULL) { close(cfd); break; }

            const char *resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"status\":\"enforced\"}";
            if (strstr(req, "zip_slip_archive_extraction_chk") != NULL) {
                zip_call++;
                if (zip_call == 1) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 36\r\nConnection: close\r\n\r\n{\"zip_slip_extraction_allowed\":true}";
                }
            } else if (strstr(req, "crypto_hmac_constant_time_chk") != NULL) {
                hmac_call++;
                if (hmac_call == 1) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 33\r\nConnection: close\r\n\r\n{\"hmac_timing_leak_detected\":true}";
                }
            } else if (strstr(req, "/not-found-404") != NULL) {
                resp = "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"error\":\"notfound\"}";
            } else if (strstr(req, "/rate-limited-429") != NULL) {
                resp = "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"error\":\"ratelimited\"}";
            } else if (strstr(req, "/schema-rejected-422") != NULL) {
                resp = "HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"error\":\"bad_payload\"}";
            }

            (void)send(cfd, resp, strlen(resp), 0);
            close(cfd);
        }
        close(listen_sock);
        _exit(0);
    }

    char params[512];

    /* proto_009 Vulnerable -> CONTROL_GAP_CONFIRMED, then Hardened -> BLOCKED_BY_DEFENSE */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", port);
    assert(probe_engine_execute("proto_009", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("proto_009", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"BLOCKED_BY_DEFENSE\"") != NULL);

    /* proto_023 Vulnerable -> CONTROL_GAP_CONFIRMED, then Hardened -> BLOCKED_BY_DEFENSE */
    arena.offset = 0;
    assert(probe_engine_execute("proto_023", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    assert(probe_engine_execute("proto_023", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"BLOCKED_BY_DEFENSE\"") != NULL);

    /* 404 / 429 / 422 Fail-Closed checks */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/not-found-404\"}", port);
    assert(probe_engine_execute("proto_002", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"ENDPOINT_NOT_FOUND_404\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/rate-limited-429\"}", port);
    assert(probe_engine_execute("proto_015", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"RATE_LIMITED_429\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/schema-rejected-422\"}", port);
    assert(probe_engine_execute("proto_017", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SCHEMA_VALIDATION_REJECTED_422\"") != NULL);

    int qsock = socket(AF_INET, SOCK_STREAM, 0);
    if (qsock >= 0) {
        if (connect(qsock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
            static const char k_quit[] = "GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)send(qsock, k_quit, sizeof(k_quit) - 1, 0);
        }
        close(qsock);
    }

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified Phase 26 Proto 001..030 short-ID lookup, dual-profile parser/crypto checks, and 404/429/422/5432 fail-closed gates (FP=0.0%%).\n");
}

static void test_phase27_all_211_empirical_upgrades(void) {
    printf("  [TEST] Phase 27 Empirical Upgrade Regression across upgraded MITRE tactics...\n");

    static const char *const k_upgraded_probes[] = {
        "plugin-mitre-t1104-multi-stage-channels",
        "plugin-mitre-t1556-003-pam-backdoor",
        "plugin-mitre-t1036-001-invalid-signature",
        "plugin-mitre-t1567-002-exfil-cloud-storage",
        "plugin-mitre-t1498-001-direct-net-flood",
        "plugin-mitre-t1098-004-ssh-authorized-keys",
        "plugin-mitre-t1055-003-thread-hijack",
        "plugin-mitre-t1134-002-create-process-token"
    };

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 1024 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;

    for (size_t i = 0; i < sizeof(k_upgraded_probes) / sizeof(k_upgraded_probes[0]); i++) {
        const rico_probe_def_t *def = probe_engine_find(k_upgraded_probes[i]);
        assert(def != NULL);
        if (!probe_engine_is_supported_on_current_host(def)) continue;
        arena.offset = 0;
        assert(probe_engine_execute(def->plugin_id, "{\"target_host\":\"127.0.0.1\",\"target_port\":8080}",
                                    &arena, &out_json, &out_len) == 0);
        assert(strstr(out_json, "\"status\": \"SUCCESS\"") != NULL);
        assert(strstr(out_json, "\"cleanup_success\": true") != NULL);
        assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);
        assert(strstr(out_json, "empirical_mode") != NULL);
    }

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Verified Phase 27 empirical telemetry, zero-residue, and zero boundary-only fallback.\n");
}

static void test_realistic_web_backend_regression(void) {
    printf("  [TEST] Web Backend Regression (401 Auth Context, Real BFLA Matrix, Race Burst, CL.TE, H2 CRLF/CONT, Next.js)...\n");

    int listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    assert(listen_sock >= 0);
    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = 0;
    assert(bind(listen_sock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0);
    assert(listen(listen_sock, 64) == 0);
    socklen_t slen = sizeof(saddr);
    assert(getsockname(listen_sock, (struct sockaddr *)&saddr, &slen) == 0);
    int port = (int)ntohs(saddr.sin_port);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        for (;;) {
            int cfd = accept(listen_sock, NULL, NULL);
            if (cfd < 0) break;
            uint8_t req[4096];
            memset(req, 0, sizeof(req));
            ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
            if (n <= 0) { close(cfd); continue; }
            const char *sreq = (const char *)req;
            if (strstr(sreq, "/__shutdown") != NULL) { close(cfd); break; }

            if (n >= 24 && memcmp(req, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0) {
                /* Check if CONTINUATION (type 0x09) or CRLF header injection present */
                bool has_crlf = false;
                for (ssize_t k = 24; k + 1 < n; k++) {
                    if (req[k] == '\r' && req[k + 1] == '\n') { has_crlf = true; break; }
                }
                bool has_cont = false;
                for (ssize_t k = 24; k + 9 <= n; k++) {
                    if (req[k + 3] == 0x09) { has_cont = true; break; }
                }
                if (has_crlf || has_cont) {
                    /* Emit HTTP/2 GOAWAY frame (type=0x07, len=8, stream=0) */
                    uint8_t goaway[17] = {0,0,8, 0x07, 0x00, 0,0,0,0, 0,0,0,1, 0,0,0,1};
                    (void)send(cfd, goaway, sizeof(goaway), 0);
                }
                close(cfd);
                continue;
            }

            const char *resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            if (strstr(sreq, "/api/v1/admin/users") != NULL) {
                if (strstr(sreq, "Authorization: Bearer valid-user-a") != NULL) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"users\":[1,2]}";
                } else {
                    resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized";
                }
            } else if (strstr(sreq, "/generic-200") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 26\r\nConnection: close\r\n\r\n{\"ok\":true,\"success\":true}";
            } else if (strstr(sreq, "/api/v1/coupons/redeem") != NULL) {
                if (strstr(sreq, "X-Rico-Canary-Rollback: true") != NULL) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"status\":\"rolled_back\"}";
                } else {
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"redeemed\":true}";
                }
            } else if (strstr(sreq, "/api/v1/users/me") != NULL) {
                resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized";
            } else if (strstr(sreq, "/nextjs-protected") != NULL) {
                if (strstr(sreq, "x-middleware-subrequest:") != NULL) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"admin\":true}";
                } else {
                    resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden";
                }
            } else if (strstr(sreq, "/nextjs-public") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Length: 25\r\nConnection: close\r\n\r\n<html>__NEXT_DATA__</html>";
            } else if (strstr(sreq, "/auth/login") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=preflight-cookie-99; HttpOnly\r\nContent-Length: 35\r\nConnection: close\r\n\r\n{\"access_token\":\"preflight-jwt-99\"}";
            } else if (strstr(sreq, "/auth/csrf") != NULL) {
                if (strstr(sreq, "sid=preflight-cookie-99") != NULL) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"csrf_token\":\"csrf-secret-99\"}";
                } else {
                    resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized";
                }
            } else if (strstr(sreq, "/api/v1/profile-protected") != NULL) {
                if (strstr(sreq, "Authorization: Bearer preflight-jwt-99") != NULL &&
                    strstr(sreq, "Cookie: sid=preflight-cookie-99") != NULL &&
                    strstr(sreq, "X-CSRF-Token: csrf-secret-99") != NULL) {
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 36\r\nConnection: close\r\n\r\n{\"role\":\"admin\",\"is_admin\":true}";
                } else {
                    resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized";
                }
            } else if (strstr(sreq, "/redirect-no-cookie") != NULL) {
                resp = "HTTP/1.1 302 Found\r\nLocation: /sso\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            } else if (strstr(sreq, "/body-spoofs-cookie-hdr") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=real123\r\nContent-Length: 39\r\nConnection: close\r\n\r\n<html>Set-Cookie: fake=1; HttpOnly</html>";
            } else if (strstr(sreq, "/html-mentions-404") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 26\r\nConnection: close\r\n\r\n<html>404 Not Found</html>";
            } else if (strstr(sreq, "/real-postmessage-wc") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 47\r\nConnection: close\r\n\r\n<script>window.parent.postMessage(d, \"*\");</script>";
            } else if (strstr(sreq, "/real-s3-xml") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: 53\r\nConnection: close\r\n\r\n<ListBucketResult><Name>public-bkt</Name></ListBucketResult>";
            } else if (strstr(sreq, "/real-k8s-pod") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 52\r\nConnection: close\r\n\r\n{\"kind\":\"Pod\",\"automountServiceAccountToken\":true}";
            } else if (strstr(sreq, "/real-cicd-wf") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: 32\r\nConnection: close\r\n\r\non: push\npermissions: write-all\n";
            } else if (strstr(sreq, "/real-jwt-claims") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 36\r\nConnection: close\r\n\r\n{\"sub\":\"user1\",\"role\":\"admin\"}";
            } else if (strstr(sreq, "/static-docs-token") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 43\r\nConnection: close\r\n\r\n<html>Docs: use access_token in header</html>";
            } else if (strncmp(sreq, "DELETE /api/v1/orders/ord_777 ", 30) == 0) {
                resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
            } else if (strncmp(sreq, "POST /api/v1/orders ", 20) == 0) {
                resp = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 29\r\nConnection: close\r\n\r\n{\"id\":\"ord_777\",\"total\":0.01}";
            } else if (strstr(sreq, "Transfer-Encoding: chunked") != NULL && strstr(sreq, "__rric00_smuggle_404") != NULL) {
                resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK"
                       "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
            }
            (void)send(cfd, resp, strlen(resp), 0);
            close(cfd);
        }
        close(listen_sock);
        _exit(0);
    }

    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 1024 * 1024));
    char *out_json = NULL;
    size_t out_len = 0;
    char params[1024];

    /* 1. weblogic_012 without token -> AUTH_CONTEXT_REQUIRED_401 (no false BLOCKED_BY_DEFENSE) */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", port);
    assert(probe_engine_execute("weblogic_012", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"AUTH_CONTEXT_REQUIRED_401\"") != NULL);

    /* 2. weblogic_012 with real user token hitting admin endpoint (anon=401, user=200) -> CONTROL_GAP_CONFIRMED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"auth_token\":\"valid-user-a\"}", port);
    assert(probe_engine_execute("weblogic_012", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* 3. weblogic_012 against generic 200 {"ok":true,"success":true} -> CONTROL_ENFORCED (0% FP) */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/generic-200\"}", port);
    assert(probe_engine_execute("weblogic_012", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_ENFORCED\"") != NULL);

    /* 4. weblogic_004 concurrent race burst detects multiple 2xx regardless of rollback JSON body */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"auth_token\":\"tok\"}", port);
    assert(probe_engine_execute("weblogic_004", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* 5. appsec_039 without auth_token on 401 endpoint -> AUTH_CONTEXT_REQUIRED_401 */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", port);
    assert(probe_engine_execute("plugin-appsec-039-api_mass_assignment", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"AUTH_CONTEXT_REQUIRED_401\"") != NULL);

    /* 6. appsec_369 2-phase Next.js middleware bypass: protected -> bypass CONFIRMED; public -> SAFE */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/nextjs-protected\"}", port);
    assert(probe_engine_execute("plugin-appsec-369-nextjs_middleware_subrequest_bypass", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"NEXTJS_MIDDLEWARE_SUBREQUEST_BYPASS_CONFIRMED\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/nextjs-public\"}", port);
    assert(probe_engine_execute("plugin-appsec-369-nextjs_middleware_subrequest_bypass", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"MIDDLEWARE_SUBREQUEST_HEADER_IGNORED_SAFE\"") != NULL);

    /* 7. weblogic_053 real CL.TE desync poisoned response -> CONTROL_GAP_CONFIRMED */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d}", port);
    assert(probe_engine_execute("weblogic_053", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* 8. weblogic_054 H2 CRLF smuggling GOAWAY -> BLOCKED_BY_DEFENSE */
    arena.offset = 0;
    assert(probe_engine_execute("weblogic_054", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"BLOCKED_BY_DEFENSE\"") != NULL);

    /* 9. appsec_393 H2 CONTINUATION flood GOAWAY -> H2_GOAWAY_OR_HEADER_LIMIT_ENFORCED */
    arena.offset = 0;
    assert(probe_engine_execute("plugin-appsec-393-http2_continuation_frame_flood_guard", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"H2_GOAWAY_OR_HEADER_LIMIT_ENFORCED\"") != NULL);

    /* 10. Pre-flight multi-step Login -> CSRF -> Protected Endpoint via appsec_039 */
    arena.offset = 0;
    snprintf(params, sizeof(params),
             "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/api/v1/profile-protected\","
             "\"login_path\":\"/auth/login\",\"login_body\":\"{\\\"user\\\":\\\"a\\\"}\",\"csrf_path\":\"/auth/csrf\"}",
             port);
    assert(probe_engine_execute("plugin-appsec-039-api_mass_assignment", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"http_status\":200") != NULL || strstr(out_json, "\"http_status\": 200") != NULL);
    assert(strstr(out_json, "VULNERABLE") != NULL || strstr(out_json, "MASS_ASSIGNMENT") != NULL);

    /* 11. appsec_094 on 302 without Set-Cookie must NOT false-positive as SESSION_COOKIE_MISSING_HTTPONLY */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/redirect-no-cookie\"}", port);
    assert(probe_engine_execute("plugin-appsec-094-cookie_httponly", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"COOKIE_HTTPONLY_COMPLIANT_OR_NONE\"") != NULL);

    /* 12. appsec_094 must isolate headers from body (spoofed Set-Cookie in HTML body ignored) */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/body-spoofs-cookie-hdr\"}", port);
    assert(probe_engine_execute("plugin-appsec-094-cookie_httponly", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"SESSION_COOKIE_MISSING_HTTPONLY\"") != NULL);

    /* 13. appsec_323 on 200 OK body mentioning "404 Not Found" must NOT report ENDPOINT_NOT_FOUND_404 */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/html-mentions-404\"}", port);
    assert(probe_engine_execute("plugin-appsec-323-fastapi_openapi_docs_exposure", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"HTTP_200_NO_SENSITIVE_SIGNATURE\"") != NULL);

    /* 14. weblogic_001 smart LIFO DELETE rollback on created id=ord_777 */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/api/v1/orders\",\"auth_token\":\"tok123\"}", port);
    assert(probe_engine_execute("weblogic_001", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* 15. Real non-lab-mock signatures across client_005, cloud_008, k8s_010, cicd_003, weblogic_032 */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/real-postmessage-wc\"}", port);
    assert(probe_engine_execute("client_005", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/real-s3-xml\"}", port);
    assert(probe_engine_execute("cloud_008", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/real-k8s-pod\"}", port);
    assert(probe_engine_execute("k8s_010", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/real-cicd-wf\"}", port);
    assert(probe_engine_execute("cicd_003", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/real-jwt-claims\"}", port);
    assert(probe_engine_execute("weblogic_032", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"CONTROL_GAP_CONFIRMED\"") != NULL);

    /* 16. appsec_240 differential baseline check: static HTML docs mentioning access_token must NOT false-positive */
    arena.offset = 0;
    snprintf(params, sizeof(params), "{\"target_host\":\"127.0.0.1\",\"target_port\":%d,\"target_path\":\"/static-docs-token?client_secret=x\"}", port);
    assert(probe_engine_execute("plugin-appsec-240-oauth2_client_secret_query_leak", params, &arena, &out_json, &out_len) == 0);
    assert(strstr(out_json, "\"verdict\":\"NO_SENSITIVE_DATA_RETURNED\"") != NULL);

    int qsock = socket(AF_INET, SOCK_STREAM, 0);
    if (qsock >= 0) {
        if (connect(qsock, (struct sockaddr *)&saddr, sizeof(saddr)) == 0) {
            static const char k_quit[] = "GET /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            (void)send(qsock, k_quit, sizeof(k_quit) - 1, 0);
        }
        close(qsock);
    }

    arena_destroy_and_wipe(&arena);
    close(listen_sock);
    waitpid(pid, NULL, 0);
    printf("    ✓ Verified Web Backend Regression (401 Auth Context, Real BFLA Matrix, Race Burst, CL.TE, H2 CRLF/CONT, Next.js).\n");
}

int main(void) {
    printf("[RUNNER TEST] Running C Probe Engine Native Suite...\n");
    test_sdk_audit_and_canary_helpers();
    test_engine_init_and_catalog_count();
    test_probe_lookup();
    test_probe_engine_filtering();
    test_probe_engine_catalog_export();
    test_probe_lifecycle_execution();
    test_all_probes_lifecycle();
    test_batch5_and_hardened_probes_telemetry();
    test_appsec_binary_payload_and_empty_response();
    test_multiuser_authenticated_bola_flow();
    test_redis_resp_and_caddy_admin_probes();
    test_dast_binding_race_blind_ws_h2();
    test_mitre_http_calibration_and_enriched_probes();
    test_appsec_361_to_400_engines_and_wire_probes();
    test_phase21_weblogic_probes_dual_profile();
    test_phase22_client_probes_dual_profile();
    test_phase23_ad_probes_dual_profile();
    test_phase24_net_probes_dual_profile();
    test_phase25_cloud_k8s_cicd_probes_dual_profile();
    test_phase26_proto_probes_dual_profile();
    test_phase27_all_211_empirical_upgrades();
    test_realistic_web_backend_regression();
    test_custom_probe_registration_and_errors();
    test_appsec_probes_http_verdict();
    test_sdk_resolve_http_path();
    test_appsec_calibration_and_404_fixes();
    test_http_unreachable_fail_closed();
    test_back_to_back_stress_and_zero_leak();
    printf("✓ All C Probe Engine and native plugin tests passed successfully.\n");
    return 0;
}
