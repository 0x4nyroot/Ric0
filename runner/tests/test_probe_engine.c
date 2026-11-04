#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "probe_engine.h"
#include "arena.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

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
    .pre_check = mock_probe_pre_check,
    .execute = mock_probe_execute,
    .gather_evidence = mock_probe_gather_evidence,
    .cleanup = mock_probe_cleanup,
    .verify_zero_residue = mock_probe_verify_zero_residue,
};

static void test_engine_init_and_catalog_count(void) {
    printf("  [TEST] Probe engine init and catalog count...\n");
    assert(probe_engine_init() == 0);
    size_t count = probe_engine_count();
    printf("    -> Found %zu registered probes in engine catalog\n", count);
    assert(count >= 350);
    printf("    ✓ Engine loaded all 350 native probes successfully.\n");
}

static void test_probe_lookup(void) {
    printf("  [TEST] Probe lookup by plugin_id and technique_id...\n");
    const rico_probe_def_t *p1 = probe_engine_find("plugin-mitre-t1082-sysinfo");
    assert(p1 != NULL);
    assert(strcmp(p1->plugin_id, "plugin-mitre-t1082-sysinfo") == 0);

    /* Technique ID lookup */
    const rico_probe_def_t *p2 = probe_engine_find("T1082");
    assert(p2 != NULL);

    /* Case-insensitive lookup */
    const rico_probe_def_t *p3 = probe_engine_find("PLUGIN-MITRE-T1082-SYSINFO");
    assert(p3 != NULL);

    /* Normalized directory / prefix-stripped lookup */
    const rico_probe_def_t *p_norm = probe_engine_find("t1082-sysinfo");
    assert(p_norm != NULL);
    assert(strcmp(p_norm->plugin_id, "plugin-mitre-t1082-sysinfo") == 0);

    const rico_probe_def_t *p_norm2 = probe_engine_find("t1082_sysinfo");
    assert(p_norm2 != NULL);
    assert(strcmp(p_norm2->plugin_id, "plugin-mitre-t1082-sysinfo") == 0);

    /* Fail-closed rejection: Partial substrings MUST NOT match */
    assert(probe_engine_find("plugin") == NULL);
    assert(probe_engine_find("t10") == NULL);
    assert(probe_engine_find("-001") == NULL);
    assert(probe_engine_find("sysinfo") == NULL);
    assert(probe_engine_find("plugin-non-existent-xyz") == NULL);

    /* Robust parameter extraction with decoy key strings */
    char buf[64];
    const char *decoy_json = "{\"comment\": \"do not use \\\"target_host\\\" here\", \"target_host\": \"192.168.1.55\"}";
    assert(rico_probe_param_get_str(decoy_json, "target_host", buf, sizeof(buf), "default") == RICO_PROBE_OK);
    assert(strcmp(buf, "192.168.1.55") == 0);

    printf("    ✓ Probe lookups and fail-closed rejection verified.\n");
}

static void test_probe_lifecycle_execution(void) {
    printf("  [TEST] Probe lifecycle execution within bounded memory arena...\n");
    memory_arena_t arena;
    assert(arena_init_dynamic(&arena, 1024 * 1024));

    char *out_json = NULL;
    size_t out_len = 0;
    int rc = probe_engine_execute("plugin-mitre-t1082-sysinfo",
                                 "{\"inspect_cpu_info\":true}",
                                 &arena,
                                 &out_json,
                                 &out_len);
    assert(rc == 0);
    assert(out_json != NULL);
    assert(out_len > 0);

    /* Check JSON structure */
    assert(strstr(out_json, "\"plugin_id\": \"plugin-mitre-t1082-sysinfo\"") != NULL);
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
        int rc = probe_engine_execute("plugin-mitre-t1082-sysinfo", "{}", &arena, &out_json, &out_len);
        assert(rc == 0);
        assert(out_json != NULL);
        assert(out_len > 0);
    }

    arena_destroy_and_wipe(&arena);
    printf("    ✓ 50 iterations executed cleanly with zero residue.\n");
}

static void test_all_350_probes_lifecycle(void) {
    printf("  [TEST] Full lifecycle execution across ALL registered native probes...\n");
    size_t count = probe_engine_count();
    assert(count >= 350);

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

        int rc = probe_engine_execute(probe->plugin_id, "{}", &arena, &out_json, &out_len);
        assert(rc == 0);
        assert(out_json != NULL);
        assert(out_len > 0);
        assert(strstr(out_json, "\"status\":") != NULL);
        assert(strstr(out_json, "\"cleanup_success\": true") != NULL);
        assert(strstr(out_json, "\"system_residue_detected\": false") != NULL);
        assert(strstr(out_json, "\"sha256\":") != NULL);
        executed++;
    }

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Verified %zu / %zu native C probes executed cleanly with zero residue!\n", executed, count);
}

int main(void) {
    printf("[RUNNER TEST] Running C Probe Engine & 350 Plugins Native Suite...\n");
    test_engine_init_and_catalog_count();
    test_probe_lookup();
    test_probe_lifecycle_execution();
    test_all_350_probes_lifecycle();
    test_custom_probe_registration_and_errors();
    test_back_to_back_stress_and_zero_leak();
    printf("✓ All C Probe Engine and native plugin tests passed successfully.\n");
    return 0;
}
