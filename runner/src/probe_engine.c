#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "probe_engine.h"
#include "cleanup.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>

static const rico_probe_def_t *s_registry[PROBE_ENGINE_MAX_REGISTRY];
static size_t s_registry_count = 0;
static bool s_initialized = false;

/* External declaration for auto-generated or built-in probe catalog initializer */
extern void rico_probe_catalog_register_all(void) __attribute__((weak));

static bool probe_id_normalized_match(const char *probe_id, const char *target) {
    if (!probe_id || !target) return false;
    if (strcasecmp(probe_id, target) == 0) return true;

    /* Strip "plugin-mitre-" or "plugin-" prefix in probe_id if present */
    const char *p_sub = probe_id;
    if (strncasecmp(p_sub, "plugin-mitre-", 13) == 0) {
        p_sub += 13;
    } else if (strncasecmp(p_sub, "plugin-", 7) == 0) {
        p_sub += 7;
    }

    /* Strip prefix in target if present */
    const char *t_sub = target;
    if (strncasecmp(t_sub, "plugin-mitre-", 13) == 0) {
        t_sub += 13;
    } else if (strncasecmp(t_sub, "plugin-", 7) == 0) {
        t_sub += 7;
    }

    size_t len1 = strlen(p_sub);
    size_t len2 = strlen(t_sub);
    if (len1 != len2) return false;

    /* Normalize underscores and hyphens (fail-closed, full length match) */
    for (size_t i = 0; i < len1; i++) {
        char c1 = (p_sub[i] == '_') ? '-' : (char)tolower((unsigned char)p_sub[i]);
        char c2 = (t_sub[i] == '_') ? '-' : (char)tolower((unsigned char)t_sub[i]);
        if (c1 != c2) return false;
    }
    return true;
}

int probe_engine_init(void) {
    if (s_initialized) {
        return 0;
    }

    memset(s_registry, 0, sizeof(s_registry));
    s_registry_count = 0;

    /* Call auto-generated catalog registration if linked */
    if (rico_probe_catalog_register_all) {
        rico_probe_catalog_register_all();
    }

    s_initialized = true;
    return 0;
}

int probe_engine_register(const rico_probe_def_t *def) {
    if (!def || !def->plugin_id) {
        return -1;
    }

    if (!s_initialized) {
        probe_engine_init();
    }

    /* Check for duplicate registration */
    for (size_t i = 0; i < s_registry_count; i++) {
        if (s_registry[i] && strcmp(s_registry[i]->plugin_id, def->plugin_id) == 0) {
            s_registry[i] = def; /* Update existing pointer */
            return 0;
        }
    }

    if (s_registry_count >= PROBE_ENGINE_MAX_REGISTRY) {
        return -2; /* Registry full */
    }

    s_registry[s_registry_count++] = def;
    return 0;
}

const rico_probe_def_t *probe_engine_find(const char *id_or_technique) {
    if (!id_or_technique || id_or_technique[0] == '\0') {
        return NULL;
    }

    if (!s_initialized) {
        probe_engine_init();
    }

    /* 1. Exact match on plugin_id */
    for (size_t i = 0; i < s_registry_count; i++) {
        const rico_probe_def_t *probe = s_registry[i];
        if (probe && probe->plugin_id && strcmp(probe->plugin_id, id_or_technique) == 0) {
            return probe;
        }
    }

    /* 2. Case-insensitive match on plugin_id */
    for (size_t i = 0; i < s_registry_count; i++) {
        const rico_probe_def_t *probe = s_registry[i];
        if (probe && probe->plugin_id && strcasecmp(probe->plugin_id, id_or_technique) == 0) {
            return probe;
        }
    }

    /* 3. Match on technique_id (e.g. "T1082" or "T1071.001") */
    for (size_t i = 0; i < s_registry_count; i++) {
        const rico_probe_def_t *probe = s_registry[i];
        if (probe && probe->technique_id && strcasecmp(probe->technique_id, id_or_technique) == 0) {
            return probe;
        }
    }

    /* 4. Strict normalized match (handles prefix and underscore/dash variants, no arbitrary strstr) */
    for (size_t i = 0; i < s_registry_count; i++) {
        const rico_probe_def_t *probe = s_registry[i];
        if (probe && probe->plugin_id && probe_id_normalized_match(probe->plugin_id, id_or_technique)) {
            return probe;
        }
    }

    return NULL;
}

size_t probe_engine_count(void) {
    if (!s_initialized) {
        probe_engine_init();
    }
    return s_registry_count;
}

const rico_probe_def_t *probe_engine_get_by_index(size_t index) {
    if (!s_initialized) {
        probe_engine_init();
    }
    if (index >= s_registry_count) {
        return NULL;
    }
    return s_registry[index];
}

int probe_engine_execute(const char *probe_id,
                         const char *params_json,
                         memory_arena_t *arena,
                         char **out_json,
                         size_t *out_len)
{
    if (!probe_id || !arena || !out_json || !out_len) {
        return -1;
    }

    const rico_probe_def_t *probe = probe_engine_find(probe_id);
    if (!probe) {
        return -2; /* Probe not found in registry */
    }

    /* Allocate output buffer from arena for zero-residue in-memory guarantees */
    char *out_buf = (char *)arena_alloc(arena, PROBE_ENGINE_MAX_OUTPUT_BYTES);
    if (!out_buf) {
        return -3; /* Arena out of memory */
    }

    rico_probe_ctx_t ctx;
    int rc = rico_probe_init_ctx(&ctx, probe, params_json ? params_json : "{}", arena);
    if (rc != RICO_PROBE_OK) {
        return -4;
    }

    /* Execute the full probe lifecycle */
    rc = rico_probe_execute_lifecycle(&ctx);
    if (rc != RICO_PROBE_OK) {
        rico_probe_secure_cleanup(&ctx);
        return -5;
    }

    /* Format structured JSON output */
    rc = rico_probe_format_result_json(&ctx, out_buf, PROBE_ENGINE_MAX_OUTPUT_BYTES);
    if (rc != RICO_PROBE_OK) {
        rico_probe_secure_cleanup(&ctx);
        return -6;
    }

    *out_json = out_buf;
    *out_len = strlen(out_buf);

    /* Zero out context internal buffers for forensic cleanliness */
    rico_probe_secure_cleanup(&ctx);
    return 0;
}

void probe_engine_shutdown(void) {
    memset(s_registry, 0, sizeof(s_registry));
    s_registry_count = 0;
    s_initialized = false;
}
