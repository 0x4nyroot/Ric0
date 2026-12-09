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
    if (len1 == len2) {
        /* Normalize underscores and hyphens (fail-closed, full length match) */
        for (size_t i = 0; i < len1; i++) {
            int c1 = (p_sub[i] == '_') ? '-' : tolower((unsigned char)p_sub[i]);
            int c2 = (t_sub[i] == '_') ? '-' : tolower((unsigned char)t_sub[i]);
            if (c1 != c2) return false;
        }
        return true;
    }

    /* Canonical short domain-family ID match: <family>[-_]<NNN> (e.g. weblogic_001, appsec_001, ad_004) */
    if (len2 >= 6 && len1 > len2 && (p_sub[len2] == '-' || p_sub[len2] == '_') &&
        (t_sub[len2 - 4] == '-' || t_sub[len2 - 4] == '_') &&
        isdigit((unsigned char)t_sub[len2 - 3]) &&
        isdigit((unsigned char)t_sub[len2 - 2]) &&
        isdigit((unsigned char)t_sub[len2 - 1])) {
        for (size_t i = 0; i < len2; i++) {
            int c1 = (p_sub[i] == '_') ? '-' : tolower((unsigned char)p_sub[i]);
            int c2 = (t_sub[i] == '_') ? '-' : tolower((unsigned char)t_sub[i]);
            if (c1 != c2) return false;
        }
        return true;
    }
    return false;
}

int probe_engine_init(void) {
    if (s_initialized) {
        return 0;
    }

    memset((void *)s_registry, 0, sizeof(s_registry));
    s_registry_count = 0;
    s_initialized = true;

    /* Call auto-generated catalog registration if linked */
    if (rico_probe_catalog_register_all) {
        rico_probe_catalog_register_all();
    }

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

    /* 3. Match on technique_id (e.g. "T1082", "T1071.001") with deterministic canonical MITRE priority */
    char canonical_prefix[64];
    static const char kMitreHdr[] = "plugin-mitre-";
    size_t cp_idx = sizeof(kMitreHdr) - 1;
    memcpy(canonical_prefix, kMitreHdr, cp_idx);
    for (size_t j = 0; cp_idx < sizeof(canonical_prefix) - 2 && id_or_technique[j] != '\0'; j++) {
        char c = id_or_technique[j];
        if (c == '.' || c == '_') c = '-';
        else if (c >= 'A' && c <= 'Z') c = (char)(c + ('a' - 'A'));
        canonical_prefix[cp_idx++] = c;
    }
    canonical_prefix[cp_idx++] = '-';
    canonical_prefix[cp_idx] = '\0';

    const rico_probe_def_t *mitre_match = NULL;
    const rico_probe_def_t *fallback_match = NULL;
    for (size_t i = 0; i < s_registry_count; i++) {
        const rico_probe_def_t *probe = s_registry[i];
        if (probe && probe->technique_id && strcasecmp(probe->technique_id, id_or_technique) == 0) {
            if (probe->plugin_id && strncasecmp(probe->plugin_id, canonical_prefix, strlen(canonical_prefix)) == 0) {
                return probe;
            }
            if (!mitre_match && probe->plugin_id && strncmp(probe->plugin_id, "plugin-mitre-", 13) == 0) {
                mitre_match = probe;
            } else if (!fallback_match) {
                fallback_match = probe;
            }
        }
    }
    if (mitre_match) return mitre_match;
    if (fallback_match) return fallback_match;

    /* 4. Strict normalized match (handles prefix and underscore/dash variants, no arbitrary strstr) */
    for (size_t i = 0; i < s_registry_count; i++) {
        const rico_probe_def_t *probe = s_registry[i];
        if (probe && probe->plugin_id && probe_id_normalized_match(probe->plugin_id, id_or_technique)) {
            return probe;
        }
    }

    /* 5. Known MITRE plugin.yaml <-> probe.c ID alias mapping */
    static const struct {
        const char *alias;
        const char *canonical;
    } kMitreAliases[] = {
        {"plugin-mitre-t1070-004-secure-wipe", "plugin-mitre-t1070-004-file-deletion"},
        {"plugin-mitre-t1070-006-timestomp-canary", "plugin-mitre-t1070-006-timestomping"},
        {"plugin-mitre-t1112-registry-canary", "plugin-mitre-t1112-modify-registry"},
        {"plugin-mitre-t1204-002-signature-canary", "plugin-mitre-t1204-002-user-exec-canary"},
        {"plugin-mitre-t1505-webshell-canary", "plugin-mitre-t1505-webshell-lifecycle"},
        {"plugin-mitre-t1547-001-registry-run", "plugin-mitre-t1547-001-reg-run-keys"},
        {"plugin-mitre-t1564-001-hidden-file-canary", "plugin-mitre-t1564-001-hidden-canary"},
    };
    for (size_t k = 0; k < sizeof(kMitreAliases) / sizeof(kMitreAliases[0]); k++) {
        if (strcasecmp(id_or_technique, kMitreAliases[k].alias) == 0) {
            for (size_t i = 0; i < s_registry_count; i++) {
                const rico_probe_def_t *probe = s_registry[i];
                if (probe && probe->plugin_id && strcmp(probe->plugin_id, kMitreAliases[k].canonical) == 0) {
                    return probe;
                }
            }
        }
    }

    /* 6. Domain-family numbered alias resolution: plugin-<family>-<NNN>-<variant> -> <family>_<NNN> */
    static const char *const kFamilies[] = {
        "appsec", "weblogic", "ad", "cloud", "k8s", "net", "proto", "client", "cicd",
    };
    const char *sub = id_or_technique;
    if (strncasecmp(sub, "plugin-", 7) == 0) {
        sub += 7;
    }
    for (size_t f = 0; f < sizeof(kFamilies) / sizeof(kFamilies[0]); f++) {
        size_t flen = strlen(kFamilies[f]);
        if (strncasecmp(sub, kFamilies[f], flen) == 0 &&
            (sub[flen] == '-' || sub[flen] == '_') &&
            isdigit((unsigned char)sub[flen + 1]) &&
            isdigit((unsigned char)sub[flen + 2]) &&
            isdigit((unsigned char)sub[flen + 3]) &&
            (sub[flen + 4] == '-' || sub[flen + 4] == '_')) {
            char short_key[32];
            if (flen + 4 < sizeof(short_key)) {
                memcpy(short_key, sub, flen + 4);
                short_key[flen + 4] = '\0';
                for (size_t i = 0; i < s_registry_count; i++) {
                    const rico_probe_def_t *probe = s_registry[i];
                    if (probe && probe->plugin_id && probe_id_normalized_match(probe->plugin_id, short_key)) {
                        return probe;
                    }
                }
            }
            break;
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

bool probe_engine_is_supported_on_current_host(const rico_probe_def_t *def) {
    return rico_probe_is_supported_on_current_host(def);
}

size_t probe_engine_filter(const probe_engine_filter_t *filter,
                           const rico_probe_def_t **out_probes,
                           size_t max_results)
{
    if (!out_probes || max_results == 0) return 0;
    if (!s_initialized) probe_engine_init();

    size_t matched = 0;
    for (size_t i = 0; i < s_registry_count && matched < max_results; i++) {
        const rico_probe_def_t *probe = s_registry[i];
        if (!probe) continue;

        if (filter) {
            if (filter->technique_id && filter->technique_id[0] != '\0') {
                if (!probe->technique_id || strcasecmp(probe->technique_id, filter->technique_id) != 0) {
                    continue;
                }
            }
            if (filter->tactic && filter->tactic[0] != '\0') {
                if (!probe->tactic || strcasecmp(probe->tactic, filter->tactic) != 0) {
                    continue;
                }
            }
            if (filter->platform_mask != 0) {
                if (probe->supported_platforms != 0 && (probe->supported_platforms & filter->platform_mask) == 0) {
                    continue;
                }
            }
            if (filter->priv != RICO_PRIVILEGE_ANY) {
                if (probe->required_privilege != RICO_PRIVILEGE_ANY && probe->required_privilege != filter->priv) {
                    continue;
                }
            }
            if (filter->host_supported_only) {
                if (!rico_probe_is_supported_on_current_host(probe)) {
                    continue;
                }
            }
        }

        out_probes[matched++] = probe;
    }
    return matched;
}

static void probe_json_escape(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 2 < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            dst[j++] = '\\';
            dst[j++] = 'n';
        } else if (c == '\r') {
            dst[j++] = '\\';
            dst[j++] = 'r';
        } else if (c == '\t') {
            dst[j++] = '\\';
            dst[j++] = 't';
        } else if (c >= 0x20) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

int probe_engine_export_catalog_json(const probe_engine_filter_t *filter,
                                     memory_arena_t *arena,
                                     char **out_json,
                                     size_t *out_len)
{
    if (!arena || !out_json || !out_len) return -1;
    if (!s_initialized) probe_engine_init();

    size_t avail = (arena->capacity > arena->offset) ? (arena->capacity - arena->offset) : 0;
    size_t cap = (avail < ((size_t)1024U * 1024U)) ? avail : ((size_t)1024U * 1024U);
    if (cap < 1024) return -2;

    char *buf = (char *)arena_alloc(arena, cap);
    if (!buf) return -2;

    uint32_t current_plat = rico_probe_get_current_platform();
    const char *plat_str = (current_plat == RICO_PLATFORM_WINDOWS) ? "windows" :
                           (current_plat == RICO_PLATFORM_MACOS)   ? "macos"   : "linux";
    bool is_elevated = rico_probe_is_current_user_elevated();

    size_t off = 0;
    int n = snprintf(buf + off, cap - off,
                     "{\"catalog_type\":\"native_c_probes\","
                     "\"current_platform\":\"%s\","
                     "\"is_elevated\":%s,"
                     "\"total_registered\":%zu,"
                     "\"probes\":[",
                     plat_str,
                     is_elevated ? "true" : "false",
                     s_registry_count);
    if (n < 0 || (size_t)n >= cap - off) return -3;
    off += (size_t)n;

    size_t written_probes = 0;
    for (size_t i = 0; i < s_registry_count; i++) {
        const rico_probe_def_t *p = s_registry[i];
        if (!p) continue;

        if (filter) {
            if (filter->technique_id && filter->technique_id[0] != '\0') {
                if (!p->technique_id || strcasecmp(p->technique_id, filter->technique_id) != 0) continue;
            }
            if (filter->tactic && filter->tactic[0] != '\0') {
                if (!p->tactic || strcasecmp(p->tactic, filter->tactic) != 0) continue;
            }
            if (filter->platform_mask != 0) {
                if (p->supported_platforms != 0 && (p->supported_platforms & filter->platform_mask) == 0) continue;
            }
            if (filter->priv != RICO_PRIVILEGE_ANY) {
                if (p->required_privilege != RICO_PRIVILEGE_ANY && p->required_privilege != filter->priv) continue;
            }
            if (filter->host_supported_only) {
                if (!rico_probe_is_supported_on_current_host(p)) continue;
            }
        }

        bool supported_on_host = rico_probe_is_supported_on_current_host(p);
        const char *priv_str = (p->required_privilege == RICO_PRIVILEGE_ELEVATED) ? "elevated" : "unprivileged";

        char esc_name[256];
        char esc_desc[512];
        probe_json_escape(p->name, esc_name, sizeof(esc_name));
        probe_json_escape(p->description, esc_desc, sizeof(esc_desc));

        n = snprintf(buf + off, cap - off,
                     "%s{\"plugin_id\":\"%s\","
                     "\"name\":\"%s\","
                     "\"technique_id\":\"%s\","
                     "\"tactic\":\"%s\","
                     "\"description\":\"%s\","
                     "\"version\":\"%s\","
                     "\"supported_platforms\":%u,"
                     "\"required_privilege\":\"%s\","
                     "\"supported_on_host\":%s}",
                     (written_probes > 0) ? "," : "",
                     p->plugin_id ? p->plugin_id : "",
                     esc_name,
                     p->technique_id ? p->technique_id : "",
                     p->tactic ? p->tactic : "",
                     esc_desc,
                     p->version ? p->version : "1.0.0",
                     p->supported_platforms,
                     priv_str,
                     supported_on_host ? "true" : "false");
        if (n < 0 || (size_t)n >= cap - off) return -3;
        off += (size_t)n;
        written_probes++;
    }

    n = snprintf(buf + off, cap - off, "],\"filtered_count\":%zu}", written_probes);
    if (n < 0 || (size_t)n >= cap - off) return -3;
    off += (size_t)n;

    *out_json = buf;
    *out_len = off;
    return 0;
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

    if (!rico_probe_is_supported_on_current_host(probe)) {
        return -7; /* Incompatible host platform or insufficient privilege */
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
    memset((void *)s_registry, 0, sizeof(s_registry));
    s_registry_count = 0;
    s_initialized = false;
}
