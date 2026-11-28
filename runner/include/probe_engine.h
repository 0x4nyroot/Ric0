#ifndef RUNNER_PROBE_ENGINE_H
#define RUNNER_PROBE_ENGINE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "arena.h"
#include "../../plugins/sdk/c/include/rico_probe.h"

/* Maximum number of native probes registered in the runner engine */
#define PROBE_ENGINE_MAX_REGISTRY 1024

/* Output buffer size allocated from arena for probe execution JSON */
#define PROBE_ENGINE_MAX_OUTPUT_BYTES ((size_t)64U * 1024U)

/**
 * Initializes the C Probe Engine and loads built-in MITRE ATT&CK probes.
 * Idempotent: can be safely called multiple times.
 */
int probe_engine_init(void);

/**
 * Registers a new probe definition with the engine.
 * @param def Pointer to static/immutable probe definition.
 * @return 0 on success, negative error code on failure.
 */
int probe_engine_register(const rico_probe_def_t *def);

/**
 * Finds a registered probe by plugin_id or technique_id.
 * Performs fail-closed case-insensitive search.
 * @param id_or_technique e.g. "plugin-mitre-t1082-sysinfo" or "T1082"
 * @return Pointer to probe definition or NULL if not found.
 */
const rico_probe_def_t *probe_engine_find(const char *id_or_technique);

/**
 * Returns the total number of currently registered probes.
 */
size_t probe_engine_count(void);

/**
 * Returns the probe definition at the given index in the registry,
 * or NULL if index is out of bounds.
 */
const rico_probe_def_t *probe_engine_get_by_index(size_t index);

/**
 * Filter criteria for probe discovery.
 */
typedef struct {
    const char *technique_id;     /* NULL or specific, e.g. "T1082" */
    const char *tactic;           /* NULL or specific, e.g. "discovery" */
    uint32_t platform_mask;       /* 0 for any, or RICO_PLATFORM_* */
    rico_probe_privilege_t priv;  /* 0 for any, or RICO_PRIVILEGE_* */
    bool host_supported_only;     /* If true, only return probes runnable on this host */
} probe_engine_filter_t;

/**
 * Searches and filters registered probes matching the filter criteria.
 * @param filter Pointer to filter criteria (or NULL for all probes)
 * @param out_probes Array of pointers to receive matching probe defs
 * @param max_results Maximum capacity of out_probes array
 * @return Number of matching probes found.
 */
size_t probe_engine_filter(const probe_engine_filter_t *filter,
                           const rico_probe_def_t **out_probes,
                           size_t max_results);

/**
 * Checks whether a probe definition is compatible with the current host OS and privilege level.
 */
bool probe_engine_is_supported_on_current_host(const rico_probe_def_t *def);

/**
 * Serializes the probe catalog into structured JSON in the memory arena.
 * Used for dynamic discovery queries by the Control Plane or local CLI.
 *
 * @param filter Optional filter criteria (or NULL for full catalog)
 * @param arena Pointer to memory_arena_t for buffer allocation
 * @param out_json Pointer to char* that will receive pointer to JSON string
 * @param out_len Pointer to size_t that will receive byte length of JSON
 * @return 0 on success, negative error code on failure.
 */
int probe_engine_export_catalog_json(const probe_engine_filter_t *filter,
                                     memory_arena_t *arena,
                                     char **out_json,
                                     size_t *out_len);

/**
 * Executes a probe in-memory within the runner's bounded memory arena.
 * Guaranteed zero disk writes, zero Python dependency, zero residue.
 *
 * @param probe_id Plugin ID or Technique ID to execute
 * @param params_json JSON string of parameters (or NULL for default)
 * @param arena Pointer to runner's memory_arena_t for buffer allocations
 * @param out_json Pointer to char* that will receive pointer to formatted JSON
 * @param out_len Pointer to size_t that will receive byte length of JSON
 * @return 0 on success, negative error code on failure.
 */
int probe_engine_execute(const char *probe_id,
                         const char *params_json,
                         memory_arena_t *arena,
                         char **out_json,
                         size_t *out_len);

/**
 * Resets the probe engine registry and wipes internal tables.
 */
void probe_engine_shutdown(void);

#endif /* RUNNER_PROBE_ENGINE_H */
