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
#define PROBE_ENGINE_MAX_OUTPUT_BYTES (64 * 1024)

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
