#ifndef RUNNER_EXECUTOR_PYTHON_H
#define RUNNER_EXECUTOR_PYTHON_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include "arena.h"
#include "executor.h"

/* ============================================================================
 * ERROR CODES
 * ============================================================================ */

#define ERR_PYTHON_RUNTIME_MISSING -101
#define ERR_PYTHON_EXEC_FAILED     -102
#define ERR_PYTHON_MEMFD_FAILED    -103
#define ERR_PYTHON_PIPE_FAILED     -104
#define ERR_PYTHON_FORK_FAILED     -105
#define ERR_PYTHON_TIMEOUT         -106
#define ERR_PYTHON_INVALID_ARG     -107

/* ============================================================================
 * FUNCTION CONTRACTS
 * ============================================================================ */

/**
 * runner_detect_python3:
 * Locates an executable Python 3 interpreter on the target host by probing
 * standard hardened paths (/usr/bin/python3, /usr/local/bin/python3, /bin/python3)
 * and searching PATH as a fallback.
 *
 * @param path_out Buffer to store the verified path
 * @param max_len Size of path_out buffer
 * @return 0 on success, or ERR_PYTHON_RUNTIME_MISSING if no executable interpreter is found.
 */
int runner_detect_python3(char *path_out, size_t max_len);

/**
 * runner_build_python_argv:
 * Constructs an argv vector for python execution enforcing strict isolation:
 * - "-I" (isolated mode: ignore PYTHON* env vars and cwd)
 * - "-B" (don't write .pyc bytecode files to disk - zero-residue guarantee)
 *
 * @param python_path Path to python3 interpreter
 * @param script_arg Path or /proc/self/fd argument
 * @param extra_args Optional additional CLI arguments (NULL-terminated array or NULL)
 * @param argv_out Output array of char pointers (must have room for at least 5 + extra args)
 * @param max_argv Maximum elements argv_out can hold
 * @return Number of arguments populated (excluding trailing NULL), or ERR_PYTHON_INVALID_ARG.
 */
int runner_build_python_argv(const char *python_path,
                             const char *script_arg,
                             const char *const *extra_args,
                             char **argv_out,
                             size_t max_argv);

/**
 * runner_execute_python_plugin:
 * Executes in-memory Python code via Linux memfd_create without writing any
 * file to disk, feeding optional parameters via anonymous stdin pipe, and
 * capturing stdout/stderr into the provided memory arena.
 *
 * @param code Raw Python code bytes in memory
 * @param code_len Byte length of code
 * @param stdin_params Optional JSON string to pipe into child process stdin (or NULL)
 * @param timeout_sec Maximum execution time in seconds (0 = default 30s)
 * @param arena Memory arena for output buffers and execution state
 * @param result Destination struct for execution telemetry and output
 * @return 0 on success, or negative error code on failure.
 */
int runner_execute_python_plugin(const uint8_t *code,
                                 size_t code_len,
                                 const char *stdin_params,
                                 uint32_t timeout_sec,
                                 memory_arena_t *arena,
                                 executor_result_t *result);

#endif /* RUNNER_EXECUTOR_PYTHON_H */
