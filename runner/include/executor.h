#ifndef RUNNER_EXECUTOR_H
#define RUNNER_EXECUTOR_H

#include "arena.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define EXECUTOR_MAX_ARGS 64
#define EXECUTOR_DEFAULT_TIMEOUT 30
#define EXECUTOR_MAX_OUTPUT_BYTES (1024 * 1024) // 1 MB limit per stream

typedef struct {
    const char *executable;
    char *const *argv;
    char *const *envp;
    uint32_t timeout_seconds;
    size_t max_output_bytes; // Maximum output to capture in bytes (0 = default 1MB)
} executor_params_t;

typedef struct {
    int exit_code;
    int term_signal;
    bool timed_out;
    bool execution_failed;
    char error_message[256];

    // In-memory captured streams (zero disk residue)
    char *stdout_buf;
    size_t stdout_len;
    char *stderr_buf;
    size_t stderr_len;
} executor_result_t;

/**
 * Executes a binary in an isolated child process using fork() + execve().
 * Streams stdout and stderr directly into memory arena via anonymous POSIX pipes (zero disk files).
 * Sets child PID with watchdog for automatic cleanup on timeout or unexpected signals.
 *
 * @param params Execution parameters (executable path, argv, envp, timeout)
 * @param arena Pointer to memory arena to allocate output buffers from (must not be NULL)
 * @param result Pointer to result structure to populate
 * @return true if execution was invoked and completed normally (check result->exit_code),
 *         false on fork/pipe/exec failure or timeout.
 */
bool executor_run(const executor_params_t *params, memory_arena_t *arena, executor_result_t *result);

typedef struct {
    const char *name;              // Name descriptor for memfd (e.g. "rico_probe")
    const uint8_t *payload_data;   // In-memory binary or script bytes
    size_t payload_len;            // Byte length of payload
    char *const *argv;             // Execution argument vector
    char *const *envp;             // Environment vector (or NULL for default)
    uint32_t timeout_seconds;      // Watchdog timeout in seconds
    size_t max_output_bytes;       // Output capture limit (0 = default 1MB)
} executor_memfd_params_t;

/**
 * Executes a payload entirely from RAM via Linux kernel memfd_create() + fexecve().
 * Zero disk footprint: no file is ever written to /tmp or the target filesystem.
 *
 * @param params In-memory execution parameters (payload data, argv, envp, timeout)
 * @param arena Pointer to memory arena to allocate output buffers from (must not be NULL)
 * @param result Pointer to result structure to populate
 * @return true if execution was invoked and completed normally, false on error/timeout.
 */
bool executor_run_memfd(const executor_memfd_params_t *params, memory_arena_t *arena, executor_result_t *result);

#endif // RUNNER_EXECUTOR_H
