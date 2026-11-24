#ifndef RUNNER_CLEANUP_H
#define RUNNER_CLEANUP_H

#include "arena.h"
#include <stddef.h>
#include <sys/types.h>

#if defined(_MSC_VER) && !defined(RICO_PID_T_DEFINED)
#define RICO_PID_T_DEFINED
typedef int pid_t;
#endif

void secure_wipe(void *v, size_t n);
void runner_set_child_pid(pid_t pid);
void runner_terminate_tracked_child(void);
void runner_register_arena(memory_arena_t *arena);
void runner_emergency_cleanup(int sig);
void runner_abort_emergency(void);
void runner_abort_with_code(int code);
void runner_setup_watchdog(unsigned int timeout_seconds);
int runner_cleanup_verify_residual(void);

/**
 * Formats structured cleanup report JSON into out_buf.
 * Compliant with both Go CleanupAckPayload and Phase 4 spec.
 * Returns bytes written, or -1 on error.
 */
int runner_cleanup_format_report(const char *task_id,
                                 int success,
                                 int residual_zero,
                                 uint64_t duration_ms,
                                 const char *error_message,
                                 char *out_buf,
                                 size_t out_max);

#endif // RUNNER_CLEANUP_H
