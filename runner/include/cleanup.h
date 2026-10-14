#ifndef RUNNER_CLEANUP_H
#define RUNNER_CLEANUP_H

#include "arena.h"
#include <stddef.h>
#include <sys/types.h>

void secure_wipe(void *v, size_t n);
void runner_set_child_pid(pid_t pid);
void runner_register_arena(memory_arena_t *arena);
void runner_emergency_cleanup(int sig);
void runner_abort_emergency(void);
void runner_setup_watchdog(unsigned int timeout_seconds);
int runner_cleanup_verify_residual(void);

#endif // RUNNER_CLEANUP_H
