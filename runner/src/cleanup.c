#define _POSIX_C_SOURCE 200809L
#include "cleanup.h"
#include <stdint.h>
#include <unistd.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <string.h>

static volatile pid_t g_tracked_child_pid = 0;
static memory_arena_t *g_tracked_arena = NULL;

void secure_wipe(void *v, size_t n) {
    if (!v || n == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)v;
    while (n--) {
        *p++ = 0;
    }
}

void runner_set_child_pid(pid_t pid) {
    g_tracked_child_pid = pid;
}

void runner_register_arena(memory_arena_t *arena) {
    g_tracked_arena = arena;
}

void runner_emergency_cleanup(int sig) {
    // 1. Terminate running child process to guarantee zero residual processes
    if (g_tracked_child_pid > 0) {
        kill(g_tracked_child_pid, SIGKILL);
        waitpid(g_tracked_child_pid, NULL, WNOHANG);
        g_tracked_child_pid = 0;
    }

    // 2. Wipe memory arena if registered to erase any sensitive data
    if (g_tracked_arena) {
        arena_destroy_and_wipe(g_tracked_arena);
        g_tracked_arena = NULL;
    }

    // 3. Immediate exit
    _exit(128 + sig);
}

void runner_abort_emergency(void) {
    if (g_tracked_child_pid > 0) {
        kill(g_tracked_child_pid, SIGKILL);
        waitpid(g_tracked_child_pid, NULL, WNOHANG);
        g_tracked_child_pid = 0;
    }
    if (g_tracked_arena) {
        arena_destroy_and_wipe(g_tracked_arena);
        g_tracked_arena = NULL;
    }
    _exit(0);
}

void runner_setup_watchdog(unsigned int timeout_seconds) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = runner_emergency_cleanup;
    sigemptyset(&sa.sa_mask);

    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);

    if (timeout_seconds > 0) {
        alarm(timeout_seconds);
    }
}
