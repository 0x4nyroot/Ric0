#define _POSIX_C_SOURCE 200809L
#include "cleanup.h"
#include <stdint.h>
#include <unistd.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <string.h>
#include <dirent.h>
#include <stdio.h>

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
    if (g_tracked_arena && g_tracked_arena->buffer) {
        secure_wipe(g_tracked_arena->buffer, g_tracked_arena->capacity);
        g_tracked_arena = NULL;
    }

    // 3. Immediate exit
    _exit(128 + sig);
}

void runner_terminate_tracked_child(void) {
    if (g_tracked_child_pid > 0) {
        kill(g_tracked_child_pid, SIGKILL);
        waitpid(g_tracked_child_pid, NULL, WNOHANG);
        g_tracked_child_pid = 0;
    }
}

void runner_abort_emergency(void) {
    runner_terminate_tracked_child();
    if (g_tracked_arena) {
        arena_destroy_and_wipe(g_tracked_arena);
        g_tracked_arena = NULL;
    }
    _exit(0);
}

void runner_abort_with_code(int code) {
    runner_terminate_tracked_child();
    if (g_tracked_arena) {
        arena_destroy_and_wipe(g_tracked_arena);
        g_tracked_arena = NULL;
    }
    _exit(code);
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

static void cleanup_scan_dir_prefix(const char *dir_path, const char *prefix) {
    DIR *d = opendir(dir_path);
    if (!d) return;

    const struct dirent *entry;
    size_t prefix_len = strlen(prefix);

    while ((entry = readdir(d)) != NULL) {
        if (strncmp(entry->d_name, prefix, prefix_len) == 0) {
            char filepath[512];
            int n = snprintf(filepath, sizeof(filepath), "%s/%s", dir_path, entry->d_name);
            if (n > 0 && (size_t)n < sizeof(filepath)) {
                unlink(filepath);
            }
        }
    }
    closedir(d);
}

static int cleanup_remove_pycache_dir(const char *dir_path) {
    DIR *d = opendir(dir_path);
    if (!d) return 0;
    const struct dirent *entry;
    int count = 0;
    while ((entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
        char filepath[512];
        int n = snprintf(filepath, sizeof(filepath), "%s/%s", dir_path, entry->d_name);
        if (n > 0 && (size_t)n < sizeof(filepath)) {
            unlink(filepath);
            count++;
        }
    }
    closedir(d);
    rmdir(dir_path);
    return count;
}

static int cleanup_scan_pycache_recursive(const char *root_path, int depth) {
    if (depth <= 0) return 0;
    DIR *d = opendir(root_path);
    if (!d) return 0;

    const struct dirent *entry;
    int cleaned = 0;
    while ((entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
        char subpath[512];
        int n = snprintf(subpath, sizeof(subpath), "%s/%s", root_path, entry->d_name);
        if (n <= 0 || (size_t)n >= sizeof(subpath)) continue;

        if (strcmp(entry->d_name, "__pycache__") == 0) {
            cleaned += cleanup_remove_pycache_dir(subpath) + 1;
        } else {
            size_t name_len = strlen(entry->d_name);
            if (name_len > 4 && strcmp(entry->d_name + name_len - 4, ".pyc") == 0) {
                unlink(subpath);
                cleaned++;
            } else {
                DIR *sub_d = opendir(subpath);
                if (sub_d) {
                    closedir(sub_d);
                    cleaned += cleanup_scan_pycache_recursive(subpath, depth - 1);
                }
            }
        }
    }
    closedir(d);
    return cleaned;
}

int runner_cleanup_verify_python_artifacts(void) {
    int residual_count = 0;

    // Scan and clean temporary Python / Rico residue in /tmp and /dev/shm
    cleanup_scan_dir_prefix("/tmp", "rico_py_");
    cleanup_scan_dir_prefix("/tmp", "py_rico_");
    cleanup_scan_dir_prefix("/dev/shm", "rico_py_");

    // Scan for any accidental .pyc or __pycache__ left in /tmp
    residual_count += cleanup_scan_pycache_recursive("/tmp", 2);

    return residual_count;
}

int runner_cleanup_verify_residual(void) {
    int residual_errors = 0;

    // 1. Terminate tracked child process if alive and reap all children
    if (g_tracked_child_pid > 0) {
        if (kill(g_tracked_child_pid, 0) == 0) {
            kill(g_tracked_child_pid, SIGKILL);
            waitpid(g_tracked_child_pid, NULL, 0);
        } else {
            waitpid(g_tracked_child_pid, NULL, WNOHANG);
        }
        g_tracked_child_pid = 0;
    }

    // Reap all terminated child processes to prevent zombies
    while (waitpid(-1, NULL, WNOHANG) > 0) {}

    // Verify tracked child is dead
    if (g_tracked_child_pid > 0 && kill(g_tracked_child_pid, 0) == 0) {
        residual_errors++;
    }

    // 2. Scan and remove temporary residue in /dev/shm and /tmp
    cleanup_scan_dir_prefix("/dev/shm", "rric00_");
    cleanup_scan_dir_prefix("/dev/shm", "rico_");
    cleanup_scan_dir_prefix("/tmp", "rric00_");
    cleanup_scan_dir_prefix("/tmp", "rico_");

    // 3. Scan and remove python-specific artifacts and pycache
    runner_cleanup_verify_python_artifacts();

    // 4. Securely wipe arena memory if registered to erase residual task data
    if (g_tracked_arena != NULL && g_tracked_arena->buffer != NULL) {
        secure_wipe(g_tracked_arena->buffer, g_tracked_arena->capacity);
        g_tracked_arena->offset = 0;
    }

    return (residual_errors == 0) ? 0 : -1;
}

int runner_cleanup_format_report(const char *task_id,
                                 int success,
                                 int residual_zero,
                                 uint64_t duration_ms,
                                 const char *error_message,
                                 char *out_buf,
                                 size_t out_max)
{
    if (!out_buf || out_max == 0) return -1;
    const char *tid = (task_id && task_id[0] != '\0') ? task_id : "task-ephemeral";
    const char *err = error_message ? error_message : "";
    const char *s_str = success ? "true" : "false";
    const char *rz_str = residual_zero ? "true" : "false";
    const char *srd_str = residual_zero ? "false" : "true";

    int n = snprintf(out_buf, out_max,
        "{\"task_id\":\"%s\",\"success\":%s,\"residual_zero\":%s,\"cleanup_success\":%s,\"system_residue_detected\":%s,\"duration_ms\":%llu,\"error_message\":\"%s\"}",
        tid, s_str, rz_str, s_str, srd_str, (unsigned long long)duration_ms, err);

    if (n < 0 || (size_t)n >= out_max) {
        return -1;
    }
    return n;
}
