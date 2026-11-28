#define _DEFAULT_SOURCE
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "cleanup.h"
#include "hal/rico_hal.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <signal.h>

#if defined(RICO_WIN32_SHIM_TEST)
#include "hal/win32_compat_shim.h"
#elif defined(_WIN32)
#include <windows.h>
#include <io.h>
#include <process.h>
#define unlink _unlink
#define rmdir  _rmdir
#else
#include <unistd.h>
#include <sys/wait.h>
#include <dirent.h>
#include <time.h>
#endif

static volatile pid_t g_tracked_child_pid = 0;
static memory_arena_t *g_tracked_arena = NULL;

void secure_wipe(void *v, size_t n) {
    if (!v || n == 0) return;
    rico_hal_secure_zero(v, n);
}

void runner_set_child_pid(pid_t pid) {
    g_tracked_child_pid = pid;
}

void runner_register_arena(memory_arena_t *arena) {
    g_tracked_arena = arena;
}

void runner_terminate_tracked_child(void) {
#if defined(__linux__) || !defined(_WIN32)
    if (g_tracked_child_pid > 0) {
        pid_t pid = g_tracked_child_pid;
        kill(pid, SIGKILL);
        int status = 0;
        // Bounded wait loop to guarantee child process terminates and is reaped cleanly
        for (int i = 0; i < 50; i++) {
            pid_t wr = waitpid(pid, &status, WNOHANG);
            if (wr == pid || wr == -1) {
                break;
            }
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 2000000 }; // 2ms
            nanosleep(&ts, NULL);
        }
        g_tracked_child_pid = 0;
    }
#endif
    rico_hal_process_terminate_active();
}

void runner_emergency_cleanup(int sig) {
    // 1. Terminate running child process / job object to guarantee zero residual processes
    runner_terminate_tracked_child();

    // 2. Wipe memory arena if registered to erase any sensitive data
    if (g_tracked_arena && g_tracked_arena->buffer) {
        secure_wipe(g_tracked_arena->buffer, g_tracked_arena->capacity);
        g_tracked_arena = NULL;
    }

    // 3. Immediate exit
#if defined(_WIN32)
    ExitProcess(128 + sig);
#else
    _exit(128 + sig);
#endif
}

void runner_abort_emergency(void) {
    runner_terminate_tracked_child();
    if (g_tracked_arena) {
        arena_destroy_and_wipe(g_tracked_arena);
        g_tracked_arena = NULL;
    }
#if defined(_WIN32)
    ExitProcess(0);
#else
    _exit(0);
#endif
}

void runner_abort_with_code(int code) {
    runner_terminate_tracked_child();
    if (g_tracked_arena) {
        arena_destroy_and_wipe(g_tracked_arena);
        g_tracked_arena = NULL;
    }
#if defined(_WIN32)
    ExitProcess((UINT)code);
#else
    _exit(code);
#endif
}

void runner_setup_watchdog(unsigned int timeout_seconds) {
#if defined(_WIN32)
    (void)timeout_seconds;
    rico_hal_setup_emergency_handlers(runner_abort_emergency);
#else
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = runner_emergency_cleanup;
    sigemptyset(&sa.sa_mask);

    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);

    rico_hal_setup_emergency_handlers(runner_abort_emergency);

    if (timeout_seconds > 0) {
        alarm(timeout_seconds);
    }
#endif
}

#if (defined(__linux__) || !defined(_WIN32)) && !defined(RICO_WIN32_SHIM_TEST)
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
#else
static void cleanup_scan_dir_prefix_win(const wchar_t *dir_path, const wchar_t *prefix) {
    if (!dir_path || !prefix) return;
    size_t dlen = wcslen(dir_path);
    bool has_slash = (dlen > 0 && (dir_path[dlen - 1] == L'\\' || dir_path[dlen - 1] == L'/'));

    wchar_t search_pattern[MAX_PATH];
    swprintf(search_pattern, MAX_PATH, has_slash ? L"%ls%ls*" : L"%ls\\%ls*", dir_path, prefix);

    WIN32_FIND_DATAW fd;
    HANDLE h_find = FindFirstFileW(search_pattern, &fd);
    if (h_find == INVALID_HANDLE_VALUE) return;

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        wchar_t filepath[MAX_PATH];
        swprintf(filepath, MAX_PATH, has_slash ? L"%ls%ls" : L"%ls\\%ls", dir_path, fd.cFileName);

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            RemoveDirectoryW(filepath);
        } else {
            HANDLE h_f = CreateFileW(filepath, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (h_f != INVALID_HANDLE_VALUE) {
                uint8_t zero_buf[4096] = {0};
                DWORD to_write = (fd.nFileSizeLow > sizeof(zero_buf)) ? (DWORD)sizeof(zero_buf) : fd.nFileSizeLow;
                DWORD w = 0;
                WriteFile(h_f, zero_buf, to_write, &w, NULL);
                FlushFileBuffers(h_f);
                CloseHandle(h_f);
            }
            DeleteFileW(filepath);
        }
    } while (FindNextFileW(h_find, &fd));

    FindClose(h_find);
}
#endif

int runner_cleanup_verify_residual(void) {
    int residual_errors = 0;
#if !defined(_WIN32) && !defined(RICO_WIN32_SHIM_TEST)
    pid_t target_pid = g_tracked_child_pid;
#endif

    // 1. Terminate tracked child process if alive and reap all children
    runner_terminate_tracked_child();

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    if (g_tracked_child_pid != 0) {
        HANDLE h_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)g_tracked_child_pid);
        if (h_proc != NULL) {
            DWORD exit_code = 0;
            if (GetExitCodeProcess(h_proc, &exit_code) && exit_code == STILL_ACTIVE) {
                TerminateProcess(h_proc, 1);
                residual_errors++;
            }
            CloseHandle(h_proc);
        }
        g_tracked_child_pid = 0;
    }

    /* Scan Windows temporary directory for ephemeral residue */
    wchar_t temp_dir[MAX_PATH];
    if (GetTempPathW(MAX_PATH, temp_dir) > 0) {
        size_t len = wcslen(temp_dir);
        if (len > 0 && (temp_dir[len - 1] == L'\\' || temp_dir[len - 1] == L'/')) {
            temp_dir[len - 1] = L'\0';
        }
        cleanup_scan_dir_prefix_win(temp_dir, L"rric00_");
        cleanup_scan_dir_prefix_win(temp_dir, L"rico_");
        cleanup_scan_dir_prefix_win(temp_dir, L"rico_exec_");
    }
#else
    // Reap all terminated child processes to prevent zombies
    while (waitpid(-1, NULL, WNOHANG) > 0) {}

    // Verify tracked child is dead
    if (target_pid > 0 && kill(target_pid, 0) == 0) {
        residual_errors++;
    }

    // 2. Scan and remove temporary residue in /dev/shm and /tmp
    cleanup_scan_dir_prefix("/dev/shm", "rric00_");
    cleanup_scan_dir_prefix("/dev/shm", "rico_");
    cleanup_scan_dir_prefix("/tmp", "rric00_");
    cleanup_scan_dir_prefix("/tmp", "rico_");
#endif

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
