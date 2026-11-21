#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE
#include "executor.h"
#include "cleanup.h"
#include "hal/rico_hal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(RICO_WIN32_SHIM_TEST)
#include "hal/win32_compat_shim.h"
#elif defined(__linux__) || !defined(_WIN32)
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <sys/wait.h>
#include <sys/mman.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#else
#include <windows.h>
#include <io.h>
#endif

#if !defined(_WIN32)
/* unistd.h provides environ in POSIX */
#endif

/**
 * executor_drain_and_reap:
 * Geriye dönük uyumluluk ve düşük seviyeli boru boşaltma yardımcısı.
 */
#if defined(__linux__) || !defined(_WIN32)
bool executor_drain_and_reap(pid_t pid, int stdout_pipe[2], int stderr_pipe[2],
                            uint32_t timeout_sec, size_t max_out,
                            executor_result_t *result) {
    close(stdout_pipe[1]);
    stdout_pipe[1] = -1;
    close(stderr_pipe[1]);
    stderr_pipe[1] = -1;

    runner_set_child_pid(pid);

    uint64_t start_ms = rico_hal_get_monotonic_ms();
    uint64_t timeout_ms = (uint64_t)timeout_sec * 1000ULL;

    struct pollfd fds[2];
    fds[0].fd = stdout_pipe[0];
    fds[0].events = POLLIN | POLLHUP | POLLERR;
    fds[1].fd = stderr_pipe[0];
    fds[1].events = POLLIN | POLLHUP | POLLERR;

    int open_pipes = 2;
    bool timed_out = false;
    bool reaped = false;
    size_t stdout_len = 0;
    size_t stderr_len = 0;

    while (open_pipes > 0) {
        uint64_t elapsed = rico_hal_get_monotonic_ms() - start_ms;
        if (elapsed >= timeout_ms) {
            timed_out = true;
            break;
        }

        int remaining_ms = (int)(timeout_ms - elapsed);
        if (remaining_ms > 50) remaining_ms = 50;

        int poll_res = poll(fds, 2, remaining_ms);
        if (poll_res < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (poll_res == 0) {
            if (rico_hal_get_monotonic_ms() - start_ms >= timeout_ms) {
                timed_out = true;
                break;
            }
        }

        if (fds[0].fd >= 0 && (fds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            char chunk[1024];
            ssize_t n = read(fds[0].fd, chunk, sizeof(chunk));
            if (n > 0) {
                size_t avail = (max_out > stdout_len) ? (max_out - stdout_len) : 0;
                size_t to_copy = ((size_t)n < avail) ? (size_t)n : avail;
                if (to_copy > 0) {
                    memcpy(result->stdout_buf + stdout_len, chunk, to_copy);
                    stdout_len += to_copy;
                }
            } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                close(fds[0].fd);
                fds[0].fd = -1;
                open_pipes--;
            }
        }

        if (fds[1].fd >= 0 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            char chunk[1024];
            ssize_t n = read(fds[1].fd, chunk, sizeof(chunk));
            if (n > 0) {
                size_t avail = (max_out > stderr_len) ? (max_out - stderr_len) : 0;
                size_t to_copy = ((size_t)n < avail) ? (size_t)n : avail;
                if (to_copy > 0) {
                    memcpy(result->stderr_buf + stderr_len, chunk, to_copy);
                    stderr_len += to_copy;
                }
            } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                close(fds[1].fd);
                fds[1].fd = -1;
                open_pipes--;
            }
        }

        int status = 0;
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(status)) {
                result->exit_code = WEXITSTATUS(status);
            } else if (WIFSIGNALED(status)) {
                result->term_signal = WTERMSIG(status);
            }
            reaped = true;
            break;
        }
    }

    if (fds[0].fd >= 0) close(fds[0].fd);
    if (fds[1].fd >= 0) close(fds[1].fd);

    result->stdout_buf[stdout_len] = '\0';
    result->stdout_len = stdout_len;
    result->stderr_buf[stderr_len] = '\0';
    result->stderr_len = stderr_len;

    if (timed_out) {
        result->timed_out = true;
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Execution timed out after %u seconds", timeout_sec);

        kill(pid, SIGKILL);
        int status = 0;
        waitpid(pid, &status, 0);
        runner_set_child_pid(0);
        return false;
    }

    if (!reaped) {
        int status = 0;
        waitpid(pid, &status, 0);
        runner_set_child_pid(0);

        if (WIFEXITED(status)) {
            result->exit_code = WEXITSTATUS(status);
            if (result->exit_code == 127) {
                result->execution_failed = true;
                snprintf(result->error_message, sizeof(result->error_message),
                         "Child process returned exit code 127 (execution failed)");
                return false;
            }
        } else if (WIFSIGNALED(status)) {
            result->term_signal = WTERMSIG(status);
        }
    } else {
        runner_set_child_pid(0);
        if (result->exit_code == 127) {
            result->execution_failed = true;
            snprintf(result->error_message, sizeof(result->error_message),
                     "Child process returned exit code 127 (execution failed)");
            return false;
        }
    }

    return true;
}
#else
bool executor_drain_and_reap(pid_t pid, int stdout_pipe[2], int stderr_pipe[2],
                            uint32_t timeout_sec, size_t max_out,
                            executor_result_t *result) {
    (void)pid; (void)stdout_pipe; (void)stderr_pipe; (void)timeout_sec; (void)max_out;
    if (result) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message), "executor_drain_and_reap not supported on Windows");
    }
    return false;
}
#endif

/**
 * executor_run:
 * HAL süreç motoru (rico_hal_process_spawn_sandboxed) üzerinden alt süreci çalıştırır.
 */
bool executor_run(const executor_params_t *params, memory_arena_t *arena, executor_result_t *result) {
    if (!result) return false;
    memset(result, 0, sizeof(*result));
    result->exit_code = -1;

    if (!params || !params->executable || !params->argv || !arena) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message), "Invalid null parameters passed to executor_run");
        return false;
    }

#if defined(__linux__) || !defined(_WIN32)
    if (access(params->executable, X_OK) != 0) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Binary '%s' is not accessible or not executable (errno: %d - %s)",
                 params->executable, errno, strerror(errno));
        return false;
    }
#endif

    size_t max_out = (params->max_output_bytes > 0) ? params->max_output_bytes : EXECUTOR_MAX_OUTPUT_BYTES;

    result->stdout_buf = (char *)arena_alloc(arena, max_out + 1);
    result->stderr_buf = (char *)arena_alloc(arena, max_out + 1);
    if (!result->stdout_buf || !result->stderr_buf) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Arena capacity exceeded when allocating output buffers");
        return false;
    }

    result->stdout_buf[0] = '\0';
    result->stderr_buf[0] = '\0';

    rico_hal_process_params_t hal_params;
    memset(&hal_params, 0, sizeof(hal_params));
    hal_params.executable = params->executable;
    hal_params.argv = params->argv;
    hal_params.envp = params->envp;
    hal_params.timeout_seconds = params->timeout_seconds > 0 ? params->timeout_seconds : EXECUTOR_DEFAULT_TIMEOUT;
    hal_params.max_output_bytes = max_out;

    rico_hal_process_result_t hal_res;
    memset(&hal_res, 0, sizeof(hal_res));

    int ret = rico_hal_process_spawn_sandboxed(&hal_params, &hal_res);

    result->exit_code = hal_res.exit_code;
    result->term_signal = hal_res.term_signal;
    result->timed_out = hal_res.timed_out;
    result->execution_failed = hal_res.execution_failed || (ret != 0) || hal_res.timed_out;

    if (hal_res.error_message[0] != '\0') {
        strncpy(result->error_message, hal_res.error_message, sizeof(result->error_message) - 1);
        result->error_message[sizeof(result->error_message) - 1] = '\0';
    }

    if (hal_res.stdout_buf) {
        size_t copy_len = (hal_res.stdout_len < max_out) ? hal_res.stdout_len : max_out;
        memcpy(result->stdout_buf, hal_res.stdout_buf, copy_len);
        result->stdout_buf[copy_len] = '\0';
        result->stdout_len = copy_len;
        free(hal_res.stdout_buf);
    }

    if (hal_res.stderr_buf) {
        size_t copy_len = (hal_res.stderr_len < max_out) ? hal_res.stderr_len : max_out;
        memcpy(result->stderr_buf, hal_res.stderr_buf, copy_len);
        result->stderr_buf[copy_len] = '\0';
        result->stderr_len = copy_len;
        free(hal_res.stderr_buf);
    }

    if (result->timed_out || result->execution_failed) {
        return false;
    }

    return true;
}

/**
 * executor_run_memfd:
 * Script veya ikili yükü Linux memfd_create() ile tamamen RAM üzerinde çalıştırır.
 */
bool executor_run_memfd(const executor_memfd_params_t *params, memory_arena_t *arena, executor_result_t *result) {
    if (!result) return false;
    memset(result, 0, sizeof(*result));
    result->exit_code = -1;

    if (!params || !params->payload_data || params->payload_len == 0 || !params->argv || !arena) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message), "Invalid null parameters passed to executor_run_memfd");
        return false;
    }

    size_t max_out = (params->max_output_bytes > 0) ? params->max_output_bytes : EXECUTOR_MAX_OUTPUT_BYTES;
    result->stdout_buf = (char *)arena_alloc(arena, max_out + 1);
    result->stderr_buf = (char *)arena_alloc(arena, max_out + 1);
    if (!result->stdout_buf || !result->stderr_buf) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Arena capacity exceeded when allocating output buffers");
        return false;
    }

    result->stdout_buf[0] = '\0';
    result->stderr_buf[0] = '\0';

#if defined(__linux__) && !defined(RICO_WIN32_SHIM_TEST)
    const char *fd_name = params->name ? params->name : "rico_memfd";
    int memfd = memfd_create(fd_name, 0);
    if (memfd < 0) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "memfd_create failed: errno %d (%s)", errno, strerror(errno));
        return false;
    }

    size_t total_written = 0;
    while (total_written < params->payload_len) {
        ssize_t n = write(memfd, params->payload_data + total_written, params->payload_len - total_written);
        if (n < 0) {
            close(memfd);
            result->execution_failed = true;
            snprintf(result->error_message, sizeof(result->error_message),
                     "Failed to write payload to memfd: errno %d (%s)", errno, strerror(errno));
            return false;
        }
        total_written += (size_t)n;
    }

    if (lseek(memfd, 0, SEEK_SET) < 0) {
        close(memfd);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Failed to rewind memfd offset: errno %d (%s)", errno, strerror(errno));
        return false;
    }

    int stdout_pipe[2] = {-1, -1};
    int stderr_pipe[2] = {-1, -1};

    if (pipe(stdout_pipe) != 0) {
        close(memfd);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message), "Failed to create stdout pipe");
        return false;
    }

    if (pipe(stderr_pipe) != 0) {
        close(memfd);
        close(stdout_pipe[0]); close(stdout_pipe[1]);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message), "Failed to create stderr pipe");
        return false;
    }

    int flags = fcntl(stdout_pipe[0], F_GETFL, 0);
    if (flags >= 0) fcntl(stdout_pipe[0], F_SETFL, flags | O_NONBLOCK);
    flags = fcntl(stderr_pipe[0], F_GETFL, 0);
    if (flags >= 0) fcntl(stderr_pipe[0], F_SETFL, flags | O_NONBLOCK);

    pid_t pid = fork();
    if (pid < 0) {
        close(memfd);
        close(stdout_pipe[0]); close(stdout_pipe[1]);
        close(stderr_pipe[0]); close(stderr_pipe[1]);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message), "fork() failed");
        return false;
    }

    if (pid == 0) {
        close(stdout_pipe[0]);
        close(stderr_pipe[0]);

        if (dup2(stdout_pipe[1], STDOUT_FILENO) < 0) _exit(127);
        close(stdout_pipe[1]);

        if (dup2(stderr_pipe[1], STDERR_FILENO) < 0) _exit(127);
        close(stderr_pipe[1]);

#ifdef __linux__
        prctl(PR_SET_PDEATHSIG, SIGKILL);
#endif

        char *const *envp = params->envp ? params->envp : environ;

        fexecve(memfd, params->argv, envp);

        char procfd[64];
        snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", memfd);
        execve(procfd, params->argv, envp);

        _exit(127);
    }

    close(memfd);

    uint32_t timeout_sec = params->timeout_seconds > 0 ? params->timeout_seconds : EXECUTOR_DEFAULT_TIMEOUT;
    return executor_drain_and_reap(pid, stdout_pipe, stderr_pipe, timeout_sec, max_out, result);
#elif defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    /* Windows Ephemeral Payload Execution with Strict Zero-Residue Guarantee */
    WCHAR temp_dir[MAX_PATH];
    DWORD td_len = GetTempPathW(MAX_PATH, temp_dir);
    if (td_len == 0 || td_len >= MAX_PATH) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "GetTempPathW failed: Error %lu", (unsigned long)GetLastError());
        return false;
    }

    bool is_pe = (params->payload_len >= 2 && params->payload_data[0] == 'M' && params->payload_data[1] == 'Z');
    const wchar_t *ext = is_pe ? L".exe" : L".cmd";

    bool has_slash = (td_len > 0 && (temp_dir[td_len - 1] == L'\\' || temp_dir[td_len - 1] == L'/'));
    WCHAR temp_file[MAX_PATH];
    LARGE_INTEGER qpc;
    memset(&qpc, 0, sizeof(qpc));
    QueryPerformanceCounter(&qpc);
    swprintf(temp_file, MAX_PATH, has_slash ? L"%lsrico_exec_%llx_%lx%ls" : L"%ls\\rico_exec_%llx_%lx%ls",
             temp_dir, (unsigned long long)qpc.QuadPart, (unsigned long)GetCurrentProcessId(), ext);

    HANDLE h_file = CreateFileW(
        temp_file,
        GENERIC_WRITE | GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_TEMPORARY,
        NULL
    );

    if (h_file == INVALID_HANDLE_VALUE) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Failed to create ephemeral temp file (Error: %lu)", (unsigned long)GetLastError());
        return false;
    }

    DWORD written = 0;
    BOOL write_ok = WriteFile(h_file, params->payload_data, (DWORD)params->payload_len, &written, NULL);
    FlushFileBuffers(h_file);
    CloseHandle(h_file);

    if (!write_ok || written != params->payload_len) {
        DeleteFileW(temp_file);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Failed to write payload to ephemeral file");
        return false;
    }

    char temp_file_utf8[MAX_PATH * 3];
    WideCharToMultiByte(CP_UTF8, 0, temp_file, -1, temp_file_utf8, sizeof(temp_file_utf8), NULL, NULL);

    char cmdline_buf[MAX_PATH * 4];
    if (is_pe) {
        snprintf(cmdline_buf, sizeof(cmdline_buf), "\"%s\"", temp_file_utf8);
    } else {
        snprintf(cmdline_buf, sizeof(cmdline_buf), "cmd.exe /c \"%s\"", temp_file_utf8);
    }

    rico_hal_process_params_t hal_params;
    memset(&hal_params, 0, sizeof(hal_params));
    hal_params.executable = is_pe ? temp_file_utf8 : NULL;
    hal_params.command_line = cmdline_buf;
    hal_params.argv = NULL;
    hal_params.envp = params->envp;
    hal_params.timeout_seconds = params->timeout_seconds > 0 ? params->timeout_seconds : EXECUTOR_DEFAULT_TIMEOUT;
    hal_params.max_output_bytes = max_out;

    rico_hal_process_result_t hal_res;
    memset(&hal_res, 0, sizeof(hal_res));

    int ret = rico_hal_process_spawn_sandboxed(&hal_params, &hal_res);

    /* FORENSIC ZERO-RESIDUE WIPE: Overwrite file with zeroes before deleting */
    HANDLE h_wipe = CreateFileW(temp_file, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h_wipe != INVALID_HANDLE_VALUE) {
        uint8_t zero_buf[4096] = {0};
        size_t rem = params->payload_len;
        while (rem > 0) {
            DWORD to_write = (rem > sizeof(zero_buf)) ? (DWORD)sizeof(zero_buf) : (DWORD)rem;
            DWORD w = 0;
            if (!WriteFile(h_wipe, zero_buf, to_write, &w, NULL) || w == 0) break;
            rem -= w;
        }
        FlushFileBuffers(h_wipe);
        CloseHandle(h_wipe);
    }
    DeleteFileW(temp_file);

    result->exit_code = hal_res.exit_code;
    result->term_signal = hal_res.term_signal;
    result->timed_out = hal_res.timed_out;
    result->execution_failed = hal_res.execution_failed || (ret != 0) || hal_res.timed_out;

    if (hal_res.error_message[0] != '\0') {
        strncpy(result->error_message, hal_res.error_message, sizeof(result->error_message) - 1);
        result->error_message[sizeof(result->error_message) - 1] = '\0';
    }

    if (hal_res.stdout_buf) {
        size_t copy_len = (hal_res.stdout_len < max_out) ? hal_res.stdout_len : max_out;
        memcpy(result->stdout_buf, hal_res.stdout_buf, copy_len);
        result->stdout_buf[copy_len] = '\0';
        result->stdout_len = copy_len;
        free(hal_res.stdout_buf);
    }

    if (hal_res.stderr_buf) {
        size_t copy_len = (hal_res.stderr_len < max_out) ? hal_res.stderr_len : max_out;
        memcpy(result->stderr_buf, hal_res.stderr_buf, copy_len);
        result->stderr_buf[copy_len] = '\0';
        result->stderr_len = copy_len;
        free(hal_res.stderr_buf);
    }

    if (result->timed_out || result->execution_failed) {
        return false;
    }
    return true;
#else
    result->execution_failed = true;
    snprintf(result->error_message, sizeof(result->error_message), "memfd execution not supported on target OS");
    return false;
#endif
}

/**
 * executor_run_payload:
 * RAM üzerindeki script veya binary payload'ını çalıştırır.
 */
bool executor_run_payload(const uint8_t *payload, size_t payload_len,
                          uint32_t timeout_sec, memory_arena_t *arena,
                          executor_result_t *result) {
    if (!result) return false;
    memset(result, 0, sizeof(*result));
    result->exit_code = -1;

    if (!payload || payload_len == 0 || !arena) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Invalid null/empty payload or arena passed to executor_run_payload");
        return false;
    }

    const uint8_t *run_data = payload;
    size_t run_len = payload_len;

#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
    bool is_pe = (payload_len >= 2 && payload[0] == 'M' && payload[1] == 'Z');
    bool is_script = (payload[0] == '@' || payload[0] == '#');

    if (!is_pe && !is_script) {
        static const char ECHO_OFF[] = "@echo off\r\n";
        size_t pfx_len = sizeof(ECHO_OFF) - 1;
        size_t total_sz = pfx_len + payload_len + 3;
        uint8_t *wrapped = (uint8_t *)arena_alloc(arena, total_sz);
        if (!wrapped) {
            result->execution_failed = true;
            snprintf(result->error_message, sizeof(result->error_message),
                     "Arena capacity exceeded while wrapping payload");
            return false;
        }
        memcpy(wrapped, ECHO_OFF, pfx_len);
        memcpy(wrapped + pfx_len, payload, payload_len);
        wrapped[pfx_len + payload_len] = '\r';
        wrapped[pfx_len + payload_len + 1] = '\n';
        wrapped[pfx_len + payload_len + 2] = '\0';
        run_data = wrapped;
        run_len = pfx_len + payload_len + 2;
    }
#else
    bool is_elf = (payload_len >= 4 && payload[0] == 0x7F && payload[1] == 'E' && payload[2] == 'L' && payload[3] == 'F');
    bool is_script = (payload_len >= 2 && payload[0] == '#' && payload[1] == '!');

    if (!is_elf && !is_script) {
        static const char SHEBANG[] = "#!/bin/sh\n";
        size_t shebang_len = sizeof(SHEBANG) - 1;
        size_t total_sz = shebang_len + payload_len + 2;
        uint8_t *wrapped = (uint8_t *)arena_alloc(arena, total_sz);
        if (!wrapped) {
            result->execution_failed = true;
            snprintf(result->error_message, sizeof(result->error_message),
                     "Arena capacity exceeded while wrapping payload");
            return false;
        }
        memcpy(wrapped, SHEBANG, sizeof(SHEBANG) - 1);
        memcpy(wrapped + shebang_len, payload, payload_len);
        wrapped[shebang_len + payload_len] = '\n';
        wrapped[shebang_len + payload_len + 1] = '\0';
        run_data = wrapped;
        run_len = shebang_len + payload_len + 1;
    }
#endif

    char *argv[] = {"rico_task_exec", NULL};
    size_t rem = (arena->capacity > arena->offset) ? (arena->capacity - arena->offset) : 0;
    size_t max_out = (rem >= 2048) ? ((rem - 512) / 2) : 512;
    if (max_out > (size_t)256 * 1024) max_out = (size_t)256 * 1024;

    executor_memfd_params_t m_params = {
        .name = "rico_task_exec",
        .payload_data = run_data,
        .payload_len = run_len,
        .argv = argv,
        .envp = NULL,
        .timeout_seconds = timeout_sec,
        .max_output_bytes = max_out
    };

    return executor_run_memfd(&m_params, arena, result);
}
