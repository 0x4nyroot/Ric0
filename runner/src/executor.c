#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE
#include "executor.h"
#include "cleanup.h"
#include "hal/rico_hal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

extern char **environ;

/**
 * executor_drain_and_reap:
 * Geriye dönük uyumluluk ve düşük seviyeli boru boşaltma yardımcısı.
 */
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
    size_t stdout_len = 0;
    size_t stderr_len = 0;

    while (open_pipes > 0) {
        uint64_t elapsed = rico_hal_get_monotonic_ms() - start_ms;
        if (elapsed >= timeout_ms) {
            timed_out = true;
            break;
        }

        int remaining_ms = (int)(timeout_ms - elapsed);
        if (remaining_ms < 1) remaining_ms = 1;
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

        int status;
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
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

    return true;
}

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
    result->execution_failed = hal_res.execution_failed || (ret != 0);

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

#if defined(__linux__)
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

    char proc_path[64];
    snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", memfd);

    rico_hal_process_params_t hal_params;
    memset(&hal_params, 0, sizeof(hal_params));
    hal_params.executable = proc_path;
    hal_params.argv = params->argv;
    hal_params.envp = params->envp;
    hal_params.timeout_seconds = params->timeout_seconds > 0 ? params->timeout_seconds : EXECUTOR_DEFAULT_TIMEOUT;
    hal_params.max_output_bytes = max_out;

    rico_hal_process_result_t hal_res;
    memset(&hal_res, 0, sizeof(hal_res));

    int ret = rico_hal_process_spawn_sandboxed(&hal_params, &hal_res);

    close(memfd);

    result->exit_code = hal_res.exit_code;
    result->term_signal = hal_res.term_signal;
    result->timed_out = hal_res.timed_out;
    result->execution_failed = hal_res.execution_failed || (ret != 0);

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
    snprintf(result->error_message, sizeof(result->error_message), "memfd execution only supported on Linux");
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
    if (!payload || payload_len == 0 || !arena || !result) {
        if (result) {
            memset(result, 0, sizeof(*result));
            result->execution_failed = true;
            snprintf(result->error_message, sizeof(result->error_message), "Invalid payload execution arguments");
        }
        return false;
    }

    char *argv[] = {"rico_payload", NULL};
    executor_memfd_params_t mparams = {
        .name = "rico_task",
        .payload_data = payload,
        .payload_len = payload_len,
        .argv = argv,
        .envp = NULL,
        .timeout_seconds = timeout_sec,
        .max_output_bytes = EXECUTOR_MAX_OUTPUT_BYTES
    };

    return executor_run_memfd(&mparams, arena, result);
}
