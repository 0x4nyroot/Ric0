#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE
#include "executor.h"
#include "cleanup.h"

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

#ifdef __linux__
#include <sys/prctl.h>
#endif

extern char **environ;

bool executor_run(const executor_params_t *params, memory_arena_t *arena, executor_result_t *result) {
    if (!result) return false;
    memset(result, 0, sizeof(*result));
    result->exit_code = -1;

    if (!params || !params->executable || !params->argv || !arena) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message), "Invalid null parameters passed to executor_run");
        return false;
    }

    // Fail-Closed: Check if binary exists and has execute permission
    if (access(params->executable, X_OK) != 0) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Binary '%s' is not accessible or not executable (errno: %d - %s)",
                 params->executable, errno, strerror(errno));
        return false;
    }

    size_t max_out = (params->max_output_bytes > 0) ? params->max_output_bytes : EXECUTOR_MAX_OUTPUT_BYTES;

    // Allocate output buffers directly from the memory arena (zero disk footprint)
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
    size_t stdout_len = 0;
    size_t stderr_len = 0;

    int stdout_pipe[2] = {-1, -1};
    int stderr_pipe[2] = {-1, -1};

    if (pipe(stdout_pipe) != 0) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Failed to create stdout pipe (errno: %d)", errno);
        return false;
    }

    if (pipe(stderr_pipe) != 0) {
        close(stdout_pipe[0]);
        close(stdout_pipe[1]);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Failed to create stderr pipe (errno: %d)", errno);
        return false;
    }

    // Set non-blocking on read ends of both pipes
    int flags = fcntl(stdout_pipe[0], F_GETFL, 0);
    if (flags >= 0) {
        fcntl(stdout_pipe[0], F_SETFL, flags | O_NONBLOCK);
    }
    flags = fcntl(stderr_pipe[0], F_GETFL, 0);
    if (flags >= 0) {
        fcntl(stderr_pipe[0], F_SETFL, flags | O_NONBLOCK);
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(stdout_pipe[0]);
        close(stdout_pipe[1]);
        close(stderr_pipe[0]);
        close(stderr_pipe[1]);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "fork() failed (errno: %d - %s)", errno, strerror(errno));
        return false;
    }

    if (pid == 0) {
        // Child Process
        close(stdout_pipe[0]);
        close(stderr_pipe[0]);

        if (dup2(stdout_pipe[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        close(stdout_pipe[1]);

        if (dup2(stderr_pipe[1], STDERR_FILENO) < 0) {
            _exit(127);
        }
        close(stderr_pipe[1]);

#ifdef __linux__
        // Guarantee child process dies if runner unexpectedly dies
        prctl(PR_SET_PDEATHSIG, SIGKILL);
#endif

        char *const *envp = params->envp ? params->envp : environ;
        execve(params->executable, params->argv, envp);

        // If execve returns, execution failed
        _exit(127);
    }

    // Parent Process
    close(stdout_pipe[1]);
    stdout_pipe[1] = -1;
    close(stderr_pipe[1]);
    stderr_pipe[1] = -1;

    runner_set_child_pid(pid);

    uint32_t timeout_sec = params->timeout_seconds > 0 ? params->timeout_seconds : EXECUTOR_DEFAULT_TIMEOUT;

    struct timespec start_ts, now_ts;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);

    struct pollfd fds[2];
    fds[0].fd = stdout_pipe[0];
    fds[0].events = POLLIN | POLLHUP | POLLERR;
    fds[1].fd = stderr_pipe[0];
    fds[1].events = POLLIN | POLLHUP | POLLERR;

    int open_pipes = 2;
    bool timed_out = false;

    while (open_pipes > 0) {
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        double elapsed = (double)(now_ts.tv_sec - start_ts.tv_sec) +
                         (double)(now_ts.tv_nsec - start_ts.tv_nsec) / 1e9;
        if (elapsed >= (double)timeout_sec) {
            timed_out = true;
            break;
        }

        int remaining_ms = (int)(((double)timeout_sec - elapsed) * 1000.0);
        if (remaining_ms < 1) remaining_ms = 1;

        int poll_res = poll(fds, 2, remaining_ms);
        if (poll_res < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (poll_res == 0) {
            timed_out = true;
            break;
        }

        // Drain stdout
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
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                close(fds[0].fd);
                fds[0].fd = -1;
                open_pipes--;
            }
        }

        // Drain stderr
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
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                close(fds[1].fd);
                fds[1].fd = -1;
                open_pipes--;
            }
        }
    }

    if (fds[0].fd >= 0) {
        close(fds[0].fd);
        fds[0].fd = -1;
    }
    if (fds[1].fd >= 0) {
        close(fds[1].fd);
        fds[1].fd = -1;
    }

    result->stdout_buf[stdout_len] = '\0';
    result->stdout_len = stdout_len;
    result->stderr_buf[stderr_len] = '\0';
    result->stderr_len = stderr_len;

    if (timed_out) {
        result->timed_out = true;
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Execution timed out after %u seconds", timeout_sec);

        // Terminate child immediately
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
                     "Child process returned exit code 127 (execve failed)");
            return false;
        }
    } else if (WIFSIGNALED(status)) {
        result->term_signal = WTERMSIG(status);
    }

    return true;
}
