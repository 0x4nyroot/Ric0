#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "executor_python.h"
#include "cleanup.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__) || !defined(_WIN32)
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/wait.h>

#ifdef __linux__
#include <sys/prctl.h>
#include <signal.h>
#endif
#else
#include <windows.h>
#include <io.h>
#define access _access
#ifndef X_OK
#define X_OK 0
#endif
#endif

#if !defined(_WIN32)
/* unistd.h provides environ in POSIX */
#endif

static const char *const STANDARD_PYTHON_PATHS[] = {
    "/usr/bin/python3",
    "/usr/local/bin/python3",
    "/bin/python3",
    NULL
};

int runner_detect_python3(char *path_out, size_t max_len) {
    if (!path_out || max_len == 0) {
        return ERR_PYTHON_INVALID_ARG;
    }

    /* 1. Probing hardened standard directories first */
    for (size_t i = 0; STANDARD_PYTHON_PATHS[i] != NULL; i++) {
        const char *candidate = STANDARD_PYTHON_PATHS[i];
        if (access(candidate, X_OK) == 0) {
            size_t clen = strlen(candidate);
            if (clen >= max_len) {
                return ERR_PYTHON_INVALID_ARG;
            }
            memcpy(path_out, candidate, clen + 1);
            return 0;
        }
    }

    /* 2. Probing PATH environment variable if standard paths fail */
    const char *env_path = getenv("PATH");
    if (env_path && env_path[0] != '\0') {
        char path_copy[2048];
        size_t env_len = strlen(env_path);
        if (env_len < sizeof(path_copy)) {
            memcpy(path_copy, env_path, env_len + 1);
            char *saveptr = NULL;
            const char *token = strtok_r(path_copy, ":", &saveptr);
            while (token != NULL) {
                if (token[0] != '\0') {
                    char candidate[1024];
                    int n = snprintf(candidate, sizeof(candidate), "%s/python3", token);
                    if (n > 0 && (size_t)n < sizeof(candidate) && access(candidate, X_OK) == 0) {
                        size_t clen = (size_t)n;
                        if (clen >= max_len) {
                            return ERR_PYTHON_INVALID_ARG;
                        }
                        memcpy(path_out, candidate, clen + 1);
                        return 0;
                    }
                }
                token = strtok_r(NULL, ":", &saveptr);
            }
        }
    }

    /* Fail-closed: No trusted python3 interpreter located */
    path_out[0] = '\0';
    return ERR_PYTHON_RUNTIME_MISSING;
}

int runner_build_python_argv(const char *python_path,
                             const char *script_arg,
                             const char *const *extra_args,
                             char **argv_out,
                             size_t max_argv)
{
    if (!python_path || !script_arg || !argv_out || max_argv < 5) {
        return ERR_PYTHON_INVALID_ARG;
    }

    size_t idx = 0;
    argv_out[idx++] = (char *)python_path;
    argv_out[idx++] = (char *)"-I"; /* Isolated mode: ignore PYTHON* and current directory */
    argv_out[idx++] = (char *)"-B"; /* Don't write .pyc bytecode files to disk */
    argv_out[idx++] = (char *)script_arg;

    if (extra_args != NULL) {
        for (size_t i = 0; extra_args[i] != NULL; i++) {
            if (idx + 1 >= max_argv) {
                return ERR_PYTHON_INVALID_ARG; /* Out of argv bounds */
            }
            argv_out[idx++] = (char *)extra_args[i];
        }
    }

    argv_out[idx] = NULL;
    return (int)idx;
}

int runner_execute_python_plugin(const uint8_t *code,
                                 size_t code_len,
                                 const char *stdin_params,
                                 uint32_t timeout_sec,
                                 memory_arena_t *arena,
                                 executor_result_t *result)
{
    if (!result) return ERR_PYTHON_INVALID_ARG;
    memset(result, 0, sizeof(*result));
    result->exit_code = -1;

    if (!code || code_len == 0 || !arena) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Invalid null arguments to runner_execute_python_plugin");
        return ERR_PYTHON_INVALID_ARG;
    }

    char python_path[512];
    int det = runner_detect_python3(python_path, sizeof(python_path));
    if (det != 0) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Python 3 runtime missing on host");
        return ERR_PYTHON_RUNTIME_MISSING;
    }

    /* 1. Allocate output buffers in memory arena (Zero-Disk Footprint) */
    size_t rem = (arena->capacity > arena->offset) ? (arena->capacity - arena->offset) : 0;
    size_t max_out = (rem >= 2048) ? ((rem - 512) / 2) : 512;
    if (max_out > EXECUTOR_MAX_OUTPUT_BYTES) {
        max_out = EXECUTOR_MAX_OUTPUT_BYTES;
    }

    result->stdout_buf = (char *)arena_alloc(arena, max_out + 1);
    result->stderr_buf = (char *)arena_alloc(arena, max_out + 1);
    if (!result->stdout_buf || !result->stderr_buf) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Arena capacity exceeded when allocating python output buffers");
        return ERR_PYTHON_EXEC_FAILED;
    }
    result->stdout_buf[0] = '\0';
    result->stderr_buf[0] = '\0';

#if defined(__linux__) || !defined(_WIN32)
    /* 2. Create anonymous memfd descriptor for Python code */
    int memfd = memfd_create("rico_py_plugin", 0);
    if (memfd < 0) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "memfd_create failed: %s", strerror(errno));
        return ERR_PYTHON_MEMFD_FAILED;
    }

    /* Write code into memfd */
    size_t written = 0;
    while (written < code_len) {
        ssize_t n = write(memfd, code + written, code_len - written);
        if (n < 0) {
            close(memfd);
            result->execution_failed = true;
            snprintf(result->error_message, sizeof(result->error_message),
                     "write to memfd failed: %s", strerror(errno));
            return ERR_PYTHON_MEMFD_FAILED;
        }
        written += (size_t)n;
    }

    if (lseek(memfd, 0, SEEK_SET) < 0) {
        close(memfd);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "lseek memfd failed: %s", strerror(errno));
        return ERR_PYTHON_MEMFD_FAILED;
    }

    /* 3. Create stdout, stderr, and stdin pipes */
    int stdout_pipe[2] = {-1, -1};
    int stderr_pipe[2] = {-1, -1};
    int stdin_pipe[2] = {-1, -1};

    if (pipe(stdout_pipe) != 0 || pipe(stderr_pipe) != 0 || pipe(stdin_pipe) != 0) {
        close(memfd);
        if (stdout_pipe[0] >= 0) { close(stdout_pipe[0]); close(stdout_pipe[1]); }
        if (stderr_pipe[0] >= 0) { close(stderr_pipe[0]); close(stderr_pipe[1]); }
        if (stdin_pipe[0] >= 0) { close(stdin_pipe[0]); close(stdin_pipe[1]); }
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "pipe() creation failed: %s", strerror(errno));
        return ERR_PYTHON_PIPE_FAILED;
    }

    /* Feed stdin params if provided */
    if (stdin_params != NULL) {
        size_t slen = strlen(stdin_params);
        size_t swritten = 0;
        while (swritten < slen) {
            ssize_t n = write(stdin_pipe[1], stdin_params + swritten, slen - swritten);
            if (n <= 0) break;
            swritten += (size_t)n;
        }
    }
    /* Close stdin write end so child receives EOF immediately upon reading all input */
    close(stdin_pipe[1]);
    stdin_pipe[1] = -1;

    /* Set non-blocking on stdout/stderr read pipes */
    int flags = fcntl(stdout_pipe[0], F_GETFL, 0);
    if (flags >= 0) fcntl(stdout_pipe[0], F_SETFL, flags | O_NONBLOCK);
    flags = fcntl(stderr_pipe[0], F_GETFL, 0);
    if (flags >= 0) fcntl(stderr_pipe[0], F_SETFL, flags | O_NONBLOCK);

    /* 4. Prepare /proc/self/fd/<memfd> and argv */
    char procfd[64];
    snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", memfd);

    char *argv[16];
    int argc = runner_build_python_argv(python_path, procfd, NULL, argv, 16);
    if (argc < 0) {
        close(memfd);
        close(stdin_pipe[0]);
        close(stdout_pipe[0]); close(stdout_pipe[1]);
        close(stderr_pipe[0]); close(stderr_pipe[1]);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "runner_build_python_argv failed");
        return ERR_PYTHON_EXEC_FAILED;
    }

    /* 5. Fork child process */
    pid_t pid = fork();
    if (pid < 0) {
        close(memfd);
        close(stdin_pipe[0]);
        close(stdout_pipe[0]); close(stdout_pipe[1]);
        close(stderr_pipe[0]); close(stderr_pipe[1]);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "fork() failed: %s", strerror(errno));
        return ERR_PYTHON_FORK_FAILED;
    }

    if (pid == 0) {
        /* CHILD PROCESS */
        if (dup2(stdin_pipe[0], STDIN_FILENO) < 0) _exit(127);
        close(stdin_pipe[0]);

        close(stdout_pipe[0]);
        if (dup2(stdout_pipe[1], STDOUT_FILENO) < 0) _exit(127);
        close(stdout_pipe[1]);

        close(stderr_pipe[0]);
        if (dup2(stderr_pipe[1], STDERR_FILENO) < 0) _exit(127);
        close(stderr_pipe[1]);

#ifdef __linux__
        prctl(PR_SET_PDEATHSIG, SIGKILL);
#endif

        /* memfd descriptor remains open in child for /proc/self/fd/<memfd> access */
        execve(python_path, argv, environ);

        _exit(127);
    }

    /* PARENT PROCESS: Close memfd and unneeded pipe ends */
    close(memfd);
    close(stdin_pipe[0]);

    uint32_t t_sec = timeout_sec > 0 ? timeout_sec : EXECUTOR_DEFAULT_TIMEOUT;
    bool drain_ok = executor_drain_and_reap(pid, stdout_pipe, stderr_pipe, t_sec, max_out, result);

    if (result->timed_out) {
        return ERR_PYTHON_TIMEOUT;
    }
    if (!drain_ok || result->execution_failed) {
        return ERR_PYTHON_EXEC_FAILED;
    }

    return 0;
#else
    (void)python_path; (void)code; (void)code_len; (void)stdin_params; (void)timeout_sec;
    result->execution_failed = true;
    snprintf(result->error_message, sizeof(result->error_message), "Python memfd execution not supported on Windows");
    return ERR_PYTHON_EXEC_FAILED;
#endif
}
