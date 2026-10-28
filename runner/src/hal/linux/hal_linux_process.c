#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#if defined(__linux__) || !defined(_WIN32)

#include "hal/rico_hal_process.h"
#include "hal/rico_hal_time.h"
#include "hal/rico_hal_memory.h"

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
#include <sys/types.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif

/* unistd.h provides environ in POSIX */

static volatile pid_t g_hal_active_child_pid = 0;
static void (*g_hal_emergency_cleanup_cb)(void) = NULL;

static void hal_linux_signal_handler(int sig) {
    (void)sig;
    if (g_hal_active_child_pid > 0) {
        kill(g_hal_active_child_pid, SIGKILL);
        waitpid(g_hal_active_child_pid, NULL, WNOHANG);
        g_hal_active_child_pid = 0;
    }
    if (g_hal_emergency_cleanup_cb) {
        g_hal_emergency_cleanup_cb();
    }
    _exit(128 + sig);
}

void rico_hal_setup_emergency_handlers(void (*cleanup_cb)(void)) {
    g_hal_emergency_cleanup_cb = cleanup_cb;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = hal_linux_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;

    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);
}

void rico_hal_process_terminate_active(void) {
    if (g_hal_active_child_pid > 0) {
        kill(g_hal_active_child_pid, SIGKILL);
        waitpid(g_hal_active_child_pid, NULL, WNOHANG);
        g_hal_active_child_pid = 0;
    }
}

static bool set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1) return false;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) != -1;
}

int rico_hal_process_spawn_sandboxed(
    const rico_hal_process_params_t *params,
    rico_hal_process_result_t *out_result)
{
    if (!params || !out_result) return -1;
    memset(out_result, 0, sizeof(rico_hal_process_result_t));

    size_t max_out = (params->max_output_bytes > 0) ? params->max_output_bytes : RICO_HAL_MAX_OUTPUT_BYTES;
    uint32_t timeout_sec = (params->timeout_seconds > 0) ? params->timeout_seconds : 30;

    out_result->stdout_buf = (char *)calloc(1, max_out + 1);
    out_result->stderr_buf = (char *)calloc(1, max_out + 1);
    if (!out_result->stdout_buf || !out_result->stderr_buf) {
        snprintf(out_result->error_message, sizeof(out_result->error_message), "Memory allocation failed for output buffers");
        out_result->execution_failed = true;
        if (out_result->stdout_buf) { free(out_result->stdout_buf); out_result->stdout_buf = NULL; }
        if (out_result->stderr_buf) { free(out_result->stderr_buf); out_result->stderr_buf = NULL; }
        return -1;
    }

    int stdout_pipe[2] = {-1, -1};
    int stderr_pipe[2] = {-1, -1};
    int stdin_pipe[2] = {-1, -1};

    if (pipe(stdout_pipe) < 0 || pipe(stderr_pipe) < 0) {
        snprintf(out_result->error_message, sizeof(out_result->error_message), "Failed to create stdout/stderr pipe: %s", strerror(errno));
        out_result->execution_failed = true;
        if (stdout_pipe[0] >= 0) { close(stdout_pipe[0]); close(stdout_pipe[1]); }
        if (stderr_pipe[0] >= 0) { close(stderr_pipe[0]); close(stderr_pipe[1]); }
        free(out_result->stdout_buf); out_result->stdout_buf = NULL;
        free(out_result->stderr_buf); out_result->stderr_buf = NULL;
        return -1;
    }

    if (params->stdin_data && params->stdin_len > 0) {
        if (pipe(stdin_pipe) < 0) {
            snprintf(out_result->error_message, sizeof(out_result->error_message), "Failed to create stdin pipe: %s", strerror(errno));
            out_result->execution_failed = true;
            close(stdout_pipe[0]); close(stdout_pipe[1]);
            close(stderr_pipe[0]); close(stderr_pipe[1]);
            free(out_result->stdout_buf); out_result->stdout_buf = NULL;
            free(out_result->stderr_buf); out_result->stderr_buf = NULL;
            return -1;
        }
    }

    pid_t pid = fork();
    if (pid < 0) {
        snprintf(out_result->error_message, sizeof(out_result->error_message), "fork() failed: %s", strerror(errno));
        out_result->execution_failed = true;
        close(stdout_pipe[0]); close(stdout_pipe[1]);
        close(stderr_pipe[0]); close(stderr_pipe[1]);
        if (stdin_pipe[0] >= 0) { close(stdin_pipe[0]); close(stdin_pipe[1]); }
        free(out_result->stdout_buf); out_result->stdout_buf = NULL;
        free(out_result->stderr_buf); out_result->stderr_buf = NULL;
        return -1;
    }

    if (pid == 0) {
        /* Alt Süreç (Child Process) */
#ifdef __linux__
        /* Ebeveyn beklenmedik şekilde çökerse alt süreci SIGKILL ile derhal öldür */
        prctl(PR_SET_PDEATHSIG, SIGKILL);
#endif

        close(stdout_pipe[0]);
        close(stderr_pipe[0]);
        if (stdin_pipe[1] >= 0) close(stdin_pipe[1]);

        if (dup2(stdout_pipe[1], STDOUT_FILENO) < 0 || dup2(stderr_pipe[1], STDERR_FILENO) < 0) {
            _exit(127);
        }
        close(stdout_pipe[1]);
        close(stderr_pipe[1]);

        if (stdin_pipe[0] >= 0) {
            if (dup2(stdin_pipe[0], STDIN_FILENO) < 0) {
                _exit(127);
            }
            close(stdin_pipe[0]);
        } else {
            int devnull = open("/dev/null", O_RDONLY);
            if (devnull >= 0) {
                dup2(devnull, STDIN_FILENO);
                close(devnull);
            }
        }

        char *const *envp = params->envp ? params->envp : environ;

        if (params->argv && params->argv[0]) {
            const char *exec_path = params->executable ? params->executable : params->argv[0];
            execve(exec_path, params->argv, envp);
            /* execve başarısız olursa execvpe veya /bin/sh fallback denenebilir */
            execvp(exec_path, params->argv);
        } else if (params->command_line) {
            char *sh_argv[] = {"/bin/sh", "-c", (char *)params->command_line, NULL};
            execve("/bin/sh", sh_argv, envp);
        }

        _exit(127);
    }

    /* Ana Süreç (Parent Process) */
    close(stdout_pipe[1]);
    close(stderr_pipe[1]);
    if (stdin_pipe[0] >= 0) close(stdin_pipe[0]);

    if (stdin_pipe[1] >= 0) {
        ssize_t written = write(stdin_pipe[1], params->stdin_data, params->stdin_len);
        (void)written;
        close(stdin_pipe[1]);
    }

    g_hal_active_child_pid = pid;

    set_nonblocking(stdout_pipe[0]);
    set_nonblocking(stderr_pipe[0]);

    uint64_t start_ms = rico_hal_get_monotonic_ms();
    uint64_t timeout_ms = (uint64_t)timeout_sec * 1000ULL;

    struct pollfd fds[2];
    fds[0].fd = stdout_pipe[0];
    fds[0].events = POLLIN;
    fds[1].fd = stderr_pipe[0];
    fds[1].events = POLLIN;

    bool stdout_open = true;
    bool stderr_open = true;

    while (stdout_open || stderr_open) {
        uint64_t elapsed = rico_hal_get_monotonic_ms() - start_ms;
        if (elapsed >= timeout_ms) {
            out_result->timed_out = true;
            out_result->execution_failed = true;
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
            g_hal_active_child_pid = 0;
            snprintf(out_result->error_message, sizeof(out_result->error_message),
                     "Process timed out after %u seconds (watchdog enforced)", timeout_sec);
            break;
        }

        int poll_timeout = (int)(timeout_ms - elapsed);
        if (poll_timeout > 50) poll_timeout = 50;

        int ret = poll(fds, 2, poll_timeout);
        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (stdout_open && (fds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            char temp_buf[4096];
            ssize_t n = read(stdout_pipe[0], temp_buf, sizeof(temp_buf));
            if (n > 0) {
                size_t space = (out_result->stdout_len < max_out) ? (max_out - out_result->stdout_len) : 0;
                size_t to_copy = ((size_t)n < space) ? (size_t)n : space;
                if (to_copy > 0) {
                    memcpy(out_result->stdout_buf + out_result->stdout_len, temp_buf, to_copy);
                    out_result->stdout_len += to_copy;
                }
            } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                stdout_open = false;
                close(stdout_pipe[0]);
                fds[0].fd = -1;
            }
        }

        if (stderr_open && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            char temp_buf[4096];
            ssize_t n = read(stderr_pipe[0], temp_buf, sizeof(temp_buf));
            if (n > 0) {
                size_t space = (out_result->stderr_len < max_out) ? (max_out - out_result->stderr_len) : 0;
                size_t to_copy = ((size_t)n < space) ? (size_t)n : space;
                if (to_copy > 0) {
                    memcpy(out_result->stderr_buf + out_result->stderr_len, temp_buf, to_copy);
                    out_result->stderr_len += to_copy;
                }
            } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                stderr_open = false;
                close(stderr_pipe[0]);
                fds[1].fd = -1;
            }
        }

        int status;
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(status)) {
                out_result->exit_code = WEXITSTATUS(status);
            } else if (WIFSIGNALED(status)) {
                out_result->term_signal = WTERMSIG(status);
            }
            g_hal_active_child_pid = 0;

            /* Kalan verileri drain et */
            if (stdout_open) {
                char temp[4096];
                ssize_t n;
                while ((n = read(stdout_pipe[0], temp, sizeof(temp))) > 0) {
                    size_t space = (out_result->stdout_len < max_out) ? (max_out - out_result->stdout_len) : 0;
                    size_t to_copy = ((size_t)n < space) ? (size_t)n : space;
                    if (to_copy > 0) {
                        memcpy(out_result->stdout_buf + out_result->stdout_len, temp, to_copy);
                        out_result->stdout_len += to_copy;
                    }
                }
                close(stdout_pipe[0]);
                stdout_open = false;
            }
            if (stderr_open) {
                char temp[4096];
                ssize_t n;
                while ((n = read(stderr_pipe[0], temp, sizeof(temp))) > 0) {
                    size_t space = (out_result->stderr_len < max_out) ? (max_out - out_result->stderr_len) : 0;
                    size_t to_copy = ((size_t)n < space) ? (size_t)n : space;
                    if (to_copy > 0) {
                        memcpy(out_result->stderr_buf + out_result->stderr_len, temp, to_copy);
                        out_result->stderr_len += to_copy;
                    }
                }
                close(stderr_pipe[0]);
                stderr_open = false;
            }
            break;
        }
    }

    if (stdout_open && stdout_pipe[0] >= 0) close(stdout_pipe[0]);
    if (stderr_open && stderr_pipe[0] >= 0) close(stderr_pipe[0]);

    if (!out_result->timed_out && g_hal_active_child_pid == pid) {
        int status;
        waitpid(pid, &status, 0);
        if (WIFEXITED(status)) {
            out_result->exit_code = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            out_result->term_signal = WTERMSIG(status);
        }
        g_hal_active_child_pid = 0;
    }

    if (out_result->stdout_buf) out_result->stdout_buf[out_result->stdout_len] = '\0';
    if (out_result->stderr_buf) out_result->stderr_buf[out_result->stderr_len] = '\0';

    return 0;
}

#endif /* __linux__ || !_WIN32 */
