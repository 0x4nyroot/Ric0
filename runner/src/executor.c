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
#include <sys/mman.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif

extern char **environ;

/**
 * executor_drain_and_reap:
 * 
 * Alt süreç (child process) ile ana süreç (parent process) arasındaki anonim
 * POSIX borularını (stdout ve stderr) eşzamanlı olarak dinleyen, kilitlenmeleri
 * (pipe buffer deadlock) önleyen ve zaman aşımı durumunda süreci güvenle temizleyen
 * ortak yardımcı fonksiyondur.
 * 
 * Tasarım ve Mühendislik Prensipleri:
 * 1. Deadlock Önleme: Alt süreç 64 KB'den (varsayılan kernel pipe kapasitesi) fazla veri
 *    yazdığında ana sürecin tek bir boruda bloke kalması deadloack yaratır.
 *    Bu fonksiyon poll() kullanarak her iki boruyu aynı anda non-blocking modda tüketir.
 * 2. Monotonik Zamanlayıcı: Sistem saatindeki ileri/geri değişimlerden etkilenmemek
 *    için CLOCK_MONOTONIC kullanılarak hassas watchdog takibi yapılır.
 * 3. Yetim Süreç (Orphan/Zombie) İtlafı: Watchdog süresi aştığında alt sürece anında
 *    SIGKILL gönderilir ve waitpid ile süreç tablosundan temizlenir.
 */
static bool executor_drain_and_reap(pid_t pid, int stdout_pipe[2], int stderr_pipe[2],
                                   uint32_t timeout_sec, size_t max_out,
                                   executor_result_t *result) {
    /* Ana süreç boruların yazma uçlarını derhal kapatır; böylece alt süreç çıktıyı
     * tamamlayıp kapattığında okuma ucunda EOF (0 bayt veya POLLHUP) düzgün algılanır. */
    close(stdout_pipe[1]);
    stdout_pipe[1] = -1;
    close(stderr_pipe[1]);
    stderr_pipe[1] = -1;

    /* Sinyal yakalayıcıya (SIGTERM, SIGSEGV vb.) aktif alt sürecin PID'sini bildir */
    runner_set_child_pid(pid);

    /* Başlangıç zaman damgasını al */
    struct timespec start_ts, now_ts;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);

    /* poll() için dosya tanımlayıcı kümesini yapılandır */
    struct pollfd fds[2];
    fds[0].fd = stdout_pipe[0];
    fds[0].events = POLLIN | POLLHUP | POLLERR;
    fds[1].fd = stderr_pipe[0];
    fds[1].events = POLLIN | POLLHUP | POLLERR;

    int open_pipes = 2;
    bool timed_out = false;
    size_t stdout_len = 0;
    size_t stderr_len = 0;

    /* Her iki boru da EOF verene veya zaman aşımı gerçekleşene kadar döngüyü sürdür */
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
            if (errno == EINTR) continue; /* Kesme sinyali geldiyse döngüye devam et */
            break;
        }
        if (poll_res == 0) {
            /* Kalan süre içinde girdi gelmedi: watchdog süresi doldu */
            timed_out = true;
            break;
        }

        /* 1. Standart Çıktı (stdout) Kanalını Oku */
        if (fds[0].fd >= 0 && (fds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            char chunk[1024];
            ssize_t n = read(fds[0].fd, chunk, sizeof(chunk));
            if (n > 0) {
                /* Ayrılan arena kapasitesini aşmamak şartıyla veriyi kopyala */
                size_t avail = (max_out > stdout_len) ? (max_out - stdout_len) : 0;
                size_t to_copy = ((size_t)n < avail) ? (size_t)n : avail;
                if (to_copy > 0) {
                    memcpy(result->stdout_buf + stdout_len, chunk, to_copy);
                    stdout_len += to_copy;
                }
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                /* Boru kapandı veya EOF alındı */
                close(fds[0].fd);
                fds[0].fd = -1;
                open_pipes--;
            }
        }

        /* 2. Standart Hata (stderr) Kanalını Oku */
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

    /* Kalan açık okuma uçlarını güvenle kapat */
    if (fds[0].fd >= 0) {
        close(fds[0].fd);
        fds[0].fd = -1;
    }
    if (fds[1].fd >= 0) {
        close(fds[1].fd);
        fds[1].fd = -1;
    }

    /* Yakalanan tamponları NULL ile sonlandır */
    result->stdout_buf[stdout_len] = '\0';
    result->stdout_len = stdout_len;
    result->stderr_buf[stderr_len] = '\0';
    result->stderr_len = stderr_len;

    /* Zaman aşımı durumunda alt süreci zorla öldür */
    if (timed_out) {
        result->timed_out = true;
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Execution timed out after %u seconds", timeout_sec);

        /* Alt süreci SIGKILL ile anında sonlandır */
        kill(pid, SIGKILL);
        int status = 0;
        waitpid(pid, &status, 0);
        runner_set_child_pid(0);
        return false;
    }

    /* Normal tamamlanma: alt sürecin çıkış kodunu topla */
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
 * Diskteki bir çalıştırılabilir dosyayı güvenli kovan içinde yürütür.
 */
bool executor_run(const executor_params_t *params, memory_arena_t *arena, executor_result_t *result) {
    if (!result) return false;
    memset(result, 0, sizeof(*result));
    result->exit_code = -1;

    /* 1. Girdi Parametrelerinin Doğrulanması */
    if (!params || !params->executable || !params->argv || !arena) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message), "Invalid null parameters passed to executor_run");
        return false;
    }

    /* 2. Fail-Closed İlkesi: İkili dosya mevcut ve çalıştırılabilir mi? */
    if (access(params->executable, X_OK) != 0) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Binary '%s' is not accessible or not executable (errno: %d - %s)",
                 params->executable, errno, strerror(errno));
        return false;
    }

    size_t max_out = (params->max_output_bytes > 0) ? params->max_output_bytes : EXECUTOR_MAX_OUTPUT_BYTES;

    /* 3. Çıktı Tamponlarının Bellek Arenasından Ayrılması (Sıfır Disk İzi) */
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

    /* 4. Anonim POSIX Borularının Oluşturulması */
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

    /* Okuma uçlarını kilitlenmeyen (non-blocking) moda al */
    int flags = fcntl(stdout_pipe[0], F_GETFL, 0);
    if (flags >= 0) fcntl(stdout_pipe[0], F_SETFL, flags | O_NONBLOCK);
    flags = fcntl(stderr_pipe[0], F_GETFL, 0);
    if (flags >= 0) fcntl(stderr_pipe[0], F_SETFL, flags | O_NONBLOCK);

    /* 5. Alt Sürecin Çatallanması (fork) */
    pid_t pid = fork();
    if (pid < 0) {
        close(stdout_pipe[0]); close(stdout_pipe[1]);
        close(stderr_pipe[0]); close(stderr_pipe[1]);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "fork() failed (errno: %d - %s)", errno, strerror(errno));
        return false;
    }

    if (pid == 0) {
        /* ALT SÜREÇ (CHILD PROCESS) */
        close(stdout_pipe[0]);
        close(stderr_pipe[0]);

        /* Standart çıktı ve hatayı anonim borulara yönlendir */
        if (dup2(stdout_pipe[1], STDOUT_FILENO) < 0) _exit(127);
        close(stdout_pipe[1]);

        if (dup2(stderr_pipe[1], STDERR_FILENO) < 0) _exit(127);
        close(stderr_pipe[1]);

#ifdef __linux__
        /* Linux Çekirdek Güvencesi: Ana süreç beklenmedik biçimde çökerse alt süreci otomatik vur */
        prctl(PR_SET_PDEATHSIG, SIGKILL);
#endif

        char *const *envp = params->envp ? params->envp : environ;
        execve(params->executable, params->argv, envp);

        /* execve başarılıysa buraya asla ulaşılamaz; ulaşıldıysa hata oluşmuştur */
        _exit(127);
    }

    /* ANA SÜREÇ: Boruları boşalt, zaman aşımını denetle ve alt süreci temizle */
    uint32_t timeout_sec = params->timeout_seconds > 0 ? params->timeout_seconds : EXECUTOR_DEFAULT_TIMEOUT;
    return executor_drain_and_reap(pid, stdout_pipe, stderr_pipe, timeout_sec, max_out, result);
}

/**
 * executor_run_memfd:
 * Script veya ikili yükü Linux memfd_create() ile tamamen RAM üzerinde çalıştırır.
 */
bool executor_run_memfd(const executor_memfd_params_t *params, memory_arena_t *arena, executor_result_t *result) {
    if (!result) return false;
    memset(result, 0, sizeof(*result));
    result->exit_code = -1;

    /* 1. Giriş Parametrelerinin Doğrulanması */
    if (!params || !params->payload_data || params->payload_len == 0 || !params->argv || !arena) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message), "Invalid null parameters passed to executor_run_memfd");
        return false;
    }

    /* 2. Çıktı Tamponlarının Arenadan Ayrılması */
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

    /* 3. Tamamen RAM Üzerinde Anonim Dosya Tanımlayıcısı Oluşturma */
    const char *fd_name = params->name ? params->name : "rico_memfd";
    int memfd = memfd_create(fd_name, 0);
    if (memfd < 0) {
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "memfd_create failed: errno %d (%s)", errno, strerror(errno));
        return false;
    }

    /* 4. Yükün (Payload) Doğrudan RAM Tanımlayıcısına Yazılması */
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

    /* Yürütme öncesi dosya imlecini başa sar */
    if (lseek(memfd, 0, SEEK_SET) < 0) {
        close(memfd);
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "Failed to rewind memfd offset: errno %d (%s)", errno, strerror(errno));
        return false;
    }

    /* 5. Standart Çıktı/Hata Boruları */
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

    /* 6. Süreç Çatallama */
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
        /* ALT SÜREÇ (CHILD PROCESS) */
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

        /* 1. Tercih: fexecve() ile dosya tanımlayıcısından doğrudan çalıştırma */
        fexecve(memfd, params->argv, envp);

        /* 2. Tercih (Fallback): /proc/self/fd/<fd> üzerinden çalıştırma */
        char procfd[64];
        snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", memfd);
        execve(procfd, params->argv, envp);

        _exit(127);
    }

    /* ANA SÜREÇ: memfd'yi kapatır (alt süreç kendi fd kopyasını taşır) */
    close(memfd);

    uint32_t timeout_sec = params->timeout_seconds > 0 ? params->timeout_seconds : EXECUTOR_DEFAULT_TIMEOUT;
    return executor_drain_and_reap(pid, stdout_pipe, stderr_pipe, timeout_sec, max_out, result);
}

bool executor_run_payload(const uint8_t *payload, size_t payload_len,
                          uint32_t timeout_sec, memory_arena_t *arena,
                          executor_result_t *result)
{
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

    static const char SHEBANG[] = "#!/bin/sh\n";
    size_t shebang_len = strlen(SHEBANG);

    bool is_elf = (payload_len >= 4 && payload[0] == 0x7F && payload[1] == 'E' && payload[2] == 'L' && payload[3] == 'F');
    bool is_script = (payload_len >= 2 && payload[0] == '#' && payload[1] == '!');

    if (!is_elf && !is_script) {
        size_t total_sz = shebang_len + payload_len + 1;
        uint8_t *wrapped = (uint8_t *)arena_alloc(arena, total_sz);
        if (!wrapped) {
            result->execution_failed = true;
            snprintf(result->error_message, sizeof(result->error_message),
                     "Arena capacity exceeded while wrapping payload");
            return false;
        }
        memcpy(wrapped, SHEBANG, shebang_len);
        memcpy(wrapped + shebang_len, payload, payload_len);
        wrapped[shebang_len + payload_len] = '\n';
        run_data = wrapped;
        run_len = shebang_len + payload_len + 1;
    }

    char *argv[] = {"rico_task_exec", NULL};
    size_t rem = (arena->capacity > arena->offset) ? (arena->capacity - arena->offset) : 0;
    size_t max_out = (rem >= 2048) ? ((rem - 512) / 2) : 512;
    if (max_out > 256 * 1024) max_out = 256 * 1024;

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
