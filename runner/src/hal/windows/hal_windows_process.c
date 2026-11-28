#if defined(_WIN32) || defined(RICO_WIN32_SHIM_TEST)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "hal/rico_hal_process.h"
#include "hal/rico_hal_time.h"
#include "hal/rico_hal_memory.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#if defined(_WIN32)
#include <windows.h>
#else
#include "hal/win32_compat_shim.h"
#endif

static volatile HANDLE g_hal_active_job = NULL;
static volatile HANDLE g_hal_active_process = NULL;
static void (*g_hal_emergency_cleanup_cb)(void) = NULL;

/**
 * hal_windows_create_job_object:
 * Creates an anonymous Win32 Job Object configured with:
 * - JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: When the runner process terminates or closes
 *   the job handle, the Windows NT kernel immediately kills all processes in the job.
 * - JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: Prevents unhandled crash dialogs.
 * - JOB_OBJECT_UILIMIT_ALL: Enforces strict sandboxing against GUI, clipboard, and desktop access.
 */
static HANDLE hal_windows_create_job_object(void) {
    HANDLE h_job = CreateJobObjectW(NULL, NULL);
    if (!h_job) {
        return NULL;
    }

    /* 1. Extended Limit Information: Kill all children on handle close, die on exception */
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    memset(&jeli, 0, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

    if (!SetInformationJobObject(h_job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        CloseHandle(h_job);
        return NULL;
    }

    /* 2. UI Restrictions: Complete isolation from windows desktop and clipboards */
    JOBOBJECT_BASIC_UI_RESTRICTIONS jbur;
    memset(&jbur, 0, sizeof(jbur));
    jbur.UIRestrictionsClass =
        JOB_OBJECT_UILIMIT_HANDLES |
        JOB_OBJECT_UILIMIT_READCLIPBOARD |
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
        JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
        JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
        JOB_OBJECT_UILIMIT_GLOBALATOMS |
        JOB_OBJECT_UILIMIT_DESKTOP |
        JOB_OBJECT_UILIMIT_EXITWINDOWS;

    /* If UI restrictions fail on non-desktop systems (e.g. Server Core), do not treat as fatal */
    SetInformationJobObject(h_job, JobObjectBasicUIRestrictions, &jbur, sizeof(jbur));

    return h_job;
}

void rico_hal_process_terminate_active(void) {
    if (g_hal_active_job != NULL) {
        TerminateJobObject(g_hal_active_job, 142);
        CloseHandle(g_hal_active_job);
        g_hal_active_job = NULL;
    }
    if (g_hal_active_process != NULL) {
        TerminateProcess(g_hal_active_process, 142);
        CloseHandle(g_hal_active_process);
        g_hal_active_process = NULL;
    }
}

static BOOL WINAPI hal_windows_ctrl_handler(DWORD ctrl_type) {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
        case CTRL_LOGOFF_EVENT:
        case CTRL_SHUTDOWN_EVENT:
            rico_hal_process_terminate_active();
            if (g_hal_emergency_cleanup_cb) {
                g_hal_emergency_cleanup_cb();
            }
            ExitProcess((UINT)(128 + ctrl_type));
#if !defined(_MSC_VER)
            return TRUE;
#endif
        default:
            return FALSE;
    }
}

void rico_hal_setup_emergency_handlers(void (*cleanup_cb)(void)) {
    g_hal_emergency_cleanup_cb = cleanup_cb;
    SetConsoleCtrlHandler(hal_windows_ctrl_handler, TRUE);
}

static void hal_windows_build_cmdline(const rico_hal_process_params_t *params, char *out_cmd, size_t max_len) {
    if (params->command_line) {
        snprintf(out_cmd, max_len, "%s", params->command_line);
        return;
    }
    out_cmd[0] = '\0';
    if (!params->argv || !params->argv[0]) {
        if (params->executable) {
            snprintf(out_cmd, max_len, "\"%s\"", params->executable);
        }
        return;
    }

    size_t offset = 0;
    for (int i = 0; params->argv[i] != NULL && offset + 3 < max_len; i++) {
        const char *arg = params->argv[i];
        bool has_space = strchr(arg, ' ') != NULL;
        int n = 0;
        if (has_space) {
            n = snprintf(out_cmd + offset, max_len - offset, "%s\"%s\"", (i > 0 ? " " : ""), arg);
        } else {
            n = snprintf(out_cmd + offset, max_len - offset, "%s%s", (i > 0 ? " " : ""), arg);
        }
        if (n < 0 || (size_t)n >= max_len - offset) break;
        offset += (size_t)n;
    }
}

static wchar_t *hal_windows_utf8_to_wide(const char *utf8_str) {
    if (!utf8_str) return NULL;
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8_str, -1, NULL, 0);
    if (len <= 0) return NULL;
    wchar_t *wide_buf = (wchar_t *)malloc((size_t)len * sizeof(wchar_t));
    if (!wide_buf) return NULL;
    if (MultiByteToWideChar(CP_UTF8, 0, utf8_str, -1, wide_buf, len) <= 0) {
        free(wide_buf);
        return NULL;
    }
    return wide_buf;
}

static int hal_windows_ascii_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == '\0') return 0;
    }
    return 0;
}

static bool hal_windows_envp_has_key(char *const *envp, const char *key_name) {
    if (!envp || !key_name) return false;
    size_t klen = strlen(key_name);
    for (int i = 0; envp[i] != NULL; i++) {
        if (hal_windows_ascii_strncasecmp(envp[i], key_name, klen) == 0 && envp[i][klen] == '=') {
            return true;
        }
    }
    return false;
}

static wchar_t *hal_windows_build_env_block(char *const *envp, size_t *out_wchar_count) {
    if (out_wchar_count) *out_wchar_count = 0;
    if (!envp || !envp[0]) return NULL;

    /* Preserve essential Windows NT environment variables unless overridden in envp */
    static const char *const k_essential_keys[] = {
        "SystemRoot", "WINDIR", "PATH", "COMSPEC", "PATHEXT", "TEMP", "TMP"
    };
    char *inherited_entries[7] = {NULL};
    int inherited_count = 0;
    for (size_t k = 0; k < sizeof(k_essential_keys) / sizeof(k_essential_keys[0]); k++) {
        const char *kname = k_essential_keys[k];
        if (hal_windows_envp_has_key(envp, kname)) continue;
        const char *val = getenv(kname);
        if (val && val[0] != '\0') {
            size_t needed = strlen(kname) + 1U + strlen(val) + 1U;
            char *entry = (char *)malloc(needed);
            if (!entry) {
                for (int i = 0; i < inherited_count; i++) free(inherited_entries[i]);
                return NULL;
            }
            snprintf(entry, needed, "%s=%s", kname, val);
            inherited_entries[inherited_count++] = entry;
        }
    }

    size_t total_wchars = 1; /* trailing second NUL */
    for (int i = 0; i < inherited_count; i++) {
        int len = MultiByteToWideChar(CP_UTF8, 0, inherited_entries[i], -1, NULL, 0);
        if (len > 0) total_wchars += (size_t)len;
    }
    for (int i = 0; envp[i] != NULL; i++) {
        int len = MultiByteToWideChar(CP_UTF8, 0, envp[i], -1, NULL, 0);
        if (len > 0) {
            total_wchars += (size_t)len;
        }
    }
    wchar_t *block = (wchar_t *)calloc(total_wchars + 1, sizeof(wchar_t));
    if (!block) {
        for (int i = 0; i < inherited_count; i++) free(inherited_entries[i]);
        return NULL;
    }
    size_t offset = 0;
    for (int i = 0; i < inherited_count; i++) {
        int len = MultiByteToWideChar(CP_UTF8, 0, inherited_entries[i], -1, block + offset, (int)(total_wchars - offset));
        if (len > 0) offset += (size_t)len;
        free(inherited_entries[i]);
    }
    for (int i = 0; envp[i] != NULL; i++) {
        int len = MultiByteToWideChar(CP_UTF8, 0, envp[i], -1, block + offset, (int)(total_wchars - offset));
        if (len > 0) {
            offset += (size_t)len;
        }
    }
    block[offset] = L'\0';
    if (out_wchar_count) *out_wchar_count = total_wchars + 1;
    return block;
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
        snprintf(out_result->error_message, sizeof(out_result->error_message),
                 "Memory allocation failed for Windows process output buffers");
        out_result->execution_failed = true;
        if (out_result->stdout_buf) { free(out_result->stdout_buf); out_result->stdout_buf = NULL; }
        if (out_result->stderr_buf) { free(out_result->stderr_buf); out_result->stderr_buf = NULL; }
        return -1;
    }

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(SECURITY_ATTRIBUTES);
    sa.bInheritHandle = TRUE;
    sa.lpSecurityDescriptor = NULL;

    HANDLE h_stdout_read = NULL, h_stdout_write = NULL;
    HANDLE h_stderr_read = NULL, h_stderr_write = NULL;
    HANDLE h_stdin_read = NULL, h_stdin_write = NULL;

    if (!CreatePipe(&h_stdout_read, &h_stdout_write, &sa, 0) ||
        !CreatePipe(&h_stderr_read, &h_stderr_write, &sa, 0)) {
        snprintf(out_result->error_message, sizeof(out_result->error_message),
                 "CreatePipe failed for stdout/stderr (Error: %lu)", GetLastError());
        out_result->execution_failed = true;
        if (h_stdout_read) CloseHandle(h_stdout_read);
        if (h_stdout_write) CloseHandle(h_stdout_write);
        if (h_stderr_read) CloseHandle(h_stderr_read);
        if (h_stderr_write) CloseHandle(h_stderr_write);
        free(out_result->stdout_buf); out_result->stdout_buf = NULL;
        free(out_result->stderr_buf); out_result->stderr_buf = NULL;
        return -1;
    }

    /* Ana sürecin boru uçlarını miras almasını engelle */
    SetHandleInformation(h_stdout_read, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(h_stderr_read, HANDLE_FLAG_INHERIT, 0);

    if (params->stdin_data && params->stdin_len > 0) {
        if (!CreatePipe(&h_stdin_read, &h_stdin_write, &sa, 0)) {
            snprintf(out_result->error_message, sizeof(out_result->error_message),
                     "CreatePipe failed for stdin (Error: %lu)", GetLastError());
            out_result->execution_failed = true;
            CloseHandle(h_stdout_read); CloseHandle(h_stdout_write);
            CloseHandle(h_stderr_read); CloseHandle(h_stderr_write);
            free(out_result->stdout_buf); out_result->stdout_buf = NULL;
            free(out_result->stderr_buf); out_result->stderr_buf = NULL;
            return -1;
        }
        SetHandleInformation(h_stdin_write, HANDLE_FLAG_INHERIT, 0);
    } else {
        h_stdin_read = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    }

    HANDLE h_job = hal_windows_create_job_object();
    if (!h_job) {
        snprintf(out_result->error_message, sizeof(out_result->error_message),
                 "Failed to create sandboxed Win32 Job Object (Error: %lu)", GetLastError());
        out_result->execution_failed = true;
        CloseHandle(h_stdout_read); CloseHandle(h_stdout_write);
        CloseHandle(h_stderr_read); CloseHandle(h_stderr_write);
        if (h_stdin_read) CloseHandle(h_stdin_read);
        if (h_stdin_write) CloseHandle(h_stdin_write);
        free(out_result->stdout_buf); out_result->stdout_buf = NULL;
        free(out_result->stderr_buf); out_result->stderr_buf = NULL;
        return -1;
    }

    char cmdline_utf8[32768];
    hal_windows_build_cmdline(params, cmdline_utf8, sizeof(cmdline_utf8));

    wchar_t *cmdline_w = hal_windows_utf8_to_wide(cmdline_utf8);
    wchar_t *exe_w = hal_windows_utf8_to_wide(params->executable);
    size_t env_w_count = 0;
    wchar_t *env_w = hal_windows_build_env_block(params->envp, &env_w_count);

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags |= STARTF_USESTDHANDLES;
    si.hStdOutput = h_stdout_write;
    si.hStdError = h_stderr_write;
    si.hStdInput = h_stdin_read ? h_stdin_read : GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));

    DWORD creation_flags = CREATE_SUSPENDED | CREATE_NO_WINDOW;
    if (env_w != NULL) {
        creation_flags |= CREATE_UNICODE_ENVIRONMENT;
    }

    BOOL ok = CreateProcessW(
        exe_w,
        (cmdline_w && cmdline_w[0] != L'\0') ? cmdline_w : NULL,
        NULL,
        NULL,
        TRUE,
        creation_flags,
        env_w,
        NULL,
        &si,
        &pi
    );

    /* Yazma uçları artık ana süreçte kapatılabilir */
    CloseHandle(h_stdout_write);
    CloseHandle(h_stderr_write);
    if (h_stdin_read) {
        CloseHandle(h_stdin_read);
    }

    if (cmdline_w) {
        rico_hal_secure_zero(cmdline_w, (wcslen(cmdline_w) + 1) * sizeof(wchar_t));
        free(cmdline_w);
    }
    if (exe_w) free(exe_w);
    if (env_w) {
        rico_hal_secure_zero(env_w, env_w_count * sizeof(wchar_t));
        free(env_w);
    }

    if (!ok) {
        snprintf(out_result->error_message, sizeof(out_result->error_message),
                 "CreateProcessW failed for '%.128s' (Error: %lu)",
                 params->executable ? params->executable : cmdline_utf8, (unsigned long)GetLastError());
        rico_hal_secure_zero(cmdline_utf8, sizeof(cmdline_utf8));
        out_result->execution_failed = true;
        CloseHandle(h_stdout_read);
        CloseHandle(h_stderr_read);
        if (h_stdin_write) CloseHandle(h_stdin_write);
        CloseHandle(h_job);
        free(out_result->stdout_buf); out_result->stdout_buf = NULL;
        free(out_result->stderr_buf); out_result->stderr_buf = NULL;
        return -1;
    }
    rico_hal_secure_zero(cmdline_utf8, sizeof(cmdline_utf8));

    /* Alt süreç henüz tek bir komut dahi icra etmeden Job Object'e hapsedilir */
    if (!AssignProcessToJobObject(h_job, pi.hProcess)) {
        snprintf(out_result->error_message, sizeof(out_result->error_message),
                 "AssignProcessToJobObject failed (Error: %lu)", (unsigned long)GetLastError());
        out_result->execution_failed = true;
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CloseHandle(h_stdout_read);
        CloseHandle(h_stderr_read);
        if (h_stdin_write) CloseHandle(h_stdin_write);
        CloseHandle(h_job);
        free(out_result->stdout_buf); out_result->stdout_buf = NULL;
        free(out_result->stderr_buf); out_result->stderr_buf = NULL;
        return -1;
    }

    g_hal_active_job = h_job;
    g_hal_active_process = pi.hProcess;

    /* Sürecin ana iş parçacığı serbest bırakılır */
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    /* Stdin verisi varsa gönder ve yazma ucunu kapat */
    if (h_stdin_write) {
        DWORD bytes_written = 0;
        WriteFile(h_stdin_write, params->stdin_data, (DWORD)params->stdin_len, &bytes_written, NULL);
        CloseHandle(h_stdin_write);
        h_stdin_write = NULL;
    }

    /* 64 KB Boru Tıkanması (Deadlock) Önleme ve Monotonik Watchdog Döngüsü */
    uint64_t start_ms = rico_hal_get_monotonic_ms();
    uint64_t timeout_ms = (uint64_t)timeout_sec * 1000ULL;

    bool stdout_open = true;
    bool stderr_open = true;
    bool process_exited = false;

    while (!process_exited) {
        uint64_t elapsed = rico_hal_get_monotonic_ms() - start_ms;
        if (elapsed >= timeout_ms) {
            out_result->timed_out = true;
            out_result->execution_failed = true;
            snprintf(out_result->error_message, sizeof(out_result->error_message),
                     "Process timed out after %u seconds (Win32 watchdog enforced)", timeout_sec);
            TerminateJobObject(h_job, 142);
            WaitForSingleObject(pi.hProcess, 1000);
            break;
        }

        /* Stdout tüketimi (PeekNamedPipe ile non-blocking tam boşaltma) */
        if (stdout_open && h_stdout_read) {
            size_t drained = 0;
            for (;;) {
                DWORD bytes_avail = 0;
                if (!PeekNamedPipe(h_stdout_read, NULL, 0, NULL, &bytes_avail, NULL)) {
                    stdout_open = false;
                    CloseHandle(h_stdout_read);
                    h_stdout_read = NULL;
                    break;
                }
                if (bytes_avail == 0) break;

                char temp_buf[16384];
                DWORD to_read = (bytes_avail > sizeof(temp_buf)) ? (DWORD)sizeof(temp_buf) : bytes_avail;
                DWORD bytes_read = 0;
                if (!ReadFile(h_stdout_read, temp_buf, to_read, &bytes_read, NULL) || bytes_read == 0) {
                    stdout_open = false;
                    CloseHandle(h_stdout_read);
                    h_stdout_read = NULL;
                    break;
                }
                size_t space = (out_result->stdout_len < max_out) ? (max_out - out_result->stdout_len) : 0;
                size_t to_copy = ((size_t)bytes_read < space) ? (size_t)bytes_read : space;
                if (to_copy > 0) {
                    memcpy(out_result->stdout_buf + out_result->stdout_len, temp_buf, to_copy);
                    out_result->stdout_len += to_copy;
                }
                drained += (size_t)bytes_read;
                if (drained >= (256U * 1024U) || (rico_hal_get_monotonic_ms() - start_ms) >= timeout_ms) {
                    break;
                }
            }
        }

        /* Stderr tüketimi (PeekNamedPipe ile non-blocking tam boşaltma) */
        if (stderr_open && h_stderr_read) {
            size_t drained = 0;
            for (;;) {
                DWORD bytes_avail = 0;
                if (!PeekNamedPipe(h_stderr_read, NULL, 0, NULL, &bytes_avail, NULL)) {
                    stderr_open = false;
                    CloseHandle(h_stderr_read);
                    h_stderr_read = NULL;
                    break;
                }
                if (bytes_avail == 0) break;

                char temp_buf[16384];
                DWORD to_read = (bytes_avail > sizeof(temp_buf)) ? (DWORD)sizeof(temp_buf) : bytes_avail;
                DWORD bytes_read = 0;
                if (!ReadFile(h_stderr_read, temp_buf, to_read, &bytes_read, NULL) || bytes_read == 0) {
                    stderr_open = false;
                    CloseHandle(h_stderr_read);
                    h_stderr_read = NULL;
                    break;
                }
                size_t space = (out_result->stderr_len < max_out) ? (max_out - out_result->stderr_len) : 0;
                size_t to_copy = ((size_t)bytes_read < space) ? (size_t)bytes_read : space;
                if (to_copy > 0) {
                    memcpy(out_result->stderr_buf + out_result->stderr_len, temp_buf, to_copy);
                    out_result->stderr_len += to_copy;
                }
                drained += (size_t)bytes_read;
                if (drained >= (256U * 1024U) || (rico_hal_get_monotonic_ms() - start_ms) >= timeout_ms) {
                    break;
                }
            }
        }

        /* 10 ms zaman diliminde sürecin tamamlanmasını bekle */
        DWORD wait_res = WaitForSingleObject(pi.hProcess, 10);
        if (wait_res == WAIT_OBJECT_0) {
            process_exited = true;
            /* Süreç sonlandı: Borudaki kalan son baytları tamamen boşalt */
            if (stdout_open && h_stdout_read) {
                DWORD bytes_avail = 0;
                while (PeekNamedPipe(h_stdout_read, NULL, 0, NULL, &bytes_avail, NULL) && bytes_avail > 0) {
                    char temp[16384];
                    DWORD to_read = (bytes_avail > sizeof(temp)) ? (DWORD)sizeof(temp) : bytes_avail;
                    DWORD bytes_read = 0;
                    if (!ReadFile(h_stdout_read, temp, to_read, &bytes_read, NULL) || bytes_read == 0) break;
                    size_t space = (out_result->stdout_len < max_out) ? (max_out - out_result->stdout_len) : 0;
                    size_t to_copy = ((size_t)bytes_read < space) ? (size_t)bytes_read : space;
                    if (to_copy > 0) {
                        memcpy(out_result->stdout_buf + out_result->stdout_len, temp, to_copy);
                        out_result->stdout_len += to_copy;
                    }
                }
                CloseHandle(h_stdout_read);
                h_stdout_read = NULL;
            }

            if (stderr_open && h_stderr_read) {
                DWORD bytes_avail = 0;
                while (PeekNamedPipe(h_stderr_read, NULL, 0, NULL, &bytes_avail, NULL) && bytes_avail > 0) {
                    char temp[16384];
                    DWORD to_read = (bytes_avail > sizeof(temp)) ? (DWORD)sizeof(temp) : bytes_avail;
                    DWORD bytes_read = 0;
                    if (!ReadFile(h_stderr_read, temp, to_read, &bytes_read, NULL) || bytes_read == 0) break;
                    size_t space = (out_result->stderr_len < max_out) ? (max_out - out_result->stderr_len) : 0;
                    size_t to_copy = ((size_t)bytes_read < space) ? (size_t)bytes_read : space;
                    if (to_copy > 0) {
                        memcpy(out_result->stderr_buf + out_result->stderr_len, temp, to_copy);
                        out_result->stderr_len += to_copy;
                    }
                }
                CloseHandle(h_stderr_read);
                h_stderr_read = NULL;
            }
            break;
        }
    }

    if (!out_result->timed_out) {
        DWORD exit_code = 0;
        if (GetExitCodeProcess(pi.hProcess, &exit_code)) {
            out_result->exit_code = (int)exit_code;
        }
    }

    if (h_stdout_read) CloseHandle(h_stdout_read);
    if (h_stderr_read) CloseHandle(h_stderr_read);
    CloseHandle(pi.hProcess);
    CloseHandle(h_job);
    g_hal_active_process = NULL;
    g_hal_active_job = NULL;

    if (out_result->stdout_buf) out_result->stdout_buf[out_result->stdout_len] = '\0';
    if (out_result->stderr_buf) out_result->stderr_buf[out_result->stderr_len] = '\0';

    return 0;
}

#endif /* _WIN32 || RICO_WIN32_SHIM_TEST */
