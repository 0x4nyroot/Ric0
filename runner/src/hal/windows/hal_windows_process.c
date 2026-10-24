#if defined(_WIN32)

#include "hal/rico_hal_process.h"
#include "hal/rico_hal_time.h"
#include "hal/rico_hal_memory.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <windows.h>

static volatile HANDLE g_hal_active_job = NULL;
static volatile HANDLE g_hal_active_process = NULL;
static void (*g_hal_emergency_cleanup_cb)(void) = NULL;

/**
 * hal_windows_create_job_object:
 * Creates an anonymous Win32 Job Object configured with:
 * - JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: When the runner process terminates or closes
 *   the job handle, the Windows NT kernel immediately kills all processes in the job.
 * - JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: Prevents unhandled crash dialogs.
 */
static HANDLE hal_windows_create_job_object(void) {
    HANDLE h_job = CreateJobObjectA(NULL, NULL);
    if (!h_job) {
        return NULL;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    memset(&jeli, 0, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;

    if (!SetInformationJobObject(h_job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        CloseHandle(h_job);
        return NULL;
    }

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
            ExitProcess(128 + ctrl_type);
            return TRUE;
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

int rico_hal_process_spawn_sandboxed(
    const rico_hal_process_params_t *params,
    rico_hal_process_result_t *out_result)
{
    if (!params || !out_result) return -1;
    memset(out_result, 0, sizeof(rico_hal_process_result_t));

    size_t max_out = (params->max_output_bytes > 0) ? params->max_output_bytes : RICO_HAL_MAX_OUTPUT_BYTES;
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
        h_stdin_read = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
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

    char cmdline[32768];
    hal_windows_build_cmdline(params, cmdline, sizeof(cmdline));

    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags |= STARTF_USESTDHANDLES;
    si.hStdOutput = h_stdout_write;
    si.hStdError = h_stderr_write;
    si.hStdInput = h_stdin_read ? h_stdin_read : GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));

    DWORD creation_flags = CREATE_SUSPENDED | CREATE_NO_WINDOW;

    BOOL ok = CreateProcessA(
        params->executable,
        cmdline[0] != '\0' ? cmdline : NULL,
        NULL,
        NULL,
        TRUE,
        creation_flags,
        NULL,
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

    if (!ok) {
        snprintf(out_result->error_message, sizeof(out_result->error_message),
                 "CreateProcessA failed for '%s' (Error: %lu)",
                 params->executable ? params->executable : cmdline, GetLastError());
        out_result->execution_failed = true;
        CloseHandle(h_stdout_read);
        CloseHandle(h_stderr_read);
        if (h_stdin_write) CloseHandle(h_stdin_write);
        CloseHandle(h_job);
        free(out_result->stdout_buf); out_result->stdout_buf = NULL;
        free(out_result->stderr_buf); out_result->stderr_buf = NULL;
        return -1;
    }

    /* Alt süreç henüz çalışmadan önce Job Object'e dahil edilir */
    if (!AssignProcessToJobObject(h_job, pi.hProcess)) {
        snprintf(out_result->error_message, sizeof(out_result->error_message),
                 "AssignProcessToJobObject failed (Error: %lu)", GetLastError());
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

    /* Stdin verisi varsa gönder ve yazma ucunu kapat */
    if (h_stdin_write) {
        DWORD bytes_written = 0;
        WriteFile(h_stdin_write, params->stdin_data, (DWORD)params->stdin_len, &bytes_written, NULL);
        CloseHandle(h_stdin_write);
        h_stdin_write = NULL;
    }

    /* Sürecin ana iş parçacığı serbest bırakılır */
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    /* WaitForSingleObject ve drain işlemleri bir sonraki blokta (Commit 12) bağlanacak */
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    out_result->exit_code = (int)exit_code;

    CloseHandle(pi.hProcess);
    CloseHandle(h_job);
    CloseHandle(h_stdout_read);
    CloseHandle(h_stderr_read);
    g_hal_active_process = NULL;
    g_hal_active_job = NULL;

    return 0;
}

#endif /* _WIN32 */
