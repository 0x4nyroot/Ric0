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

int rico_hal_process_spawn_sandboxed(
    const rico_hal_process_params_t *params,
    rico_hal_process_result_t *out_result)
{
    (void)params;
    if (!out_result) return -1;
    memset(out_result, 0, sizeof(rico_hal_process_result_t));

    HANDLE h_job = hal_windows_create_job_object();
    if (!h_job) {
        snprintf(out_result->error_message, sizeof(out_result->error_message),
                 "Failed to create Win32 Job Object with KILL_ON_JOB_CLOSE");
        out_result->execution_failed = true;
        return -1;
    }
    CloseHandle(h_job);
    return 0;
}

#endif /* _WIN32 */
