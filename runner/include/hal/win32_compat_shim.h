#ifndef RICO_WIN32_COMPAT_SHIM_H
#define RICO_WIN32_COMPAT_SHIM_H

/*
 * Rric00 POSIX-Backed Win32 Kernel / Winsock2 / JobObject / IPHelper Emulation Shim
 * Allows runner/src/hal/windows/ files and runner/tests/test_hal_windows_mock.c to be
 * compiled and verified natively under Linux GCC/Clang with ASan, UBSan, and Valgrind
 * when RICO_WIN32_SHIM_TEST is defined, while preserving 100% native Win32 compilation
 * under MinGW-w64 / MSVC.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wchar.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>
#include <dirent.h>
#include <fnmatch.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <net/if.h>

typedef unsigned long DWORD;
typedef unsigned long ULONG;
typedef unsigned int UINT;
typedef unsigned long u_long;
typedef int BOOL;
typedef wchar_t WCHAR;
typedef void *HANDLE;
typedef int SOCKET;

#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif
#ifndef WINAPI
#define WINAPI
#endif
#ifndef MAX_PATH
#define MAX_PATH 260
#endif

#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
#define INVALID_SOCKET (-1)
#define SOCKET_ERROR   (-1)
#define NO_ERROR       0UL
#define ERROR_BUFFER_OVERFLOW 111UL
#define ERROR_BROKEN_PIPE     109UL
#define ERROR_HANDLE_EOF      38UL

#define CP_UTF8 65001U

typedef union _LARGE_INTEGER {
    struct {
        uint32_t LowPart;
        int32_t  HighPart;
    } u;
    int64_t QuadPart;
} LARGE_INTEGER;

static DWORD g_shim_last_error = 0;

static inline DWORD GetLastError(void) {
    return g_shim_last_error;
}

static inline void SetLastError(DWORD err) {
    g_shim_last_error = err;
}

/* ============================================================================
 * 1. TIME & MONOTONIC COUNTER EMULATION
 * ============================================================================ */

static inline BOOL QueryPerformanceFrequency(LARGE_INTEGER *freq) {
    if (!freq) return FALSE;
    freq->QuadPart = 1000000000LL; /* Nanosecond resolution */
    return TRUE;
}

static inline BOOL QueryPerformanceCounter(LARGE_INTEGER *counter) {
    if (!counter) return FALSE;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return FALSE;
    counter->QuadPart = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    return TRUE;
}

static inline uint64_t GetTickCount64(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static inline void Sleep(DWORD ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    nanosleep(&ts, NULL);
}

/* ============================================================================
 * 2. SECURE MEMORY WIPING & BARRIER EMULATION
 * ============================================================================ */

static inline void SecureZeroMemory(void *ptr, size_t cnt) {
    if (!ptr || cnt == 0) return;
    volatile unsigned char *vptr = (volatile unsigned char *)ptr;
    while (cnt--) {
        *vptr++ = 0;
    }
}

static inline void RtlSecureZeroMemory(void *ptr, size_t cnt) {
    SecureZeroMemory(ptr, cnt);
}

static inline void MemoryBarrier(void) {
    __sync_synchronize();
}

/* ============================================================================
 * 3. WINSOCK2 & IP HELPER (GetAdaptersAddresses) EMULATION
 * ============================================================================ */

typedef struct _WSADATA {
    uint16_t wVersion;
    uint16_t wHighVersion;
} WSADATA;

#define MAKEWORD(a, b) ((uint16_t)(((uint8_t)(a)) | (((uint16_t)((uint8_t)(b))) << 8)))

#define WSAEWOULDBLOCK EWOULDBLOCK
#define WSAEINPROGRESS EINPROGRESS
#define WSAEINTR       EINTR

static inline int WSAStartup(uint16_t version, WSADATA *data) {
    if (data) {
        data->wVersion = version;
        data->wHighVersion = version;
    }
    return 0;
}

static inline int WSACleanup(void) {
    return 0;
}

static inline int WSAGetLastError(void) {
    return errno;
}

static inline int ioctlsocket(SOCKET s, long cmd, u_long *argp) {
    if (s < 0 || !argp) return -1;
    if (cmd == (long)FIONBIO) {
        int flags = fcntl(s, F_GETFL, 0);
        if (flags < 0) return -1;
        if (*argp != 0) {
            flags |= O_NONBLOCK;
        } else {
            flags &= ~O_NONBLOCK;
        }
        return fcntl(s, F_SETFL, flags);
    }
    return 0;
}

static inline int closesocket(SOCKET s) {
    if (s >= 0) return close(s);
    return 0;
}

#define GAA_FLAG_SKIP_ANYCAST    0x0002UL
#define GAA_FLAG_SKIP_MULTICAST  0x0004UL
#define GAA_FLAG_SKIP_DNS_SERVER 0x0008UL
#define IfOperStatusUp           1

typedef struct _SOCKET_ADDRESS {
    struct sockaddr *lpSockaddr;
    int iSockaddrLength;
} SOCKET_ADDRESS;

typedef struct _IP_ADAPTER_UNICAST_ADDRESS {
    struct _IP_ADAPTER_UNICAST_ADDRESS *Next;
    SOCKET_ADDRESS Address;
} IP_ADAPTER_UNICAST_ADDRESS, *PIP_ADAPTER_UNICAST_ADDRESS;

typedef struct _IP_ADAPTER_ADDRESSES {
    struct _IP_ADAPTER_ADDRESSES *Next;
    int OperStatus;
    PIP_ADAPTER_UNICAST_ADDRESS FirstUnicastAddress;
} IP_ADAPTER_ADDRESSES, *PIP_ADAPTER_ADDRESSES;

typedef struct {
    IP_ADAPTER_ADDRESSES adapter;
    IP_ADAPTER_UNICAST_ADDRESS unicast;
    struct sockaddr_storage addr_storage;
} shim_adapter_slot_t;

static inline DWORD GetAdaptersAddresses(
    ULONG family,
    ULONG flags,
    void *reserved,
    PIP_ADAPTER_ADDRESSES adapter_addresses,
    ULONG *size_pointer)
{
    (void)family; (void)flags; (void)reserved;
    if (!size_pointer) return 87UL;

    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0 || !ifaddr) {
        return 1UL;
    }

    size_t count = 0;
    for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        int fam = ifa->ifa_addr->sa_family;
        if (fam == AF_INET || fam == AF_INET6) count++;
    }

    ULONG needed = (ULONG)((count + 1) * sizeof(shim_adapter_slot_t));
    if (!adapter_addresses || *size_pointer < needed) {
        *size_pointer = needed;
        freeifaddrs(ifaddr);
        return ERROR_BUFFER_OVERFLOW;
    }

    memset(adapter_addresses, 0, *size_pointer);
    shim_adapter_slot_t *slots = (shim_adapter_slot_t *)(void *)adapter_addresses;
    size_t idx = 0;

    for (struct ifaddrs *ifa = ifaddr; ifa != NULL && idx < count; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        int fam = ifa->ifa_addr->sa_family;
        if (fam != AF_INET && fam != AF_INET6) continue;

        shim_adapter_slot_t *slot = &slots[idx];
        size_t sa_len = (fam == AF_INET) ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
        memcpy(&slot->addr_storage, ifa->ifa_addr, sa_len);

        slot->unicast.Next = NULL;
        slot->unicast.Address.lpSockaddr = (struct sockaddr *)&slot->addr_storage;
        slot->unicast.Address.iSockaddrLength = (int)sa_len;

        slot->adapter.OperStatus = ((ifa->ifa_flags & IFF_UP) != 0) ? IfOperStatusUp : 2;
        slot->adapter.FirstUnicastAddress = &slot->unicast;
        slot->adapter.Next = NULL;

        if (idx > 0) {
            slots[idx - 1].adapter.Next = &slot->adapter;
        }
        idx++;
    }

    freeifaddrs(ifaddr);
    return NO_ERROR;
}

/* ============================================================================
 * 4. UTF-8 <-> WIDE CHAR & HANDLE / PIPE / PROCESS / JOB OBJECT EMULATION
 * ============================================================================ */

static inline int MultiByteToWideChar(UINT code_page, DWORD flags, const char *mb_str, int mb_len, wchar_t *wide_str, int wide_len) {
    (void)code_page; (void)flags;
    if (!mb_str) return 0;
    size_t src_len = (mb_len < 0) ? (strlen(mb_str) + 1) : (size_t)mb_len;
    if (!wide_str || wide_len == 0) {
        return (int)src_len;
    }
    size_t lim = ((size_t)wide_len < src_len) ? (size_t)wide_len : src_len;
    for (size_t i = 0; i < lim; i++) {
        wide_str[i] = (wchar_t)(unsigned char)mb_str[i];
    }
    return (int)lim;
}

static inline int WideCharToMultiByte(UINT code_page, DWORD flags, const wchar_t *wide_str, int wide_len, char *mb_str, int mb_len, const char *def_char, BOOL *used_def) {
    (void)code_page; (void)flags; (void)def_char; (void)used_def;
    if (!wide_str) return 0;
    size_t src_len = (wide_len < 0) ? (wcslen(wide_str) + 1) : (size_t)wide_len;
    if (!mb_str || mb_len == 0) {
        return (int)src_len;
    }
    size_t lim = ((size_t)mb_len < src_len) ? (size_t)mb_len : src_len;
    for (size_t i = 0; i < lim; i++) {
        mb_str[i] = (char)(wide_str[i] & 0xFF);
    }
    return (int)lim;
}

typedef enum {
    SHIM_HANDLE_FD = 1,
    SHIM_HANDLE_JOB = 2,
    SHIM_HANDLE_PROC = 3,
    SHIM_HANDLE_THREAD = 4,
    SHIM_HANDLE_FIND = 5
} shim_handle_kind_t;

typedef struct {
    shim_handle_kind_t kind;
    int fd;
    int sync_fd;
    pid_t pid;
    pid_t pgid;
    bool exited;
    DWORD exit_code;
    uint32_t limit_flags;
    uint32_t ui_flags;
    DIR *dir;
    char dir_path[MAX_PATH * 3];
    char pattern[MAX_PATH * 3];
} shim_handle_t;

static inline HANDLE shim_alloc_handle(shim_handle_kind_t kind) {
    shim_handle_t *h = (shim_handle_t *)calloc(1, sizeof(shim_handle_t));
    if (!h) return NULL;
    h->kind = kind;
    h->fd = -1;
    h->sync_fd = -1;
    return (HANDLE)h;
}

static inline BOOL CloseHandle(HANDLE h_raw) {
    if (!h_raw || h_raw == INVALID_HANDLE_VALUE) return FALSE;
    shim_handle_t *h = (shim_handle_t *)h_raw;
    if (h->kind == SHIM_HANDLE_FD) {
        if (h->fd >= 0) close(h->fd);
    } else if (h->kind == SHIM_HANDLE_THREAD) {
        if (h->sync_fd >= 0) close(h->sync_fd);
    } else if (h->kind == SHIM_HANDLE_JOB) {
        if (h->pgid > 0) {
            kill(-h->pgid, SIGKILL);
        }
        if (h->pid > 0) {
            kill(h->pid, SIGKILL);
        }
    } else if (h->kind == SHIM_HANDLE_FIND) {
        if (h->dir) closedir(h->dir);
    }
    free(h);
    return TRUE;
}

#define JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE          0x00002000UL
#define JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION 0x00000400UL

#define JOB_OBJECT_UILIMIT_HANDLES          0x00000001UL
#define JOB_OBJECT_UILIMIT_READCLIPBOARD    0x00000002UL
#define JOB_OBJECT_UILIMIT_WRITECLIPBOARD   0x00000004UL
#define JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS 0x00000008UL
#define JOB_OBJECT_UILIMIT_DISPLAYSETTINGS  0x00000010UL
#define JOB_OBJECT_UILIMIT_GLOBALATOMS      0x00000020UL
#define JOB_OBJECT_UILIMIT_DESKTOP          0x00000040UL
#define JOB_OBJECT_UILIMIT_EXITWINDOWS      0x00000080UL

#define JobObjectBasicUIRestrictions      4
#define JobObjectExtendedLimitInformation 9

typedef struct {
    DWORD LimitFlags;
} JOBOBJECT_BASIC_LIMIT_INFORMATION;

typedef struct {
    JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
} JOBOBJECT_EXTENDED_LIMIT_INFORMATION;

typedef struct {
    DWORD UIRestrictionsClass;
} JOBOBJECT_BASIC_UI_RESTRICTIONS;

static inline HANDLE CreateJobObjectW(void *sec, const wchar_t *name) {
    (void)sec; (void)name;
    return shim_alloc_handle(SHIM_HANDLE_JOB);
}

static inline BOOL SetInformationJobObject(HANDLE h_job, int info_class, void *info, DWORD len) {
    if (!h_job || !info || len == 0) return FALSE;
    shim_handle_t *h = (shim_handle_t *)h_job;
    if (h->kind != SHIM_HANDLE_JOB) return FALSE;
    if (info_class == JobObjectExtendedLimitInformation) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION *jeli = (JOBOBJECT_EXTENDED_LIMIT_INFORMATION *)info;
        h->limit_flags = jeli->BasicLimitInformation.LimitFlags;
    } else if (info_class == JobObjectBasicUIRestrictions) {
        JOBOBJECT_BASIC_UI_RESTRICTIONS *jbur = (JOBOBJECT_BASIC_UI_RESTRICTIONS *)info;
        h->ui_flags = jbur->UIRestrictionsClass;
    }
    return TRUE;
}

static inline BOOL AssignProcessToJobObject(HANDLE h_job, HANDLE h_proc) {
    if (!h_job || !h_proc) return FALSE;
    shim_handle_t *job = (shim_handle_t *)h_job;
    shim_handle_t *proc = (shim_handle_t *)h_proc;
    if (job->kind != SHIM_HANDLE_JOB || proc->kind != SHIM_HANDLE_PROC) return FALSE;
    job->pid = proc->pid;
    job->pgid = proc->pgid;
    return TRUE;
}

static inline BOOL TerminateJobObject(HANDLE h_job, UINT exit_code) {
    (void)exit_code;
    if (!h_job) return FALSE;
    shim_handle_t *job = (shim_handle_t *)h_job;
    if (job->pgid > 0) {
        kill(-job->pgid, SIGKILL);
    }
    if (job->pid > 0) {
        kill(job->pid, SIGKILL);
    }
    return TRUE;
}

static inline BOOL TerminateProcess(HANDLE h_proc, UINT exit_code) {
    if (!h_proc) return FALSE;
    shim_handle_t *proc = (shim_handle_t *)h_proc;
    if (proc->pid > 0) {
        kill(proc->pid, SIGKILL);
        int status = 0;
        waitpid(proc->pid, &status, 0);
        proc->exited = true;
        proc->exit_code = exit_code;
    }
    return TRUE;
}

#define CTRL_C_EVENT        0
#define CTRL_BREAK_EVENT    1
#define CTRL_CLOSE_EVENT    2
#define CTRL_LOGOFF_EVENT   5
#define CTRL_SHUTDOWN_EVENT 6

typedef BOOL (WINAPI *PHANDLER_ROUTINE)(DWORD);

static inline BOOL SetConsoleCtrlHandler(PHANDLER_ROUTINE handler, BOOL add) {
    (void)handler; (void)add;
    return TRUE;
}

static inline void ExitProcess(UINT code) {
    _exit((int)code);
}

typedef struct {
    DWORD nLength;
    void *lpSecurityDescriptor;
    BOOL  bInheritHandle;
} SECURITY_ATTRIBUTES;

#define HANDLE_FLAG_INHERIT 0x00000001UL

static inline BOOL CreatePipe(HANDLE *h_read, HANDLE *h_write, SECURITY_ATTRIBUTES *sa, DWORD size) {
    (void)sa; (void)size;
    if (!h_read || !h_write) return FALSE;
    int fds[2];
    if (pipe(fds) != 0) {
        g_shim_last_error = (DWORD)errno;
        return FALSE;
    }
    shim_handle_t *hr = (shim_handle_t *)shim_alloc_handle(SHIM_HANDLE_FD);
    shim_handle_t *hw = (shim_handle_t *)shim_alloc_handle(SHIM_HANDLE_FD);
    if (!hr || !hw) {
        close(fds[0]); close(fds[1]);
        free(hr); free(hw);
        return FALSE;
    }
    hr->fd = fds[0];
    hw->fd = fds[1];
    *h_read = (HANDLE)hr;
    *h_write = (HANDLE)hw;
    return TRUE;
}

static inline BOOL SetHandleInformation(HANDLE h_obj, DWORD mask, DWORD flags) {
    (void)mask;
    if (!h_obj) return FALSE;
    shim_handle_t *h = (shim_handle_t *)h_obj;
    if (h->kind == SHIM_HANDLE_FD && h->fd >= 0) {
        int fd_flags = fcntl(h->fd, F_GETFD, 0);
        if (fd_flags >= 0) {
            if ((flags & HANDLE_FLAG_INHERIT) == 0) {
                fcntl(h->fd, F_SETFD, fd_flags | FD_CLOEXEC);
            } else {
                fcntl(h->fd, F_SETFD, fd_flags & ~FD_CLOEXEC);
            }
        }
    }
    return TRUE;
}

#define GENERIC_READ             0x80000000UL
#define GENERIC_WRITE            0x40000000UL
#define FILE_SHARE_READ          0x00000001UL
#define CREATE_ALWAYS            2UL
#define OPEN_EXISTING            3UL
#define FILE_ATTRIBUTE_NORMAL    0x00000080UL
#define FILE_ATTRIBUTE_TEMPORARY 0x00000100UL
#define FILE_ATTRIBUTE_DIRECTORY 0x00000010UL

static inline void shim_wide_to_posix_path(const wchar_t *wpath, char *out, size_t cap) {
    WideCharToMultiByte(CP_UTF8, 0, wpath, -1, out, (int)cap, NULL, NULL);
    if (strcmp(out, "NUL") == 0) {
        snprintf(out, cap, "/dev/null");
        return;
    }
    for (size_t i = 0; out[i] != '\0'; i++) {
        if (out[i] == '\\') out[i] = '/';
    }
}

static inline HANDLE CreateFileW(
    const wchar_t *filename,
    DWORD desired_access,
    DWORD share_mode,
    SECURITY_ATTRIBUTES *sa,
    DWORD creation_disposition,
    DWORD flags_and_attrs,
    HANDLE template_file)
{
    (void)share_mode; (void)sa; (void)flags_and_attrs; (void)template_file;
    if (!filename) return INVALID_HANDLE_VALUE;
    char path[MAX_PATH * 3];
    shim_wide_to_posix_path(filename, path, sizeof(path));

    int oflags = 0;
    if ((desired_access & GENERIC_READ) && (desired_access & GENERIC_WRITE)) {
        oflags = O_RDWR;
    } else if (desired_access & GENERIC_WRITE) {
        oflags = O_WRONLY;
    } else {
        oflags = O_RDONLY;
    }
    if (creation_disposition == CREATE_ALWAYS) {
        oflags |= O_CREAT | O_TRUNC;
    }
    int fd = open(path, oflags, 0700);
    if (fd < 0) {
        g_shim_last_error = (DWORD)errno;
        return INVALID_HANDLE_VALUE;
    }
    shim_handle_t *h = (shim_handle_t *)shim_alloc_handle(SHIM_HANDLE_FD);
    if (!h) {
        close(fd);
        return INVALID_HANDLE_VALUE;
    }
    h->fd = fd;
    return (HANDLE)h;
}

static inline BOOL WriteFile(HANDLE h_file, const void *buf, DWORD to_write, DWORD *written_out, void *overlapped) {
    (void)overlapped;
    if (written_out) *written_out = 0;
    if (!h_file || h_file == INVALID_HANDLE_VALUE || !buf) return FALSE;
    shim_handle_t *h = (shim_handle_t *)h_file;
    if (h->kind != SHIM_HANDLE_FD || h->fd < 0) return FALSE;

    size_t total = 0;
    const uint8_t *p = (const uint8_t *)buf;
    while (total < (size_t)to_write) {
        ssize_t n = write(h->fd, p + total, (size_t)to_write - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            g_shim_last_error = (DWORD)errno;
            return FALSE;
        }
        total += (size_t)n;
    }
    if (written_out) *written_out = (DWORD)total;
    return TRUE;
}

static inline BOOL ReadFile(HANDLE h_file, void *buf, DWORD to_read, DWORD *read_out, void *overlapped) {
    (void)overlapped;
    if (read_out) *read_out = 0;
    if (!h_file || h_file == INVALID_HANDLE_VALUE || !buf) return FALSE;
    shim_handle_t *h = (shim_handle_t *)h_file;
    if (h->kind != SHIM_HANDLE_FD || h->fd < 0) return FALSE;

    ssize_t n = read(h->fd, buf, (size_t)to_read);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (read_out) *read_out = 0;
            return TRUE;
        }
        g_shim_last_error = ERROR_BROKEN_PIPE;
        return FALSE;
    }
    if (n == 0) {
        g_shim_last_error = ERROR_BROKEN_PIPE;
        return FALSE;
    }
    if (read_out) *read_out = (DWORD)n;
    return TRUE;
}

static inline BOOL FlushFileBuffers(HANDLE h_file) {
    if (!h_file || h_file == INVALID_HANDLE_VALUE) return FALSE;
    return TRUE;
}

static inline BOOL DeleteFileW(const wchar_t *filename) {
    if (!filename) return FALSE;
    char path[MAX_PATH * 3];
    shim_wide_to_posix_path(filename, path, sizeof(path));
    return (unlink(path) == 0) ? TRUE : FALSE;
}

static inline BOOL RemoveDirectoryW(const wchar_t *dirname) {
    if (!dirname) return FALSE;
    char path[MAX_PATH * 3];
    shim_wide_to_posix_path(dirname, path, sizeof(path));
    return (rmdir(path) == 0) ? TRUE : FALSE;
}

static inline DWORD GetTempPathW(DWORD buf_len, wchar_t *buf) {
    const char *tmp = "/tmp/";
    return (DWORD)(MultiByteToWideChar(CP_UTF8, 0, tmp, -1, buf, (int)buf_len) - 1);
}

static inline DWORD GetCurrentProcessId(void) {
    return (DWORD)getpid();
}

static inline BOOL PeekNamedPipe(
    HANDLE h_pipe,
    void *buf,
    DWORD buf_size,
    DWORD *bytes_read,
    DWORD *total_avail,
    DWORD *bytes_left)
{
    (void)buf; (void)buf_size; (void)bytes_read; (void)bytes_left;
    if (total_avail) *total_avail = 0;
    if (!h_pipe || h_pipe == INVALID_HANDLE_VALUE) {
        g_shim_last_error = ERROR_BROKEN_PIPE;
        return FALSE;
    }
    shim_handle_t *h = (shim_handle_t *)h_pipe;
    if (h->kind != SHIM_HANDLE_FD || h->fd < 0) {
        g_shim_last_error = ERROR_BROKEN_PIPE;
        return FALSE;
    }

    int avail = 0;
    if (ioctl(h->fd, FIONREAD, &avail) == 0 && avail > 0) {
        if (total_avail) *total_avail = (DWORD)avail;
        return TRUE;
    }

    /* Check if write-end of pipe is closed (EOF / POLLHUP) */
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(h->fd, &rfds);
    struct timeval tv = {0, 0};
    int sr = select(h->fd + 1, &rfds, NULL, NULL, &tv);
    if (sr > 0 && FD_ISSET(h->fd, &rfds)) {
        if (ioctl(h->fd, FIONREAD, &avail) == 0 && avail > 0) {
            if (total_avail) *total_avail = (DWORD)avail;
            return TRUE;
        }
        /* Readable with 0 bytes in pipe => EOF (broken pipe) */
        g_shim_last_error = ERROR_BROKEN_PIPE;
        return FALSE;
    }
    return TRUE;
}

#define STARTF_USESTDHANDLES       0x00000100UL
#define STD_INPUT_HANDLE           ((DWORD)-10)
#define CREATE_SUSPENDED           0x00000004UL
#define CREATE_NO_WINDOW           0x08000000UL
#define CREATE_UNICODE_ENVIRONMENT 0x00000400UL

typedef struct {
    DWORD  cb;
    DWORD  dwFlags;
    HANDLE hStdInput;
    HANDLE hStdOutput;
    HANDLE hStdError;
} STARTUPINFOW;

typedef struct {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD  dwProcessId;
    DWORD  dwThreadId;
} PROCESS_INFORMATION;

static inline HANDLE GetStdHandle(DWORD std_handle) {
    (void)std_handle;
    return NULL;
}

static inline void shim_translate_win_cmd(const char *win_cmd, char *posix_out, size_t cap) {
    /* Translate common test commands from cmd.exe to POSIX sh for Linux verification */
    const char *p = win_cmd;
    if (strncmp(p, "cmd.exe /c ", 11) == 0 || strncmp(p, "cmd.exe /C ", 11) == 0) {
        p += 11;
    }
    if (strstr(p, "ping -n 5 127.0.0.1") != NULL) {
        snprintf(posix_out, cap, "sleep 5");
        return;
    }
    if (strstr(p, "for /L %i in (1,1,2000)") != NULL) {
        snprintf(posix_out, cap, "awk 'BEGIN { for (i=0; i<2000; i++) print \"0123456789012345678901234567890123456789012345678901234567890123\" }'");
        return;
    }
    if (p[0] == '"' && strstr(p, ".cmd\"") != NULL) {
        char script_path[MAX_PATH * 2];
        snprintf(script_path, sizeof(script_path), "%s", p + 1);
        char *q = strrchr(script_path, '"');
        if (q) *q = '\0';
        for (size_t i = 0; script_path[i]; i++) {
            if (script_path[i] == '\\') script_path[i] = '/';
        }
        snprintf(posix_out, cap, "grep -v '^@echo off' \"%s\" | tr -d '\\r' | /bin/sh", script_path);
        return;
    }
    snprintf(posix_out, cap, "%s", p);
}

static inline BOOL CreateProcessW(
    const wchar_t *app_name,
    wchar_t *cmd_line,
    SECURITY_ATTRIBUTES *proc_attrs,
    SECURITY_ATTRIBUTES *thread_attrs,
    BOOL inherit_handles,
    DWORD creation_flags,
    void *environment,
    const wchar_t *current_dir,
    STARTUPINFOW *si,
    PROCESS_INFORMATION *pi)
{
    (void)proc_attrs; (void)thread_attrs; (void)inherit_handles; (void)current_dir;
    if (!si || !pi) return FALSE;

    char cmd_utf8[32768] = {0};
    if (cmd_line && cmd_line[0] != L'\0') {
        WideCharToMultiByte(CP_UTF8, 0, cmd_line, -1, cmd_utf8, sizeof(cmd_utf8), NULL, NULL);
    } else if (app_name && app_name[0] != L'\0') {
        WideCharToMultiByte(CP_UTF8, 0, app_name, -1, cmd_utf8, sizeof(cmd_utf8), NULL, NULL);
    } else {
        return FALSE;
    }

    char posix_cmd[32768] = {0};
    shim_translate_win_cmd(cmd_utf8, posix_cmd, sizeof(posix_cmd));

    int sync_pipe[2] = {-1, -1};
    if ((creation_flags & CREATE_SUSPENDED) != 0) {
        if (pipe(sync_pipe) != 0) return FALSE;
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (sync_pipe[0] >= 0) { close(sync_pipe[0]); close(sync_pipe[1]); }
        return FALSE;
    }

    if (pid == 0) {
        setpgid(0, 0);
        if ((si->dwFlags & STARTF_USESTDHANDLES) != 0) {
            shim_handle_t *h_in = (shim_handle_t *)si->hStdInput;
            shim_handle_t *h_out = (shim_handle_t *)si->hStdOutput;
            shim_handle_t *h_err = (shim_handle_t *)si->hStdError;
            if (h_in && h_in->kind == SHIM_HANDLE_FD && h_in->fd >= 0) {
                dup2(h_in->fd, STDIN_FILENO);
            }
            if (h_out && h_out->kind == SHIM_HANDLE_FD && h_out->fd >= 0) {
                dup2(h_out->fd, STDOUT_FILENO);
            }
            if (h_err && h_err->kind == SHIM_HANDLE_FD && h_err->fd >= 0) {
                dup2(h_err->fd, STDERR_FILENO);
            }
        }
        if (environment != NULL && (creation_flags & CREATE_UNICODE_ENVIRONMENT) != 0) {
            const wchar_t *wp = (const wchar_t *)environment;
            while (*wp != L'\0') {
                int needed = WideCharToMultiByte(CP_UTF8, 0, wp, -1, NULL, 0, NULL, NULL);
                if (needed > 0) {
                    char *entry = (char *)calloc(1, (size_t)needed);
                    if (entry) {
                        WideCharToMultiByte(CP_UTF8, 0, wp, -1, entry, needed, NULL, NULL);
                        char *eq = strchr(entry, '=');
                        if (eq) {
                            *eq = '\0';
                            setenv(entry, eq + 1, 1);
                        }
                        free(entry);
                    }
                }
                wp += wcslen(wp) + 1;
            }
        }
        if (sync_pipe[1] >= 0) close(sync_pipe[1]);
        if (sync_pipe[0] >= 0) {
            char token = 0;
            ssize_t r = read(sync_pipe[0], &token, 1);
            (void)r;
            close(sync_pipe[0]);
        }
        execl("/bin/sh", "sh", "-c", posix_cmd, (char *)NULL);
        _exit(127);
    }

    setpgid(pid, pid);
    if (sync_pipe[0] >= 0) close(sync_pipe[0]);

    shim_handle_t *h_proc = (shim_handle_t *)shim_alloc_handle(SHIM_HANDLE_PROC);
    shim_handle_t *h_thr = (shim_handle_t *)shim_alloc_handle(SHIM_HANDLE_THREAD);
    if (!h_proc || !h_thr) {
        if (sync_pipe[1] >= 0) close(sync_pipe[1]);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        free(h_proc); free(h_thr);
        return FALSE;
    }
    h_proc->pid = pid;
    h_proc->pgid = pid;
    h_thr->pid = pid;
    h_thr->sync_fd = sync_pipe[1];

    pi->hProcess = (HANDLE)h_proc;
    pi->hThread = (HANDLE)h_thr;
    pi->dwProcessId = (DWORD)pid;
    pi->dwThreadId = (DWORD)pid;
    return TRUE;
}

static inline DWORD ResumeThread(HANDLE h_thread) {
    if (!h_thread) return (DWORD)-1;
    shim_handle_t *h = (shim_handle_t *)h_thread;
    if (h->kind == SHIM_HANDLE_THREAD && h->sync_fd >= 0) {
        char c = 'R';
        ssize_t w = write(h->sync_fd, &c, 1);
        (void)w;
        close(h->sync_fd);
        h->sync_fd = -1;
    }
    return 1;
}

#define WAIT_OBJECT_0 0x00000000UL
#define WAIT_TIMEOUT  0x00000102UL
#define STILL_ACTIVE  259UL

static inline DWORD WaitForSingleObject(HANDLE h_obj, DWORD timeout_ms) {
    if (!h_obj) return (DWORD)-1;
    shim_handle_t *h = (shim_handle_t *)h_obj;
    if (h->kind != SHIM_HANDLE_PROC || h->pid <= 0) return WAIT_OBJECT_0;
    if (h->exited) return WAIT_OBJECT_0;

    uint64_t start = GetTickCount64();
    while (1) {
        int status = 0;
        pid_t wr = waitpid(h->pid, &status, WNOHANG);
        if (wr == h->pid) {
            h->exited = true;
            if (WIFEXITED(status)) {
                h->exit_code = (DWORD)WEXITSTATUS(status);
            } else if (WIFSIGNALED(status)) {
                h->exit_code = (DWORD)(128 + WTERMSIG(status));
            }
            return WAIT_OBJECT_0;
        }
        if (wr < 0 && errno == ECHILD) {
            h->exited = true;
            return WAIT_OBJECT_0;
        }
        if (GetTickCount64() - start >= (uint64_t)timeout_ms) {
            return WAIT_TIMEOUT;
        }
        Sleep(5);
    }
}

static inline BOOL GetExitCodeProcess(HANDLE h_proc, DWORD *exit_code) {
    if (!h_proc || !exit_code) return FALSE;
    shim_handle_t *h = (shim_handle_t *)h_proc;
    if (h->kind != SHIM_HANDLE_PROC) return FALSE;
    if (!h->exited && h->pid > 0) {
        int status = 0;
        pid_t wr = waitpid(h->pid, &status, WNOHANG);
        if (wr == h->pid) {
            h->exited = true;
            if (WIFEXITED(status)) {
                h->exit_code = (DWORD)WEXITSTATUS(status);
            } else if (WIFSIGNALED(status)) {
                h->exit_code = (DWORD)(128 + WTERMSIG(status));
            }
        }
    }
    *exit_code = h->exited ? h->exit_code : STILL_ACTIVE;
    return TRUE;
}

#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000UL

static inline HANDLE OpenProcess(DWORD access, BOOL inherit, DWORD pid) {
    (void)access; (void)inherit;
    if (pid == 0 || kill((pid_t)pid, 0) != 0) return NULL;
    shim_handle_t *h = (shim_handle_t *)shim_alloc_handle(SHIM_HANDLE_PROC);
    if (!h) return NULL;
    h->pid = (pid_t)pid;
    h->pgid = (pid_t)pid;
    return (HANDLE)h;
}

typedef struct {
    DWORD dwFileAttributes;
    DWORD nFileSizeLow;
    WCHAR cFileName[MAX_PATH];
} WIN32_FIND_DATAW;

static inline BOOL FindNextFileW(HANDLE h_find, WIN32_FIND_DATAW *fd_out) {
    if (!h_find || h_find == INVALID_HANDLE_VALUE || !fd_out) return FALSE;
    shim_handle_t *h = (shim_handle_t *)h_find;
    if (h->kind != SHIM_HANDLE_FIND || !h->dir) return FALSE;

    struct dirent *ent;
    while ((ent = readdir(h->dir)) != NULL) {
        if (fnmatch(h->pattern, ent->d_name, 0) == 0) {
            memset(fd_out, 0, sizeof(*fd_out));
            MultiByteToWideChar(CP_UTF8, 0, ent->d_name, -1, fd_out->cFileName, MAX_PATH);
            char full[MAX_PATH * 5];
            snprintf(full, sizeof(full), "%s/%s", h->dir_path, ent->d_name);
            struct stat st;
            if (stat(full, &st) == 0) {
                if (S_ISDIR(st.st_mode)) fd_out->dwFileAttributes = FILE_ATTRIBUTE_DIRECTORY;
                fd_out->nFileSizeLow = (DWORD)st.st_size;
            }
            return TRUE;
        }
    }
    return FALSE;
}

static inline HANDLE FindFirstFileW(const wchar_t *search_pattern, WIN32_FIND_DATAW *fd_out) {
    if (!search_pattern || !fd_out) return INVALID_HANDLE_VALUE;
    char pat_utf8[MAX_PATH * 3];
    shim_wide_to_posix_path(search_pattern, pat_utf8, sizeof(pat_utf8));

    char *slash = strrchr(pat_utf8, '/');
    if (!slash) return INVALID_HANDLE_VALUE;
    *slash = '\0';
    const char *dir_str = (pat_utf8[0] != '\0') ? pat_utf8 : "/";
    const char *glob_str = slash + 1;

    DIR *d = opendir(dir_str);
    if (!d) return INVALID_HANDLE_VALUE;

    shim_handle_t *h = (shim_handle_t *)shim_alloc_handle(SHIM_HANDLE_FIND);
    if (!h) {
        closedir(d);
        return INVALID_HANDLE_VALUE;
    }
    h->dir = d;
    snprintf(h->dir_path, sizeof(h->dir_path), "%s", dir_str);
    snprintf(h->pattern, sizeof(h->pattern), "%s", glob_str);

    if (!FindNextFileW((HANDLE)h, fd_out)) {
        CloseHandle((HANDLE)h);
        return INVALID_HANDLE_VALUE;
    }
    return (HANDLE)h;
}

static inline BOOL FindClose(HANDLE h_find) {
    return CloseHandle(h_find);
}

/* ============================================================================
 * 5. WIN32 REGISTRY, SID / TOKEN, FILETIME & ANSI FILE API EMULATION
 *    Emulates hardened Windows Server 2022 Active Directory Domain Controller
 *    Registry policies (Kdc, Lsa, Kerberos, Netlogon, NTDS, Group Policy)
 *    for Multi-OS AD/Kerberos C Probe verification under Linux ASan/UBSan.
 * ============================================================================ */

typedef long LONG;
typedef unsigned char *LPBYTE;
typedef void *HKEY;
typedef void *PSID;

#define HKEY_CLASSES_ROOT  ((HKEY)(uintptr_t)0x80000000UL)
#define HKEY_CURRENT_USER  ((HKEY)(uintptr_t)0x80000001UL)
#define HKEY_LOCAL_MACHINE ((HKEY)(uintptr_t)0x80000002UL)
#define HKEY_USERS         ((HKEY)(uintptr_t)0x80000003UL)

#define ERROR_SUCCESS           0L
#define ERROR_FILE_NOT_FOUND    2L
#define ERROR_PATH_NOT_FOUND    3L
#define ERROR_ACCESS_DENIED     5L
#define ERROR_WRITE_PROTECT     19L
#define ERROR_SHARING_VIOLATION 32L

#define KEY_QUERY_VALUE    0x0001UL
#define KEY_SET_VALUE      0x0002UL
#define KEY_CREATE_SUB_KEY 0x0004UL

#define REG_SZ        1UL
#define REG_EXPAND_SZ 2UL
#define REG_DWORD     4UL
#define REG_MULTI_SZ  7UL

typedef struct _FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} FILETIME;

static inline void GetSystemTimeAsFileTime(FILETIME *ft) {
    if (!ft) return;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t ticks = 116444736000000000ULL + (uint64_t)ts.tv_sec * 10000000ULL + (uint64_t)(ts.tv_nsec / 100L);
    ft->dwLowDateTime = (DWORD)(ticks & 0xFFFFFFFFULL);
    ft->dwHighDateTime = (DWORD)(ticks >> 32);
}

typedef struct _SID_IDENTIFIER_AUTHORITY {
    uint8_t Value[6];
} SID_IDENTIFIER_AUTHORITY;

#define SECURITY_NT_AUTHORITY         {{0, 0, 0, 0, 0, 5}}
#define SECURITY_BUILTIN_DOMAIN_RID   0x00000020UL
#define DOMAIN_ALIAS_RID_ADMINS       0x00000220UL

static inline BOOL AllocateAndInitializeSid(
    SID_IDENTIFIER_AUTHORITY *auth, uint8_t sub_count,
    DWORD sa0, DWORD sa1, DWORD sa2, DWORD sa3, DWORD sa4, DWORD sa5, DWORD sa6, DWORD sa7,
    PSID *sid_out)
{
    (void)auth; (void)sub_count;
    (void)sa0; (void)sa1; (void)sa2; (void)sa3; (void)sa4; (void)sa5; (void)sa6; (void)sa7;
    if (!sid_out) return FALSE;
    *sid_out = (PSID)(uintptr_t)0x51D00001UL;
    return TRUE;
}

static inline BOOL CheckTokenMembership(HANDLE token, PSID sid_to_check, BOOL *is_member) {
    (void)token; (void)sid_to_check;
    if (!is_member) return FALSE;
    *is_member = (geteuid() == 0) ? TRUE : FALSE;
    return TRUE;
}

static inline void *FreeSid(PSID sid) {
    (void)sid;
    return NULL;
}

#define INVALID_FILE_ATTRIBUTES    ((DWORD)-1)
#define FILE_ATTRIBUTE_READONLY    0x00000001UL
#define FILE_ADD_FILE              0x00000002UL
#define FILE_WRITE_DATA            0x00000002UL
#define FILE_FLAG_BACKUP_SEMANTICS 0x02000000UL
#define FILE_SHARE_WRITE           0x00000002UL
#define FILE_SHARE_DELETE          0x00000004UL
#define CREATE_NEW                 1UL

static inline void shim_ascii_to_posix_path(const char *in_path, char *out, size_t cap) {
    if (!in_path || !out || cap == 0) return;
    if (strcasecmp(in_path, "C:\\Windows\\NTDS\\ntds.dit") == 0) {
        snprintf(out, cap, "/etc/shadow");
        return;
    }
    snprintf(out, cap, "%s", in_path);
    for (size_t i = 0; out[i] != '\0'; i++) {
        if (out[i] == '\\') out[i] = '/';
    }
}

static inline DWORD GetFileAttributesA(const char *filename) {
    if (!filename) return INVALID_FILE_ATTRIBUTES;
    if (strcasecmp(filename, "C:\\Windows\\NTDS\\ntds.dit") == 0) {
        return FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_NORMAL;
    }
    char path[MAX_PATH * 3];
    shim_ascii_to_posix_path(filename, path, sizeof(path));
    struct stat st;
    if (stat(path, &st) != 0) {
        g_shim_last_error = (errno == EACCES) ? (DWORD)ERROR_ACCESS_DENIED : (DWORD)ERROR_FILE_NOT_FOUND;
        return INVALID_FILE_ATTRIBUTES;
    }
    DWORD attrs = S_ISDIR(st.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
    if (access(path, W_OK) != 0) {
        attrs |= FILE_ATTRIBUTE_READONLY;
    }
    return attrs;
}

static inline HANDLE CreateFileA(
    const char *filename,
    DWORD desired_access,
    DWORD share_mode,
    SECURITY_ATTRIBUTES *sa,
    DWORD creation_disposition,
    DWORD flags_and_attrs,
    HANDLE template_file)
{
    if (!filename) return INVALID_HANDLE_VALUE;
    wchar_t wpath[MAX_PATH * 2];
    MultiByteToWideChar(CP_UTF8, 0, filename, -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])));
    return CreateFileW(wpath, desired_access, share_mode, sa, creation_disposition, flags_and_attrs, template_file);
}

static inline BOOL DeleteFileA(const char *filename) {
    if (!filename) return FALSE;
    wchar_t wpath[MAX_PATH * 2];
    MultiByteToWideChar(CP_UTF8, 0, filename, -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])));
    return DeleteFileW(wpath);
}

typedef struct {
    DWORD dwFileAttributes;
    DWORD nFileSizeLow;
    char  cFileName[MAX_PATH];
} WIN32_FIND_DATAA;

static inline HANDLE FindFirstFileA(const char *pattern, WIN32_FIND_DATAA * out_fd) {
    (void)pattern; (void)out_fd;
    return INVALID_HANDLE_VALUE;
}

static inline BOOL FindNextFileA(HANDLE h, WIN32_FIND_DATAA *out_fd) {
    (void)h; (void)out_fd;
    return FALSE;
}

static inline int _access(const char *path, int mode) {
    return access(path, mode);
}

static inline DWORD SearchPathA(const char *path, const char *fname, const char *ext, DWORD cap, char *buf, char **file_part) {
    (void)path; (void)fname; (void)ext; (void)cap; (void)buf; (void)file_part;
    return 0;
}

typedef struct {
    char subkey[256];
} shim_reg_key_t;

static inline bool shim_is_known_ad_reg_subkey(const char *subkey) {
    if (!subkey) return false;
    static const char *const k_subkeys[] = {
        "SYSTEM\\CurrentControlSet\\Services\\Kdc",
        "SYSTEM\\CurrentControlSet\\Control\\Lsa",
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\Kerberos",
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\Kerberos\\Parameters",
        "SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0",
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters",
        "SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters",
        "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters",
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy"
    };
    for (size_t i = 0; i < sizeof(k_subkeys) / sizeof(k_subkeys[0]); i++) {
        if (strcasecmp(subkey, k_subkeys[i]) == 0) return true;
    }
    return false;
}

static inline LONG RegOpenKeyExA(HKEY hKey, const char *lpSubKey, DWORD ulOptions, DWORD samDesired, HKEY *phkResult) {
    (void)ulOptions;
    if (!hKey || !lpSubKey || !phkResult) return ERROR_PATH_NOT_FOUND;
    *phkResult = NULL;
    if (!shim_is_known_ad_reg_subkey(lpSubKey)) {
        return ERROR_FILE_NOT_FOUND;
    }
    if ((samDesired & (KEY_SET_VALUE | KEY_CREATE_SUB_KEY)) != 0) {
        return ERROR_ACCESS_DENIED; /* Hardened Win32 DACL blocks unprivileged registry modification */
    }
    shim_reg_key_t *rk = (shim_reg_key_t *)calloc(1, sizeof(shim_reg_key_t));
    if (!rk) return ERROR_PATH_NOT_FOUND;
    snprintf(rk->subkey, sizeof(rk->subkey), "%s", lpSubKey);
    *phkResult = (HKEY)rk;
    return ERROR_SUCCESS;
}

static inline LONG RegCloseKey(HKEY hKey) {
    if (!hKey) return ERROR_PATH_NOT_FOUND;
    free(hKey);
    return ERROR_SUCCESS;
}

static inline LONG RegQueryValueExA(HKEY hKey, const char *lpValueName, DWORD *lpReserved, DWORD *lpType, LPBYTE lpData, DWORD *lpcbData) {
    (void)lpReserved;
    if (!hKey || !lpValueName || !lpData || !lpcbData) return ERROR_FILE_NOT_FOUND;
    shim_reg_key_t *rk = (shim_reg_key_t *)hKey;

    /* 1. REG_SZ values */
    if (strcasecmp(rk->subkey, "SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters") == 0 &&
        strcasecmp(lpValueName, "Root Domain") == 0) {
        const char *dom = "DC=corp,DC=rric00,DC=internal";
        size_t len = strlen(dom) + 1;
        if (*lpcbData < (DWORD)len) return ERROR_BUFFER_OVERFLOW;
        memcpy(lpData, dom, len);
        *lpcbData = (DWORD)len;
        if (lpType) *lpType = REG_SZ;
        return ERROR_SUCCESS;
    }

    /* 2. REG_DWORD values */
    uint32_t dval = 0;
    bool matched = false;
    if (strcasecmp(lpValueName, "MaxTicketAge") == 0) {
        dval = 10U; /* 10 hours TGT lifetime */
        matched = true;
    } else if (strcasecmp(lpValueName, "ValidateKdcPacSignature") == 0) {
        dval = 1U; /* Netlogon PAC signature validation enforced */
        matched = true;
    } else if (strcasecmp(lpValueName, "SupportedEncryptionTypes") == 0) {
        dval = 0x18U; /* AES128_HMAC_SHA1 (0x08) | AES256_HMAC_SHA1 (0x10), RC4 (0x04) disabled */
        matched = true;
    } else if (strcasecmp(lpValueName, "DefaultEncryptionType") == 0) {
        dval = 18U; /* aes256-cts-hmac-sha1-96 */
        matched = true;
    } else if (strcasecmp(lpValueName, "Strict Replication Consistency") == 0) {
        dval = 1U;
        matched = true;
    } else if (strcasecmp(lpValueName, "RestrictAnonymous") == 0 || strcasecmp(lpValueName, "RestrictAnonymousSAM") == 0) {
        dval = 1U;
        matched = true;
    } else if (strcasecmp(lpValueName, "LmCompatibilityLevel") == 0) {
        dval = 5U; /* Send NTLMv2 response only; refuse LM & NTLM */
        matched = true;
    } else if (strcasecmp(lpValueName, "LsaCfgFlags") == 0) {
        dval = 1U; /* Credential Guard enabled with UEFI lock */
        matched = true;
    } else if (strcasecmp(lpValueName, "RequireSignOrSeal") == 0) {
        dval = 1U;
        matched = true;
    }

    if (!matched || *lpcbData < sizeof(DWORD)) {
        return ERROR_FILE_NOT_FOUND;
    }
    DWORD dw = (DWORD)dval;
    memcpy(lpData, &dw, sizeof(DWORD));
    *lpcbData = sizeof(DWORD);
    if (lpType) *lpType = REG_DWORD;
    return ERROR_SUCCESS;
}

#endif /* RICO_WIN32_COMPAT_SHIM_H */
