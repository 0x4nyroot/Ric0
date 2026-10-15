#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include "executor_python.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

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
            char *token = strtok_r(path_copy, ":", &saveptr);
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
    (void)code;
    (void)code_len;
    (void)stdin_params;
    (void)timeout_sec;
    (void)arena;
    if (result) {
        memset(result, 0, sizeof(*result));
        result->execution_failed = true;
        snprintf(result->error_message, sizeof(result->error_message),
                 "runner_execute_python_plugin stub");
    }
    return ERR_PYTHON_EXEC_FAILED;
}
