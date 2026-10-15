#include "executor_python.h"
#include "arena.h"
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <unistd.h>

static void test_python_detection(void) {
    printf("  [TEST] Python 3 runtime detection...\n");
    char path[512];
    int rc = runner_detect_python3(path, sizeof(path));
    assert(rc == 0);
    assert(strlen(path) > 0);
    assert(access(path, X_OK) == 0);
    printf("    ✓ Detected python3 at: %s\n", path);

    // Negative tests: invalid arguments
    assert(runner_detect_python3(NULL, sizeof(path)) == ERR_PYTHON_INVALID_ARG);
    assert(runner_detect_python3(path, 0) == ERR_PYTHON_INVALID_ARG);
    assert(runner_detect_python3(path, 5) == ERR_PYTHON_INVALID_ARG); // too short
}

static void test_python_argv_builder(void) {
    printf("  [TEST] Python argv builder isolation flags (-I, -B)...\n");
    char *argv[16];
    const char *extra[] = {"--verbose", "--flag", NULL};

    int count = runner_build_python_argv("/usr/bin/python3", "/proc/self/fd/3", extra, argv, 16);
    assert(count == 6);
    assert(strcmp(argv[0], "/usr/bin/python3") == 0);
    assert(strcmp(argv[1], "-I") == 0);
    assert(strcmp(argv[2], "-B") == 0);
    assert(strcmp(argv[3], "/proc/self/fd/3") == 0);
    assert(strcmp(argv[4], "--verbose") == 0);
    assert(strcmp(argv[5], "--flag") == 0);
    assert(argv[6] == NULL);

    // Without extra args
    count = runner_build_python_argv("/usr/bin/python3", "script.py", NULL, argv, 16);
    assert(count == 4);
    assert(strcmp(argv[0], "/usr/bin/python3") == 0);
    assert(strcmp(argv[1], "-I") == 0);
    assert(strcmp(argv[2], "-B") == 0);
    assert(strcmp(argv[3], "script.py") == 0);
    assert(argv[4] == NULL);

    // Error handling on small buffer
    assert(runner_build_python_argv("/usr/bin/python3", "script.py", NULL, argv, 4) == ERR_PYTHON_INVALID_ARG);
    assert(runner_build_python_argv(NULL, "script.py", NULL, argv, 16) == ERR_PYTHON_INVALID_ARG);
    assert(runner_build_python_argv("/usr/bin/python3", NULL, NULL, argv, 16) == ERR_PYTHON_INVALID_ARG);
    assert(runner_build_python_argv("/usr/bin/python3", "script.py", NULL, NULL, 16) == ERR_PYTHON_INVALID_ARG);

    printf("    ✓ Python isolated argv flags verified.\n");
}

static void test_python_memfd_execution(void) {
    printf("  [TEST] Python execution via memfd with stdout capture...\n");
    memory_arena_t arena;
    bool ok = arena_init_dynamic(&arena, 256 * 1024);
    assert(ok);

    const char *py_code = "print('RICO_PYTHON_MEMFD_OK')\n";
    executor_result_t res;
    int rc = runner_execute_python_plugin((const uint8_t*)py_code, strlen(py_code), NULL, 10, &arena, &res);
    assert(rc == 0);
    assert(res.exit_code == 0);
    assert(!res.execution_failed);
    assert(!res.timed_out);
    assert(res.stdout_buf != NULL);
    assert(strstr(res.stdout_buf, "RICO_PYTHON_MEMFD_OK") != NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Python executed via memfd successfully.\n");
}

static void test_python_stdin_params(void) {
    printf("  [TEST] Python stdin parameter injection via anonymous pipe...\n");
    memory_arena_t arena;
    bool ok = arena_init_dynamic(&arena, 256 * 1024);
    assert(ok);

    const char *py_code =
        "import sys, json\n"
        "data = sys.stdin.read()\n"
        "parsed = json.loads(data)\n"
        "print('PARAM_VAL:' + str(parsed.get('test_key')))\n";

    const char *stdin_json = "{\"test_key\":\"evidence_test_42\"}";
    executor_result_t res;
    int rc = runner_execute_python_plugin((const uint8_t*)py_code, strlen(py_code), stdin_json, 10, &arena, &res);
    assert(rc == 0);
    assert(res.exit_code == 0);
    assert(res.stdout_buf != NULL);
    assert(strstr(res.stdout_buf, "PARAM_VAL:evidence_test_42") != NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Python stdin parameter injection verified.\n");
}

static void test_python_exit_code_and_stderr(void) {
    printf("  [TEST] Python exit code and stderr capture...\n");
    memory_arena_t arena;
    bool ok = arena_init_dynamic(&arena, 256 * 1024);
    assert(ok);

    const char *py_code =
        "import sys\n"
        "sys.stderr.write('CRITICAL_FAIL_TELEMETRY\\n')\n"
        "sys.exit(3)\n";

    executor_result_t res;
    int rc = runner_execute_python_plugin((const uint8_t*)py_code, strlen(py_code), NULL, 10, &arena, &res);
    assert(rc == 0);
    assert(res.exit_code == 3);
    assert(res.stderr_buf != NULL);
    assert(strstr(res.stderr_buf, "CRITICAL_FAIL_TELEMETRY") != NULL);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Non-zero exit code and stderr captured correctly.\n");
}

static void test_python_timeout_watchdog(void) {
    printf("  [TEST] Python execution timeout watchdog enforcement...\n");
    memory_arena_t arena;
    bool ok = arena_init_dynamic(&arena, 256 * 1024);
    assert(ok);

    const char *py_code =
        "import time\n"
        "time.sleep(10)\n";

    executor_result_t res;
    int rc = runner_execute_python_plugin((const uint8_t*)py_code, strlen(py_code), NULL, 1, &arena, &res);
    assert(rc == ERR_PYTHON_TIMEOUT);
    assert(res.timed_out);
    assert(res.execution_failed);

    arena_destroy_and_wipe(&arena);
    printf("    ✓ Python watchdog killed hanging execution on timeout.\n");
}

int main(void) {
    printf("[RUNNER TEST] Running executor python unit tests...\n");
    test_python_detection();
    test_python_argv_builder();
    test_python_memfd_execution();
    test_python_stdin_params();
    test_python_exit_code_and_stderr();
    test_python_timeout_watchdog();
    printf("  ✓ All executor python tests passed successfully.\n");
    return 0;
}
