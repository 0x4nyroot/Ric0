#include "executor_python.h"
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

int main(void) {
    printf("[RUNNER TEST] Running executor python unit tests...\n");
    test_python_detection();
    test_python_argv_builder();
    printf("  ✓ All executor python basic tests passed successfully.\n");
    return 0;
}
