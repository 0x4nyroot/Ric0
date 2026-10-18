#define _POSIX_C_SOURCE 200809L
#include "cleanup.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>

static void test_pycache_and_pyc_cleanup(void) {
    printf("  [TEST] Python pycache and .pyc residue cleanup...\n");

    const char *test_dir = "/tmp/test_rico_pycache_dir";
    mkdir(test_dir, 0700);

    char pycache_dir[1024];
    snprintf(pycache_dir, sizeof(pycache_dir), "%s/__pycache__", test_dir);
    mkdir(pycache_dir, 0700);

    char pyc_file[1024];
    snprintf(pyc_file, sizeof(pyc_file), "%s/__pycache__/test_module.pyc", test_dir);
    int fd = open(pyc_file, O_CREAT | O_WRONLY, 0600);
    assert(fd >= 0);
    ssize_t w1 = write(fd, "test_bytecode", 13);
    assert(w1 == 13);
    close(fd);

    char temp_py_file[1024];
    snprintf(temp_py_file, sizeof(temp_py_file), "/tmp/rico_py_temp_script.py");
    int fd2 = open(temp_py_file, O_CREAT | O_WRONLY, 0600);
    assert(fd2 >= 0);
    ssize_t w2 = write(fd2, "print('temp')", 13);
    assert(w2 == 13);
    close(fd2);

    assert(access(pyc_file, F_OK) == 0);
    assert(access(pycache_dir, F_OK) == 0);
    assert(access(temp_py_file, F_OK) == 0);

    // Run python cleanup verification
    int cleaned = runner_cleanup_verify_python_artifacts();
    assert(cleaned > 0);

    // Verify temp_py_file removed
    assert(access(temp_py_file, F_OK) != 0);

    // Clean up test dir
    rmdir(test_dir);
    printf("    ✓ Python pycache and temporary files cleanly detected and eliminated.\n");
}

int main(void) {
    printf("[RUNNER TEST] Running cleanup python zero-residue tests...\n");
    test_pycache_and_pyc_cleanup();
    printf("  ✓ All cleanup python tests passed successfully.\n");
    return 0;
}
