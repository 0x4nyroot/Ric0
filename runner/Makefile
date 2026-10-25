CC ?= gcc
CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O2 -Iinclude -Iinclude/crypto

MUSL_CC ?= musl-gcc
WIN_CC ?= x86_64-w64-mingw32-gcc
WIN_CFLAGS ?= -Wall -Wextra -Werror -std=c11 -O2 -Iinclude -Iinclude/crypto
WIN_LDFLAGS ?= -lws2_32 -liphlpapi

CRYPTO_SRC = src/crypto/monocypher.c src/crypto/monocypher-ed25519.c src/crypto.c
HAL_LINUX_SRC = src/hal/linux/hal_linux_process.c src/hal/linux/hal_linux_net.c src/hal/linux/hal_linux_memory.c src/hal/linux/hal_linux_time.c src/hal/linux/hal_linux_interface.c
HAL_WINDOWS_SRC = src/hal/windows/hal_windows_process.c src/hal/windows/hal_windows_net.c src/hal/windows/hal_windows_memory.c src/hal/windows/hal_windows_time.c src/hal/windows/hal_windows_interface.c

COMMON_SRC = src/arena.c src/cleanup.c src/scope.c src/protocol.c src/handshake.c src/network.c src/session.c src/executor.c src/executor_python.c $(CRYPTO_SRC) $(HAL_LINUX_SRC)
COMMON_WIN_SRC = src/arena.c src/cleanup.c src/scope.c src/protocol.c src/handshake.c src/network.c src/session.c src/executor.c src/executor_python.c $(CRYPTO_SRC) $(HAL_WINDOWS_SRC)

BUILD_DIR ?= build
OBJ_DIR = $(BUILD_DIR)/obj
ASAN_OBJ_DIR = $(BUILD_DIR)/asan
WIN_OBJ_DIR = $(BUILD_DIR)/win
REPORTS_DIR = reports
VALGRIND_XML_DIR = $(REPORTS_DIR)/valgrind

COMMON_OBJS = $(patsubst src/%.c, $(OBJ_DIR)/%.o, $(COMMON_SRC))
COMMON_OBJ = $(COMMON_OBJS)

TEST_BINS = bin/test_arena bin/test_protocol bin/test_executor bin/test_executor_python bin/test_cleanup_python bin/test_crypto bin/test_handshake bin/test_network bin/test_interop_client bin/test_scope bin/test_scope_phase10 bin/test_scope_security bin/test_hal_linux bin/test_e2e_lifecycle bin/test_plugin_lifecycle_valgrind bin/test_valgrind_lifecycle bin/test_asan_comprehensive bin/test_crash_resilience
RUNNER_BIN = bin/rico-runner
MUSL_BIN = bin/rico_runner_musl
WIN_BIN = bin/rico_runner.exe
WIN_TEST_BIN = bin/test_hal_windows_mock.exe

all: $(RUNNER_BIN)

musl: $(MUSL_BIN)

$(MUSL_BIN): src/main.c $(COMMON_SRC) | bin
	$(MUSL_CC) $(CFLAGS) -static $^ -o $@

windows: $(WIN_BIN) $(WIN_TEST_BIN)

$(WIN_BIN): src/main.c $(COMMON_WIN_SRC) | bin
	$(WIN_CC) $(WIN_CFLAGS) $^ $(WIN_LDFLAGS) -o $@

$(WIN_TEST_BIN): tests/test_hal_windows_mock.c $(HAL_WINDOWS_SRC) | bin
	$(WIN_CC) $(WIN_CFLAGS) $^ $(WIN_LDFLAGS) -o $@

test_windows: $(WIN_TEST_BIN)
	wine $(WIN_TEST_BIN)

$(BUILD_DIR):
	mkdir -p $(OBJ_DIR) $(ASAN_OBJ_DIR) $(WIN_OBJ_DIR)

$(OBJ_DIR)/%.o: src/%.c | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

bin:
	mkdir -p bin

$(RUNNER_BIN): src/main.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_arena: tests/test_arena.c src/arena.c src/cleanup.c $(HAL_LINUX_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_protocol: tests/test_protocol.c src/protocol.c src/arena.c src/cleanup.c $(HAL_LINUX_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_executor: tests/test_executor.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_executor_python: tests/test_executor_python.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_cleanup_python: tests/test_cleanup_python.c src/cleanup.c src/arena.c $(HAL_LINUX_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_crypto: tests/test_crypto.c src/protocol.c src/arena.c src/cleanup.c $(CRYPTO_SRC) $(HAL_LINUX_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_handshake: tests/test_handshake.c src/handshake.c src/protocol.c src/arena.c src/cleanup.c $(CRYPTO_SRC) $(HAL_LINUX_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_network: tests/test_network.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_interop_client: tests/test_interop_client.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_scope: tests/test_scope.c src/scope.c src/arena.c src/cleanup.c $(CRYPTO_SRC) $(HAL_LINUX_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_scope_phase10: tests/test_scope_phase10.c src/scope.c src/arena.c src/cleanup.c $(CRYPTO_SRC) $(HAL_LINUX_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_scope_security: tests/test_scope_security.c src/scope.c src/arena.c src/cleanup.c $(CRYPTO_SRC) $(HAL_LINUX_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_hal_linux: tests/test_hal_linux.c $(HAL_LINUX_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_e2e_lifecycle: tests/test_e2e_lifecycle.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_plugin_lifecycle_valgrind: tests/test_plugin_lifecycle_valgrind.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_valgrind_lifecycle: tests/test_valgrind_lifecycle.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_asan_comprehensive: tests/test_asan_comprehensive.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_crash_resilience: tests/test_crash_resilience.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/benchmark_startup: tests/benchmark_startup.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/benchmark_memory: tests/benchmark_memory.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

benchmark: bin/benchmark_startup bin/benchmark_memory
	./bin/benchmark_startup
	./bin/benchmark_memory

test: $(TEST_BINS)
	./bin/test_arena
	./bin/test_protocol
	./bin/test_executor
	./bin/test_executor_python
	./bin/test_cleanup_python
	./bin/test_crypto
	./bin/test_handshake
	./bin/test_network
	./bin/test_interop_client
	./bin/test_scope
	./bin/test_scope_phase10
	./bin/test_scope_security
	./bin/test_hal_linux
	./bin/test_e2e_lifecycle
	./bin/test_plugin_lifecycle_valgrind
	./bin/test_valgrind_lifecycle
	./bin/test_asan_comprehensive
	./bin/test_crash_resilience

test_asan: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -fsanitize=address,undefined -Iinclude -Iinclude/crypto
test_asan: clean test

test_asan_full: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -fsanitize=address,undefined -Iinclude -Iinclude/crypto
test_asan_full: clean bin/test_asan_comprehensive bin/test_valgrind_lifecycle
	./bin/test_asan_comprehensive
	./bin/test_valgrind_lifecycle
	@echo "✓ All AddressSanitizer and UndefinedBehaviorSanitizer checks passed with 0 errors."

test_valgrind_full: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -Iinclude -Iinclude/crypto
test_valgrind_full: clean bin/test_valgrind_lifecycle
	@if command -v valgrind > /dev/null 2>&1; then \
		echo "[VALGRIND] Running comprehensive full lifecycle zero-leak verification..."; \
		valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes --error-exitcode=1 ./bin/test_valgrind_lifecycle || exit 1; \
		echo "✓ Comprehensive Valgrind verification passed with 0 leaks."; \
	else \
		echo "[INFO] Valgrind not found in PATH; executing test with ASan..."; \
		$(MAKE) test_asan; \
	fi

valgrind: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -Iinclude -Iinclude/crypto
valgrind: clean $(TEST_BINS)
	@if command -v valgrind > /dev/null 2>&1; then \
		for t in $(TEST_BINS); do \
			echo "[VALGRIND] Testing $$t..."; \
			valgrind --leak-check=full --show-leak-kinds=all --error-exitcode=1 ./$$t || exit 1; \
		done; \
		echo "✓ Valgrind 0-byte memory leak check passed on all test suites."; \
	else \
		echo "[INFO] Valgrind not found in path; executing AddressSanitizer leak check (test_asan)..."; \
		$(MAKE) test_asan; \
	fi

static: CFLAGS += -static
static: clean $(RUNNER_BIN)
	strip $(RUNNER_BIN)

clean:
	rm -rf $(BUILD_DIR) $(REPORTS_DIR) bin src/*.o

.PHONY: all test test_asan test_asan_full test_valgrind_full valgrind static musl windows clean

