CC ?= gcc
CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O2 -Iinclude -Iinclude/crypto -I../plugins/sdk/c/include

VALGRIND_BIN ?= valgrind
CLANG_BIN ?= clang
MUSL_CC ?= musl-gcc
WIN_CC ?= x86_64-w64-mingw32-gcc
WIN_CFLAGS ?= -Wall -Wextra -Werror -std=c11 -O2 -Iinclude -Iinclude/crypto -I../plugins/sdk/c/include
WIN_LDFLAGS ?= -lws2_32 -liphlpapi -lsecur32 -ladvapi32

CRYPTO_SRC = src/crypto/monocypher.c src/crypto/monocypher-ed25519.c src/crypto.c
HAL_LINUX_SRC = src/hal/linux/hal_linux_process.c src/hal/linux/hal_linux_net.c src/hal/linux/hal_linux_memory.c src/hal/linux/hal_linux_time.c src/hal/linux/hal_linux_interface.c
HAL_WINDOWS_SRC = src/hal/windows/hal_windows_process.c src/hal/windows/hal_windows_net.c src/hal/windows/hal_windows_memory.c src/hal/windows/hal_windows_time.c src/hal/windows/hal_windows_interface.c
WIN_AD_PROBE_SRC = ../plugins/credential_access/t1558_001_golden_ticket_indicator/probe.c \
	../plugins/credential_access/t1558_002_silver_ticket_indicator/probe.c \
	../plugins/credential_access/t1558_003_kerberoasting_canary/probe.c \
	../plugins/credential_access/t1558_004_asrep_roasting_canary/probe.c \
	../plugins/credential_access/t1003_006_dcsync_dsgetncchanges/probe.c \
	../plugins/discovery/t1482_domain_trust_discovery/probe.c \
	../plugins/discovery/t1087_002_domain_accounts/probe.c \
	../plugins/discovery/t1069_002_domain_groups/probe.c \
	../plugins/lateral_movement/t1550_002_pass_the_hash_indicator/probe.c \
	../plugins/lateral_movement/t1550_003_pass_the_ticket_indicator/probe.c

COMMON_SRC = src/arena.c src/cleanup.c src/scope.c src/protocol.c src/handshake.c src/network.c src/reverse_tunnel.c src/session.c src/executor.c src/probe_engine.c src/rico_probe.c src/rico_probe_v4.c src/probe_catalog_all.c $(CRYPTO_SRC) $(HAL_LINUX_SRC)
COMMON_WIN_SRC = src/arena.c src/cleanup.c src/scope.c src/protocol.c src/handshake.c src/network.c src/reverse_tunnel.c src/session.c src/executor.c src/probe_engine.c src/rico_probe.c src/rico_probe_v4.c src/probe_catalog_all.c $(CRYPTO_SRC) $(HAL_WINDOWS_SRC)

BUILD_DIR ?= build
OBJ_DIR = $(BUILD_DIR)/obj
ASAN_OBJ_DIR = $(BUILD_DIR)/asan
CLANG_ASAN_OBJ_DIR = $(BUILD_DIR)/clang_asan
CLANG_UBSAN_OBJ_DIR = $(BUILD_DIR)/clang_ubsan
WIN_OBJ_DIR = $(BUILD_DIR)/win
REPORTS_DIR = reports
VALGRIND_XML_DIR = $(REPORTS_DIR)/valgrind

COMMON_OBJS = $(patsubst src/%.c, $(OBJ_DIR)/%.o, $(COMMON_SRC))
COMMON_OBJ = $(COMMON_OBJS)
ASAN_OBJS = $(patsubst src/%.c, $(ASAN_OBJ_DIR)/%.o, $(COMMON_SRC))
CLANG_ASAN_OBJS = $(patsubst src/%.c, $(CLANG_ASAN_OBJ_DIR)/%.o, $(COMMON_SRC))
CLANG_UBSAN_OBJS = $(patsubst src/%.c, $(CLANG_UBSAN_OBJ_DIR)/%.o, $(COMMON_SRC))

ASAN_CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude -Iinclude/crypto -I../plugins/sdk/c/include
ASAN_LDFLAGS ?= -fsanitize=address,undefined
ASAN_STRICT_ENV = ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1:strict_string_checks=1" UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"

CLANG_CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -Iinclude -Iinclude/crypto -I../plugins/sdk/c/include
CLANG_ASAN_CFLAGS ?= $(CLANG_CFLAGS) -fsanitize=address -fno-omit-frame-pointer
CLANG_UBSAN_CFLAGS ?= $(CLANG_CFLAGS) -fsanitize=undefined -fno-omit-frame-pointer

TEST_BINS = bin/test_arena bin/test_protocol bin/test_executor bin/test_crypto bin/test_handshake bin/test_network bin/test_reverse_tunnel bin/test_interop_client bin/test_scope bin/test_scope_phase10 bin/test_scope_security bin/test_hal_linux bin/test_hal_windows_mock bin/test_e2e_lifecycle bin/test_plugin_lifecycle_valgrind bin/test_valgrind_lifecycle bin/test_asan_comprehensive bin/test_crash_resilience bin/test_probe_engine bin/test_sdk_v4
RUNNER_BIN = bin/rico-runner
MUSL_BIN = bin/rico_runner_musl
WIN_BIN = bin/rico_runner.exe
WIN_TEST_BIN = bin/test_hal_windows_mock.exe

all: check_toolchain $(RUNNER_BIN)

check_toolchain:
	@which $(CC) > /dev/null 2>&1 || { echo "❌ [FATAL] C compiler '$(CC)' not found in PATH!"; exit 1; }

check_musl:
	@which $(MUSL_CC) > /dev/null 2>&1 || { \
		echo "❌ [FATAL] '$(MUSL_CC)' not found in PATH! Install musl-tools (e.g. 'sudo apt-get install musl-tools')."; \
		exit 1; \
	}

check_clang:
	@which $(CLANG_BIN) > /dev/null 2>&1 || { \
		echo "❌ [FATAL] Clang compiler '$(CLANG_BIN)' not found in PATH! Install clang."; \
		exit 1; \
	}

check_windows_cc:
	@which $(WIN_CC) > /dev/null 2>&1 || { \
		echo "❌ [FATAL] MinGW-w64 compiler '$(WIN_CC)' not found in PATH! Install gcc-mingw-w64-x86-64."; \
		exit 1; \
	}

check_tools: check_toolchain
	@echo "✓ Core C compiler '$(CC)' is available."
	@which $(MUSL_CC) > /dev/null 2>&1 && echo "✓ musl-gcc is available." || echo "ℹ musl-gcc not found (required for static Linux binaries)."
	@which $(WIN_CC) > /dev/null 2>&1 && echo "✓ MinGW-w64 compiler is available." || echo "ℹ MinGW-w64 not found (required for Windows PE builds)."
	@which $(VALGRIND_BIN) > /dev/null 2>&1 && echo "✓ Valgrind is available." || echo "ℹ Valgrind not found (required for valgrind_strict target)."

musl: check_musl $(MUSL_BIN)

$(MUSL_BIN): src/main.c $(COMMON_SRC) | bin
	$(MUSL_CC) $(CFLAGS) -DRICO_STATIC_BUILD -static $^ -o $@
	strip $@

windows: check_windows_cc $(WIN_BIN) $(WIN_TEST_BIN)

$(WIN_BIN): src/main.c $(COMMON_WIN_SRC) | bin
	$(WIN_CC) $(WIN_CFLAGS) $^ $(WIN_LDFLAGS) -o $@

$(WIN_TEST_BIN): tests/test_hal_windows_mock.c src/arena.c src/cleanup.c src/executor.c src/rico_probe.c ../plugins/sdk/c/src/v4/rico_http_codec.c $(HAL_WINDOWS_SRC) $(WIN_AD_PROBE_SRC) | bin
	$(WIN_CC) $(WIN_CFLAGS) $^ $(WIN_LDFLAGS) -o $@

test_windows: $(WIN_TEST_BIN)
	wine $(WIN_TEST_BIN)

$(BUILD_DIR):
	mkdir -p $(OBJ_DIR) $(ASAN_OBJ_DIR) $(CLANG_ASAN_OBJ_DIR) $(CLANG_UBSAN_OBJ_DIR) $(WIN_OBJ_DIR)

$(OBJ_DIR)/%.o: src/%.c | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(OBJ_DIR)/probe_catalog_all.o: src/probe_catalog_all.c src/probe_catalog_batch6.inc src/probe_catalog_appsec.inc src/probe_catalog_weblogic.inc src/probe_catalog_client.inc src/probe_catalog_ad.inc src/probe_catalog_net.inc src/probe_catalog_cloud.inc src/probe_catalog_k8s.inc src/probe_catalog_cicd.inc src/probe_catalog_proto.inc ../plugins/sdk/c/include/rico_probe.h ../plugins/sdk/c/include/rico_probe_v4.h $(wildcard ../plugins/*/*/probe.c) | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(ASAN_OBJ_DIR)/probe_catalog_all.o: src/probe_catalog_all.c src/probe_catalog_batch6.inc src/probe_catalog_appsec.inc src/probe_catalog_weblogic.inc src/probe_catalog_client.inc src/probe_catalog_ad.inc src/probe_catalog_net.inc src/probe_catalog_cloud.inc src/probe_catalog_k8s.inc src/probe_catalog_cicd.inc src/probe_catalog_proto.inc ../plugins/sdk/c/include/rico_probe.h ../plugins/sdk/c/include/rico_probe_v4.h $(wildcard ../plugins/*/*/probe.c) | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CC) $(ASAN_CFLAGS) -c $< -o $@

$(CLANG_ASAN_OBJ_DIR)/probe_catalog_all.o: src/probe_catalog_all.c src/probe_catalog_batch6.inc src/probe_catalog_appsec.inc src/probe_catalog_weblogic.inc src/probe_catalog_client.inc src/probe_catalog_ad.inc src/probe_catalog_net.inc src/probe_catalog_cloud.inc src/probe_catalog_k8s.inc src/probe_catalog_cicd.inc src/probe_catalog_proto.inc ../plugins/sdk/c/include/rico_probe.h ../plugins/sdk/c/include/rico_probe_v4.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CLANG_BIN) $(CLANG_ASAN_CFLAGS) -c $< -o $@

$(CLANG_UBSAN_OBJ_DIR)/probe_catalog_all.o: src/probe_catalog_all.c src/probe_catalog_batch6.inc src/probe_catalog_appsec.inc src/probe_catalog_weblogic.inc src/probe_catalog_client.inc src/probe_catalog_ad.inc src/probe_catalog_net.inc src/probe_catalog_cloud.inc src/probe_catalog_k8s.inc src/probe_catalog_cicd.inc src/probe_catalog_proto.inc ../plugins/sdk/c/include/rico_probe.h ../plugins/sdk/c/include/rico_probe_v4.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CLANG_BIN) $(CLANG_UBSAN_CFLAGS) -c $< -o $@

$(OBJ_DIR)/rico_probe.o: src/rico_probe.c ../plugins/sdk/c/src/rico_probe.c ../plugins/sdk/c/include/rico_probe.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(ASAN_OBJ_DIR)/rico_probe.o: src/rico_probe.c ../plugins/sdk/c/src/rico_probe.c ../plugins/sdk/c/include/rico_probe.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CC) $(ASAN_CFLAGS) -c $< -o $@

$(CLANG_ASAN_OBJ_DIR)/rico_probe.o: src/rico_probe.c ../plugins/sdk/c/src/rico_probe.c ../plugins/sdk/c/include/rico_probe.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CLANG_BIN) $(CLANG_ASAN_CFLAGS) -c $< -o $@

$(CLANG_UBSAN_OBJ_DIR)/rico_probe.o: src/rico_probe.c ../plugins/sdk/c/src/rico_probe.c ../plugins/sdk/c/include/rico_probe.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CLANG_BIN) $(CLANG_UBSAN_CFLAGS) -c $< -o $@

$(OBJ_DIR)/rico_probe_v4.o: src/rico_probe_v4.c ../plugins/sdk/c/src/v4/*.c ../plugins/sdk/c/include/rico_probe_v4.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(ASAN_OBJ_DIR)/rico_probe_v4.o: src/rico_probe_v4.c ../plugins/sdk/c/src/v4/*.c ../plugins/sdk/c/include/rico_probe_v4.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CC) $(ASAN_CFLAGS) -c $< -o $@

$(CLANG_ASAN_OBJ_DIR)/rico_probe_v4.o: src/rico_probe_v4.c ../plugins/sdk/c/src/v4/*.c ../plugins/sdk/c/include/rico_probe_v4.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CLANG_BIN) $(CLANG_ASAN_CFLAGS) -c $< -o $@

$(CLANG_UBSAN_OBJ_DIR)/rico_probe_v4.o: src/rico_probe_v4.c ../plugins/sdk/c/src/v4/*.c ../plugins/sdk/c/include/rico_probe_v4.h | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CLANG_BIN) $(CLANG_UBSAN_CFLAGS) -c $< -o $@

$(ASAN_OBJ_DIR)/%.o: src/%.c | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CC) $(ASAN_CFLAGS) -c $< -o $@

$(CLANG_ASAN_OBJ_DIR)/%.o: src/%.c | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CLANG_BIN) $(CLANG_ASAN_CFLAGS) -c $< -o $@

$(CLANG_UBSAN_OBJ_DIR)/%.o: src/%.c | $(BUILD_DIR)
	@mkdir -p $(dir $@)
	$(CLANG_BIN) $(CLANG_UBSAN_CFLAGS) -c $< -o $@

ASAN_TEST_BINS = $(patsubst bin/%, bin/asan_%, $(TEST_BINS))
CLANG_ASAN_TEST_BINS = $(patsubst bin/%, bin/clang_asan_%, $(TEST_BINS))
CLANG_UBSAN_TEST_BINS = $(patsubst bin/%, bin/clang_ubsan_%, $(TEST_BINS))

bin/test_hal_windows_mock: tests/test_hal_windows_mock.c src/arena.c src/cleanup.c src/executor.c src/rico_probe.c ../plugins/sdk/c/src/v4/rico_http_codec.c $(HAL_WINDOWS_SRC) $(WIN_AD_PROBE_SRC) | bin
	$(CC) $(CFLAGS) -DRICO_WIN32_SHIM_TEST $^ $(LDFLAGS) -ldl -lpthread -o $@

bin/asan_test_hal_windows_mock: tests/test_hal_windows_mock.c src/arena.c src/cleanup.c src/executor.c src/rico_probe.c ../plugins/sdk/c/src/v4/rico_http_codec.c $(HAL_WINDOWS_SRC) $(WIN_AD_PROBE_SRC) | bin
	$(CC) $(ASAN_CFLAGS) -DRICO_WIN32_SHIM_TEST $^ $(ASAN_LDFLAGS) -ldl -lpthread -o $@

bin/asan_%: tests/%.c $(ASAN_OBJS) | bin
	$(CC) $(ASAN_CFLAGS) $< $(ASAN_OBJS) $(ASAN_LDFLAGS) -o $@

bin/clang_asan_%: tests/%.c $(CLANG_ASAN_OBJS) | bin
	$(CLANG_BIN) $(CLANG_ASAN_CFLAGS) $< $(CLANG_ASAN_OBJS) -fsanitize=address -o $@

bin/clang_ubsan_%: tests/%.c $(CLANG_UBSAN_OBJS) | bin
	$(CLANG_BIN) $(CLANG_UBSAN_CFLAGS) $< $(CLANG_UBSAN_OBJS) -fsanitize=undefined -o $@

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

bin:
	mkdir -p bin

$(RUNNER_BIN): src/main.c $(COMMON_OBJS) | bin
	$(CC) $(CFLAGS) $< $(COMMON_OBJS) $(LDFLAGS) -o $@

bin/%: tests/%.c $(COMMON_OBJS) | bin
	$(CC) $(CFLAGS) $< $(COMMON_OBJS) $(LDFLAGS) -o $@

benchmark: bin/benchmark_startup bin/benchmark_memory
	./bin/benchmark_startup
	./bin/benchmark_memory

test: $(TEST_BINS)
	./bin/test_arena
	./bin/test_protocol
	./bin/test_executor
	./bin/test_crypto
	./bin/test_handshake
	./bin/test_network
	./bin/test_reverse_tunnel
	./bin/test_interop_client
	./bin/test_scope
	./bin/test_scope_phase10
	./bin/test_scope_security
	./bin/test_hal_linux
	./bin/test_hal_windows_mock
	./bin/test_e2e_lifecycle
	./bin/test_plugin_lifecycle_valgrind
	./bin/test_valgrind_lifecycle
	./bin/test_asan_comprehensive
	./bin/test_crash_resilience
	./bin/test_probe_engine
	./bin/test_sdk_v4

test_asan: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -fsanitize=address,undefined -Iinclude -Iinclude/crypto -I../plugins/sdk/c/include
test_asan: LDFLAGS = -fsanitize=address,undefined
test_asan: clean test $(RUNNER_BIN)

test_asan_strict: check_toolchain $(ASAN_TEST_BINS)
	@echo "================================================================="
	@echo "  Rric00 - Strict GCC AddressSanitizer & UBSan Test Gate"
	@echo "================================================================="
	@for t in $(ASAN_TEST_BINS); do \
		echo "[ASAN/UBSAN] Running $$t ..."; \
		$(ASAN_STRICT_ENV) ./$$t || exit 1; \
	done
	@echo "✓ All test suites passed strict GCC ASan/UBSan gate with zero memory errors."

test_clang_asan: check_clang $(CLANG_ASAN_TEST_BINS)
	@echo "================================================================="
	@echo "  Rric00 - Strict Clang AddressSanitizer (ASan) Test Gate"
	@echo "================================================================="
	@for t in $(CLANG_ASAN_TEST_BINS); do \
		echo "[CLANG-ASAN] Running $$t ..."; \
		ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:halt_on_error=1:strict_string_checks=1" ./$$t || exit 1; \
	done
	@echo "✓ All test suites passed Clang AddressSanitizer gate with zero errors."

test_clang_ubsan: check_clang $(CLANG_UBSAN_TEST_BINS)
	@echo "================================================================="
	@echo "  Rric00 - Strict Clang UndefinedBehaviorSanitizer (UBSan) Gate"
	@echo "================================================================="
	@for t in $(CLANG_UBSAN_TEST_BINS); do \
		echo "[CLANG-UBSAN] Running $$t ..."; \
		UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" ./$$t || exit 1; \
	done
	@echo "✓ All test suites passed Clang UBSan gate with zero errors."

test_asan_full: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -fsanitize=address,undefined -Iinclude -Iinclude/crypto -I../plugins/sdk/c/include
test_asan_full: LDFLAGS = -fsanitize=address,undefined
test_asan_full: clean bin/test_asan_comprehensive bin/test_valgrind_lifecycle bin/test_probe_engine
	./bin/test_asan_comprehensive
	./bin/test_valgrind_lifecycle
	./bin/test_probe_engine
	./bin/test_sdk_v4
	@echo "✓ All AddressSanitizer and UndefinedBehaviorSanitizer checks passed with 0 errors."

test_valgrind_full: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -Iinclude -Iinclude/crypto -I../plugins/sdk/c/include
test_valgrind_full: clean bin/test_valgrind_lifecycle
	@which $(VALGRIND_BIN) > /dev/null 2>&1 || { \
		echo "❌ [FATAL] '$(VALGRIND_BIN)' not found in PATH! Silent fallback to ASan is forbidden by GEMINI.md."; \
		exit 1; \
	}
	@echo "[VALGRIND] Running comprehensive full lifecycle zero-leak verification..."
	$(VALGRIND_BIN) --leak-check=full --show-leak-kinds=all --track-origins=yes --error-exitcode=1 ./bin/test_valgrind_lifecycle
	@echo "✓ Comprehensive Valgrind verification passed with 0 leaks."

valgrind: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -Iinclude -Iinclude/crypto -I../plugins/sdk/c/include
valgrind: clean $(TEST_BINS)
	@which $(VALGRIND_BIN) > /dev/null 2>&1 || { \
		echo "❌ [FATAL] '$(VALGRIND_BIN)' not found in PATH! Silent fallback to ASan is forbidden by GEMINI.md."; \
		exit 1; \
	}
	@for t in $(TEST_BINS); do \
		echo "[VALGRIND] Testing $$t..."; \
		$(VALGRIND_BIN) --leak-check=full --show-leak-kinds=all --child-silent-after-fork=yes --trace-children=no --error-exitcode=1 ./$$t || exit 1; \
	done
	@echo "✓ Valgrind 0-byte memory leak check passed on all test suites."

valgrind_strict: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -Iinclude -Iinclude/crypto -I../plugins/sdk/c/include
valgrind_strict: clean $(TEST_BINS)
	@which $(VALGRIND_BIN) > /dev/null 2>&1 || { \
		echo "❌ [FATAL] '$(VALGRIND_BIN)' not found in PATH! Install valgrind to run valgrind_strict."; \
		exit 1; \
	}
	@mkdir -p $(VALGRIND_XML_DIR)
	@for t in $(TEST_BINS); do \
		base_name=$$(basename $$t); \
		echo "[VALGRIND] Analyzing $$base_name ..."; \
		$(VALGRIND_BIN) \
			--leak-check=full \
			--show-leak-kinds=all \
			--track-origins=yes \
			--suppressions=valgrind.supp \
			--child-silent-after-fork=yes \
			--trace-children=no \
			--xml=yes \
			--xml-file=$(VALGRIND_XML_DIR)/$$base_name.xml \
			./$$t > /dev/null 2>&1 || true; \
	done
	@python3 ../scripts/valgrind_threshold_gate.py $(VALGRIND_XML_DIR) || exit 1
	@echo "✓ All test suites passed the Valgrind 0-byte memory leak threshold gate."

CPPCHECK_BIN ?= cppcheck
CLANG_TIDY_BIN ?= clang-tidy

lint:
	@which $(CPPCHECK_BIN) > /dev/null 2>&1 || { echo "❌ [FATAL] '$(CPPCHECK_BIN)' not found in PATH!"; exit 1; }
	@which $(CLANG_TIDY_BIN) > /dev/null 2>&1 || { echo "❌ [FATAL] '$(CLANG_TIDY_BIN)' not found in PATH!"; exit 1; }
	@echo "=== [1/2] Running strict cppcheck ==="
	$(CPPCHECK_BIN) --enable=warning,style,performance,portability --inconclusive --error-exitcode=1 \
		--suppress=missingIncludeSystem \
		--suppress=unusedFunction \
		--suppress="*:src/crypto/monocypher*" \
		--suppress="*:include/crypto/monocypher*" \
		-I include -I include/crypto \
		src/
	@echo "=== [2/2] Running strict clang-tidy ==="
	$(CLANG_TIDY_BIN) --config-file=.clang-tidy --warnings-as-errors='*' \
		src/arena.c src/cleanup.c src/protocol.c src/handshake.c \
		src/network.c src/session.c src/executor.c src/scope.c \
		src/probe_engine.c src/rico_probe.c src/probe_catalog_all.c \
		src/hal/linux/*.c \
		-- -I include -I include/crypto
	@echo "✓ Strict static analysis (cppcheck & clang-tidy) passed with zero warnings."

static: CC = $(MUSL_CC)
static: CFLAGS += -DRICO_STATIC_BUILD -static
static: check_musl clean $(RUNNER_BIN)
	strip $(RUNNER_BIN)

clean:
	rm -rf $(BUILD_DIR) $(REPORTS_DIR) bin src/*.o

.PHONY: all test test_asan test_asan_strict test_clang_asan test_clang_ubsan test_asan_full test_valgrind_full valgrind valgrind_strict lint static musl windows clean check_toolchain check_musl check_clang check_windows_cc check_tools

