CC = clang
CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -I../../runner/include -I../../runner/include/crypto -I../../plugins/sdk/c/include

HAL_SRC = ../../runner/src/hal/linux/hal_linux_process.c \
          ../../runner/src/hal/linux/hal_linux_net.c \
          ../../runner/src/hal/linux/hal_linux_memory.c \
          ../../runner/src/hal/linux/hal_linux_time.c \
          ../../runner/src/hal/linux/hal_linux_interface.c

COMMON_SRC = ../../runner/src/protocol.c ../../runner/src/arena.c ../../runner/src/cleanup.c \
             ../../runner/src/handshake.c \
             ../../runner/src/crypto/monocypher.c ../../runner/src/crypto/monocypher-ed25519.c ../../runner/src/crypto.c \
             $(HAL_SRC)

V4_SRC = ../../runner/src/rico_probe.c ../../runner/src/rico_probe_v4.c

BINS = bin/fuzz_protocol_frame bin/fuzz_handshake_init bin/fuzz_v4_parsers
STRICT_BINS = bin/fuzz_protocol_frame_strict bin/fuzz_handshake_init_strict bin/fuzz_v4_parsers_strict

all: $(BINS) corpus

bin:
	mkdir -p bin

corpus:
	mkdir -p corpus
	# Generate valid seed corpus files
	printf "RICO\x03\x10\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00TEST\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" > corpus/seed_task_assign.bin
	printf "RICO\x03\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x2C\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00INITINITINITINITINITINITINITINIT123456789012\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" > corpus/seed_handshake_init.bin

bin/fuzz_protocol_frame: fuzz_protocol_frame.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) -fsanitize=address,undefined $^ -o $@

bin/fuzz_handshake_init: fuzz_handshake_init.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) -fsanitize=address,undefined $^ -o $@

bin/fuzz_protocol_frame_strict: fuzz_protocol_frame.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) -fsanitize=fuzzer,address,undefined -DLIBFUZZER_STANDALONE $^ -o $@

bin/fuzz_handshake_init_strict: fuzz_handshake_init.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) -fsanitize=fuzzer,address,undefined -DLIBFUZZER_STANDALONE $^ -o $@

bin/fuzz_v4_parsers: fuzz_v4_parsers.c $(V4_SRC) | bin
	$(CC) $(CFLAGS) -fsanitize=address,undefined $^ -o $@

bin/fuzz_v4_parsers_strict: fuzz_v4_parsers.c $(V4_SRC) | bin
	$(CC) $(CFLAGS) -fsanitize=fuzzer,address,undefined -DLIBFUZZER_STANDALONE $^ -o $@

test: all
	./bin/fuzz_protocol_frame corpus/seed_task_assign.bin
	./bin/fuzz_handshake_init corpus/seed_handshake_init.bin
	./bin/fuzz_v4_parsers corpus/seed_task_assign.bin
	@echo "✓ Fuzz harnesses executed successfully on initial seed corpus with 0 crashes."

fuzz_strict: $(STRICT_BINS) corpus
	@echo "================================================================="
	@echo "  Rric00 - libFuzzer ASan/UBSan Continuous Fuzzing Gate"
	@echo "================================================================="
	@echo "=== [1/2] Fuzzing Protocol Frame Parser for 10s ==="
	./bin/fuzz_protocol_frame_strict -max_total_time=10 -timeout=5 corpus/
	@echo "=== [2/2] Fuzzing Handshake Engine for 10s ==="
	./bin/fuzz_handshake_init_strict -max_total_time=10 -timeout=5 corpus/
	@echo "✓ libFuzzer ASan/UBSan continuous fuzzing passed with 0 crashes."

clean:
	rm -rf bin corpus

.PHONY: all test fuzz_strict clean corpus
