CC ?= clang
CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -I../../runner/include -I../../runner/include/crypto

COMMON_SRC = ../../runner/src/protocol.c ../../runner/src/arena.c ../../runner/src/cleanup.c \
             ../../runner/src/handshake.c \
             ../../runner/src/crypto/monocypher.c ../../runner/src/crypto/monocypher-ed25519.c ../../runner/src/crypto.c

BINS = bin/fuzz_protocol_frame bin/fuzz_handshake_init

all: $(BINS) corpus

bin:
	mkdir -p bin

corpus:
	mkdir -p corpus
	# Generate valid seed corpus files
	echo -ne "RICO\x03\x10\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00TEST\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" > corpus/seed_task_assign.bin
	echo -ne "RICO\x03\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\x00\x00\x2C\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00INITINITINITINITINITINITINITINIT123456789012\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" > corpus/seed_handshake_init.bin

bin/fuzz_protocol_frame: fuzz_protocol_frame.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) -fsanitize=address,undefined $^ -o $@

bin/fuzz_handshake_init: fuzz_handshake_init.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) -fsanitize=address,undefined $^ -o $@

test: all
	./bin/fuzz_protocol_frame corpus/seed_task_assign.bin
	./bin/fuzz_handshake_init corpus/seed_handshake_init.bin
	@echo "✓ Fuzz harnesses executed successfully on initial seed corpus with 0 crashes."

clean:
	rm -rf bin corpus

.PHONY: all test clean corpus
