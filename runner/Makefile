CC ?= gcc
CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O2 -Iinclude -Iinclude/crypto

CRYPTO_SRC = src/crypto/monocypher.c src/crypto/monocypher-ed25519.c src/crypto.c
COMMON_SRC = src/arena.c src/cleanup.c src/scope.c src/protocol.c src/handshake.c src/network.c src/session.c src/executor.c $(CRYPTO_SRC)
COMMON_OBJ = $(COMMON_SRC:.c=.o)

TEST_BINS = bin/test_arena bin/test_protocol bin/test_executor bin/test_crypto bin/test_handshake bin/test_network bin/test_interop_client bin/test_scope
RUNNER_BIN = bin/rico-runner

all: $(RUNNER_BIN)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

bin:
	mkdir -p bin

$(RUNNER_BIN): src/main.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_arena: tests/test_arena.c src/arena.c src/cleanup.c | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_protocol: tests/test_protocol.c src/protocol.c src/arena.c src/cleanup.c | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_executor: tests/test_executor.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_crypto: tests/test_crypto.c $(CRYPTO_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_handshake: tests/test_handshake.c src/handshake.c src/protocol.c src/arena.c src/cleanup.c $(CRYPTO_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_network: tests/test_network.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_interop_client: tests/test_interop_client.c src/network.c src/handshake.c src/protocol.c src/arena.c src/cleanup.c $(CRYPTO_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_scope: tests/test_scope.c src/scope.c src/arena.c src/cleanup.c $(CRYPTO_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

test: $(TEST_BINS)
	./bin/test_arena
	./bin/test_protocol
	./bin/test_executor
	./bin/test_crypto
	./bin/test_handshake
	./bin/test_network
	./bin/test_interop_client
	./bin/test_scope

test_asan: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -fsanitize=address,undefined -Iinclude -Iinclude/crypto
test_asan: clean test

static: CFLAGS += -static
static: clean $(RUNNER_BIN)
	strip $(RUNNER_BIN)

musl: CC = musl-gcc
musl: CFLAGS += -static
musl: clean $(RUNNER_BIN)
	strip $(RUNNER_BIN)

clean:
	rm -rf src/*.o bin

.PHONY: all test test_asan static musl clean

