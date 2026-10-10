CC ?= gcc
CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O2 -Iinclude

COMMON_SRC = src/arena.c src/cleanup.c src/protocol.c src/executor.c
COMMON_OBJ = $(COMMON_SRC:.c=.o)

TEST_BINS = bin/test_arena bin/test_protocol bin/test_executor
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

bin/test_protocol: tests/test_protocol.c src/protocol.c | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_executor: tests/test_executor.c $(COMMON_SRC) | bin
	$(CC) $(CFLAGS) $^ -o $@

test: bin/test_arena bin/test_protocol bin/test_executor
	./bin/test_arena
	./bin/test_protocol
	./bin/test_executor

test_asan: CFLAGS = -Wall -Wextra -Werror -pedantic -std=c11 -O1 -g -fsanitize=address,undefined -Iinclude
test_asan: clean test

clean:
	rm -rf src/*.o bin

.PHONY: all test test_asan clean
