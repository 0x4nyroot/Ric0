CC ?= gcc
CFLAGS ?= -Wall -Wextra -Werror -pedantic -std=c11 -O2 -Iinclude

SRC = src/arena.c src/cleanup.c src/protocol.c
OBJ = $(SRC:.c=.o)

TEST_SRC = tests/test_arena.c tests/test_protocol.c
TEST_BINS = bin/test_arena bin/test_protocol

all: $(OBJ)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

bin:
	mkdir -p bin

bin/test_arena: tests/test_arena.c src/arena.c src/cleanup.c | bin
	$(CC) $(CFLAGS) $^ -o $@

bin/test_protocol: tests/test_protocol.c src/protocol.c | bin
	$(CC) $(CFLAGS) $^ -o $@

test: bin/test_arena bin/test_protocol
	./bin/test_arena
	./bin/test_protocol

clean:
	rm -rf src/*.o bin
