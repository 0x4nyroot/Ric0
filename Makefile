CC = gcc
CFLAGS = -Wall -Wextra -Iinclude -g
LDFLAGS = -lz

COMMON_SRC = src/common/platform.c src/common/network.c src/common/protocol.c
SERVER_SRC = src/main_server.c src/server/server.c $(COMMON_SRC)
CLIENT_SRC = src/main_client.c src/client/client.c $(COMMON_SRC)

all: server client

server: $(SERVER_SRC)
	$(CC) $(CFLAGS) -o server $(SERVER_SRC) $(LDFLAGS)

client: $(CLIENT_SRC)
	$(CC) $(CFLAGS) -o client $(CLIENT_SRC) $(LDFLAGS)

test: test_protocol
	./tests/test_protocol

test_protocol: tests/test_protocol.c src/common/protocol.c
	$(CC) $(CFLAGS) -o tests/test_protocol tests/test_protocol.c src/common/protocol.c $(LDFLAGS)

clean:
	rm -f server client tests/test_protocol *.o

.PHONY: all clean server client test test_protocol
