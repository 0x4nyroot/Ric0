CC = gcc
CFLAGS = -Wall -Wextra -Iinclude -g
LDFLAGS = -lz -lcrypto -lpthread

COMMON_SRC = src/common/platform.c src/common/network.c src/common/protocol.c src/common/crypto.c src/common/commands.c src/common/log.c
SERVER_SRC = src/main_server.c src/server/server.c src/server/thread_pool.c src/server/session.c src/server/console.c $(COMMON_SRC)
CLIENT_SRC = src/main_client.c src/client/client.c $(COMMON_SRC)

all: server client

server: $(SERVER_SRC)
	$(CC) $(CFLAGS) -o server $(SERVER_SRC) $(LDFLAGS)

client: $(CLIENT_SRC)
	$(CC) $(CFLAGS) -DSILENT_MODE -o client $(CLIENT_SRC) $(LDFLAGS)
	strip client

clean:
	rm -f server client *.o

.PHONY: all clean
