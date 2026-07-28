CC = gcc
CFLAGS = -Wall -Wextra -Iinclude -g

COMMON_SRC = src/common/platform.c src/common/network.c
SERVER_SRC = src/main_server.c src/server/server.c $(COMMON_SRC)
CLIENT_SRC = src/main_client.c src/client/client.c $(COMMON_SRC)

all: server client

server: $(SERVER_SRC)
	$(CC) $(CFLAGS) -o server $(SERVER_SRC)

client: $(CLIENT_SRC)
	$(CC) $(CFLAGS) -o client $(CLIENT_SRC)

clean:
	rm -f server client *.o

.PHONY: all clean server client
