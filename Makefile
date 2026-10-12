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

test: test_protocol test_crypto test_session test_thread_safety test_v2_validation test_stress
	./tests/test_protocol
	./tests/test_crypto
	./tests/test_session
	./tests/test_thread_safety
	./tests/test_v2_validation
	./tests/test_stress

test_protocol: tests/test_protocol.c src/common/protocol.c
	$(CC) $(CFLAGS) -o tests/test_protocol tests/test_protocol.c src/common/protocol.c -lz

test_crypto: tests/test_crypto.c src/common/crypto.c
	$(CC) $(CFLAGS) -o tests/test_crypto tests/test_crypto.c src/common/crypto.c $(LDFLAGS)

test_session: tests/test_session.c src/server/session.c src/common/log.c src/common/crypto.c
	$(CC) $(CFLAGS) -o tests/test_session tests/test_session.c src/server/session.c src/common/log.c src/common/crypto.c $(LDFLAGS)

test_thread_safety: tests/test_thread_safety.c src/server/session.c src/common/log.c src/common/crypto.c
	$(CC) $(CFLAGS) -o tests/test_thread_safety tests/test_thread_safety.c src/server/session.c src/common/log.c src/common/crypto.c $(LDFLAGS)
 
test_v2_validation: tests/test_v2_validation.c src/server/session.c src/common/log.c src/common/crypto.c src/common/protocol.c
	$(CC) $(CFLAGS) -o tests/test_v2_validation tests/test_v2_validation.c src/server/session.c src/common/log.c src/common/crypto.c src/common/protocol.c $(LDFLAGS)
test_stress: tests/test_stress.c src/server/session.c src/common/log.c src/common/crypto.c
	$(CC) $(CFLAGS) -o tests/test_stress tests/test_stress.c src/server/session.c src/common/log.c src/common/crypto.c $(LDFLAGS)
test_valgrind: test_stress
	valgrind --leak-check=full --show-leak-kinds=all --error-exitcode=1 ./tests/test_stress

# Modular v3 Targets
proto:
	mkdir -p control-plane/pkg/proto/v3
	PATH=$$PATH:$(HOME)/go/bin protoc -Iapi/proto/v3 \
	  --go_out=control-plane/pkg/proto/v3 --go_opt=paths=source_relative \
	  --go-grpc_out=control-plane/pkg/proto/v3 --go-grpc_opt=paths=source_relative \
	  api/proto/v3/evidence.proto api/proto/v3/orchestrator.proto

test_control_plane:
	cd control-plane && go test -v ./...

test_runner:
	$(MAKE) -C runner test

test_runner_asan:
	$(MAKE) -C runner test_asan

runner_static:
	$(MAKE) -C runner static

test_plugins:
	pytest plugins/tests

test_modular: test_control_plane test_runner test_plugins




test_db:
	docker compose -f deployments/docker/docker-compose.test.yml up -d
	cd control-plane && go test -tags=integration -v ./internal/store/... -count=1

test_db_down:
	docker compose -f deployments/docker/docker-compose.test.yml down -v

test_all: test test_modular test_db

clean:
	rm -f server client tests/test_protocol tests/test_crypto tests/test_session tests/test_thread_safety tests/test_v2_validation tests/test_stress *.o
	$(MAKE) -C runner clean

docker-up:
	docker-compose -f docker/docker-compose.yml up --build -d

docker-down:
	docker-compose -f docker/docker-compose.yml down

# Database Infrastructure Targets (Strict Port 5099 per GEMINI.md)
db_up:
	docker-compose -f deployments/docker/docker-compose.yml up -d

db_down:
	docker-compose -f deployments/docker/docker-compose.yml down -v

db_migrate:
	cd control-plane && go run ./cmd/rico-server -migrate=true -migrations-path=../deployments/migrations

db_status:
	docker-compose -f deployments/docker/docker-compose.yml ps

.PHONY: all clean server client test test_protocol test_crypto test_session test_thread_safety test_v2_validation test_stress test_valgrind docker-up docker-down proto test_control_plane test_runner test_runner_asan runner_static test_plugins test_modular test_db test_db_down test_all db_up db_down db_migrate db_status




