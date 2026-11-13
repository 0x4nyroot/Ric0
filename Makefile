# Rric00 (Rico) — Evidence-Driven Security Validation Platform
# Master v3 Makefile

.PHONY: all clean test test_control_plane test_runner test_runner_asan test_plugins test_all db_up db_down db_migrate db_status proto legacy_all

all: bin/rico-server bin/rico-runner bin/rico bin/rico-mcp

bin:
	mkdir -p bin

bin/rico-server: | bin
	cd control-plane && go build -o ../bin/rico-server ./cmd/rico-server

bin/rico-runner: | bin
	$(MAKE) -C runner bin/rico-runner
	cp runner/bin/rico-runner bin/rico-runner

bin/rico: | bin
	@if [ -d control-plane/cmd/rico ]; then \
		cd control-plane && go build -o ../bin/rico ./cmd/rico; \
	else \
		echo "[INFO] cmd/rico not yet present; skipping until scaffolded"; \
	fi

bin/rico-mcp: | bin
	cd control-plane && go build -o ../bin/rico-mcp ./cmd/rico-mcp

# Unified Test Suites
test: test_control_plane test_runner test_plugins

test_control_plane:
	cd control-plane && go test -v ./...

test_runner:
	$(MAKE) -C runner test

test_runner_asan:
	$(MAKE) -C runner test_asan

test_plugins:
	$(MAKE) -C plugins/sdk/c
	@if [ -d plugins/tests ]; then \
		PYTHONPATH=plugins/sdk/python pytest plugins/tests; \
	elif [ -d skills/tests ]; then \
		pytest skills/tests; \
	fi

test_all: test

# Database Infrastructure Targets (Strict Port 5099 per GEMINI.md)
db_up:
	docker-compose -f deployments/docker/docker-compose.yml up -d || docker compose -f deployments/docker/docker-compose.yml up -d

db_down:
	docker-compose -f deployments/docker/docker-compose.yml down -v || docker compose -f deployments/docker/docker-compose.yml down -v

db_status:
	docker-compose -f deployments/docker/docker-compose.yml ps || docker compose -f deployments/docker/docker-compose.yml ps

db_migrate: bin/rico-server
	./bin/rico-server -migrate=true -migrations-path=deployments/migrations

# Protocol Buffer Code Generation
proto:
	mkdir -p control-plane/pkg/proto/v3
	PATH=$$PATH:$(HOME)/go/bin protoc -Iapi/proto/v3 \
	  --go_out=control-plane/pkg/proto/v3 --go_opt=paths=source_relative \
	  --go-grpc_out=control-plane/pkg/proto/v3 --go-grpc_opt=paths=source_relative \
	  api/proto/v3/evidence.proto api/proto/v3/orchestrator.proto api/proto/v3/cluster.proto

# Legacy v2 Retrospective Build
legacy_all:
	$(MAKE) -C legacy/v2

clean:
	rm -rf bin/
	$(MAKE) -C runner clean
