# SPDX-License-Identifier: GPL-3.0-or-later
COMPOSE := docker compose -f docker/docker-compose.yml

.PHONY: up down build logs test-rust test-lua test-e2e test-alpine test-all load-storage licenses

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down -v

build:
	$(COMPOSE) build

logs:
	$(COMPOSE) logs -f nolsc

test-rust:
	docker build --target rust-builder -f docker/openresty/Dockerfile.bookworm -t nolsc-rust-test .
	docker run --rm nolsc-rust-test cargo test --workspace

test-lua:
	$(COMPOSE) exec -T nolsc resty -I /usr/local/nolsc/lua /usr/local/nolsc/tests/unit/run_all.lua

test-e2e:
	python3 tests/integration/test_e2e.py

test-alpine:
	docker build -f docker/openresty/Dockerfile.alpine -t nolsc-alpine .
	docker run --rm nolsc-alpine resty -I /usr/local/nolsc/lua /usr/local/nolsc/tests/unit/run_all.lua

test-all: test-rust up test-lua test-e2e test-alpine

# Storage backend load test (requires `make up` first).
#   make load-storage                                   # lmdb_disk, 20k ops
#   LOAD_BACKEND=memory LOAD_OPS=50000 make load-storage
load-storage:
	$(COMPOSE) exec -T nolsc sh -c 'LOAD_BACKEND=$${LOAD_BACKEND:-lmdb_disk} LOAD_OPS=$${LOAD_OPS:-20000} LOAD_KEYSPACE=$${LOAD_KEYSPACE:-1000} LOAD_BODY_BYTES=$${LOAD_BODY_BYTES:-4096} resty -I /usr/local/nolsc/lua /usr/local/nolsc/tests/load/storage_load.lua'

# Regenerate the committed THIRD_PARTY_LICENSES.md after updating rust/Cargo.lock,
# then commit the result. Uses the local cargo registry cache when available,
# otherwise downloads the locked .crate archives from crates.io.
# Docker images copy the committed file; no generation at build time.
licenses:
	python3 scripts/generate-third-party-notices.py --lockfile rust/Cargo.lock --output THIRD_PARTY_LICENSES.md
