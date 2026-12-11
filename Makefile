COMPOSE := docker compose -f docker/docker-compose.yml

.PHONY: up down build logs test-rust test-lua test-e2e test-wp test-alpine test-all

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

test-wp:
	$(COMPOSE) exec -T php-fpm sh -c 'find /var/www/nolsc-plugin -name "*.php" -exec php -l {} +'
	$(COMPOSE) exec -T php-fpm php /var/www/tests/wordpress/run_tests.php

test-alpine:
	docker build -f docker/openresty/Dockerfile.alpine -t nolsc-alpine .
	docker run --rm nolsc-alpine resty -I /usr/local/nolsc/lua /usr/local/nolsc/tests/unit/run_all.lua

test-all: test-rust up test-lua test-e2e test-wp test-alpine
