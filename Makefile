GO ?= go
.PHONY: build test verify tls-proof
build:
	mkdir -p bin
	$(GO) build -trimpath -o bin/qt ./apps/cli

test:
	$(GO) test -race ./...

verify: build test
	$(GO) vet ./...

tls-proof:
	./scripts/prove-tls
