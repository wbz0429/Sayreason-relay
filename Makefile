GO ?= /opt/homebrew/bin/go
ifeq ($(wildcard $(GO)),)
GO := go
endif

BINARY := bin/dfcode-relay
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build build-linux test race bench vet clean

build:
	$(GO) build -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/dfcode-relay

build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -ldflags "$(LDFLAGS)" -o $(BINARY)-linux-amd64 ./cmd/dfcode-relay

test:
	$(GO) test -count=1 ./...

race:
	$(GO) test -race -count=1 ./...

bench:
	$(GO) test -run=^$$ -bench=. -benchmem ./...

vet:
	$(GO) vet ./...

clean:
	rm -rf bin/
