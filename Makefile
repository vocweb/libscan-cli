# libscan-cli — build / test / lint / cross-compile / clean
#
# Usage:
#   make build     # build local binary to ./bin/libscan
#   make test      # run unit tests with race detector
#   make lint      # go vet + gofmt check
#   make cross     # cross-compile snapshot via goreleaser
#   make clean     # remove build artifacts

BINARY      := libscan
PKG         := github.com/vocweb/libscan-cli
CMD_PATH    := ./src/cmd/libscan
BIN_DIR     := bin
VERSION     ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT      ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
DATE        ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS     := -s -w \
	-X main.version=$(VERSION) \
	-X main.commit=$(COMMIT) \
	-X main.date=$(DATE)

.PHONY: all build test lint cross clean fmt tidy

all: build

build:
	@mkdir -p $(BIN_DIR)
	@if [ -d "$(CMD_PATH)" ]; then \
		CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN_DIR)/$(BINARY) $(CMD_PATH); \
	else \
		echo "skip build: $(CMD_PATH) not yet present"; \
	fi

test:
	CGO_ENABLED=0 go test -race -count=1 ./...

lint:
	go vet ./...
	@unformatted=$$(gofmt -l . | grep -v '^vendor/' || true); \
	if [ -n "$$unformatted" ]; then \
		echo "gofmt issues in:"; echo "$$unformatted"; exit 1; \
	fi

cross:
	goreleaser build --snapshot --clean

fmt:
	gofmt -w .

tidy:
	go mod tidy

clean:
	rm -rf $(BIN_DIR) dist
