SHELL := /bin/bash
BPF_DIR ?= artifacts/bpf
CLANG ?= clang

.PHONY: bpf build release fmt fmt-check test vet image
bpf:
	CLANG=$(CLANG) bash scripts/build-bpf.sh $(BPF_DIR)
build:
	CGO_ENABLED=0 GOOS=linux go build -o artifacts/metroplex ./cmd/metroplex
release:
	METROPLEX_BPF_DIR=$(BPF_DIR) bash scripts/build-release.sh
fmt:
	gofmt -s -w cmd internal
fmt-check:
	@unformatted=$$(gofmt -s -l cmd internal); \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted Go files:"; echo "$$unformatted"; exit 1; \
	fi
test:
	go test -race ./cmd/... ./internal/...
	python3 -m unittest discover -s tests
vet:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./cmd/... ./internal/...
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./cmd/... ./internal/...
image:
	docker build -t metroplex:local .
