VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
.PHONY: build test integration
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o mansur ./cmd/mansur
test:
	go test -race ./...
integration:
	sudo test/integration/run.sh
