.PHONY: build test race vet fmt install clean

BINARY := airghost
LDFLAGS := -s -w -X main.version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev) -X main.commit=$(shell git rev-parse --short HEAD 2>/dev/null || echo none)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/airghost

test:
	go test -v ./...

race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

install:
	CGO_ENABLED=0 go install -trimpath -ldflags="$(LDFLAGS)" ./cmd/airghost

clean:
	rm -f $(BINARY)
	rm -rf dist/
