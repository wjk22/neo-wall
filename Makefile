VERSION := $(shell cat VERSION)
REVISION := $(shell git rev-list --count HEAD)
HASH := $(shell git rev-parse --short HEAD)

.PHONY: build test
build:
	CGO_ENABLED=0 go build -trimpath -ldflags '-X main.buildVersion=$(VERSION).$(REVISION) -X main.buildHash=$(HASH)' -o nwall .

test:
	go test ./...
