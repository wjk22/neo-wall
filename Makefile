VERSION := $(shell cat VERSION)
VERSION_BASE := $(shell git log -1 --format=%H -- VERSION)
REVISION := $(shell count=$$(git rev-list --count --ancestry-path $(VERSION_BASE)..HEAD) && expr "$$count" + 1)
HASH := $(shell git rev-parse --short HEAD)

.PHONY: build test
build:
	CGO_ENABLED=0 go build -trimpath -ldflags '-X main.buildVersion=$(VERSION).$(REVISION) -X main.buildHash=$(HASH)' -o nwall ./src

test:
	go test ./...
